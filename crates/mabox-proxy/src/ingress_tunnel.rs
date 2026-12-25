//! Lock-free multiplexed reverse-tunnel protocol (`MaboxMux`) connecting
//! private-subnet KVM worker hosts (`mabox-node-agent`) to a pool-local
//! `mabox-edge-proxy` with per-stream credit-based flow control.
//!
//! Workers dial outbound to the edge proxy (requiring zero public worker IP,
//! zero inbound firewall rules, and zero `WireGuard` mesh), authenticate once,
//! and multiplex thousands of concurrent HTTP, WebSocket, noVNC, PTY, and raw
//! TCP streams directly into Firecracker `virtio-vsock` port 1026 (`CONNECT 1026\n`
//! + 2-byte guest port).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, Bytes, BytesMut};
use papaya::HashMap as ConcurrentHashMap;
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::{Notify, broadcast, mpsc, oneshot, watch};
use tokio::time::timeout;

#[cfg(unix)]
use tokio::net::UnixStream;

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::tunnel::{
    DrainBarrierEffect, DrainBarrierEvent, DrainBarrierFsm, DrainBarrierState,
    EdgeStreamOpenEffect, EdgeStreamOpenEvent, EdgeStreamOpenFsm, EdgeStreamOpenState,
    ReplicaTunnelPhase, TunnelOpenDecision, evaluate_tunnel_stream_open,
    is_pre_first_byte_retryable_open_message,
};

use crate::preview_token::DEFAULT_POOL_ID;
use crate::{MULTIPLEXED_INGRESS_VSOCK_PORT, ProxyError};

/// Reserved `MaboxMux` `guest_port` value that routes directly to the sandbox's
/// `mabox-guest-agent` RPC listener (`virtio-vsock` port 1024) rather than a
/// guest TCP service port (`vsock:1026`). Preview ingress parsers strictly reject
/// port `0`, ensuring browser preview traffic can never reach the guest agent.
pub const GUEST_AGENT_MUX_PORT: u16 = mabox_core::fsm::tunnel::RESERVED_GUEST_AGENT_MUX_PORT;

/// Maximum payload per `MaboxMux` frame (64 KiB) to prevent `HoL` blocking across
/// interleaved VNC/WebSocket/HTTP streams.
pub const MAX_MUX_PAYLOAD_BYTES: usize = 65_536;
/// Initial per-stream credit window (4 MiB) so high-BDP bulk transfers stream
/// without stalling on 256 KiB window-update round-trips.
pub const INITIAL_STREAM_WINDOW: u32 = 4_194_304;
/// Upper bound on peer-granted send window (16 MiB, prevents unbounded credit overflow; Bug #32).
const MAX_STREAM_WINDOW: u32 = 16_777_216;
/// Credit replenishment threshold (2 MiB).
const WINDOW_UPDATE_THRESHOLD: u32 = 2_097_152;
const FRAME_HEADER_LEN: usize = 9;
const TUNNEL_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const WRITER_CHANNEL_CAPACITY: usize = 1024;
const TUNNEL_IO_BUF_BYTES: usize = 128 * 1024;
const WRITER_BATCH_MAX_BYTES: usize = 256 * 1024;

const FRAME_AUTH: u8 = 1;
const FRAME_AUTH_OK: u8 = 2;
const FRAME_AUTH_ERR: u8 = 3;
const FRAME_OPEN: u8 = 4;
const FRAME_OPEN_OK: u8 = 5;
const FRAME_OPEN_ERR: u8 = 6;
const FRAME_DATA: u8 = 7;
const FRAME_WINDOW_UPDATE: u8 = 8;
const FRAME_FIN: u8 = 9;
const FRAME_RST: u8 = 10;
const FRAME_PING: u8 = 11;
const FRAME_PONG: u8 = 12;
/// Worker-to-Edge push notification carrying UTF-8 `sandbox_id` bytes when a
/// Serverless replica enters `Draining` (ADR-014 §3.3), allowing millisecond
/// Edge cache invalidation and idle pool eviction without waiting for TTL.
const FRAME_REPLICA_DRAINING: u8 = 13;

/// Error prefix emitted by worker `FRAME_OPEN_ERR` when a replica's
/// authoritative `hard_concurrency` ceiling is saturated.
pub const MUX_OPEN_ERR_BUSY_PREFIX: &str = mabox_core::fsm::tunnel::MUX_OPEN_ERR_BUSY_PREFIX;
/// Error prefix emitted by worker `FRAME_OPEN_ERR` when a replica is draining.
pub const MUX_OPEN_ERR_DRAINING_PREFIX: &str =
    mabox_core::fsm::tunnel::MUX_OPEN_ERR_DRAINING_PREFIX;
/// Error prefix emitted by worker `FRAME_OPEN_ERR` when a `Dormant` sandbox
/// receives a non-zero business port stream or live-kernel operation requiring
/// compute wake (ADR-014 §4.1).
pub const MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX: &str =
    mabox_core::fsm::tunnel::MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX;
/// Error prefix emitted by worker `FRAME_OPEN_ERR` when a `Dormant` stream
/// carries a stale `fence_token` (`E_STALE_FENCE`, ADR-014 §4.1).
pub const MUX_OPEN_ERR_STALE_FENCE_PREFIX: &str =
    mabox_core::fsm::tunnel::MUX_OPEN_ERR_STALE_FENCE_PREFIX;

/// Returns `true` when an error returned from opening a `MaboxMux` stream
/// indicates a pre-first-byte authoritative rejection (`BUSY:` or `DRAINING:`)
/// that is safe to retry on another healthy replica before writing any bytes.
#[must_use]
pub fn is_pre_first_byte_retryable_open_error(err: &ProxyError) -> bool {
    match err {
        ProxyError::Handshake(msg) => is_pre_first_byte_retryable_open_message(msg),
        _ => false,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthPayload {
    node_id: String,
    #[serde(default = "default_pool")]
    pool: String,
    #[serde(default)]
    token: String,
}

fn default_pool() -> String {
    DEFAULT_POOL_ID.to_owned()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OpenPayload {
    sandbox_id: String,
    guest_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_concurrency: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fence_token: Option<u64>,
}

#[derive(Clone, Debug)]
struct MuxFrame {
    frame_type: u8,
    stream_id: u32,
    payload: Bytes,
}

impl MuxFrame {
    fn encode_into(&self, dst: &mut BytesMut) -> Result<(), ProxyError> {
        let len = u32::try_from(self.payload.len())
            .map_err(|_| ProxyError::Runtime("mux payload exceeds u32".to_owned()))?;
        dst.reserve(FRAME_HEADER_LEN + self.payload.len());
        dst.put_u8(self.frame_type);
        dst.put_u32(self.stream_id);
        dst.put_u32(len);
        dst.extend_from_slice(&self.payload);
        Ok(())
    }
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<MuxFrame>> {
    let mut header = [0_u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let frame_type = header[0];
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if payload_len > MAX_MUX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("mux frame payload {payload_len} exceeds limit {MAX_MUX_PAYLOAD_BYTES}"),
        ));
    }
    let mut buf = vec![0_u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut buf).await?;
    }
    Ok(Some(MuxFrame {
        frame_type,
        stream_id,
        payload: Bytes::from(buf),
    }))
}

async fn read_frame_buffered<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    slab: &mut BytesMut,
) -> io::Result<Option<MuxFrame>> {
    let mut header = [0_u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let frame_type = header[0];
    let stream_id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if payload_len > MAX_MUX_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("mux frame payload {payload_len} exceeds limit {MAX_MUX_PAYLOAD_BYTES}"),
        ));
    }
    let payload = if payload_len == 0 {
        Bytes::new()
    } else {
        if slab.capacity() < payload_len {
            slab.reserve(payload_len.max(TUNNEL_IO_BUF_BYTES));
        }
        slab.resize(payload_len, 0);
        reader.read_exact(&mut slab[..payload_len]).await?;
        slab.split_to(payload_len).freeze()
    };
    Ok(Some(MuxFrame {
        frame_type,
        stream_id,
        payload,
    }))
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &MuxFrame) -> io::Result<()> {
    let mut buf = BytesMut::with_capacity(FRAME_HEADER_LEN + frame.payload.len());
    frame
        .encode_into(&mut buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    writer.write_all(&buf).await?;
    writer.flush().await
}

async fn write_frame_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    first: &MuxFrame,
    outbound_rx: &mut mpsc::Receiver<MuxFrame>,
    buf: &mut BytesMut,
) -> io::Result<()> {
    buf.clear();
    first
        .encode_into(buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    while buf.len() < WRITER_BATCH_MAX_BYTES {
        match outbound_rx.try_recv() {
            Ok(next) => {
                next.encode_into(buf)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
            }
            Err(_) => break,
        }
    }
    writer.write_all(buf).await?;
    writer.flush().await
}

#[derive(Clone, Debug)]
enum InboundEvent {
    Data(Bytes),
    Fin,
    Rst,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum OpenReply {
    Pending,
    Ok,
    Err(String),
}

struct StreamSlot {
    /// Unbounded channel bounded by protocol credit (`INITIAL_STREAM_WINDOW`),
    /// so the tunnel reader loop NEVER blocks awaiting a slow stream (zero `HoL`
    /// blocking and zero `WindowUpdate` deadlock).
    inbound_tx: mpsc::UnboundedSender<InboundEvent>,
    /// Authoritative pure Sans-I/O bidirectional flow-control & two-half close FSM
    /// (`mabox_core::fsm::tunnel::MuxStreamFlowFsm`).
    flow: std::sync::Mutex<mabox_core::fsm::tunnel::MuxStreamFlowState>,
    window_notify: Arc<Notify>,
    /// Worker-side concurrency/drain guard held while `spawn_worker_backend_splice`
    /// is still queued in the executor. If `FRAME_RST` or tunnel teardown closes the
    /// slot before the task starts, `mark_closed` drops this guard synchronously so
    /// coalesced `[FRAME_OPEN(a), FRAME_RST(a), FRAME_OPEN(b)]` batches never suffer
    /// spurious `BUSY` rejections.
    unstarted_guard: std::sync::Mutex<Option<ActiveStreamGuard>>,
}

impl StreamSlot {
    fn new(inbound_tx: mpsc::UnboundedSender<InboundEvent>) -> Self {
        Self {
            inbound_tx,
            flow: std::sync::Mutex::new(mabox_core::fsm::tunnel::MuxStreamFlowState::new(
                INITIAL_STREAM_WINDOW,
                MAX_STREAM_WINDOW,
            )),
            window_notify: Arc::new(Notify::new()),
            unstarted_guard: std::sync::Mutex::new(None),
        }
    }

    fn attach_unstarted_guard(&self, guard: ActiveStreamGuard) {
        *self
            .unstarted_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(guard);
    }

    fn release_unstarted_guard(&self) {
        let dropped = self
            .unstarted_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(dropped);
    }

    fn take_unstarted_guard(&self) -> Option<ActiveStreamGuard> {
        let taken = self
            .unstarted_guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if self.is_closed() {
            drop(taken);
            return None;
        }
        taken
    }

    fn is_closed(&self) -> bool {
        self.flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .closed
    }

    fn mark_closed(&self) {
        let changed = self
            .flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_closed();
        self.release_unstarted_guard();
        if changed {
            self.window_notify.notify_waiters();
        }
    }

    fn consume_recv_credit(&self, len: u32) -> bool {
        let ok = self
            .flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .consume_recv_credit(len);
        if !ok {
            self.window_notify.notify_waiters();
        }
        ok
    }

    fn record_inbound_delivered(&self, len: u32, threshold: u32) -> Option<u32> {
        self.flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_inbound_delivered(len, threshold)
    }

    fn add_credit(&self, delta: u32) {
        let notify = self
            .flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .apply_window_update(delta);
        if notify {
            self.window_notify.notify_waiters();
        }
    }

    fn has_send_credit(&self) -> bool {
        self.flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .send_window
            > 0
    }

    fn take_credit(&self, wanted: usize) -> usize {
        let max_payload = u32::try_from(MAX_MUX_PAYLOAD_BYTES).unwrap_or(u32::MAX);
        let wanted_u32 = u32::try_from(wanted.min(MAX_MUX_PAYLOAD_BYTES)).unwrap_or(u32::MAX);
        self.flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take_send_credit(wanted_u32, max_payload) as usize
    }

    fn close_half(&self) -> bool {
        self.flow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close_half()
    }
}

type ReservePermitFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<MuxFrame>, mpsc::error::SendError<()>>> + Send,
    >,
>;

fn send_control_frame_best_effort(tx: &mpsc::Sender<MuxFrame>, frame: MuxFrame) {
    if let Err(mpsc::error::TrySendError::Full(frame)) = tx.try_send(frame)
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        let tx_bg = tx.clone();
        handle.spawn(async move {
            let _ = timeout(Duration::from_secs(2), tx_bg.send(frame)).await;
        });
    }
}

/// Explicit half-duplex read-side state machine for [`MuxStream`].
/// Eliminates illegal combinations where a closed read half still retains a
/// pending close-wait future.
enum MuxReadHalf {
    Ready,
    WaitingClose(Pin<Box<tokio::sync::futures::OwnedNotified>>),
    Closed,
}

/// Explicit half-duplex write-side state machine for [`MuxStream`].
/// Eliminates illegal ghost states such as `write_closed && write_credit_wait.is_some()`
/// or simultaneously awaiting both channel permit reservation and credit notification.
enum MuxWriteHalf {
    Ready,
    ReservingPermit(ReservePermitFuture),
    WaitingCredit(Pin<Box<tokio::sync::futures::OwnedNotified>>),
    Closed,
}

/// A zero-copy bidirectional multiplexed stream implementing Tokio's
/// [`AsyncRead`] and [`AsyncWrite`] directly over `MaboxMux` credit-controlled
/// channels without intermediate `DuplexStream` copies or per-stream pump tasks.
pub struct MuxStream {
    stream_id: u32,
    slot: Arc<StreamSlot>,
    streams: Arc<ConcurrentHashMap<u32, Arc<StreamSlot>>>,
    outbound_tx: mpsc::Sender<MuxFrame>,
    inbound_rx: mpsc::UnboundedReceiver<InboundEvent>,
    read_buf: Bytes,
    read_half: MuxReadHalf,
    write_half: MuxWriteHalf,
}

impl fmt::Debug for MuxStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxStream")
            .field("stream_id", &self.stream_id)
            .field(
                "read_closed",
                &matches!(self.read_half, MuxReadHalf::Closed),
            )
            .field(
                "write_closed",
                &matches!(self.write_half, MuxWriteHalf::Closed),
            )
            .finish_non_exhaustive()
    }
}

impl MuxStream {
    fn new(
        stream_id: u32,
        slot: Arc<StreamSlot>,
        inbound_rx: mpsc::UnboundedReceiver<InboundEvent>,
        outbound_tx: mpsc::Sender<MuxFrame>,
        streams: Arc<ConcurrentHashMap<u32, Arc<StreamSlot>>>,
    ) -> Self {
        Self {
            stream_id,
            slot,
            streams,
            outbound_tx,
            inbound_rx,
            read_buf: Bytes::new(),
            read_half: MuxReadHalf::Ready,
            write_half: MuxWriteHalf::Ready,
        }
    }

    fn finish_read_half(&mut self) {
        if !matches!(self.read_half, MuxReadHalf::Closed) {
            self.read_half = MuxReadHalf::Closed;
            if self.slot.close_half() {
                self.streams.pin().remove(&self.stream_id);
            }
        }
    }

    fn finish_write_half(&mut self) {
        if !matches!(self.write_half, MuxWriteHalf::Closed) {
            self.write_half = MuxWriteHalf::Closed;
            if self.slot.close_half() {
                self.streams.pin().remove(&self.stream_id);
            }
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        if !matches!(self.write_half, MuxWriteHalf::Closed) {
            let fin = MuxFrame {
                frame_type: FRAME_FIN,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            };
            send_control_frame_best_effort(&self.outbound_tx, fin);
            self.finish_write_half();
        }
        if !matches!(self.read_half, MuxReadHalf::Closed) {
            if !self.slot.is_closed() {
                self.slot.mark_closed();
                let rst = MuxFrame {
                    frame_type: FRAME_RST,
                    stream_id: self.stream_id,
                    payload: Bytes::new(),
                };
                send_control_frame_best_effort(&self.outbound_tx, rst);
            }
            self.finish_read_half();
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let take = self.read_buf.len().min(buf.remaining());
                if take == 0 {
                    return Poll::Ready(Ok(()));
                }
                buf.put_slice(&self.read_buf[..take]);
                let _ = self.read_buf.split_to(take);
                let len = u32::try_from(take).unwrap_or(u32::MAX);
                if let Some(credit) = self
                    .slot
                    .record_inbound_delivered(len, WINDOW_UPDATE_THRESHOLD)
                {
                    let wu = MuxFrame {
                        frame_type: FRAME_WINDOW_UPDATE,
                        stream_id: self.stream_id,
                        payload: Bytes::copy_from_slice(&credit.to_be_bytes()),
                    };
                    send_control_frame_best_effort(&self.outbound_tx, wu);
                }
                return Poll::Ready(Ok(()));
            }

            if matches!(self.read_half, MuxReadHalf::Closed) {
                return Poll::Ready(Ok(()));
            }

            match self.inbound_rx.poll_recv(cx) {
                Poll::Ready(Some(InboundEvent::Data(data))) => {
                    if !data.is_empty() {
                        self.read_buf = data;
                    }
                }
                Poll::Ready(Some(InboundEvent::Fin) | None) => {
                    self.finish_read_half();
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(InboundEvent::Rst)) => {
                    self.slot.mark_closed();
                    self.finish_read_half();
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => {
                    if self.slot.is_closed() {
                        self.finish_read_half();
                        return Poll::Ready(Ok(()));
                    }
                    let mut fut = match std::mem::replace(&mut self.read_half, MuxReadHalf::Ready) {
                        MuxReadHalf::WaitingClose(existing) => existing,
                        MuxReadHalf::Ready | MuxReadHalf::Closed => {
                            Box::pin(Arc::clone(&self.slot.window_notify).notified_owned())
                        }
                    };
                    fut.as_mut().enable();
                    if self.slot.is_closed() {
                        self.finish_read_half();
                        return Poll::Ready(Ok(()));
                    }
                    if fut.as_mut().poll(cx).is_ready() {
                        continue;
                    }
                    self.read_half = MuxReadHalf::WaitingClose(fut);
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if matches!(self.write_half, MuxWriteHalf::Closed) || self.slot.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux stream closed",
                )));
            }
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }

            // Acquire channel permit BEFORE spending flow-control credit so
            // cancellation or channel backpressure never leaks stream credit.
            let mut prior_credit_wait = None;
            let permit = match std::mem::replace(&mut self.write_half, MuxWriteHalf::Ready) {
                MuxWriteHalf::ReservingPermit(mut fut) => match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(p)) => p,
                    Poll::Ready(Err(_)) => {
                        self.slot.mark_closed();
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "mux tunnel closed",
                        )));
                    }
                    Poll::Pending => {
                        self.write_half = MuxWriteHalf::ReservingPermit(fut);
                        return Poll::Pending;
                    }
                },
                other => {
                    if let MuxWriteHalf::WaitingCredit(w) = other {
                        prior_credit_wait = Some(w);
                    }
                    match self.outbound_tx.clone().try_reserve_owned() {
                        Ok(p) => p,
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            self.slot.mark_closed();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "mux tunnel closed",
                            )));
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            self.write_half = MuxWriteHalf::ReservingPermit(Box::pin(
                                self.outbound_tx.clone().reserve_owned(),
                            ));
                            continue;
                        }
                    }
                }
            };

            let grant = self.slot.take_credit(buf.len());
            if grant > 0 {
                permit.send(MuxFrame {
                    frame_type: FRAME_DATA,
                    stream_id: self.stream_id,
                    payload: Bytes::copy_from_slice(&buf[..grant]),
                });
                return Poll::Ready(Ok(grant));
            }

            // Release channel permit while waiting for peer WINDOW_UPDATE credit.
            drop(permit);
            if self.slot.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux stream closed",
                )));
            }
            let mut fut = prior_credit_wait
                .unwrap_or_else(|| Box::pin(Arc::clone(&self.slot.window_notify).notified_owned()));
            fut.as_mut().enable();
            if self.slot.is_closed() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux stream closed",
                )));
            }
            if self.slot.has_send_credit() {
                continue;
            }
            if fut.as_mut().poll(cx).is_ready() {
                continue;
            }
            self.write_half = MuxWriteHalf::WaitingCredit(fut);
            return Poll::Pending;
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.write_half, MuxWriteHalf::Closed) {
            return Poll::Ready(Ok(()));
        }
        let permit = match std::mem::replace(&mut self.write_half, MuxWriteHalf::Ready) {
            MuxWriteHalf::ReservingPermit(mut fut) => match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(p)) => Some(p),
                Poll::Ready(Err(_)) => None,
                Poll::Pending => {
                    self.write_half = MuxWriteHalf::ReservingPermit(fut);
                    return Poll::Pending;
                }
            },
            MuxWriteHalf::Ready | MuxWriteHalf::WaitingCredit(_) | MuxWriteHalf::Closed => {
                match self.outbound_tx.clone().try_reserve_owned() {
                    Ok(p) => Some(p),
                    Err(mpsc::error::TrySendError::Closed(_)) => None,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        let mut fut: ReservePermitFuture =
                            Box::pin(self.outbound_tx.clone().reserve_owned());
                        match fut.as_mut().poll(cx) {
                            Poll::Ready(Ok(p)) => Some(p),
                            Poll::Ready(Err(_)) => None,
                            Poll::Pending => {
                                self.write_half = MuxWriteHalf::ReservingPermit(fut);
                                return Poll::Pending;
                            }
                        }
                    }
                }
            }
        };
        if let Some(p) = permit {
            p.send(MuxFrame {
                frame_type: FRAME_FIN,
                stream_id: self.stream_id,
                payload: Bytes::new(),
            });
        }
        self.finish_write_half();
        Poll::Ready(Ok(()))
    }
}

#[allow(clippy::too_many_lines)]
const DEFAULT_INGRESS_IDLE_STREAM_TIMEOUT_MS: u64 = 300_000;

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

struct SandboxStreamTracker {
    open_streams: AtomicU64,
    last_io_unix_ms: AtomicU64,
    dirty_activity: AtomicBool,
}

impl SandboxStreamTracker {
    fn new(now_ms: u64) -> Self {
        Self {
            open_streams: AtomicU64::new(0),
            last_io_unix_ms: AtomicU64::new(now_ms),
            dirty_activity: AtomicBool::new(false),
        }
    }

    fn touch(&self, now_ms: u64) {
        self.last_io_unix_ms.store(now_ms, Ordering::Release);
        self.dirty_activity.store(true, Ordering::Release);
    }
}

async fn wait_slot_closed(slot: &StreamSlot) {
    loop {
        if slot.is_closed() {
            return;
        }
        let notified = slot.window_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if slot.is_closed() {
            return;
        }
        notified.await;
    }
}

async fn wait_flag_false(flag: &AtomicBool, notify: &Notify) {
    loop {
        if !flag.load(Ordering::Acquire) {
            return;
        }
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !flag.load(Ordering::Acquire) {
            return;
        }
        notified.await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_inbound_stream_pump<W: AsyncWrite + Unpin>(
    stream_id: u32,
    inbound_slot: Arc<StreamSlot>,
    mut inbound_rx: mpsc::UnboundedReceiver<InboundEvent>,
    inbound_out_tx: mpsc::Sender<MuxFrame>,
    inbound_streams: Arc<ConcurrentHashMap<u32, Arc<StreamSlot>>>,
    mut mux_write: W,
    inbound_tracker: Option<Arc<SandboxStreamTracker>>,
) {
    loop {
        if inbound_slot.is_closed() {
            break;
        }
        let maybe_event = tokio::select! {
            biased;
            () = wait_slot_closed(&inbound_slot) => None,
            ev = inbound_rx.recv() => ev,
        };
        let Some(event) = maybe_event else {
            break;
        };
        match event {
            InboundEvent::Data(data) => {
                if !data.is_empty()
                    && let Some(tracker) = &inbound_tracker
                {
                    tracker.touch(unix_now_ms());
                }
                let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
                let write_outcome = tokio::select! {
                    biased;
                    () = wait_slot_closed(&inbound_slot) => Err(true),
                    res = mux_write.write_all(&data) => res.map_err(|_| false),
                };
                match write_outcome {
                    Ok(()) => {}
                    Err(true) => break,
                    Err(false) => {
                        inbound_slot.mark_closed();
                        let _ = inbound_out_tx.try_send(MuxFrame {
                            frame_type: FRAME_RST,
                            stream_id,
                            payload: Bytes::new(),
                        });
                        break;
                    }
                }
                if let Some(credit) =
                    inbound_slot.record_inbound_delivered(len, WINDOW_UPDATE_THRESHOLD)
                {
                    let send_res = tokio::select! {
                        biased;
                        () = wait_slot_closed(&inbound_slot) => false,
                        res = inbound_out_tx.send(MuxFrame {
                            frame_type: FRAME_WINDOW_UPDATE,
                            stream_id,
                            payload: Bytes::copy_from_slice(&credit.to_be_bytes()),
                        }) => res.is_ok(),
                    };
                    if !send_res {
                        break;
                    }
                }
            }
            InboundEvent::Fin => {
                let _ = mux_write.shutdown().await;
                break;
            }
            InboundEvent::Rst => {
                inbound_slot.mark_closed();
                let _ = mux_write.shutdown().await;
                break;
            }
        }
    }
    let _ = mux_write.shutdown().await;
    drop(mux_write);
    if inbound_slot.close_half() {
        inbound_streams.pin().remove(&stream_id);
    }
}

#[allow(clippy::too_many_lines)]
async fn run_outbound_stream_pump<R: AsyncRead + Unpin>(
    stream_id: u32,
    slot: Arc<StreamSlot>,
    outbound_tx: mpsc::Sender<MuxFrame>,
    streams: Arc<ConcurrentHashMap<u32, Arc<StreamSlot>>>,
    mut mux_read: R,
    activity_tracker: Option<Arc<SandboxStreamTracker>>,
) {
    let mut buf = vec![0_u8; MAX_MUX_PAYLOAD_BYTES];
    loop {
        if slot.is_closed() {
            break;
        }
        let closed_notify = slot.window_notify.notified();
        tokio::pin!(closed_notify);
        closed_notify.as_mut().enable();
        if slot.is_closed() {
            break;
        }
        let read_res = tokio::select! {
            res = mux_read.read(&mut buf) => res,
            () = &mut closed_notify => {
                if slot.is_closed() {
                    break;
                }
                continue;
            }
        };
        let read_len = match read_res {
            Ok(0) => {
                let _ = outbound_tx
                    .send(MuxFrame {
                        frame_type: FRAME_FIN,
                        stream_id,
                        payload: Bytes::new(),
                    })
                    .await;
                break;
            }
            Ok(n) => {
                if n > 0
                    && let Some(tracker) = &activity_tracker
                {
                    tracker.touch(unix_now_ms());
                }
                n
            }
            Err(_) => {
                slot.mark_closed();
                let _ = outbound_tx.try_send(MuxFrame {
                    frame_type: FRAME_RST,
                    stream_id,
                    payload: Bytes::new(),
                });
                break;
            }
        };

        let mut offset = 0;
        while offset < read_len {
            if slot.is_closed() {
                break;
            }
            // Register waiter BEFORE checking send_window to prevent lost wakeups!
            let notified = slot.window_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let grant = slot.take_credit(read_len - offset);
            if grant == 0 {
                if slot.is_closed() {
                    break;
                }
                notified.await;
                continue;
            }
            let chunk = Bytes::copy_from_slice(&buf[offset..offset + grant]);
            offset += grant;
            if outbound_tx
                .send(MuxFrame {
                    frame_type: FRAME_DATA,
                    stream_id,
                    payload: chunk,
                })
                .await
                .is_err()
            {
                slot.mark_closed();
                break;
            }
        }
        if slot.is_closed() {
            break;
        }
    }
    if slot.close_half() {
        streams.pin().remove(&stream_id);
    }
}

struct PendingOpenGuard {
    stream_id: u32,
    streams: Arc<ConcurrentHashMap<u32, Arc<StreamSlot>>>,
    pending_opens: Arc<ConcurrentHashMap<u32, watch::Sender<OpenReply>>>,
    outbound_tx: mpsc::Sender<MuxFrame>,
    fsm: EdgeStreamOpenState,
}

impl PendingOpenGuard {
    fn step(&mut self, event: EdgeStreamOpenEvent) {
        let Ok(outcome) = EdgeStreamOpenFsm::step(&self.fsm, &event) else {
            return;
        };
        mabox_core::invariant!(
            EdgeStreamOpenFsm::check_invariants(&outcome.state).is_ok(),
            "EdgeStreamOpenFsm violated INV-S8 after {event:?}"
        );
        self.fsm = outcome.state;
        for effect in outcome.effects {
            match effect {
                EdgeStreamOpenEffect::RemovePending => {
                    self.pending_opens.pin().remove(&self.stream_id);
                }
                EdgeStreamOpenEffect::RemoveAndCloseSlot => {
                    if let Some(slot) = self.streams.pin().remove(&self.stream_id) {
                        slot.mark_closed();
                    }
                }
                EdgeStreamOpenEffect::SendRst => {
                    let rst = MuxFrame {
                        frame_type: FRAME_RST,
                        stream_id: self.stream_id,
                        payload: Bytes::new(),
                    };
                    if let Err(mpsc::error::TrySendError::Full(rst)) =
                        self.outbound_tx.try_send(rst)
                        && let Ok(handle) = tokio::runtime::Handle::try_current()
                    {
                        // Under channel backpressure, never silently drop FRAME_RST on
                        // cancellation: deliver asynchronously so the worker releases its
                        // stream slot and replica concurrency permit cleanly (`INV-S8`).
                        let tx = self.outbound_tx.clone();
                        handle.spawn(async move {
                            let _ = timeout(Duration::from_secs(2), tx.send(rst)).await;
                        });
                    }
                }
            }
        }
    }
}

impl Drop for PendingOpenGuard {
    fn drop(&mut self) {
        self.step(EdgeStreamOpenEvent::DropGuard);
    }
}

/// Active edge-side multiplexed session to one authenticated worker node.
pub struct EdgeNodeSession {
    node_id: String,
    pool: String,
    next_stream_id: AtomicU32,
    outbound_tx: mpsc::Sender<MuxFrame>,
    streams: Arc<ConcurrentHashMap<u32, Arc<StreamSlot>>>,
    pending_opens: Arc<ConcurrentHashMap<u32, watch::Sender<OpenReply>>>,
    alive: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    streams_opened_total: AtomicU64,
}

impl EdgeNodeSession {
    fn close(&self) {
        self.alive.store(false, Ordering::Release);
        self.close_notify.notify_waiters();
    }
    /// Returns the authenticated worker node ID.
    #[must_use]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the worker pool ID.
    #[must_use]
    pub fn pool(&self) -> &str {
        &self.pool
    }

    /// Returns whether the underlying reverse tunnel is still connected.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Total streams opened over this worker tunnel.
    #[must_use]
    pub fn streams_opened_total(&self) -> u64 {
        self.streams_opened_total.load(Ordering::Relaxed)
    }

    /// Number of currently tracked active stream slots on this edge session.
    #[must_use]
    pub fn active_streams_len(&self) -> usize {
        self.streams.pin().len()
    }

    /// Number of currently tracked in-flight `FRAME_OPEN` handshakes on this edge session.
    #[must_use]
    pub fn pending_opens_len(&self) -> usize {
        self.pending_opens.pin().len()
    }

    /// Opens a new multiplexed stream targeting `(sandbox_id, guest_port)` on this worker.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when `guest_port == 0`, the tunnel is closed, timed
    /// out, or the worker rejected the target sandbox/port.
    pub async fn open_stream(
        &self,
        sandbox_id: &str,
        guest_port: u16,
    ) -> Result<MuxStream, ProxyError> {
        if evaluate_tunnel_stream_open(
            true,
            guest_port,
            ReplicaTunnelPhase::Active,
            false,
            0,
            None,
            None,
            0,
        ) == TunnelOpenDecision::RejectReservedGuestAgentPort
        {
            return Err(ProxyError::InvalidRequest(
                "guest_port must be > 0 for preview ingress streams".to_owned(),
            ));
        }
        self.open_raw_stream(sandbox_id, guest_port, None, None)
            .await
    }

    /// Opens a multiplexed stream to `(sandbox_id, guest_port)` with an
    /// authoritative worker-enforced per-replica concurrency ceiling
    /// (`hard_concurrency`, ADR-014 §3.3).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Handshake`] containing [`MUX_OPEN_ERR_BUSY_PREFIX`]
    /// or [`MUX_OPEN_ERR_DRAINING_PREFIX`] before any payload byte is sent if
    /// the replica is saturated or draining.
    pub async fn open_stream_with_limit(
        &self,
        sandbox_id: &str,
        guest_port: u16,
        max_concurrency: Option<u32>,
    ) -> Result<MuxStream, ProxyError> {
        if evaluate_tunnel_stream_open(
            true,
            guest_port,
            ReplicaTunnelPhase::Active,
            false,
            0,
            None,
            None,
            0,
        ) == TunnelOpenDecision::RejectReservedGuestAgentPort
        {
            return Err(ProxyError::InvalidRequest(
                "guest ingress port must be > 0".to_owned(),
            ));
        }
        self.open_raw_stream(sandbox_id, guest_port, max_concurrency, None)
            .await
    }

    /// Opens a multiplexed data-plane stream directly into the sandbox's
    /// `mabox-guest-agent` RPC socket (`vsock:1024`) or zero-compute `Dormant`
    /// filesystem handler (`port 0`).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when the tunnel is closed, timed out, or the worker
    /// rejected the target sandbox.
    pub async fn open_agent_stream(&self, sandbox_id: &str) -> Result<MuxStream, ProxyError> {
        self.open_raw_stream(sandbox_id, GUEST_AGENT_MUX_PORT, None, None)
            .await
    }

    /// Opens a fenced `MaboxMux (port 0)` data-plane stream carrying `fence_token`
    /// so `DormantFsHandler` rejects stale/split-brain writers with `E_STALE_FENCE:`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when the tunnel is closed, timed out, or the worker
    /// rejected the target sandbox or fence token.
    pub async fn open_agent_stream_with_fence(
        &self,
        sandbox_id: &str,
        fence_token: Option<u64>,
    ) -> Result<MuxStream, ProxyError> {
        self.open_raw_stream(sandbox_id, GUEST_AGENT_MUX_PORT, None, fence_token)
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn open_raw_stream(
        &self,
        sandbox_id: &str,
        guest_port: u16,
        max_concurrency: Option<u32>,
        fence_token: Option<u64>,
    ) -> Result<MuxStream, ProxyError> {
        if !self.is_alive() {
            return Err(ProxyError::Runtime(format!(
                "reverse tunnel for node {} is disconnected",
                self.node_id
            )));
        }
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let slot = Arc::new(StreamSlot::new(inbound_tx));
        let stream_id = {
            let streams_guard = self.streams.pin();
            let pending_guard = self.pending_opens.pin();
            let mut allocated = None;
            for _ in 0..65_536 {
                let candidate = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
                if candidate == 0 || pending_guard.contains_key(&candidate) {
                    continue;
                }
                if streams_guard
                    .try_insert(candidate, Arc::clone(&slot))
                    .is_ok()
                {
                    allocated = Some(candidate);
                    break;
                }
            }
            allocated.ok_or_else(|| {
                ProxyError::Runtime("exhausted available mux stream IDs".to_owned())
            })?
        };

        let (reply_tx, mut reply_rx) = watch::channel(OpenReply::Pending);
        self.pending_opens.pin().insert(stream_id, reply_tx);

        let mut guard = PendingOpenGuard {
            stream_id,
            streams: Arc::clone(&self.streams),
            pending_opens: Arc::clone(&self.pending_opens),
            outbound_tx: self.outbound_tx.clone(),
            fsm: EdgeStreamOpenState::allocated(),
        };

        let payload = serde_json::to_vec(&OpenPayload {
            sandbox_id: sandbox_id.to_owned(),
            guest_port,
            max_concurrency,
            fence_token,
        })
        .map_err(|err| ProxyError::Runtime(format!("encode open payload: {err}")))?;

        if self
            .outbound_tx
            .send(MuxFrame {
                frame_type: FRAME_OPEN,
                stream_id,
                payload: Bytes::from(payload),
            })
            .await
            .is_err()
        {
            return Err(ProxyError::Runtime("tunnel writer closed".to_owned()));
        }
        // FRAME_OPEN has been queued; if this future is cancelled or times out before
        // OpenOk/OpenErr, EdgeStreamOpenFsm::step(DropGuard) emits SendRst.
        guard.step(EdgeStreamOpenEvent::OpenFrameQueued);

        let Ok(reply) = timeout(STREAM_OPEN_TIMEOUT, async {
            loop {
                let current = reply_rx.borrow().clone();
                if current != OpenReply::Pending {
                    return Ok(current);
                }
                if reply_rx.changed().await.is_err() {
                    return Err(ProxyError::Runtime(
                        "tunnel closed while awaiting Open reply".to_owned(),
                    ));
                }
            }
        })
        .await
        else {
            return Err(ProxyError::Handshake(
                "timed out awaiting worker stream OpenOk".to_owned(),
            ));
        };

        let reply = match reply {
            Ok(val) => val,
            Err(err) => {
                guard.step(EdgeStreamOpenEvent::ReceiveOpenErrOrTunnelClosed);
                return Err(err);
            }
        };
        match reply {
            OpenReply::Ok => {
                guard.step(EdgeStreamOpenEvent::ReceiveOpenOk);
                self.streams_opened_total.fetch_add(1, Ordering::Relaxed);
                Ok(MuxStream::new(
                    stream_id,
                    slot,
                    inbound_rx,
                    self.outbound_tx.clone(),
                    Arc::clone(&self.streams),
                ))
            }
            OpenReply::Err(message) => {
                guard.step(EdgeStreamOpenEvent::ReceiveOpenErrOrTunnelClosed);
                Err(ProxyError::Handshake(format!(
                    "worker {} rejected ingress to {sandbox_id}:{guest_port}: {message}",
                    self.node_id
                )))
            }
            OpenReply::Pending => Err(ProxyError::Handshake("unexpected pending state".to_owned())),
        }
    }
}

/// Default TTL (`5 minutes`) for per-sandbox draining tombstones stored in
/// [`EdgeTunnelRegistry`] after receiving `FRAME_REPLICA_DRAINING`, ensuring
/// ephemeral autoscaled replicas never leak unbounded map entries.
pub const DEFAULT_EDGE_DRAINING_TOMBSTONE_TTL_MS: u64 = 300_000;

/// Lock-free registry of all connected worker reverse tunnels on `mabox-edge-proxy`.
pub struct EdgeTunnelRegistry {
    sessions: ConcurrentHashMap<String, Arc<EdgeNodeSession>>,
    draining_sandboxes: ConcurrentHashMap<String, u64>,
    drain_events_tx: broadcast::Sender<String>,
}

impl Default for EdgeTunnelRegistry {
    fn default() -> Self {
        let (drain_events_tx, _) = broadcast::channel(256);
        Self {
            sessions: ConcurrentHashMap::new(),
            draining_sandboxes: ConcurrentHashMap::new(),
            drain_events_tx,
        }
    }
}

impl EdgeTunnelRegistry {
    /// Creates an empty lock-free tunnel registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribes to instant `FRAME_REPLICA_DRAINING` push notifications from workers.
    #[must_use]
    pub fn subscribe_replica_drains(&self) -> broadcast::Receiver<String> {
        self.drain_events_tx.subscribe()
    }

    /// Returns `true` if a worker has pushed `FRAME_REPLICA_DRAINING` for `sandbox_id`
    /// within [`DEFAULT_EDGE_DRAINING_TOMBSTONE_TTL_MS`].
    #[must_use]
    pub fn is_sandbox_draining(&self, sandbox_id: &str) -> bool {
        let now_ms = unix_now_ms();
        self.draining_sandboxes
            .pin()
            .get(sandbox_id)
            .is_some_and(|&ts| now_ms.saturating_sub(ts) < DEFAULT_EDGE_DRAINING_TOMBSTONE_TTL_MS)
    }

    /// Clears a previously received drain mark (e.g. after replica recreation).
    pub fn clear_sandbox_draining(&self, sandbox_id: &str) {
        self.draining_sandboxes.pin().remove(sandbox_id);
    }

    /// Reaps per-sandbox draining tombstones whose recorded timestamp is at
    /// least `max_age_ms` older than `now_unix_ms`.
    pub fn prune_expired_draining_at(&self, now_unix_ms: u64, max_age_ms: u64) -> usize {
        let guard = self.draining_sandboxes.pin();
        let expired: Vec<String> = guard
            .iter()
            .filter(|(_, ts)| now_unix_ms.saturating_sub(**ts) >= max_age_ms)
            .map(|(id, _)| id.clone())
            .collect();
        let mut pruned = 0;
        for id in expired {
            if matches!(
                guard.compute(id, |entry| match entry {
                    Some((_, ts)) if now_unix_ms.saturating_sub(*ts) >= max_age_ms => {
                        papaya::Operation::Remove
                    }
                    _ => papaya::Operation::Abort(()),
                }),
                papaya::Compute::Removed(_, _)
            ) {
                pruned += 1;
            }
        }
        pruned
    }

    /// Number of currently stored per-sandbox draining tombstones.
    #[must_use]
    pub fn draining_sandboxes_len(&self) -> usize {
        self.draining_sandboxes.pin().len()
    }

    /// Returns the active session for `node_id` when connected.
    #[must_use]
    pub fn get(&self, node_id: &str) -> Option<Arc<EdgeNodeSession>> {
        let guard = self.sessions.pin();
        guard
            .get(node_id)
            .filter(|session| session.is_alive())
            .cloned()
    }

    /// Lists all currently connected `(node_id, pool)` pairs.
    #[must_use]
    pub fn connected_nodes(&self) -> Vec<(String, String)> {
        let guard = self.sessions.pin();
        guard
            .iter()
            .filter(|(_, s)| s.is_alive())
            .map(|(id, s)| (id.clone(), s.pool().to_owned()))
            .collect()
    }

    /// Opens a multiplexed stream to `(sandbox_id, guest_port)` on `node_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when `node_id` has no live tunnel or stream open fails.
    pub async fn open_sandbox_stream(
        &self,
        node_id: &str,
        sandbox_id: &str,
        guest_port: u16,
    ) -> Result<MuxStream, ProxyError> {
        self.open_sandbox_stream_with_limit(node_id, sandbox_id, guest_port, None)
            .await
    }

    /// Opens a multiplexed stream to `(sandbox_id, guest_port)` on `node_id`
    /// with an optional worker-enforced `max_concurrency` hard cap (ADR-014 §3.3).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when `node_id` has no live tunnel or stream open fails.
    pub async fn open_sandbox_stream_with_limit(
        &self,
        node_id: &str,
        sandbox_id: &str,
        guest_port: u16,
        max_concurrency: Option<u32>,
    ) -> Result<MuxStream, ProxyError> {
        let session = self.get(node_id).ok_or_else(|| {
            ProxyError::Runtime(format!("no active reverse tunnel for worker {node_id}"))
        })?;
        session
            .open_stream_with_limit(sandbox_id, guest_port, max_concurrency)
            .await
    }

    /// Opens a multiplexed stream directly to `sandbox_id`'s `mabox-guest-agent`
    /// (`vsock:1024`) on `node_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when `node_id` has no live tunnel or stream open fails.
    pub async fn open_agent_stream(
        &self,
        node_id: &str,
        sandbox_id: &str,
    ) -> Result<MuxStream, ProxyError> {
        let session = self.get(node_id).ok_or_else(|| {
            ProxyError::Runtime(format!("no active reverse tunnel for worker {node_id}"))
        })?;
        session.open_agent_stream(sandbox_id).await
    }

    /// Opens a fenced `MaboxMux (port 0)` stream for a `Dormant` or `Running`
    /// sandbox on `node_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when the worker tunnel is absent, closed, or
    /// rejects the fence token (`E_STALE_FENCE:`).
    pub async fn open_agent_stream_with_fence(
        &self,
        node_id: &str,
        sandbox_id: &str,
        fence_token: Option<u64>,
    ) -> Result<MuxStream, ProxyError> {
        let session = self.get(node_id).ok_or_else(|| {
            ProxyError::Runtime(format!("no active reverse tunnel for worker {node_id}"))
        })?;
        session
            .open_agent_stream_with_fence(sandbox_id, fence_token)
            .await
    }

    /// Authenticates and serves one incoming outbound worker reverse-tunnel connection.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if the handshake fails or authentication is rejected.
    #[allow(clippy::too_many_lines)]
    pub async fn accept_worker_stream<S>(
        self: &Arc<Self>,
        mut stream: S,
        expected_token: Option<&str>,
        expected_pool: Option<&str>,
    ) -> Result<(), ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let auth_frame = timeout(TUNNEL_AUTH_TIMEOUT, read_frame(&mut stream))
            .await
            .map_err(|_| ProxyError::Handshake("timed out awaiting worker tunnel auth".to_owned()))?
            .map_err(ProxyError::Io)?
            .ok_or_else(|| ProxyError::Handshake("EOF before worker tunnel auth".to_owned()))?;

        if auth_frame.frame_type != FRAME_AUTH {
            let _ = write_frame(
                &mut stream,
                &MuxFrame {
                    frame_type: FRAME_AUTH_ERR,
                    stream_id: 0,
                    payload: Bytes::from_static(b"expected auth frame"),
                },
            )
            .await;
            return Err(ProxyError::Handshake("expected auth frame".to_owned()));
        }

        let auth: AuthPayload = serde_json::from_slice(&auth_frame.payload)
            .map_err(|err| ProxyError::Handshake(format!("invalid worker auth payload: {err}")))?;
        if auth.node_id.trim().is_empty() {
            let _ = write_frame(
                &mut stream,
                &MuxFrame {
                    frame_type: FRAME_AUTH_ERR,
                    stream_id: 0,
                    payload: Bytes::from_static(b"empty node_id"),
                },
            )
            .await;
            return Err(ProxyError::Handshake("empty node_id".to_owned()));
        }
        if let Some(expected) = expected_token.filter(|v| !v.is_empty())
            && !constant_time_str_eq(&auth.token, expected)
        {
            let _ = write_frame(
                &mut stream,
                &MuxFrame {
                    frame_type: FRAME_AUTH_ERR,
                    stream_id: 0,
                    payload: Bytes::from_static(b"unauthorized tunnel token"),
                },
            )
            .await;
            return Err(ProxyError::Handshake(
                "unauthorized worker tunnel token".to_owned(),
            ));
        }
        if let Some(pool) = expected_pool.filter(|v| !v.is_empty())
            && auth.pool != pool
        {
            let _ = write_frame(
                &mut stream,
                &MuxFrame {
                    frame_type: FRAME_AUTH_ERR,
                    stream_id: 0,
                    payload: Bytes::from(format!("pool mismatch: expected {pool}")),
                },
            )
            .await;
            return Err(ProxyError::Handshake(format!(
                "worker {} pool {} does not match edge pool {pool}",
                auth.node_id, auth.pool
            )));
        }

        write_frame(
            &mut stream,
            &MuxFrame {
                frame_type: FRAME_AUTH_OK,
                stream_id: 0,
                payload: Bytes::new(),
            },
        )
        .await
        .map_err(ProxyError::Io)?;

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<MuxFrame>(WRITER_CHANNEL_CAPACITY);
        let streams = Arc::new(ConcurrentHashMap::new());
        let pending_opens = Arc::new(ConcurrentHashMap::new());
        let alive = Arc::new(AtomicBool::new(true));
        let close_notify = Arc::new(Notify::new());

        let session = Arc::new(EdgeNodeSession {
            node_id: auth.node_id.clone(),
            pool: auth.pool.clone(),
            next_stream_id: AtomicU32::new(1),
            outbound_tx: outbound_tx.clone(),
            streams: Arc::clone(&streams),
            pending_opens: Arc::clone(&pending_opens),
            alive: Arc::clone(&alive),
            close_notify: Arc::clone(&close_notify),
            streams_opened_total: AtomicU64::new(0),
        });
        if let Some(previous) = self
            .sessions
            .pin()
            .insert(auth.node_id.clone(), Arc::clone(&session))
        {
            previous.close();
        }

        let (raw_reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::with_capacity(TUNNEL_IO_BUF_BYTES, raw_reader);
        let mut read_slab = BytesMut::with_capacity(TUNNEL_IO_BUF_BYTES);
        let writer_alive = Arc::clone(&alive);
        let writer_close = Arc::clone(&close_notify);
        let writer_task = tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
            keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut ping_seq: u64 = 1;
            let mut write_buf = BytesMut::with_capacity(WRITER_BATCH_MAX_BYTES);
            loop {
                tokio::select! {
                    biased;
                    () = wait_flag_false(&writer_alive, &writer_close) => break,
                    maybe_frame = outbound_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        if write_frame_batch(&mut writer, &frame, &mut outbound_rx, &mut write_buf).await.is_err() {
                            break;
                        }
                    }
                    _ = keepalive.tick() => {
                        let ping = MuxFrame {
                            frame_type: FRAME_PING,
                            stream_id: 0,
                            payload: Bytes::copy_from_slice(&ping_seq.to_be_bytes()),
                        };
                        ping_seq = ping_seq.wrapping_add(1);
                        if write_frame_batch(&mut writer, &ping, &mut outbound_rx, &mut write_buf).await.is_err() {
                            break;
                        }
                    }
                }
            }
            writer_alive.store(false, Ordering::Release);
            writer_close.notify_waiters();
        });

        let read_idle_timeout = KEEPALIVE_INTERVAL.saturating_mul(3);
        loop {
            let frame = tokio::select! {
                biased;
                () = wait_flag_false(&alive, &close_notify) => break,
                res = timeout(read_idle_timeout, read_frame_buffered(&mut reader, &mut read_slab)) => match res {
                    Ok(Ok(Some(frame))) => frame,
                    _ => break,
                },
            };
            match frame.frame_type {
                FRAME_OPEN_OK => {
                    if let Some(tx) = pending_opens.pin().get(&frame.stream_id) {
                        let _ = tx.send(OpenReply::Ok);
                    }
                }
                FRAME_OPEN_ERR => {
                    let msg = String::from_utf8_lossy(&frame.payload).into_owned();
                    if let Some(tx) = pending_opens.pin().get(&frame.stream_id) {
                        let _ = tx.send(OpenReply::Err(msg));
                    }
                }
                FRAME_DATA => {
                    let maybe_slot = streams.pin().get(&frame.stream_id).cloned();
                    if let Some(slot) = maybe_slot {
                        let len = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
                        if slot.consume_recv_credit(len) {
                            let _ = slot.inbound_tx.send(InboundEvent::Data(frame.payload));
                        } else {
                            // Immediately detach and close violating stream (matching
                            // `FRAME_RST`) so repeated oversized frames cannot amplify
                            // `FRAME_RST` emissions, flood `inbound_tx`, or stall pumps.
                            let _ = streams.pin().remove(&frame.stream_id);
                            slot.mark_closed();
                            let _ = slot.inbound_tx.send(InboundEvent::Rst);
                            let _ = outbound_tx.try_send(MuxFrame {
                                frame_type: FRAME_RST,
                                stream_id: frame.stream_id,
                                payload: Bytes::new(),
                            });
                        }
                    }
                }
                FRAME_WINDOW_UPDATE => {
                    if frame.payload.len() == 4 {
                        let delta = u32::from_be_bytes([
                            frame.payload[0],
                            frame.payload[1],
                            frame.payload[2],
                            frame.payload[3],
                        ]);
                        if let Some(slot) = streams.pin().get(&frame.stream_id) {
                            slot.add_credit(delta);
                        }
                    }
                }
                FRAME_FIN => {
                    let maybe_slot = streams.pin().get(&frame.stream_id).cloned();
                    if let Some(slot) = maybe_slot {
                        let _ = slot.inbound_tx.send(InboundEvent::Fin);
                    }
                }
                FRAME_RST => {
                    let maybe_slot = streams.pin().remove(&frame.stream_id).cloned();
                    if let Some(slot) = maybe_slot {
                        slot.mark_closed();
                        let _ = slot.inbound_tx.send(InboundEvent::Rst);
                    }
                }
                FRAME_PING => {
                    let _ = outbound_tx.try_send(MuxFrame {
                        frame_type: FRAME_PONG,
                        stream_id: 0,
                        payload: frame.payload,
                    });
                }
                FRAME_PONG => {}
                FRAME_REPLICA_DRAINING => {
                    let drained_id = String::from_utf8_lossy(&frame.payload).trim().to_owned();
                    if !drained_id.is_empty() {
                        let now_ms = unix_now_ms();
                        let _ = self.prune_expired_draining_at(
                            now_ms,
                            DEFAULT_EDGE_DRAINING_TOMBSTONE_TTL_MS,
                        );
                        self.draining_sandboxes
                            .pin()
                            .insert(drained_id.clone(), now_ms);
                        let _ = self.drain_events_tx.send(drained_id);
                    }
                }
                _ => break,
            }
        }

        session.close();
        writer_task.abort();
        // Wake any pending opens and tear down open streams cleanly.
        {
            let guard = pending_opens.pin();
            for (_, tx) in &guard {
                let _ = tx.send(OpenReply::Err("worker tunnel disconnected".to_owned()));
            }
        }
        teardown_all_streams(&streams);
        // Atomically remove from registry only if our exact Arc is still the active entry
        // (prevents a race where an exiting old session deletes a freshly reconnected session).
        let guard = self.sessions.pin();
        let _ = guard.compute(auth.node_id.clone(), |entry| match entry {
            Some((_, current)) if Arc::ptr_eq(current, &session) => papaya::Operation::Remove,
            _ => papaya::Operation::Abort(()),
        });
        Ok(())
    }
}

fn teardown_all_streams(streams: &ConcurrentHashMap<u32, Arc<StreamSlot>>) {
    let guard = streams.pin();
    let drained: Vec<(u32, Arc<StreamSlot>)> = guard
        .iter()
        .map(|(&id, slot)| (id, Arc::clone(slot)))
        .collect();
    for (id, slot) in drained {
        guard.remove(&id);
        slot.mark_closed();
        let _ = slot.inbound_tx.send(InboundEvent::Rst);
    }
}

/// Worker-side zero-compute in-process connector serving `MaboxMux (port 0)`
/// `mabox-protocol` frames directly from `DormantFsHandler` without sockets
/// or VM boot (ADR-014 §4.1).
pub type DormantAgentConnector =
    Arc<dyn Fn(String, u64) -> Result<DuplexStream, String> + Send + Sync>;

/// Target backend inside a running or dormant sandbox for worker-side ingress dispatch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SandboxIngressTarget {
    /// Production Firecracker `virtio-vsock` host Unix domain socket (`CONNECT 1026\n`
    /// + 2-byte port for guest services, and `CONNECT 1024\n` for `mabox-guest-agent`).
    FirecrackerVsock {
        vsock_uds_path: PathBuf,
        vsock_port: u32,
    },
    /// Direct TCP loopback/host target (used for tests or local non-KVM backends).
    DirectTcp { host_ip: std::net::IpAddr },
    /// Fixed single TCP socket override (testing convenience when backend binds an ephemeral port).
    FixedTcp { addr: SocketAddr },
    /// Split TCP sockets for ingress services (`guest_port > 0`) and guest agent (`guest_port == 0`).
    DualTcp {
        ingress_addr: SocketAddr,
        agent_addr: SocketAddr,
    },
    /// Zero-compute `Dormant` whole-rootfs target handled in-process via
    /// [`WorkerIngressRegistry::set_dormant_agent_connector`] on `port 0`.
    /// Non-zero business ports return `WAKE_REQUIRED:` pre-first-byte.
    DormantLocal { fence_token: u64 },
}

impl SandboxIngressTarget {
    /// Creates a production Firecracker multiplexed `vsock:1026` ingress target.
    #[must_use]
    pub fn firecracker_vsock(vsock_uds_path: PathBuf) -> Self {
        Self::FirecrackerVsock {
            vsock_uds_path,
            vsock_port: MULTIPLEXED_INGRESS_VSOCK_PORT,
        }
    }
}

/// Lock-free worker-side registry of local sandboxes, live ingress stream counts,
/// and per-sandbox byte-level data-plane I/O activity timestamps.
pub struct WorkerIngressRegistry {
    targets: ConcurrentHashMap<String, SandboxIngressTarget>,
    active_streams: ConcurrentHashMap<String, Arc<SandboxStreamTracker>>,
    /// Per-sandbox draining flags that reject new `FRAME_OPEN` streams with
    /// `DRAINING:` while allowing in-flight streams to finish gracefully.
    draining_sandboxes: ConcurrentHashMap<String, bool>,
    /// Broadcasts `sandbox_id` whenever [`Self::mark_sandbox_draining`] fires
    /// so every live worker tunnel immediately pushes `FRAME_REPLICA_DRAINING`.
    replica_drain_tx: broadcast::Sender<String>,
    /// Optional zero-compute in-process `DormantFsHandler` connector invoked
    /// when a `port 0` stream opens against [`SandboxIngressTarget::DormantLocal`].
    dormant_connector: std::sync::Mutex<Option<DormantAgentConnector>>,
    /// Maximum silent idle period on an open stream before it stops exempting the
    /// sandbox from `autopause` (`0` disables idle-stream expiration). Prevents
    /// forgotten preview browser tabs or hung `WebSockets` from leaking compute forever.
    idle_stream_timeout_ms: u64,
    /// Authoritative bit-63 packed drain barrier (`mabox_core::fsm::tunnel::DrainBarrierFsm`)
    /// combining `draining` and `total_active_streams` into one atomic word.
    drain_barrier: Arc<AtomicU64>,
    drain_notify: Arc<Notify>,
}

impl Default for WorkerIngressRegistry {
    fn default() -> Self {
        let idle_timeout_ms = std::env::var("MABOX_INGRESS_IDLE_STREAM_TIMEOUT_SECS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .map_or(DEFAULT_INGRESS_IDLE_STREAM_TIMEOUT_MS, |secs| {
                secs.saturating_mul(1_000)
            });
        let (replica_drain_tx, _) = broadcast::channel(256);
        Self {
            targets: ConcurrentHashMap::new(),
            active_streams: ConcurrentHashMap::new(),
            draining_sandboxes: ConcurrentHashMap::new(),
            replica_drain_tx,
            dormant_connector: std::sync::Mutex::new(None),
            idle_stream_timeout_ms: idle_timeout_ms,
            drain_barrier: Arc::new(AtomicU64::new(DrainBarrierState::new().to_packed())),
            drain_notify: Arc::new(Notify::new()),
        }
    }
}

impl WorkerIngressRegistry {
    /// Creates an empty worker ingress registry with the default idle-stream cutoff.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a worker ingress registry with an explicit silent-stream cutoff
    /// (`Duration::ZERO` disables idle-stream expiration).
    #[must_use]
    pub fn with_idle_stream_timeout(idle_timeout: Duration) -> Self {
        let (replica_drain_tx, _) = broadcast::channel(256);
        Self {
            targets: ConcurrentHashMap::new(),
            active_streams: ConcurrentHashMap::new(),
            draining_sandboxes: ConcurrentHashMap::new(),
            replica_drain_tx,
            dormant_connector: std::sync::Mutex::new(None),
            idle_stream_timeout_ms: u64::try_from(idle_timeout.as_millis()).unwrap_or(u64::MAX),
            drain_barrier: Arc::new(AtomicU64::new(DrainBarrierState::new().to_packed())),
            drain_notify: Arc::new(Notify::new()),
        }
    }

    /// Registers the in-process zero-compute `DormantFsHandler` connector used
    /// for [`SandboxIngressTarget::DormantLocal`] targets on `port 0`.
    pub fn set_dormant_agent_connector(&self, connector: DormantAgentConnector) {
        let mut guard = self
            .dormant_connector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(connector);
    }

    /// Returns the currently registered dormant agent connector, if any.
    #[must_use]
    pub fn dormant_agent_connector(&self) -> Option<DormantAgentConnector> {
        self.dormant_connector
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Marks one Serverless replica `sandbox_id` as draining and pushes
    /// `FRAME_REPLICA_DRAINING` down all connected worker tunnels (ADR-014 §3.3).
    pub fn mark_sandbox_draining(&self, sandbox_id: &str) {
        self.draining_sandboxes
            .pin()
            .insert(sandbox_id.to_owned(), true);
        let _ = self.replica_drain_tx.send(sandbox_id.to_owned());
    }

    /// Returns `true` if `sandbox_id` is currently marked draining.
    #[must_use]
    pub fn is_sandbox_draining(&self, sandbox_id: &str) -> bool {
        self.draining_sandboxes.pin().contains_key(sandbox_id)
    }

    /// Subscribes to per-sandbox drain events emitted by [`Self::mark_sandbox_draining`].
    #[must_use]
    pub fn subscribe_replica_drains(&self) -> broadcast::Receiver<String> {
        self.replica_drain_tx.subscribe()
    }

    /// Transitions this worker ingress registry into Track A Side-by-Side
    /// Stream Drain mode (ADR-012): rejects any NEW `FRAME_OPEN` requests so
    /// fresh traffic routes to `v_new`, while keeping all already-open
    /// WebSocket/PTY/noVNC/HTTP streams piping bytes uninterrupted until close.
    pub fn begin_stream_drain(&self) {
        let mut cur = self.drain_barrier.load(Ordering::Acquire);
        loop {
            let state = DrainBarrierState::from_packed(cur);
            let (next, effect) = DrainBarrierFsm::transition(state, DrainBarrierEvent::BeginDrain);
            match self.drain_barrier.compare_exchange_weak(
                cur,
                next.to_packed(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if effect == Some(DrainBarrierEffect::NotifyActiveZero) {
                        self.drain_notify.notify_waiters();
                    }
                    return;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns `true` when this worker agent is in passive stream-drain handover mode.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        DrainBarrierState::from_packed(self.drain_barrier.load(Ordering::Acquire)).draining
    }

    /// Total number of currently open multiplexed ingress streams on this worker agent.
    #[must_use]
    pub fn total_active_streams(&self) -> u64 {
        DrainBarrierState::from_packed(self.drain_barrier.load(Ordering::Acquire)).active
    }

    fn try_admit_global_stream(&self) -> bool {
        let mut cur = self.drain_barrier.load(Ordering::Acquire);
        loop {
            let state = DrainBarrierState::from_packed(cur);
            if state.draining {
                return false;
            }
            let (next, _) = DrainBarrierFsm::transition(state, DrainBarrierEvent::Enter);
            match self.drain_barrier.compare_exchange_weak(
                cur,
                next.to_packed(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Waits asynchronously until all open multiplexed streams close or `max_wait` elapses.
    ///
    /// Returns `true` if every active stream drained cleanly before the deadline.
    pub async fn wait_for_streams_drained(&self, max_wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            if self.total_active_streams() == 0 {
                return true;
            }
            let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now())
            else {
                return self.total_active_streams() == 0;
            };
            let notified = self.drain_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.total_active_streams() == 0 {
                return true;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                return self.total_active_streams() == 0;
            }
        }
    }

    /// Registers or replaces the ingress backend for `sandbox_id`.
    pub fn register(&self, sandbox_id: String, target: SandboxIngressTarget) {
        self.draining_sandboxes.pin().remove(sandbox_id.as_str());
        self.targets.pin().insert(sandbox_id.clone(), target);
        self.active_streams
            .pin()
            .get_or_insert_with(sandbox_id, || Arc::new(SandboxStreamTracker::new(0)));
    }

    /// Unregisters `sandbox_id` when paused or stopped.
    pub fn unregister(&self, sandbox_id: &str) {
        self.draining_sandboxes.pin().remove(sandbox_id);
        self.targets.pin().remove(sandbox_id);
        let guard = self.active_streams.pin();
        if let Some(tracker) = guard.get(sandbox_id)
            && tracker.open_streams.load(Ordering::Acquire) == 0
            && !tracker.dirty_activity.load(Ordering::Acquire)
        {
            guard.remove(sandbox_id);
        }
    }

    /// Looks up the ingress target for `sandbox_id`.
    #[must_use]
    pub fn lookup(&self, sandbox_id: &str) -> Option<SandboxIngressTarget> {
        self.targets.pin().get(sandbox_id).cloned()
    }

    /// Explicitly marks `sandbox_id` as having observed data-plane I/O at `now_unix_ms`.
    pub fn record_activity_at(&self, sandbox_id: &str, now_unix_ms: u64) {
        let tracker = self
            .active_streams
            .pin()
            .get_or_insert_with(sandbox_id.to_owned(), || {
                Arc::new(SandboxStreamTracker::new(now_unix_ms))
            })
            .clone();
        tracker.touch(now_unix_ms);
    }

    /// Returns the sorted list of sandbox IDs that currently have at least one
    /// non-idle active ingress stream (HTTP, WebSocket, noVNC, PTY, or raw TCP).
    ///
    /// Streams with zero byte flow beyond `idle_stream_timeout_ms` (default 5 min)
    /// are excluded so forgotten browser tabs or zombie sockets cannot block
    /// `autopause` indefinitely.
    #[must_use]
    pub fn active_sandbox_ids(&self) -> Vec<String> {
        self.active_sandbox_ids_at(unix_now_ms())
    }

    /// Deterministic timestamp variant of [`Self::active_sandbox_ids`].
    #[must_use]
    pub fn active_sandbox_ids_at(&self, now_unix_ms: u64) -> Vec<String> {
        let guard = self.active_streams.pin();
        let mut out: Vec<String> = guard
            .iter()
            .filter(|(_, tracker)| {
                if tracker.open_streams.load(Ordering::Acquire) == 0 {
                    return false;
                }
                if self.idle_stream_timeout_ms == 0 {
                    return true;
                }
                let last_io = tracker.last_io_unix_ms.load(Ordering::Acquire);
                now_unix_ms.saturating_sub(last_io) <= self.idle_stream_timeout_ms
            })
            .map(|(id, _)| id.clone())
            .collect();
        out.sort();
        out
    }

    /// Atomically drains and returns the sorted list of sandbox IDs that observed
    /// real data-plane I/O (including short-lived Wave 9 `exec`/`fs`/`pty` streams
    /// that already closed) since the previous heartbeat, and prunes unregistered
    /// entries with zero open streams so `active_streams` stays bounded.
    #[must_use]
    pub fn take_recent_activity_sandbox_ids(&self) -> Vec<String> {
        let targets_guard = self.targets.pin();
        let guard = self.active_streams.pin();
        let mut out = Vec::new();
        let mut stale = Vec::new();
        for (id, tracker) in &guard {
            if tracker.dirty_activity.swap(false, Ordering::AcqRel) {
                out.push(id.clone());
            }
            if !targets_guard.contains_key(id.as_str())
                && tracker.open_streams.load(Ordering::Acquire) == 0
                && !tracker.dirty_activity.load(Ordering::Acquire)
            {
                stale.push(id.clone());
            }
        }
        for id in stale {
            let _ = guard.compute(id, |entry| match entry {
                Some((_, tracker))
                    if tracker.open_streams.load(Ordering::Acquire) == 0
                        && !tracker.dirty_activity.load(Ordering::Acquire) =>
                {
                    papaya::Operation::Remove
                }
                _ => papaya::Operation::Abort(()),
            });
        }
        out.sort();
        out
    }

    /// Re-marks previously drained sandbox IDs as having pending data-plane activity
    /// (used by workers when a heartbeat/poll RPC fails so activity is never lost).
    pub fn restore_recent_activity_sandbox_ids(&self, ids: &[String]) {
        let now_ms = unix_now_ms();
        for id in ids {
            self.record_activity_at(id, now_ms);
        }
    }

    fn try_acquire_stream_guard(
        &self,
        sandbox_id: &str,
        max_concurrency: Option<u32>,
    ) -> Result<ActiveStreamGuard, &'static str> {
        let is_rejected_draining = |draining: bool| {
            let phase = if draining {
                ReplicaTunnelPhase::Draining
            } else {
                ReplicaTunnelPhase::Active
            };
            evaluate_tunnel_stream_open(false, 1, phase, false, 0, None, None, 0)
                == TunnelOpenDecision::RejectDraining
        };
        if is_rejected_draining(self.is_sandbox_draining(sandbox_id)) {
            return Err("DRAINING: replica is draining");
        }
        // Atomically admit against the single-word `DrainBarrierFsm` so post-drain
        // requests are rejected in one CAS with zero speculative `0 -> 1 -> 0` bounce.
        if !self.try_admit_global_stream() {
            return Err("DRAINING: worker agent draining streams for hot handover");
        }

        let now_ms = unix_now_ms();
        let tracker = self
            .active_streams
            .pin()
            .get_or_insert_with(sandbox_id.to_owned(), || {
                Arc::new(SandboxStreamTracker::new(now_ms))
            })
            .clone();
        if let Some(limit) = max_concurrency.filter(|&l| l > 0) {
            let admitted = tracker
                .open_streams
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    let active = u32::try_from(current).unwrap_or(u32::MAX);
                    (evaluate_tunnel_stream_open(
                        false,
                        1,
                        ReplicaTunnelPhase::Active,
                        false,
                        active,
                        Some(limit),
                        None,
                        0,
                    ) == TunnelOpenDecision::Admit)
                        .then_some(current + 1)
                })
                .is_ok();
            if !admitted {
                release_worker_drain_barrier(&self.drain_barrier, &self.drain_notify);
                return Err("BUSY: replica concurrency limit reached");
            }
        } else {
            tracker.open_streams.fetch_add(1, Ordering::AcqRel);
        }

        // Re-check per-sandbox drain after incrementing open_streams to close
        // the check-then-increment race with `mark_sandbox_draining`.
        if is_rejected_draining(self.is_sandbox_draining(sandbox_id)) {
            tracker.open_streams.fetch_sub(1, Ordering::AcqRel);
            release_worker_drain_barrier(&self.drain_barrier, &self.drain_notify);
            return Err("DRAINING: replica is draining");
        }

        tracker.touch(now_ms);
        Ok(ActiveStreamGuard {
            tracker,
            drain_barrier: Arc::clone(&self.drain_barrier),
            drain_notify: Arc::clone(&self.drain_notify),
        })
    }

    #[cfg(test)]
    fn acquire_stream_guard(&self, sandbox_id: &str) -> ActiveStreamGuard {
        self.try_acquire_stream_guard(sandbox_id, None)
            .expect("unlimited stream acquisition")
    }
}

fn release_worker_drain_barrier(drain_barrier: &AtomicU64, drain_notify: &Notify) {
    let mut cur = drain_barrier.load(Ordering::Acquire);
    loop {
        let state = DrainBarrierState::from_packed(cur);
        let (next, effect) = DrainBarrierFsm::transition(state, DrainBarrierEvent::Leave);
        match drain_barrier.compare_exchange_weak(
            cur,
            next.to_packed(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                if effect == Some(DrainBarrierEffect::NotifyActiveZero) {
                    drain_notify.notify_waiters();
                }
                return;
            }
            Err(actual) => cur = actual,
        }
    }
}

struct ActiveStreamGuard {
    tracker: Arc<SandboxStreamTracker>,
    drain_barrier: Arc<AtomicU64>,
    drain_notify: Arc<Notify>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.tracker.open_streams.fetch_sub(1, Ordering::AcqRel);
        release_worker_drain_barrier(&self.drain_barrier, &self.drain_notify);
    }
}

/// Configuration for the worker-side outbound reverse tunnel client.
#[derive(Clone, Debug)]
pub struct WorkerTunnelConfig {
    pub edge_tunnel_addr: String,
    pub node_id: String,
    pub pool: String,
    pub registration_token: String,
    pub reconnect_delay: Duration,
}

/// Minimum healthy tunnel lifetime required before resetting reconnect backoff.
const TUNNEL_HEALTHY_SESSION_RESET: Duration = Duration::from_secs(5);

/// Computes bounded jittered exponential backoff delay for worker reverse-tunnel
/// reconnect attempts (Issue #145).
#[must_use]
pub fn compute_tunnel_reconnect_delay(
    base: Duration,
    consecutive_failures: u32,
    jitter_seed: u64,
) -> Duration {
    let base_ms = u64::try_from(base.as_millis()).unwrap_or(1_000).max(1);
    let max_ms = base_ms.saturating_mul(16).max(30_000);
    let delay_ms = mabox_core::fsm::autoscaler::compute_jittered_backoff_ms(
        base_ms,
        max_ms,
        consecutive_failures,
        jitter_seed,
    );
    Duration::from_millis(delay_ms)
}

#[must_use]
fn next_tunnel_reconnect_state(
    session_elapsed: Option<Duration>,
    consecutive_failures: u32,
    base_delay: Duration,
    jitter_seed: u64,
) -> (u32, Duration) {
    if session_elapsed.is_some_and(|elapsed| elapsed >= TUNNEL_HEALTHY_SESSION_RESET) {
        (0, base_delay)
    } else {
        let delay = compute_tunnel_reconnect_delay(base_delay, consecutive_failures, jitter_seed);
        (consecutive_failures.saturating_add(1), delay)
    }
}

/// Runs a persistent auto-reconnecting worker reverse-tunnel client until `shutdown_rx` fires.
pub async fn run_worker_tunnel_loop(
    config: WorkerTunnelConfig,
    registry: Arc<WorkerIngressRegistry>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut consecutive_failures: u32 = 0;
    let mut attempt_seq: u64 = 0;
    loop {
        if *shutdown_rx.borrow() || registry.is_draining() {
            return;
        }
        attempt_seq = attempt_seq.wrapping_add(1);
        let connect_fut = TcpStream::connect(&config.edge_tunnel_addr);
        let stream = tokio::select! {
            _ = shutdown_rx.changed() => return,
            res = timeout(TUNNEL_AUTH_TIMEOUT, connect_fut) => res,
        };
        let mut session_elapsed = None;
        if let Ok(Ok(tcp)) = stream {
            let _ = tcp.set_nodelay(true);
            let started = std::time::Instant::now();
            let _ = serve_worker_tunnel_connection(
                tcp,
                &config.node_id,
                &config.pool,
                &config.registration_token,
                Arc::clone(&registry),
                shutdown_rx.clone(),
            )
            .await;
            session_elapsed = Some(started.elapsed());
        }
        if registry.is_draining() {
            return;
        }
        let (next_failures, delay) = next_tunnel_reconnect_state(
            session_elapsed,
            consecutive_failures,
            config.reconnect_delay,
            attempt_seq,
        );
        consecutive_failures = next_failures;
        tokio::select! {
            _ = shutdown_rx.changed() => return,
            () = tokio::time::sleep(delay) => {}
        }
    }
}

/// Zero-lock background handle managing one or more persistent worker outbound
/// reverse tunnels (`Active-Active` multi-edge fan-out) sharing a single
/// [`WorkerIngressRegistry`].
///
/// Supports live elastic Edge scaling (`2 -> N -> 2`) via
/// [`WorkerTunnelPoolHandle::reconcile_endpoints`]: newly discovered edges open
/// outbound tunnels immediately, removed edges close cleanly, and unchanged
/// healthy edges keep their existing TCP sessions without interruption.
pub struct WorkerTunnelPoolHandle {
    shutdown_tx: watch::Sender<bool>,
    endpoints_tx: mpsc::UnboundedSender<Vec<String>>,
    thread: Option<std::thread::JoinHandle<()>>,
    endpoint_count: Arc<AtomicUsize>,
    registry: Arc<WorkerIngressRegistry>,
}

fn normalize_tunnel_endpoints(endpoints: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut cleaned = Vec::with_capacity(endpoints.len());
    for raw in endpoints {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            cleaned.push(trimmed.to_owned());
        }
    }
    cleaned
}

impl WorkerTunnelPoolHandle {
    /// Spawns a dedicated background Tokio runtime thread that dials and
    /// maintains one concurrent [`run_worker_tunnel_loop`] per endpoint in
    /// `endpoints`, and accepts live topology updates via
    /// [`WorkerTunnelPoolHandle::reconcile_endpoints`].
    ///
    /// Starting with an empty `endpoints` list is supported so workers can rely
    /// purely on dynamic Edge discovery from `/v1/node/poll`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Io`] if the background thread cannot be spawned.
    pub fn spawn(
        endpoints: Vec<String>,
        node_id: String,
        pool: String,
        registration_token: String,
        reconnect_delay: Duration,
        registry: Arc<WorkerIngressRegistry>,
    ) -> Result<Self, ProxyError> {
        let initial = normalize_tunnel_endpoints(endpoints);
        let endpoint_count = Arc::new(AtomicUsize::new(initial.len()));
        let count_clone = Arc::clone(&endpoint_count);
        let registry_handle = Arc::clone(&registry);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (endpoints_tx, mut endpoints_rx) = mpsc::unbounded_channel::<Vec<String>>();

        let thread = std::thread::Builder::new()
            .name("mabox-edge-tunnels".to_owned())
            .spawn(move || {
                let worker_threads = std::thread::available_parallelism()
                    .map_or(4, std::num::NonZeroUsize::get)
                    .clamp(2, 8);
                let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(worker_threads)
                    .thread_name("mabox-mux-worker")
                    .enable_all()
                    .build()
                else {
                    return;
                };
                rt.block_on(async move {
                    let mut active: HashMap<
                        String,
                        (watch::Sender<bool>, tokio::task::JoinHandle<()>),
                    > = HashMap::new();

                    let apply_desired = |desired: Vec<String>,
                                         active: &mut HashMap<
                        String,
                        (watch::Sender<bool>, tokio::task::JoinHandle<()>),
                    >| {
                        let desired_set: HashSet<String> = desired.iter().cloned().collect();
                        let stale: Vec<String> = active
                            .keys()
                            .filter(|addr| !desired_set.contains(*addr))
                            .cloned()
                            .collect();
                        for addr in stale {
                            if let Some((stop_tx, _handle)) = active.remove(&addr) {
                                let _ = stop_tx.send(true);
                            }
                        }
                        for addr in desired {
                            if active.contains_key(&addr) {
                                continue;
                            }
                            let (stop_tx, stop_rx) = watch::channel(false);
                            let cfg = WorkerTunnelConfig {
                                edge_tunnel_addr: addr.clone(),
                                node_id: node_id.clone(),
                                pool: pool.clone(),
                                registration_token: registration_token.clone(),
                                reconnect_delay,
                            };
                            let reg = Arc::clone(&registry);
                            let handle = tokio::spawn(async move {
                                run_worker_tunnel_loop(cfg, reg, stop_rx).await;
                            });
                            active.insert(addr, (stop_tx, handle));
                        }
                        count_clone.store(active.len(), Ordering::Release);
                    };

                    apply_desired(initial, &mut active);

                    loop {
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            maybe_next = endpoints_rx.recv() => {
                                let Some(next_endpoints) = maybe_next else {
                                    break;
                                };
                                apply_desired(next_endpoints, &mut active);
                            }
                        }
                    }

                    for (stop_tx, _) in active.values() {
                        let _ = stop_tx.send(true);
                    }
                    for (_, handle) in active.into_values() {
                        let _ = handle.await;
                    }
                    count_clone.store(0, Ordering::Release);
                });
            })?;
        Ok(Self {
            shutdown_tx,
            endpoints_tx,
            thread: Some(thread),
            endpoint_count,
            registry: registry_handle,
        })
    }

    /// Enters Side-by-Side Stream Drain mode (ADR-012 Track A), waits up to
    /// `max_wait` for existing active ingress streams to close naturally, and
    /// then shuts down all tunnel loops cleanly.
    ///
    /// Returns `true` if all streams drained before `max_wait` elapsed.
    pub fn drain_and_shutdown(&mut self, max_wait: Duration) -> bool {
        self.registry.begin_stream_drain();
        let deadline = std::time::Instant::now() + max_wait;
        while self.registry.total_active_streams() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        let drained = self.registry.total_active_streams() == 0;
        self.shutdown();
        drained
    }

    /// Reconciles active worker reverse tunnels to match `desired` endpoints.
    ///
    /// Newly added endpoints connect immediately; removed endpoints close
    /// cleanly; unchanged healthy endpoints remain uninterrupted.
    pub fn reconcile_endpoints(&self, desired: Vec<String>) {
        let normalized = normalize_tunnel_endpoints(desired);
        let _ = self.endpoints_tx.send(normalized);
    }

    /// Current number of active Active-Active edge tunnel endpoints.
    #[must_use]
    pub fn endpoint_count(&self) -> usize {
        self.endpoint_count.load(Ordering::Acquire)
    }

    /// Signals all tunnel loops to close and waits for the background thread.
    pub fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WorkerTunnelPoolHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Runs one authenticated worker reverse-tunnel session over `stream`.
///
/// # Errors
///
/// Returns [`ProxyError`] when authentication fails or the connection drops.
#[allow(clippy::too_many_lines)]
pub async fn serve_worker_tunnel_connection<S>(
    mut stream: S,
    node_id: &str,
    pool: &str,
    token: &str,
    registry: Arc<WorkerIngressRegistry>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let auth_bytes = serde_json::to_vec(&AuthPayload {
        node_id: node_id.to_owned(),
        pool: pool.to_owned(),
        token: token.to_owned(),
    })
    .map_err(|err| ProxyError::Handshake(format!("encode auth: {err}")))?;
    write_frame(
        &mut stream,
        &MuxFrame {
            frame_type: FRAME_AUTH,
            stream_id: 0,
            payload: Bytes::from(auth_bytes),
        },
    )
    .await
    .map_err(ProxyError::Io)?;

    let reply = timeout(TUNNEL_AUTH_TIMEOUT, read_frame(&mut stream))
        .await
        .map_err(|_| ProxyError::Handshake("timed out awaiting AuthOk".to_owned()))?
        .map_err(ProxyError::Io)?
        .ok_or_else(|| ProxyError::Handshake("EOF awaiting AuthOk".to_owned()))?;
    if reply.frame_type != FRAME_AUTH_OK {
        let msg = String::from_utf8_lossy(&reply.payload);
        return Err(ProxyError::Handshake(format!(
            "edge rejected worker tunnel auth: {msg}"
        )));
    }

    let (outbound_tx, mut outbound_rx) = mpsc::channel::<MuxFrame>(WRITER_CHANNEL_CAPACITY);
    let streams = Arc::new(ConcurrentHashMap::<u32, Arc<StreamSlot>>::new());
    let (raw_reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::with_capacity(TUNNEL_IO_BUF_BYTES, raw_reader);
    let mut read_slab = BytesMut::with_capacity(TUNNEL_IO_BUF_BYTES);

    let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<()>();
    let writer_task = tokio::spawn(async move {
        let mut write_buf = BytesMut::with_capacity(WRITER_BATCH_MAX_BYTES);
        while let Some(frame) = outbound_rx.recv().await {
            if write_frame_batch(&mut writer, &frame, &mut outbound_rx, &mut write_buf)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = writer_done_tx.send(());
    });

    let mut replica_drain_rx = registry.subscribe_replica_drains();
    let read_idle_timeout = KEEPALIVE_INTERVAL.saturating_mul(3);
    loop {
        let frame = tokio::select! {
            _ = shutdown_rx.changed() => break,
            _ = &mut writer_done_rx => break,
            drained = replica_drain_rx.recv() => {
                if let Ok(sandbox_id) = drained {
                    let _ = outbound_tx
                        .send(MuxFrame {
                            frame_type: FRAME_REPLICA_DRAINING,
                            stream_id: 0,
                            payload: Bytes::from(sandbox_id),
                        })
                        .await;
                }
                continue;
            }
            res = timeout(read_idle_timeout, read_frame_buffered(&mut reader, &mut read_slab)) => match res {
                Ok(Ok(Some(frame))) => frame,
                _ => break,
            },
        };

        match frame.frame_type {
            FRAME_OPEN => {
                if registry.is_draining() {
                    let _ = outbound_tx
                        .send(MuxFrame {
                            frame_type: FRAME_OPEN_ERR,
                            stream_id: frame.stream_id,
                            payload: Bytes::from_static(
                                b"DRAINING: worker agent draining streams for hot handover",
                            ),
                        })
                        .await;
                    continue;
                }
                let open_res: Result<OpenPayload, _> = serde_json::from_slice(&frame.payload);
                let Ok(open) = open_res else {
                    let _ = outbound_tx
                        .send(MuxFrame {
                            frame_type: FRAME_OPEN_ERR,
                            stream_id: frame.stream_id,
                            payload: Bytes::from_static(b"invalid open payload"),
                        })
                        .await;
                    continue;
                };
                let Some(target) = registry.lookup(&open.sandbox_id) else {
                    let _ = outbound_tx
                        .send(MuxFrame {
                            frame_type: FRAME_OPEN_ERR,
                            stream_id: frame.stream_id,
                            payload: Bytes::from(format!(
                                "sandbox {} not registered on worker",
                                open.sandbox_id
                            )),
                        })
                        .await;
                    continue;
                };
                let active_guard = match registry
                    .try_acquire_stream_guard(&open.sandbox_id, open.max_concurrency)
                {
                    Ok(guard) => guard,
                    Err(reason) => {
                        let _ = outbound_tx
                            .send(MuxFrame {
                                frame_type: FRAME_OPEN_ERR,
                                stream_id: frame.stream_id,
                                payload: Bytes::from_static(reason.as_bytes()),
                            })
                            .await;
                        continue;
                    }
                };

                let stream_id = frame.stream_id;
                let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
                let slot = Arc::new(StreamSlot::new(inbound_tx));
                slot.attach_unstarted_guard(active_guard);
                if streams
                    .pin()
                    .try_insert(stream_id, Arc::clone(&slot))
                    .is_err()
                {
                    let _ = outbound_tx
                        .send(MuxFrame {
                            frame_type: FRAME_OPEN_ERR,
                            stream_id,
                            payload: Bytes::from_static(b"duplicate active stream_id"),
                        })
                        .await;
                    continue;
                }
                let tx_clone = outbound_tx.clone();
                let streams_clone = Arc::clone(&streams);
                let dormant_connector = registry.dormant_agent_connector();
                tokio::spawn(async move {
                    spawn_worker_backend_splice(
                        stream_id,
                        open.sandbox_id,
                        open.guest_port,
                        open.fence_token,
                        target,
                        dormant_connector,
                        slot,
                        inbound_rx,
                        tx_clone,
                        streams_clone,
                    )
                    .await;
                });
            }
            FRAME_DATA => {
                let maybe_slot = streams.pin().get(&frame.stream_id).cloned();
                if let Some(slot) = maybe_slot {
                    let len = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
                    if slot.consume_recv_credit(len) {
                        let _ = slot.inbound_tx.send(InboundEvent::Data(frame.payload));
                    } else {
                        // Immediately detach and close violating stream (matching
                        // `FRAME_RST`) so repeated oversized frames cannot amplify
                        // `FRAME_RST` emissions, flood `inbound_tx`, or leak backend splices.
                        let _ = streams.pin().remove(&frame.stream_id);
                        slot.mark_closed();
                        let _ = slot.inbound_tx.send(InboundEvent::Rst);
                        let _ = outbound_tx.try_send(MuxFrame {
                            frame_type: FRAME_RST,
                            stream_id: frame.stream_id,
                            payload: Bytes::new(),
                        });
                    }
                }
            }
            FRAME_WINDOW_UPDATE => {
                if frame.payload.len() == 4 {
                    let delta = u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]);
                    if let Some(slot) = streams.pin().get(&frame.stream_id) {
                        slot.add_credit(delta);
                    }
                }
            }
            FRAME_FIN => {
                let maybe_slot = streams.pin().get(&frame.stream_id).cloned();
                if let Some(slot) = maybe_slot {
                    let _ = slot.inbound_tx.send(InboundEvent::Fin);
                }
            }
            FRAME_RST => {
                let maybe_slot = streams.pin().remove(&frame.stream_id).cloned();
                if let Some(slot) = maybe_slot {
                    slot.mark_closed();
                    let _ = slot.inbound_tx.send(InboundEvent::Rst);
                }
            }
            FRAME_PING => {
                let _ = outbound_tx.try_send(MuxFrame {
                    frame_type: FRAME_PONG,
                    stream_id: 0,
                    payload: frame.payload,
                });
            }
            FRAME_PONG => {}
            _ => break,
        }
    }

    teardown_all_streams(&streams);
    writer_task.abort();
    Ok(())
}

pub(crate) enum BackendStream {
    Tcp(TcpStream),
    Duplex(DuplexStream),
    #[cfg(unix)]
    Vsock(UnixStream),
}

impl AsyncRead for BackendStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Vsock(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BackendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Duplex(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Vsock(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Duplex(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Vsock(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Duplex(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Vsock(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Dials a local [`SandboxIngressTarget`] (`FirecrackerVsock`, L2 `gVisor`
/// `DirectTcp`, L1 `crun` `DirectTcp`, or `FixedTcp`) for host-side East-West
/// private mesh forwarding without mutating guest network interfaces.
pub(crate) async fn connect_local_ingress_target(
    target: &SandboxIngressTarget,
    guest_port: u16,
) -> Result<BackendStream, String> {
    if guest_port == GUEST_AGENT_MUX_PORT {
        return Err("private mesh cannot dial reserved guest-agent port 0".to_owned());
    }
    dial_worker_backend(String::new(), guest_port, None, target.clone(), None).await
}

#[allow(clippy::too_many_lines)]
async fn dial_worker_backend(
    sandbox_id: String,
    guest_port: u16,
    req_fence_token: Option<u64>,
    target: SandboxIngressTarget,
    dormant_connector: Option<DormantAgentConnector>,
) -> Result<BackendStream, String> {
    match target {
        SandboxIngressTarget::DirectTcp { host_ip } => {
            if guest_port == GUEST_AGENT_MUX_PORT {
                Err("guest agent channel is not configured for DirectTcp target".to_owned())
            } else {
                let addr = SocketAddr::new(host_ip, guest_port);
                match timeout(STREAM_OPEN_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(tcp)) => {
                        let _ = tcp.set_nodelay(true);
                        Ok(BackendStream::Tcp(tcp))
                    }
                    Ok(Err(err)) => Err(format!("connect {addr}: {err}")),
                    Err(_) => Err(format!("connect {addr} timed out")),
                }
            }
        }
        SandboxIngressTarget::FixedTcp { addr } => {
            if guest_port == GUEST_AGENT_MUX_PORT {
                Err("guest agent channel is not configured for FixedTcp target".to_owned())
            } else {
                match timeout(STREAM_OPEN_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(tcp)) => {
                        let _ = tcp.set_nodelay(true);
                        Ok(BackendStream::Tcp(tcp))
                    }
                    Ok(Err(err)) => Err(format!("connect {addr}: {err}")),
                    Err(_) => Err(format!("connect {addr} timed out")),
                }
            }
        }
        SandboxIngressTarget::DualTcp {
            ingress_addr,
            agent_addr,
        } => {
            let addr = if guest_port == GUEST_AGENT_MUX_PORT {
                agent_addr
            } else {
                ingress_addr
            };
            match timeout(STREAM_OPEN_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    Ok(BackendStream::Tcp(tcp))
                }
                Ok(Err(err)) => Err(format!("connect {addr}: {err}")),
                Err(_) => Err(format!("connect {addr} timed out")),
            }
        }
        SandboxIngressTarget::FirecrackerVsock {
            vsock_uds_path,
            vsock_port,
        } => {
            #[cfg(unix)]
            {
                let (dial_vsock_port, target_guest_port) = if guest_port == GUEST_AGENT_MUX_PORT {
                    (crate::GUEST_AGENT_VSOCK_PORT, None)
                } else {
                    (vsock_port, Some(guest_port))
                };
                match timeout(STREAM_OPEN_TIMEOUT, UnixStream::connect(&vsock_uds_path)).await {
                    Ok(Ok(mut uds)) => {
                        match crate::perform_vsock_connect_handshake(
                            &mut uds,
                            dial_vsock_port,
                            target_guest_port,
                        )
                        .await
                        {
                            Ok(()) => Ok(BackendStream::Vsock(uds)),
                            Err(err) => Err(err.to_string()),
                        }
                    }
                    Ok(Err(err)) => {
                        Err(format!("connect vsock {}: {err}", vsock_uds_path.display()))
                    }
                    Err(_) => Err("connect vsock timed out".to_owned()),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (vsock_uds_path, vsock_port);
                Err("Firecracker vsock requires Unix".to_owned())
            }
        }
        SandboxIngressTarget::DormantLocal { fence_token } => {
            match evaluate_tunnel_stream_open(
                false,
                guest_port,
                ReplicaTunnelPhase::Active,
                true,
                0,
                None,
                req_fence_token,
                fence_token,
            ) {
                TunnelOpenDecision::RejectWakeRequired => Err(format!(
                    "{MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX} sandbox {sandbox_id} is dormant; compute wake required for guest port {guest_port}"
                )),
                TunnelOpenDecision::RejectStaleFence => Err(format!(
                    "{MUX_OPEN_ERR_STALE_FENCE_PREFIX} expected fence_token={fence_token}, got {req_fence_token:?}"
                )),
                TunnelOpenDecision::Admit => {
                    if let Some(connector) = dormant_connector {
                        connector(sandbox_id, req_fence_token.unwrap_or(fence_token))
                            .map(BackendStream::Duplex)
                    } else {
                        Err("dormant agent connector is not configured on this worker".to_owned())
                    }
                }
                other => Err(format!(
                    "dormant sandbox {sandbox_id} rejected stream open: {other:?}"
                )),
            }
        }
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn spawn_worker_backend_splice(
    stream_id: u32,
    sandbox_id: String,
    guest_port: u16,
    req_fence_token: Option<u64>,
    target: SandboxIngressTarget,
    dormant_connector: Option<DormantAgentConnector>,
    slot: Arc<StreamSlot>,
    inbound_rx: mpsc::UnboundedReceiver<InboundEvent>,
    outbound_tx: mpsc::Sender<MuxFrame>,
    streams: Arc<ConcurrentHashMap<u32, Arc<StreamSlot>>>,
) {
    // Claim the concurrency/drain guard only if the stream was not already
    // reset/closed while queued in the executor (`FRAME_RST` drops it synchronously).
    let Some(active_guard) = slot.take_unstarted_guard() else {
        streams.pin().remove(&stream_id);
        return;
    };

    // Race the async backend dial against mid-dial `FRAME_RST` / tunnel teardown
    // so cancelled dials abort promptly and release `ActiveStreamGuard`.
    let backend_result = tokio::select! {
        biased;
        () = wait_slot_closed(&slot) => {
            streams.pin().remove(&stream_id);
            return;
        }
        res = dial_worker_backend(
            sandbox_id,
            guest_port,
            req_fence_token,
            target,
            dormant_connector,
        ) => res,
    };

    let backend = match backend_result {
        Ok(b) => b,
        Err(message) => {
            streams.pin().remove(&stream_id);
            let _ = outbound_tx
                .send(MuxFrame {
                    frame_type: FRAME_OPEN_ERR,
                    stream_id,
                    payload: Bytes::from(message),
                })
                .await;
            return;
        }
    };

    if slot.is_closed() {
        streams.pin().remove(&stream_id);
        return;
    }

    if outbound_tx
        .send(MuxFrame {
            frame_type: FRAME_OPEN_OK,
            stream_id,
            payload: Bytes::new(),
        })
        .await
        .is_err()
    {
        streams.pin().remove(&stream_id);
        return;
    }

    // Direct zero-copy splice between MaboxMux channels and BackendStream
    // (eliminates intermediate 256 KiB DuplexStream + copy_bidirectional + 2 extra tasks).
    let (backend_read, backend_write) = tokio::io::split(backend);
    let tracker = Some(Arc::clone(&active_guard.tracker));
    let inbound_fut = run_inbound_stream_pump(
        stream_id,
        Arc::clone(&slot),
        inbound_rx,
        outbound_tx.clone(),
        Arc::clone(&streams),
        backend_write,
        tracker.clone(),
    );
    let outbound_fut = run_outbound_stream_pump(
        stream_id,
        Arc::clone(&slot),
        outbound_tx,
        streams,
        backend_read,
        tracker,
    );

    // Race direct bidirectional pumps against hard stream close (`FRAME_RST`, recv-credit
    // violation, or tunnel teardown) so silent/stalled sandbox backends cannot pin
    // `ActiveStreamGuard` (`total_active_streams` / `hard_concurrency` / drain barrier).
    tokio::select! {
        biased;
        () = wait_slot_closed(&slot) => {}
        () = async {
            let _ = tokio::join!(inbound_fut, outbound_fut);
        } => {}
    }
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a.as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn multiplexed_reverse_tunnel_streams_concurrently_and_tracks_active_sandboxes() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let edge_registry = Arc::new(EdgeTunnelRegistry::new());
        let worker_registry = Arc::new(WorkerIngressRegistry::new());
        worker_registry.register(
            "sb-mux-1".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: echo_addr },
        );

        let (edge_io, worker_io) = tokio::io::duplex(512 * 1024);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);

        let edge_reg_clone = Arc::clone(&edge_registry);
        let edge_task = tokio::spawn(async move {
            edge_reg_clone
                .accept_worker_stream(edge_io, Some("secret-tok"), Some("gcp-us-central1"))
                .await
        });
        let worker_reg_clone = Arc::clone(&worker_registry);
        let worker_task = tokio::spawn(async move {
            serve_worker_tunnel_connection(
                worker_io,
                "worker-1",
                "gcp-us-central1",
                "secret-tok",
                worker_reg_clone,
                shutdown_rx,
            )
            .await
        });

        // Wait briefly for worker auth handshake.
        for _ in 0..50 {
            if edge_registry.get("worker-1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(edge_registry.get("worker-1").is_some());

        // Open 8 concurrent streams transferring 512 KiB each (exceeding INITIAL_STREAM_WINDOW=256KiB
        // to prove credit WindowUpdate replenishment works cleanly without HoL blocking!).
        let mut handles = Vec::new();
        for idx in 0..8_u8 {
            let reg = Arc::clone(&edge_registry);
            let wreg = Arc::clone(&worker_registry);
            handles.push(tokio::spawn(async move {
                let stream = reg
                    .open_sandbox_stream("worker-1", "sb-mux-1", 6080)
                    .await
                    .expect("open stream");
                assert!(wreg.active_sandbox_ids().contains(&"sb-mux-1".to_owned()));
                let payload = vec![idx.wrapping_add(0x41); 384 * 1024];
                let expected = payload.clone();
                let (mut r, mut w) = tokio::io::split(stream);
                let write_fut = tokio::spawn(async move {
                    w.write_all(&payload).await.expect("write");
                    w.shutdown().await.expect("shutdown");
                });
                let mut received = Vec::with_capacity(expected.len());
                r.read_to_end(&mut received).await.expect("read");
                write_fut.await.expect("writer join");
                assert_eq!(received.len(), expected.len());
                assert_eq!(received, expected);
            }));
        }
        for handle in handles {
            handle.await.expect("stream task");
        }

        // After all streams close, active_sandbox_ids drains back to empty.
        for _ in 0..50 {
            if worker_registry.active_sandbox_ids().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(worker_registry.active_sandbox_ids(), Vec::<String>::new());

        drop(edge_task);
        drop(worker_task);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    async fn worker_tunnel_pool_dynamically_reconciles_edges_without_interrupting_healthy_tunnels()
    {
        async fn spawn_edge_listener(
            secret: &'static str,
        ) -> (SocketAddr, Arc<EdgeTunnelRegistry>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind edge");
            let addr = listener.local_addr().expect("addr");
            let reg = Arc::new(EdgeTunnelRegistry::new());
            let reg_clone = Arc::clone(&reg);
            tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        break;
                    };
                    let r = Arc::clone(&reg_clone);
                    tokio::spawn(async move {
                        let _ = r
                            .accept_worker_stream(sock, Some(secret), Some("pool-a"))
                            .await;
                    });
                }
            });
            (addr, reg)
        }

        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let (edge_a_addr, edge_a) = spawn_edge_listener("tok").await;
        let (edge_b_addr, edge_b) = spawn_edge_listener("tok").await;

        let worker_reg = Arc::new(WorkerIngressRegistry::new());
        worker_reg.register(
            "sb-dyn".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: echo_addr },
        );

        // Start with ZERO static endpoints (pure dynamic discovery).
        let mut pool = WorkerTunnelPoolHandle::spawn(
            Vec::new(),
            "worker-dyn-1".to_owned(),
            "pool-a".to_owned(),
            "tok".to_owned(),
            Duration::from_millis(50),
            Arc::clone(&worker_reg),
        )
        .expect("spawn pool");
        assert_eq!(pool.endpoint_count(), 0);

        // 0 -> 1: discover Edge-A.
        pool.reconcile_endpoints(vec![edge_a_addr.to_string()]);
        for _ in 0..50 {
            if edge_a.get("worker-dyn-1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(edge_a.get("worker-dyn-1").is_some());
        assert_eq!(pool.endpoint_count(), 1);

        // Open a long-lived stream on Edge-A BEFORE scaling to [Edge-A, Edge-B].
        let mut stream_a = edge_a
            .open_sandbox_stream("worker-dyn-1", "sb-dyn", 8080)
            .await
            .expect("open stream on edge-a");
        stream_a.write_all(b"ping-a1").await.expect("write a1");
        let mut buf = [0_u8; 7];
        stream_a.read_exact(&mut buf).await.expect("read a1");
        assert_eq!(&buf, b"ping-a1");

        // 1 -> 2: scale out to [Edge-A, Edge-B].
        pool.reconcile_endpoints(vec![edge_a_addr.to_string(), edge_b_addr.to_string()]);
        for _ in 0..50 {
            if edge_b.get("worker-dyn-1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(edge_b.get("worker-dyn-1").is_some());
        assert_eq!(pool.endpoint_count(), 2);

        // Existing stream on Edge-A MUST remain completely uninterrupted!
        stream_a.write_all(b"ping-a2").await.expect("write a2");
        stream_a.read_exact(&mut buf).await.expect("read a2");
        assert_eq!(&buf, b"ping-a2");
        drop(stream_a);

        // Open a long-lived stream on Edge-B, then scale in [Edge-A, Edge-B] -> [Edge-B].
        let mut stream_b = edge_b
            .open_sandbox_stream("worker-dyn-1", "sb-dyn", 8080)
            .await
            .expect("open stream on edge-b");
        pool.reconcile_endpoints(vec![edge_b_addr.to_string()]);
        for _ in 0..50 {
            if edge_a.get("worker-dyn-1").is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(edge_a.get("worker-dyn-1").is_none());
        assert!(edge_b.get("worker-dyn-1").is_some());
        assert_eq!(pool.endpoint_count(), 1);

        // Existing stream on Edge-B stays uninterrupted during Edge-A removal!
        stream_b.write_all(b"ping-b1").await.expect("write b1");
        stream_b.read_exact(&mut buf).await.expect("read b1");
        assert_eq!(&buf, b"ping-b1");
        drop(stream_b);
        pool.shutdown();
    }

    #[test]
    fn worker_ingress_registry_drains_short_lived_activity_and_expires_idle_zombie_streams() {
        let reg = WorkerIngressRegistry::with_idle_stream_timeout(Duration::from_secs(300));
        // Short-lived Wave 9 exec/fs request opens a stream, exchanges bytes, and closes
        // BEFORE the worker's next heartbeat poll.
        let guard = reg.acquire_stream_guard("sb-short");
        reg.record_activity_at("sb-short", 10_000);
        drop(guard);

        assert!(
            reg.active_sandbox_ids_at(10_500).is_empty(),
            "closed stream must not remain in active_sandbox_ids"
        );
        assert_eq!(
            reg.take_recent_activity_sandbox_ids(),
            vec!["sb-short".to_owned()],
            "closed short-lived stream must still surface once in recent_activity"
        );
        assert!(
            reg.take_recent_activity_sandbox_ids().is_empty(),
            "dirty activity flag must clear after drain"
        );

        // Long-lived open stream (e.g., forgotten browser tab) stays active within the
        // idle timeout window, expires once silent beyond 300s, and revives on new I/O.
        let zombie_guard = reg.acquire_stream_guard("sb-tab");
        reg.record_activity_at("sb-tab", 50_000);
        assert_eq!(
            reg.active_sandbox_ids_at(350_000),
            vec!["sb-tab".to_owned()]
        );
        assert!(
            reg.active_sandbox_ids_at(350_001).is_empty(),
            "silent zombie stream beyond idle timeout must stop blocking autopause"
        );
        reg.record_activity_at("sb-tab", 355_000);
        assert_eq!(
            reg.active_sandbox_ids_at(360_000),
            vec!["sb-tab".to_owned()]
        );
        drop(zombie_guard);

        // Drain `sb-tab` dirty flag first, then verify restore re-queues `sb-short`
        // and draining an unregistered sandbox with 0 open streams prunes the entry.
        assert_eq!(
            reg.take_recent_activity_sandbox_ids(),
            vec!["sb-tab".to_owned()]
        );
        reg.restore_recent_activity_sandbox_ids(&["sb-short".to_owned()]);
        assert_eq!(
            reg.take_recent_activity_sandbox_ids(),
            vec!["sb-short".to_owned()]
        );
        assert!(
            reg.active_streams.pin().get("sb-short").is_none(),
            "drained unregistered sandbox with 0 open streams must be pruned to prevent leaks"
        );
    }

    #[tokio::test]
    async fn tunnel_disconnect_tears_down_open_streams_without_hanging() {
        let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind backend");
        let backend_addr = backend_listener.local_addr().expect("backend addr");
        // Hold accepted sockets open without writing so the stream blocks on read until reset.
        let _backend_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = backend_listener.accept().await {
                held.push(sock);
            }
        });

        let edge_registry = Arc::new(EdgeTunnelRegistry::new());
        let edge_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind edge");
        let edge_addr = edge_listener.local_addr().expect("edge addr");
        let edge_reg_clone = Arc::clone(&edge_registry);
        let _edge_accept = tokio::spawn(async move {
            if let Ok((sock, _)) = edge_listener.accept().await {
                let _ = edge_reg_clone
                    .accept_worker_stream(sock, Some("tok-teardown"), Some("default"))
                    .await;
            }
        });

        let worker_registry = Arc::new(WorkerIngressRegistry::new());
        worker_registry.register(
            "sb-hang".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: backend_addr },
        );
        let worker_sock = TcpStream::connect(edge_addr).await.expect("connect edge");
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                worker_sock,
                "w-teardown",
                "default",
                "tok-teardown",
                worker_registry,
                shutdown_rx,
            )
            .await;
        });

        for _ in 0..50 {
            if edge_registry.get("w-teardown").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut stream = edge_registry
            .open_sandbox_stream("w-teardown", "sb-hang", 8080)
            .await
            .expect("open stream");

        // Trigger abrupt worker tunnel shutdown while stream is open and blocked in read().
        let _ = shutdown_tx.send(true);
        let mut buf = [0_u8; 16];
        let read_res = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("blocked stream reader must wake promptly on tunnel disconnect");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "stream must end cleanly on tunnel teardown, got {read_res:?}"
        );
        let _ = timeout(Duration::from_secs(2), worker_task).await;
    }

    #[tokio::test]
    async fn side_by_side_stream_drain_preserves_open_streams_and_rejects_new_opens() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    loop {
                        match s.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let edge_hub = Arc::new(EdgeTunnelRegistry::new());
        let edge_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind edge");
        let edge_addr = edge_listener.local_addr().expect("edge addr");
        let hub_bg = Arc::clone(&edge_hub);
        tokio::spawn(async move {
            while let Ok((s, _)) = edge_listener.accept().await {
                let h = Arc::clone(&hub_bg);
                tokio::spawn(async move {
                    let _ = h
                        .accept_worker_stream(s, Some("tok-drain"), Some(DEFAULT_POOL_ID))
                        .await;
                });
            }
        });

        let registry = Arc::new(WorkerIngressRegistry::new());
        registry.register(
            "sb-drain-stream".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: echo_addr },
        );
        let mut pool = WorkerTunnelPoolHandle::spawn(
            vec![edge_addr.to_string()],
            "worker-drain-1".to_owned(),
            DEFAULT_POOL_ID.to_owned(),
            "tok-drain".to_owned(),
            Duration::from_millis(20),
            Arc::clone(&registry),
        )
        .expect("spawn tunnel pool");

        for _ in 0..50 {
            if edge_hub.get("worker-drain-1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(edge_hub.get("worker-drain-1").is_some());

        // Open a long-lived stream BEFORE entering Track A Side-by-Side Stream Drain.
        let mut existing = edge_hub
            .open_sandbox_stream("worker-drain-1", "sb-drain-stream", 8080)
            .await
            .expect("open existing stream");
        existing.write_all(b"before!").await.expect("write before");
        let mut buf = [0_u8; 7];
        existing.read_exact(&mut buf).await.expect("read before");
        assert_eq!(&buf, b"before!");
        assert_eq!(registry.total_active_streams(), 1);

        // Enter StreamDrain mode: new opens fail immediately, existing stream keeps flowing!
        registry.begin_stream_drain();
        let rejected = edge_hub
            .open_sandbox_stream("worker-drain-1", "sb-drain-stream", 8080)
            .await;
        assert!(
            rejected.is_err(),
            "new stream opens must be rejected during drain"
        );

        existing.write_all(b"during!").await.expect("write during");
        existing.read_exact(&mut buf).await.expect("read during");
        assert_eq!(&buf, b"during!");

        // Closing the existing stream wakes wait_for_streams_drained immediately.
        drop(existing);
        assert!(
            registry
                .wait_for_streams_drained(Duration::from_secs(2))
                .await,
            "all active streams must drain cleanly"
        );
        pool.shutdown();
    }

    #[test]
    fn credit_window_saturates_and_worker_drain_blocks_new_stream_guards() {
        assert_eq!(MAX_MUX_PAYLOAD_BYTES, 65_536);
        assert_eq!(INITIAL_STREAM_WINDOW, 4_194_304);
        assert_eq!(MAX_STREAM_WINDOW, 16_777_216);
        assert_eq!(WINDOW_UPDATE_THRESHOLD, 2_097_152);
        let (tx, _rx) = mpsc::unbounded_channel();
        let slot = StreamSlot::new(tx);
        // Bug #32 regression: add_credit caps at MAX_STREAM_WINDOW instead of wrapping or overflowing to u32::MAX.
        slot.add_credit(u32::MAX);
        assert_eq!(
            slot.flow.lock().expect("lock").send_window,
            MAX_STREAM_WINDOW,
            "add_credit must cap at MAX_STREAM_WINDOW instead of overflowing or wrapping"
        );
        // Delivery replenishment caps recv_window at INITIAL_STREAM_WINDOW.
        assert_eq!(
            slot.record_inbound_delivered(u32::MAX, WINDOW_UPDATE_THRESHOLD),
            Some(u32::MAX)
        );
        assert_eq!(
            slot.flow.lock().expect("lock").recv_window,
            INITIAL_STREAM_WINDOW
        );
        // Closed slot rejects further credit replenishment.
        slot.mark_closed();
        assert_eq!(
            slot.record_inbound_delivered(WINDOW_UPDATE_THRESHOLD, WINDOW_UPDATE_THRESHOLD),
            None
        );

        let reg = WorkerIngressRegistry::new();
        reg.begin_stream_drain();
        assert!(reg.try_acquire_stream_guard("sb-1", None).is_err());
        assert_eq!(reg.total_active_streams(), 0);
    }

    #[tokio::test]
    async fn open_raw_stream_cancellation_cleans_up_maps_and_sends_rst_and_skips_zero_id() {
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<MuxFrame>(16);
        let session = EdgeNodeSession {
            node_id: "w-cancel".to_owned(),
            pool: "default".to_owned(),
            next_stream_id: AtomicU32::new(u32::MAX),
            outbound_tx,
            streams: Arc::new(ConcurrentHashMap::new()),
            pending_opens: Arc::new(ConcurrentHashMap::new()),
            alive: Arc::new(AtomicBool::new(true)),
            close_notify: Arc::new(Notify::new()),
            streams_opened_total: AtomicU64::new(0),
        };

        // Pre-occupy u32::MAX so next allocation wraps past 0 and picks 1.
        let (tx0, _rx0) = mpsc::unbounded_channel();
        session
            .streams
            .pin()
            .insert(u32::MAX, Arc::new(StreamSlot::new(tx0)));

        // Cancel open_raw_stream before any reply arrives.
        let open_res = timeout(
            Duration::from_millis(25),
            session.open_stream("sb-cancel", 8080),
        )
        .await;
        assert!(open_res.is_err(), "future should time out and be dropped");

        let f1 = outbound_rx.recv().await.expect("FRAME_OPEN");
        assert_eq!(f1.frame_type, FRAME_OPEN);
        assert_eq!(
            f1.stream_id, 1,
            "stream_id allocation must skip active u32::MAX and reserved 0"
        );
        let f2 = outbound_rx.recv().await.expect("FRAME_RST on drop");
        assert_eq!(f2.frame_type, FRAME_RST);
        assert_eq!(f2.stream_id, 1);

        assert!(session.pending_opens.pin().is_empty());
        assert!(session.streams.pin().get(&1).is_none());
    }

    #[tokio::test]
    async fn stalled_inbound_stream_pump_exits_immediately_on_rst() {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let slot = Arc::new(StreamSlot::new(inbound_tx.clone()));
        let (outbound_tx, _outbound_rx) = mpsc::channel::<MuxFrame>(16);
        let streams = Arc::new(ConcurrentHashMap::new());
        streams.pin().insert(7, Arc::clone(&slot));
        // Only the inbound pump is spawned in this test; mark the outbound half already closed.
        assert!(!slot.close_half());

        // Tiny duplex buffer (64 bytes) with nobody reading -> write_all(1024 bytes) blocks!
        let (_client_side, mux_side) = tokio::io::duplex(64);
        let (_mux_read, mux_write) = tokio::io::split(mux_side);

        let pump = tokio::spawn(run_inbound_stream_pump(
            7,
            Arc::clone(&slot),
            inbound_rx,
            outbound_tx,
            Arc::clone(&streams),
            mux_write,
            None,
        ));

        inbound_tx
            .send(InboundEvent::Data(Bytes::from(vec![b'x'; 1024])))
            .expect("send stalled chunk");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!pump.is_finished(), "pump should be blocked on full duplex");

        // Trigger external RST -> pump must wake and exit promptly!
        slot.mark_closed();
        timeout(Duration::from_secs(1), pump)
            .await
            .expect("stalled pump must terminate immediately on RST")
            .expect("pump join");
        assert!(streams.pin().get(&7).is_none());
    }

    #[tokio::test]
    async fn duplicate_node_id_takeover_closes_previous_session_immediately() {
        let edge_reg = Arc::new(EdgeTunnelRegistry::new());
        let worker_reg = Arc::new(WorkerIngressRegistry::new());
        let (edge_1, worker_1) = tokio::io::duplex(64 * 1024);
        let (edge_2, worker_2) = tokio::io::duplex(64 * 1024);
        let (_first_stop_sender, first_stop_receiver) = watch::channel(false);
        let (second_stop_sender, second_stop_receiver) = watch::channel(false);

        let r1 = Arc::clone(&edge_reg);
        let old_edge_task = tokio::spawn(async move {
            let _ = r1
                .accept_worker_stream(edge_1, Some("tok"), Some("default"))
                .await;
        });
        let wr1 = Arc::clone(&worker_reg);
        let _old_worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                worker_1,
                "dup-node",
                "default",
                "tok",
                wr1,
                first_stop_receiver,
            )
            .await;
        });

        for _ in 0..50 {
            if edge_reg.get("dup-node").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let first_session = edge_reg.get("dup-node").expect("first session");

        // Second connection with same node_id replaces and immediately closes the first!
        let r2 = Arc::clone(&edge_reg);
        let new_edge_task = tokio::spawn(async move {
            let _ = r2
                .accept_worker_stream(edge_2, Some("tok"), Some("default"))
                .await;
        });
        let wr2 = Arc::clone(&worker_reg);
        let new_worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                worker_2,
                "dup-node",
                "default",
                "tok",
                wr2,
                second_stop_receiver,
            )
            .await;
        });

        timeout(Duration::from_secs(2), old_edge_task)
            .await
            .expect("old session accept task must exit immediately upon takeover")
            .expect("old task join");
        assert!(!first_session.is_alive());
        let second_session = edge_reg.get("dup-node").expect("new session");
        assert!(second_session.is_alive());
        assert!(!Arc::ptr_eq(&first_session, &second_session));

        let _ = second_stop_sender.send(true);
        let _ = timeout(Duration::from_secs(2), new_edge_task).await;
        let _ = timeout(Duration::from_secs(2), new_worker_task).await;
    }

    #[tokio::test]
    async fn dormant_local_requires_matching_fence_when_nonzero() {
        let connector: DormantAgentConnector = Arc::new(|_sb, _ft| {
            let (a, _b) = tokio::io::duplex(1024);
            Ok(a)
        });

        // fence_token = 5 with req_fence_token = None -> MUST fail closed with E_STALE_FENCE.
        let missing = dial_worker_backend(
            "sb-dorm".to_owned(),
            GUEST_AGENT_MUX_PORT,
            None,
            SandboxIngressTarget::DormantLocal { fence_token: 5 },
            Some(Arc::clone(&connector)),
        )
        .await;
        let Err(missing_err) = missing else {
            panic!("missing fence must be rejected when fence_token > 0");
        };
        assert!(
            missing_err.starts_with(MUX_OPEN_ERR_STALE_FENCE_PREFIX),
            "expected E_STALE_FENCE, got: {missing_err}"
        );

        // Matching fence_token = Some(5) succeeds.
        assert!(
            dial_worker_backend(
                "sb-dorm".to_owned(),
                GUEST_AGENT_MUX_PORT,
                Some(5),
                SandboxIngressTarget::DormantLocal { fence_token: 5 },
                Some(Arc::clone(&connector)),
            )
            .await
            .is_ok()
        );

        // Legacy fence_token = 0 still accepts None.
        assert!(
            dial_worker_backend(
                "sb-dorm".to_owned(),
                GUEST_AGENT_MUX_PORT,
                None,
                SandboxIngressTarget::DormantLocal { fence_token: 0 },
                Some(connector),
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cancel_safety_open_stream_dropped_at_every_poll_leaves_zero_leaked_state() {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        /// Wrapper future that polls an inner future at most `max_polls` times
        /// before returning `Ready(None)` and dropping the inner future mid-flight,
        /// systematically exercising every `.await` cancellation point.
        struct CancelAfterPolls<F> {
            inner: Option<F>,
            polls_remaining: usize,
        }

        impl<F: Future + Unpin> Future for CancelAfterPolls<F> {
            type Output = Option<F::Output>;

            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                if self.polls_remaining == 0 {
                    // Explicitly drop the suspended inner future at this poll boundary.
                    self.inner = None;
                    return Poll::Ready(None);
                }
                self.polls_remaining -= 1;
                let Some(fut) = self.inner.as_mut() else {
                    return Poll::Ready(None);
                };
                match Pin::new(fut).poll(cx) {
                    Poll::Ready(out) => {
                        self.inner = None;
                        Poll::Ready(Some(out))
                    }
                    Poll::Pending => {
                        if self.polls_remaining == 0 {
                            self.inner = None;
                            Poll::Ready(None)
                        } else {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    }
                }
            }
        }

        // Case A: Drop at every poll `k = 0..=4` when channel has room (suspends at `open_rx.await`).
        // Case B: Drop at every poll `k = 0..=4` when outbound channel is FULL (suspends at `outbound_tx.send().await`).
        for fill_channel in [false, true] {
            for max_polls in 0..=4 {
                let (outbound_tx, mut outbound_rx) = mpsc::channel::<MuxFrame>(1);
                if fill_channel {
                    outbound_tx
                        .try_send(MuxFrame {
                            frame_type: FRAME_PING,
                            stream_id: 0,
                            payload: Bytes::new(),
                        })
                        .expect("fill channel");
                }
                let session = EdgeNodeSession {
                    node_id: "w-cancel-poll".to_owned(),
                    pool: "default".to_owned(),
                    next_stream_id: AtomicU32::new(1),
                    outbound_tx,
                    streams: Arc::new(ConcurrentHashMap::new()),
                    pending_opens: Arc::new(ConcurrentHashMap::new()),
                    alive: Arc::new(AtomicBool::new(true)),
                    close_notify: Arc::new(Notify::new()),
                    streams_opened_total: AtomicU64::new(0),
                };

                let fut = Box::pin(session.open_stream("sb-cancel-poll", 8080));
                let res = CancelAfterPolls {
                    inner: Some(fut),
                    polls_remaining: max_polls,
                }
                .await;
                assert!(
                    res.is_none(),
                    "future must be cancelled at poll {max_polls}"
                );

                // Drain outbound channel: when FRAME_OPEN filled the 1-slot channel before
                // cancellation (`!fill_channel && max_polls >= 1`), the backpressure fallback
                // MUST still deliver FRAME_RST once space opens so the worker never leaks permits!
                let mut saw_open = false;
                let mut saw_rst = false;
                while let Ok(frame) = outbound_rx.try_recv() {
                    if frame.frame_type == FRAME_OPEN {
                        saw_open = true;
                    } else if frame.frame_type == FRAME_RST {
                        saw_rst = true;
                    }
                }
                if saw_open && !saw_rst {
                    if let Ok(Some(frame)) =
                        timeout(Duration::from_millis(200), outbound_rx.recv()).await
                        && frame.frame_type == FRAME_RST
                    {
                        saw_rst = true;
                    }
                    assert!(
                        saw_rst,
                        "cancelled open_stream after FRAME_OPEN under full channel MUST deliver FRAME_RST (polls={max_polls})"
                    );
                }

                assert_eq!(
                    session.pending_opens.pin().len(),
                    0,
                    "leaked pending_opens after cancel (fill={fill_channel}, polls={max_polls})"
                );
                assert_eq!(
                    session.streams.pin().len(),
                    0,
                    "leaked active streams after cancel (fill={fill_channel}, polls={max_polls})"
                );
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn recv_credit_violation_detaches_stream_immediately_without_rst_amplification() {
        let (mut peer_io, worker_io) = tokio::io::duplex(512 * 1024);
        let worker_registry = Arc::new(WorkerIngressRegistry::new());
        // Register an unreachable target on localhost that stays slow/rejected or a bound listener.
        let sock = tokio::net::TcpSocket::new_v4().expect("sock");
        let _ = sock.set_recv_buffer_size(65_536);
        sock.bind("127.0.0.1:0".parse().expect("bind addr"))
            .expect("bind backend");
        let listener = sock.listen(16).expect("listen backend");
        let backend_addr = listener.local_addr().expect("addr");
        let _accept_guard = tokio::spawn(async move {
            // Keep accepted socket open without reading so inbound window never replenishes.
            let _kept = listener.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        worker_registry.register(
            "sb-credit-viol".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: backend_addr },
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker_reg_clone = Arc::clone(&worker_registry);
        let worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                worker_io,
                "w-credit",
                "default",
                "tok",
                worker_reg_clone,
                shutdown_rx,
            )
            .await;
        });

        // Complete minimal worker auth handshake from the edge peer side.
        let auth = read_frame(&mut peer_io)
            .await
            .expect("read auth")
            .expect("auth frame");
        assert_eq!(auth.frame_type, FRAME_AUTH);
        write_frame(
            &mut peer_io,
            &MuxFrame {
                frame_type: FRAME_AUTH_OK,
                stream_id: 0,
                payload: Bytes::new(),
            },
        )
        .await
        .expect("write auth ok");

        // Open stream 7 and wait for FRAME_OPEN_OK.
        let open_payload = serde_json::to_vec(&OpenPayload {
            sandbox_id: "sb-credit-viol".to_owned(),
            guest_port: 8080,
            max_concurrency: None,
            fence_token: None,
        })
        .expect("encode open");
        write_frame(
            &mut peer_io,
            &MuxFrame {
                frame_type: FRAME_OPEN,
                stream_id: 7,
                payload: Bytes::from(open_payload),
            },
        )
        .await
        .expect("write open");
        let open_reply = read_frame(&mut peer_io)
            .await
            .expect("read open ok")
            .expect("open ok frame");
        assert_eq!(open_reply.frame_type, FRAME_OPEN_OK);
        assert_eq!(open_reply.stream_id, 7);

        // Overflow INITIAL_STREAM_WINDOW (4 MiB) plus any OS loopback socket buffering before
        // the stalled backend blocks, ensuring recv-credit violation triggers deterministically.
        let chunk = Bytes::from(vec![0xAB; MAX_MUX_PAYLOAD_BYTES]);
        let frames_to_overflow = (INITIAL_STREAM_WINDOW as usize / MAX_MUX_PAYLOAD_BYTES) * 2 + 16;
        for _ in 0..frames_to_overflow {
            write_frame(
                &mut peer_io,
                &MuxFrame {
                    frame_type: FRAME_DATA,
                    stream_id: 7,
                    payload: chunk.clone(),
                },
            )
            .await
            .expect("write data");
        }
        // Follow with a PING barrier so we know the worker reader loop processed all 7 DATA frames.
        write_frame(
            &mut peer_io,
            &MuxFrame {
                frame_type: FRAME_PING,
                stream_id: 0,
                payload: Bytes::from_static(b"done"),
            },
        )
        .await
        .expect("write ping");

        let mut rst_count = 0_usize;
        loop {
            let frame = timeout(Duration::from_secs(2), read_frame(&mut peer_io))
                .await
                .expect("read timeout")
                .expect("read io")
                .expect("frame");
            if frame.frame_type == FRAME_RST && frame.stream_id == 7 {
                rst_count += 1;
            } else if frame.frame_type == FRAME_PONG && frame.payload == Bytes::from_static(b"done")
            {
                break;
            }
        }
        assert_eq!(
            rst_count, 1,
            "recv-credit violation must detach stream immediately and emit exactly one FRAME_RST"
        );

        let _ = shutdown_tx.send(true);
        worker_task.abort();
    }

    #[test]
    fn edge_tunnel_registry_prunes_expired_draining_tombstones() {
        let registry = EdgeTunnelRegistry::new();
        registry
            .draining_sandboxes
            .pin()
            .insert("sb-old".to_owned(), 1_000);
        registry
            .draining_sandboxes
            .pin()
            .insert("sb-fresh".to_owned(), 400_000);

        let pruned =
            registry.prune_expired_draining_at(450_000, DEFAULT_EDGE_DRAINING_TOMBSTONE_TTL_MS);
        assert_eq!(pruned, 1);
        assert_eq!(registry.draining_sandboxes_len(), 1);
        assert!(!registry.draining_sandboxes.pin().contains_key("sb-old"));
        assert!(registry.draining_sandboxes.pin().contains_key("sb-fresh"));
    }

    #[tokio::test]
    async fn coalesced_open_rst_open_releases_unstarted_concurrency_permit_immediately() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind echo");
        let echo_addr = echo_listener.local_addr().expect("echo addr");
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 64];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let _ = sock.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let worker_registry = Arc::new(WorkerIngressRegistry::new());
        worker_registry.register(
            "sb-coalesced-rst".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: echo_addr },
        );

        let (mut peer_io, worker_io) = tokio::io::duplex(256 * 1024);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let worker_task = tokio::spawn(serve_worker_tunnel_connection(
            worker_io,
            "worker-coalesced",
            "default",
            "tok",
            Arc::clone(&worker_registry),
            shutdown_rx,
        ));

        let auth = read_frame(&mut peer_io)
            .await
            .expect("read auth")
            .expect("auth frame");
        assert_eq!(auth.frame_type, FRAME_AUTH);
        write_frame(
            &mut peer_io,
            &MuxFrame {
                frame_type: FRAME_AUTH_OK,
                stream_id: 0,
                payload: Bytes::new(),
            },
        )
        .await
        .expect("write auth ok");

        // Coalesce [FRAME_OPEN(1, max_concurrency=1), FRAME_RST(1), FRAME_OPEN(2, max_concurrency=1)]
        // into a single TCP/duplex write so the worker's BufReader processes all three frames
        // consecutively before spawned splice task 1 has been polled.
        let open_payload = Bytes::from(
            serde_json::to_vec(&OpenPayload {
                sandbox_id: "sb-coalesced-rst".to_owned(),
                guest_port: 8080,
                max_concurrency: Some(1),
                fence_token: None,
            })
            .expect("encode open"),
        );
        let mut batch = BytesMut::new();
        MuxFrame {
            frame_type: FRAME_OPEN,
            stream_id: 1,
            payload: open_payload.clone(),
        }
        .encode_into(&mut batch)
        .expect("encode open 1");
        MuxFrame {
            frame_type: FRAME_RST,
            stream_id: 1,
            payload: Bytes::new(),
        }
        .encode_into(&mut batch)
        .expect("encode rst 1");
        MuxFrame {
            frame_type: FRAME_OPEN,
            stream_id: 2,
            payload: open_payload,
        }
        .encode_into(&mut batch)
        .expect("encode open 2");
        peer_io
            .write_all(&batch)
            .await
            .expect("write coalesced batch");
        peer_io.flush().await.expect("flush coalesced batch");

        let reply = timeout(Duration::from_secs(2), read_frame(&mut peer_io))
            .await
            .expect("reply timeout")
            .expect("reply io")
            .expect("reply frame");
        assert_eq!(reply.stream_id, 2, "expected reply for stream 2");
        assert_eq!(
            reply.frame_type,
            FRAME_OPEN_OK,
            "coalesced FRAME_RST(1) must release unstarted permit before FRAME_OPEN(2); got: {}",
            String::from_utf8_lossy(&reply.payload)
        );

        let _ = shutdown_tx.send(true);
        worker_task.abort();
        echo_task.abort();
    }

    #[test]
    fn compute_tunnel_reconnect_delay_applies_bounded_jittered_backoff_issue_145() {
        let base = Duration::from_millis(200);
        let d0 = compute_tunnel_reconnect_delay(base, 0, 0);
        let d1 = compute_tunnel_reconnect_delay(base, 1, 0);
        let d2 = compute_tunnel_reconnect_delay(base, 2, 0);
        assert_eq!(d0, Duration::from_millis(200));
        assert_eq!(d1, Duration::from_millis(400));
        assert_eq!(d2, Duration::from_millis(800));
        // Jitter adds within [0, clamped/4] while staying <= max_ms (30s).
        let d0_jitter = compute_tunnel_reconnect_delay(base, 0, 50);
        assert!(d0_jitter > d0 && d0_jitter <= Duration::from_millis(250));
        let d_cap = compute_tunnel_reconnect_delay(base, 30, 999_999);
        assert_eq!(d_cap, Duration::from_secs(30));

        // Healthy session (>= TUNNEL_HEALTHY_SESSION_RESET) resets consecutive_failures to 0.
        assert_eq!(
            next_tunnel_reconnect_state(Some(TUNNEL_HEALTHY_SESSION_RESET), 5, base, 0),
            (0, base)
        );
        assert_eq!(
            next_tunnel_reconnect_state(
                Some(TUNNEL_HEALTHY_SESSION_RESET.saturating_sub(Duration::from_millis(1))),
                2,
                base,
                0
            ),
            (3, Duration::from_millis(800))
        );
        assert_eq!(
            next_tunnel_reconnect_state(None, 0, base, 0),
            (1, Duration::from_millis(200))
        );
    }
}
