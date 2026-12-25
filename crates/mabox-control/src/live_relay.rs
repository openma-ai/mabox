//! Zero-DB in-memory relay hubs for real-time streaming `exec`, POSIX process
//! signal delivery, direct binary `fs`, and streaming tar `archive` transfer on
//! `mabox-control-server`.
//!
//! These hubs power live streaming and binary file transfer even when
//! `mabox-edge-proxy` is not deployed, using the exact same worker transport for
//! both remote cloud `mabox-node-agent` (HTTP/HTTPS) and embedded `mabox dev`
//! (zero-copy in-process calls).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body::{Body, Frame};
use http_body_util::combinators::BoxBody;
use mabox_core::fsm::service::relay::{
    DirectExecPhase, LiveExecStreamBudgetState, RelaySlotEffect, RelaySlotEvent, RelaySlotFsm,
    RelaySlotPhase, compute_relay_eviction_batch,
};
use mabox_protocol::{DirEntry, ExecSignal, OutputStream};
use papaya::{Compute, HashMap as LockFreeMap, Operation};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::{
    MountSpec, OperationPhase, PersistedExecResult, SandboxRecord, VfsDiffReport, VfsFlushReport,
    VfsInvalidateReport, VfsRollbackReport,
};

/// Unified hyper response body supporting both buffered (`Full`) and live
/// HTTP/1.1 chunked streaming (`ChannelBody`) responses.
pub type ControlResponseBody = BoxBody<Bytes, Infallible>;

const MAX_BUFFERED_STREAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRACKED_EXEC_STREAMS: usize = 4096;
const MAX_TRACKED_DIRECT_EXECS: usize = 4096;
const MAX_CACHED_SANDBOX_ROUTES: usize = 32_768;

static NEXT_RELAY_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_RELAY_LRU_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_relay_id(prefix: &str) -> String {
    let seq = NEXT_RELAY_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

fn next_lru_seq() -> u64 {
    NEXT_RELAY_LRU_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Live streaming [`http_body::Body`] backed by a bounded `tokio::sync::mpsc` channel.
pub struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl ChannelBody {
    /// Creates a new streaming HTTP response body receiving chunks from `rx`.
    #[must_use]
    pub const fn new(rx: mpsc::Receiver<Bytes>) -> Self {
        Self { rx }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// One live stdout/stderr chunk emitted by a running guest `exec`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecStreamChunk {
    pub stream: OutputStream,
    pub data: Vec<u8>,
}

/// Mutable state of one in-flight or recently completed exec stream.
#[derive(Debug)]
pub struct LiveExecStreamState {
    /// Authoritative pure Sans-I/O bounded stream budget & terminal FSM (`LiveExecStreamFsm`).
    budget: LiveExecStreamBudgetState,
    last_touched_seq: u64,
    pub chunks: Vec<ExecStreamChunk>,
    pub total_buffered_bytes: usize,
    pub completed: bool,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub notify: Arc<Notify>,
}

impl Default for LiveExecStreamState {
    fn default() -> Self {
        Self {
            budget: LiveExecStreamBudgetState::new(MAX_BUFFERED_STREAM_BYTES),
            last_touched_seq: next_lru_seq(),
            chunks: Vec::new(),
            total_buffered_bytes: 0,
            completed: false,
            exit_code: None,
            error: None,
            notify: Arc::new(Notify::new()),
        }
    }
}

/// Lock-free hub of active live exec output streams keyed by `operation_id`.
#[derive(Default)]
pub struct LiveExecStreamHub {
    streams: LockFreeMap<String, Arc<StdMutex<LiveExecStreamState>>>,
}

impl LiveExecStreamHub {
    /// Returns (or creates) the shared stream state for `operation_id`.
    #[must_use]
    pub fn get_or_create(&self, operation_id: &str) -> Arc<StdMutex<LiveExecStreamState>> {
        let guard = self.streams.pin();
        if let Some(existing) = guard.get(operation_id) {
            if let Ok(mut st) = existing.lock() {
                st.last_touched_seq = next_lru_seq();
            }
            return Arc::clone(existing);
        }
        // Deterministic LRU eviction of oldest completed entries when table reaches cap.
        let evict_count = compute_relay_eviction_batch(guard.len(), MAX_TRACKED_EXEC_STREAMS);
        if evict_count != 0 {
            let mut stale: Vec<(u64, String)> = guard
                .iter()
                .filter_map(|(k, v)| {
                    v.lock().ok().and_then(|s| {
                        s.budget
                            .is_completed()
                            .then(|| (s.last_touched_seq, k.clone()))
                    })
                })
                .collect();
            stale.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
            for (_, key) in stale.into_iter().take(evict_count) {
                guard.remove(&key);
            }
        }
        let fresh = Arc::new(StdMutex::new(LiveExecStreamState::default()));
        match guard.try_insert(operation_id.to_owned(), Arc::clone(&fresh)) {
            Ok(_) => fresh,
            Err(occupied) => Arc::clone(occupied.current),
        }
    }

    /// Appends one live stdout/stderr chunk and wakes all stream subscribers immediately.
    pub fn push_chunk(&self, operation_id: &str, stream: OutputStream, mut data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        let state = self.get_or_create(operation_id);
        let notify = {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.budget.is_completed() {
                return;
            }
            guard.last_touched_seq = next_lru_seq();
            let accepted = guard.budget.admit_chunk(data.len());
            if accepted > 0 {
                data.truncate(accepted);
                guard.total_buffered_bytes = guard.budget.total_buffered_bytes;
                guard.chunks.push(ExecStreamChunk { stream, data });
            }
            Arc::clone(&guard.notify)
        };
        notify.notify_waiters();
    }

    /// Marks `operation_id` finished, seeding buffered stdout/stderr only if no
    /// incremental chunks were streamed earlier (strictly enforcing
    /// `MAX_BUFFERED_STREAM_BYTES`), and wakes all subscribers immediately.
    pub fn mark_finished(
        &self,
        operation_id: &str,
        fallback_stdout: &[u8],
        fallback_stderr: &[u8],
        exit_code: Option<i32>,
        error: Option<String>,
    ) {
        let state = self.get_or_create(operation_id);
        let notify = {
            let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.budget.is_completed() {
                return;
            }
            guard.last_touched_seq = next_lru_seq();
            let had_streamed_chunks = guard.budget.total_buffered_bytes > 0;
            if !had_streamed_chunks {
                Self::push_bounded_fallback_chunk(
                    &mut guard,
                    OutputStream::Stdout,
                    fallback_stdout,
                );
                Self::push_bounded_fallback_chunk(
                    &mut guard,
                    OutputStream::Stderr,
                    fallback_stderr,
                );
            }
            let _ = guard.budget.mark_finished();
            guard.completed = true;
            guard.exit_code = exit_code;
            guard.error = error;
            Arc::clone(&guard.notify)
        };
        notify.notify_waiters();
    }

    fn push_bounded_fallback_chunk(
        guard: &mut LiveExecStreamState,
        stream: OutputStream,
        bytes: &[u8],
    ) {
        if bytes.is_empty() {
            return;
        }
        let accepted = guard.budget.admit_chunk(bytes.len());
        if accepted > 0 {
            guard.total_buffered_bytes = guard.budget.total_buffered_bytes;
            guard.chunks.push(ExecStreamChunk {
                stream,
                data: bytes[..accepted].to_vec(),
            });
        }
    }
}

/// Signal delivery request dispatched from control plane to the worker owning a sandbox.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeExecSignalDispatch {
    pub signal_id: String,
    pub tenant: String,
    pub sandbox: String,
    pub operation_id: String,
    pub request_id: u64,
    pub signal: ExecSignal,
}

/// Signal delivery outcome reported by a worker back to the control plane.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExecSignalEvent {
    pub signal_id: String,
    pub operation_id: String,
    pub delivered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct SignalWaiterSlot {
    phase: RelaySlotPhase,
    tx: Option<oneshot::Sender<ExecSignalEvent>>,
}

/// In-memory hub queuing POSIX exec signals for worker poll delivery.
#[derive(Default)]
pub struct ExecSignalHub {
    pending_by_node: LockFreeMap<String, Arc<StdMutex<Vec<NodeExecSignalDispatch>>>>,
    signal_node: LockFreeMap<String, String>,
    waiters: LockFreeMap<String, Arc<StdMutex<SignalWaiterSlot>>>,
}

impl ExecSignalHub {
    /// Enqueues a signal dispatch for `node_id` and returns `(signal_id, waiter_rx)`.
    #[must_use]
    pub fn enqueue(
        &self,
        node_id: &str,
        tenant: String,
        sandbox: String,
        operation_id: String,
        request_id: u64,
        signal: ExecSignal,
    ) -> (String, oneshot::Receiver<ExecSignalEvent>) {
        let signal_id = next_relay_id("sig");
        let (tx, rx) = oneshot::channel();
        self.waiters.pin().insert(
            signal_id.clone(),
            Arc::new(StdMutex::new(SignalWaiterSlot {
                phase: RelaySlotPhase::QueuedOnNode,
                tx: Some(tx),
            })),
        );
        self.signal_node
            .pin()
            .insert(signal_id.clone(), node_id.to_owned());
        let dispatch = NodeExecSignalDispatch {
            signal_id: signal_id.clone(),
            tenant,
            sandbox,
            operation_id,
            request_id,
            signal,
        };
        let queue = {
            let guard = self.pending_by_node.pin();
            if let Some(existing) = guard.get(node_id) {
                Arc::clone(existing)
            } else {
                let fresh = Arc::new(StdMutex::new(Vec::new()));
                match guard.try_insert(node_id.to_owned(), Arc::clone(&fresh)) {
                    Ok(_) => fresh,
                    Err(occupied) => Arc::clone(occupied.current),
                }
            }
        };
        let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
        q.push(dispatch);
        (signal_id, rx)
    }

    /// Drains all queued signal dispatches for `node_id`.
    #[must_use]
    pub fn drain_for_node(&self, node_id: &str) -> Vec<NodeExecSignalDispatch> {
        let guard = self.pending_by_node.pin();
        let Some(queue) = guard.get(node_id) else {
            return Vec::new();
        };
        let drained = {
            let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *q)
        };
        if !drained.is_empty() {
            let sn_guard = self.signal_node.pin();
            let waiters_guard = self.waiters.pin();
            for dispatch in &drained {
                sn_guard.remove(&dispatch.signal_id);
                if let Some(slot) = waiters_guard.get(&dispatch.signal_id) {
                    let mut st = slot.lock().unwrap_or_else(PoisonError::into_inner);
                    let (next_phase, _) =
                        RelaySlotFsm::transition(st.phase, RelaySlotEvent::DrainByWorker);
                    st.phase = next_phase;
                }
            }
        }
        drained
    }

    /// Completes a signal dispatch and wakes its waiting HTTP caller if still listening.
    pub fn complete(&self, event: ExecSignalEvent) -> bool {
        self.signal_node.pin().remove(&event.signal_id);
        let Some(slot) = self.waiters.pin().remove(&event.signal_id).cloned() else {
            return false;
        };
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let (next_phase, effect) = RelaySlotFsm::transition(guard.phase, RelaySlotEvent::Complete);
        guard.phase = next_phase;
        if effect == Some(RelaySlotEffect::DeliverOutcomeToWaiter)
            && let Some(tx) = guard.tx.take()
        {
            let _ = tx.send(event);
            true
        } else {
            false
        }
    }

    /// Cleans up an expired waiter and purges any undelivered dispatch from the
    /// node's pending queue so a timed-out signal cannot fire later on reconnect.
    pub fn drop_waiter(&self, signal_id: &str) {
        let mut should_purge_queue = true;
        if let Some(slot) = self.waiters.pin().remove(signal_id).cloned() {
            let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
            let (next_phase, effect) =
                RelaySlotFsm::transition(guard.phase, RelaySlotEvent::CancelOrTimeout);
            guard.phase = next_phase;
            guard.tx = None;
            should_purge_queue =
                effect == Some(RelaySlotEffect::PurgeFromNodeQueueAndDropResources);
        }
        if let Some(node_id) = self.signal_node.pin().remove(signal_id).cloned()
            && should_purge_queue
            && let Some(queue) = self.pending_by_node.pin().get(&node_id)
        {
            let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
            q.retain(|dispatch| dispatch.signal_id != signal_id);
        }
    }
}

/// Typed direct-data RPC dispatched from the control plane to the worker owning a sandbox.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SandboxDataRpcKind {
    FsRead {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    FsWrite {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
        #[serde(default)]
        create_parents: bool,
    },
    FsStat {
        path: String,
    },
    FsList {
        path: String,
    },
    ArchiveDownload {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    ArchiveUpload {
        dest_dir: String,
        #[serde(default)]
        create_parents: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
    },
    /// Zero-DB in-memory direct synchronous `exec` dispatched to a locally
    /// polling worker that advertises `supports_direct_exec`.
    Exec {
        operation_id: String,
        request_id: u64,
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    /// Commits staged mutations for a `BarrierSync` host-managed VFS mount
    /// using the sandbox's active `fence_token` (ADR-015).
    MountFlush {
        mount_name: String,
        fence_token: u64,
    },
    /// Inspects uncommitted staged mutations for a host-managed VFS mount (ADR-015).
    MountDiff {
        mount_name: String,
    },
    /// Discards uncommitted staged mutations for a `BarrierSync` VFS mount (ADR-015).
    MountRollback {
        mount_name: String,
    },
    /// Evicts cached metadata/negative-dentry/chunk entries for a VFS mount (ADR-015).
    MountInvalidate {
        mount_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    /// Hot-attaches a new host-managed VFS mount to an active or dormant sandbox (ADR-015).
    MountAttach {
        mount: Box<MountSpec>,
        fence_token: u64,
    },
    /// Hot-detaches a host-managed VFS mount (flushing `BarrierSync` if needed; ADR-015).
    MountDetach {
        mount_name: String,
        fence_token: u64,
    },
    /// Hot-reloads a running sandbox's host-side egress proxy policy (including
    /// upstream proxy slot / sticky session key rotation) without restarting the guest VM.
    UpdateEgressProxy {
        network: Box<crate::NetworkPolicy>,
        #[serde(default)]
        drain_active: bool,
        fence_token: u64,
    },
    /// Distills an L3 sandbox into a verified L0 isolate CAS artifact according
    /// to `.mabox/output/manifest.json`, running an in-sandbox smoke check
    /// before writing any bytes to CAS (RFC-0003 §7, Issue #124).
    DistillIsolate {
        workdir: String,
        manifest_path: String,
        smoke_timeout_ms: u64,
        #[serde(default)]
        require_live_smoke: bool,
        max_bundle_bytes: u64,
        max_assets_bytes: u64,
        fence_token: u64,
    },
}

/// One queued control-plane direct binary `fs` / streaming `archive` RPC for a worker.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeDataRpcDispatch {
    pub rpc_id: String,
    pub tenant: String,
    pub sandbox: String,
    pub kind: SandboxDataRpcKind,
}

/// Completion payload returned by a worker for one [`NodeDataRpcDispatch`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DataRpcResultPayload {
    FsRead {
        data: Vec<u8>,
        truncated: bool,
    },
    FsWritten {
        bytes: u64,
    },
    FsStat {
        exists: bool,
        is_dir: bool,
        is_file: bool,
        size_bytes: u64,
        mode: u32,
    },
    FsList {
        entries: Vec<DirEntry>,
    },
    ArchiveFinished {
        total_bytes: u64,
        entries: u64,
    },
    Exec {
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attestation: Option<Box<crate::SignedExecutionAttestation>>,
    },
    MountFlush(VfsFlushReport),
    MountDiff(VfsDiffReport),
    MountRollback(VfsRollbackReport),
    MountInvalidate(VfsInvalidateReport),
    MountAttach {
        mount_name: String,
        mount_path: String,
    },
    MountDetach {
        mount_name: String,
    },
    EgressProxyUpdated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upstream_route_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upstream_proxy_host: Option<String>,
        drained_active: bool,
    },
    DistilledIsolate(Box<mabox_core::DistilledIsolateArtifact>),
    Error {
        status: u16,
        message: String,
    },
}

/// Handle returned to control-plane HTTP handlers awaiting a [`NodeDataRpcDispatch`].
pub struct PendingDataRpc {
    pub rpc_id: String,
    pub result_rx: oneshot::Receiver<DataRpcResultPayload>,
    pub download_rx: Option<mpsc::Receiver<Bytes>>,
}

struct DataRpcWaiterSlot {
    phase: RelaySlotPhase,
    tx: Option<oneshot::Sender<DataRpcResultPayload>>,
}

/// In-memory zero-DB relay for control-plane binary `fs` and streaming tar `archive` RPCs.
#[derive(Default)]
pub struct DataRpcHub {
    pending_by_node: LockFreeMap<String, Arc<StdMutex<Vec<NodeDataRpcDispatch>>>>,
    rpc_node: LockFreeMap<String, String>,
    upload_bodies: LockFreeMap<String, Arc<StdMutex<Option<Bytes>>>>,
    download_senders: LockFreeMap<String, Arc<StdMutex<Option<mpsc::Sender<Bytes>>>>>,
    result_waiters: LockFreeMap<String, Arc<StdMutex<DataRpcWaiterSlot>>>,
}

impl DataRpcHub {
    /// Generates a fresh unique data-RPC identifier before enqueueing so callers
    /// can publish secondary correlation mappings (e.g. `rpc_id -> op_id`) before
    /// any worker can observe and complete the RPC.
    #[must_use]
    pub fn next_rpc_id() -> String {
        next_relay_id("rpc")
    }

    /// Enqueues a single-response or streaming-download data RPC for `node_id`.
    #[must_use]
    pub fn enqueue(
        &self,
        node_id: &str,
        tenant: String,
        sandbox: String,
        kind: SandboxDataRpcKind,
        upload_body: Option<Bytes>,
    ) -> PendingDataRpc {
        self.enqueue_with_rpc_id(
            Self::next_rpc_id(),
            node_id,
            tenant,
            sandbox,
            kind,
            upload_body,
        )
    }

    /// Enqueues a data RPC using a caller-preallocated `rpc_id` from [`Self::next_rpc_id`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_with_rpc_id(
        &self,
        rpc_id: String,
        node_id: &str,
        tenant: String,
        sandbox: String,
        kind: SandboxDataRpcKind,
        upload_body: Option<Bytes>,
    ) -> PendingDataRpc {
        let is_streaming_download = matches!(kind, SandboxDataRpcKind::ArchiveDownload { .. });

        if let Some(body) = upload_body {
            self.upload_bodies
                .pin()
                .insert(rpc_id.clone(), Arc::new(StdMutex::new(Some(body))));
        }

        let download_rx = if is_streaming_download {
            let (tx, rx) = mpsc::channel(32);
            self.download_senders
                .pin()
                .insert(rpc_id.clone(), Arc::new(StdMutex::new(Some(tx))));
            Some(rx)
        } else {
            None
        };

        let (result_tx, result_rx) = oneshot::channel();
        self.result_waiters.pin().insert(
            rpc_id.clone(),
            Arc::new(StdMutex::new(DataRpcWaiterSlot {
                phase: RelaySlotPhase::QueuedOnNode,
                tx: Some(result_tx),
            })),
        );
        self.rpc_node
            .pin()
            .insert(rpc_id.clone(), node_id.to_owned());

        let dispatch = NodeDataRpcDispatch {
            rpc_id: rpc_id.clone(),
            tenant,
            sandbox,
            kind,
        };
        let queue = {
            let guard = self.pending_by_node.pin();
            if let Some(existing) = guard.get(node_id) {
                Arc::clone(existing)
            } else {
                let fresh = Arc::new(StdMutex::new(Vec::new()));
                match guard.try_insert(node_id.to_owned(), Arc::clone(&fresh)) {
                    Ok(_) => fresh,
                    Err(occupied) => Arc::clone(occupied.current),
                }
            }
        };
        let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
        q.push(dispatch);

        PendingDataRpc {
            rpc_id,
            result_rx,
            download_rx,
        }
    }

    /// Drains all queued data RPC dispatches for `node_id`.
    #[must_use]
    pub fn drain_for_node(&self, node_id: &str) -> Vec<NodeDataRpcDispatch> {
        let guard = self.pending_by_node.pin();
        let Some(queue) = guard.get(node_id) else {
            return Vec::new();
        };
        let drained = {
            let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
            std::mem::take(&mut *q)
        };
        if !drained.is_empty() {
            let rn_guard = self.rpc_node.pin();
            let waiters_guard = self.result_waiters.pin();
            for dispatch in &drained {
                rn_guard.remove(&dispatch.rpc_id);
                if let Some(slot) = waiters_guard.get(&dispatch.rpc_id) {
                    let mut st = slot.lock().unwrap_or_else(PoisonError::into_inner);
                    let (next_phase, _) =
                        RelaySlotFsm::transition(st.phase, RelaySlotEvent::DrainByWorker);
                    st.phase = next_phase;
                }
            }
        }
        drained
    }

    /// Takes the raw binary upload payload (`FsWrite` or `ArchiveUpload`) for `rpc_id`.
    #[must_use]
    pub fn take_upload_body(&self, rpc_id: &str) -> Option<Bytes> {
        let slot = self.upload_bodies.pin().remove(rpc_id).cloned()?;
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        guard.take()
    }

    /// Streams one raw binary chunk into an active `ArchiveDownload` HTTP response.
    pub async fn push_download_chunk(&self, rpc_id: &str, chunk: Bytes) -> bool {
        if chunk.is_empty() {
            return true;
        }
        let sender = {
            self.download_senders
                .pin()
                .get(rpc_id)
                .and_then(|slot| slot.lock().unwrap_or_else(PoisonError::into_inner).clone())
        };
        let Some(tx) = sender else {
            return false;
        };
        tx.send(chunk).await.is_ok()
    }

    /// Completes a data RPC, immediately closing any streaming download sender
    /// (avoiding epoch-deferred drop in `papaya::HashMap`) and waking the caller.
    pub fn complete(&self, rpc_id: &str, payload: DataRpcResultPayload) -> bool {
        self.rpc_node.pin().remove(rpc_id);
        if let Some(body_slot) = self.upload_bodies.pin().remove(rpc_id).cloned() {
            let _ = body_slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
        if let Some(tx_slot) = self.download_senders.pin().remove(rpc_id).cloned() {
            let _ = tx_slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
        let Some(slot) = self.result_waiters.pin().remove(rpc_id).cloned() else {
            return false;
        };
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let (next_phase, effect) = RelaySlotFsm::transition(guard.phase, RelaySlotEvent::Complete);
        guard.phase = next_phase;
        if effect == Some(RelaySlotEffect::DeliverOutcomeToWaiter)
            && let Some(tx) = guard.tx.take()
        {
            let _ = tx.send(payload);
            true
        } else {
            false
        }
    }

    /// Cleans up state for an abandoned or timed-out RPC, dropping any channel
    /// senders synchronously and purging any undelivered dispatch from the
    /// node's pending queue so timed-out mutating RPCs do not execute later.
    pub fn cleanup(&self, rpc_id: &str) {
        let mut should_purge_queue = true;
        if let Some(res_slot) = self.result_waiters.pin().remove(rpc_id).cloned() {
            let mut guard = res_slot.lock().unwrap_or_else(PoisonError::into_inner);
            let (next_phase, effect) =
                RelaySlotFsm::transition(guard.phase, RelaySlotEvent::CancelOrTimeout);
            guard.phase = next_phase;
            guard.tx = None;
            should_purge_queue =
                effect == Some(RelaySlotEffect::PurgeFromNodeQueueAndDropResources);
        }
        if let Some(node_id) = self.rpc_node.pin().remove(rpc_id).cloned()
            && should_purge_queue
            && let Some(queue) = self.pending_by_node.pin().get(&node_id)
        {
            let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
            q.retain(|dispatch| dispatch.rpc_id != rpc_id);
        }
        if let Some(body_slot) = self.upload_bodies.pin().remove(rpc_id).cloned() {
            let _ = body_slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
        if let Some(tx_slot) = self.download_senders.pin().remove(rpc_id).cloned() {
            let _ = tx_slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
    }
}

/// Cached routing + metadata snapshot for a `Running` sandbox.
#[derive(Clone, Debug)]
pub struct CachedSandboxRoute {
    pub node_id: String,
    pub record: SandboxRecord,
    expires_at: Instant,
    inserted_seq: u64,
}

/// Lock-free short-TTL in-memory cache for `sandbox_id -> (node_id, SandboxRecord)`
/// routing lookups on the direct `fs`, `archive`, `signal`, and zero-DB `exec`
/// hot paths.
pub struct SandboxRouteCache {
    ttl: Duration,
    entries: LockFreeMap<String, CachedSandboxRoute>,
}

impl Default for SandboxRouteCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(10))
    }
}

impl SandboxRouteCache {
    /// Creates a route cache with `ttl`. A zero duration disables caching.
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: LockFreeMap::new(),
        }
    }

    /// Returns whether route caching is enabled (`ttl > 0`).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        !self.ttl.is_zero()
    }

    /// Looks up a fresh cached routing entry for `(tenant, sandbox_id)`.
    #[must_use]
    pub fn get(&self, sandbox_id: &str, tenant: &str) -> Option<CachedSandboxRoute> {
        if !self.is_enabled() {
            return None;
        }
        let guard = self.entries.pin();
        let entry = guard.get(sandbox_id)?;
        if Instant::now() >= entry.expires_at {
            guard.remove(sandbox_id);
            return None;
        }
        (entry.record.key.tenant == tenant).then(|| entry.clone())
    }

    /// Inserts or refreshes a `Running` sandbox routing entry.
    pub fn put(&self, sandbox_id: &str, record: &SandboxRecord, node_id: &str) {
        self.put_with_cap(sandbox_id, record, node_id, MAX_CACHED_SANDBOX_ROUTES);
    }

    fn put_with_cap(
        &self,
        sandbox_id: &str,
        record: &SandboxRecord,
        node_id: &str,
        max_entries: usize,
    ) {
        if !self.is_enabled() {
            return;
        }
        let now = Instant::now();
        let guard = self.entries.pin();
        if guard.len() >= max_entries {
            let expired: Vec<String> = guard
                .iter()
                .filter(|&(_, v)| now >= v.expires_at)
                .map(|(k, _)| k.clone())
                .take((max_entries / 2).max(1))
                .collect();
            for key in expired {
                guard.remove(&key);
            }
            if guard.len() >= max_entries {
                let mut oldest: Vec<(Instant, u64, String)> = guard
                    .iter()
                    .map(|(k, v)| (v.expires_at, v.inserted_seq, k.clone()))
                    .collect();
                oldest.sort_by(|l, r| {
                    l.0.cmp(&r.0)
                        .then_with(|| l.1.cmp(&r.1))
                        .then_with(|| l.2.cmp(&r.2))
                });
                for (_, _, key) in oldest.into_iter().take((max_entries / 4).max(1)) {
                    guard.remove(&key);
                }
            }
        }
        guard.insert(
            sandbox_id.to_owned(),
            CachedSandboxRoute {
                node_id: node_id.to_owned(),
                record: record.clone(),
                expires_at: now + self.ttl,
                inserted_seq: next_lru_seq(),
            },
        );
    }

    /// Removes any cached route for `sandbox_id` (e.g. on pause, destroy, or stale 404).
    pub fn invalidate(&self, sandbox_id: &str) {
        self.entries.pin().remove(sandbox_id);
    }

    /// Removes all cached routes pointing at `node_id` (e.g. on worker restart or drain).
    pub fn invalidate_node(&self, node_id: &str) {
        let guard = self.entries.pin();
        let doomed: Vec<String> = guard
            .iter()
            .filter(|&(_, v)| v.node_id == node_id)
            .map(|(k, _)| k.clone())
            .collect();
        for key in doomed {
            guard.remove(&key);
        }
    }
}

/// Immutable snapshot of one in-memory zero-DB direct `exec` operation.
#[derive(Clone, Debug)]
pub struct DirectExecSnapshot {
    pub operation_id: String,
    pub tenant: String,
    pub sandbox: String,
    pub node_id: String,
    pub request_id: u64,
    pub generation: u64,
    pub fence_token: u64,
    pub phase: OperationPhase,
    pub error: Option<String>,
    pub result: Option<PersistedExecResult>,
}

const fn to_direct_exec_phase(phase: OperationPhase) -> DirectExecPhase {
    match phase {
        OperationPhase::Succeeded => DirectExecPhase::Succeeded,
        OperationPhase::Failed => DirectExecPhase::Failed,
        OperationPhase::Pending | OperationPhase::Running => DirectExecPhase::Running,
    }
}

const fn from_direct_exec_phase(phase: DirectExecPhase) -> OperationPhase {
    match phase {
        DirectExecPhase::Running => OperationPhase::Running,
        DirectExecPhase::Succeeded => OperationPhase::Succeeded,
        DirectExecPhase::Failed => OperationPhase::Failed,
    }
}

#[derive(Debug)]
struct DirectExecState {
    operation_id: String,
    tenant: String,
    sandbox: String,
    node_id: String,
    request_id: u64,
    generation: u64,
    fence_token: u64,
    idempotency_key: Option<String>,
    phase: OperationPhase,
    error: Option<String>,
    result: Option<PersistedExecResult>,
    last_touched_seq: u64,
    notify: Arc<Notify>,
}

impl DirectExecState {
    fn snapshot(&self) -> DirectExecSnapshot {
        DirectExecSnapshot {
            operation_id: self.operation_id.clone(),
            tenant: self.tenant.clone(),
            sandbox: self.sandbox.clone(),
            node_id: self.node_id.clone(),
            request_id: self.request_id,
            generation: self.generation,
            fence_token: self.fence_token,
            phase: self.phase,
            error: self.error.clone(),
            result: self.result.clone(),
        }
    }
}

/// Lock-free in-memory tracker for zero-DB direct `POST /v1/exec` operations.
///
/// Allows `GET /v1/exec/{id}`, `GET /v1/exec/{id}/stream`, and
/// `POST /v1/exec/{id}/signal` to inspect, stream, and signal direct execs
/// with zero database reads or writes even when execution outlives the initial
/// `POST /v1/exec` `wait_ms` window.
#[derive(Default)]
pub struct DirectExecHub {
    entries: LockFreeMap<String, Arc<StdMutex<DirectExecState>>>,
    idempotency: LockFreeMap<(String, String), String>,
}

type StaleDirectExec = (u64, String, Option<(String, String)>);

impl DirectExecHub {
    /// Looks up an existing in-memory direct exec by `(tenant, idempotency_key)`.
    #[must_use]
    pub fn lookup_idempotency(&self, tenant: &str, idempotency_key: &str) -> Option<String> {
        if idempotency_key.is_empty() {
            return None;
        }
        let op_id = self
            .idempotency
            .pin()
            .get(&(tenant.to_owned(), idempotency_key.to_owned()))
            .cloned()?;
        self.entries.pin().get(&op_id).map(|_| op_id)
    }

    /// Atomically looks up an active in-memory direct exec by `(tenant, idempotency_key)`
    /// or registers a new in-flight entry if none exists.
    ///
    /// Returns `(operation_id, replayed)` where `replayed == true` indicates an
    /// existing active entry was claimed without creating a duplicate.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_or_register(
        &self,
        tenant: String,
        sandbox: String,
        node_id: String,
        request_id: u64,
        generation: u64,
        fence_token: u64,
        idempotency_key: Option<String>,
    ) -> (String, bool) {
        let op_id = next_relay_id("dexec");
        let guard = self.entries.pin();
        let idem_guard = self.idempotency.pin();
        let evict_count = compute_relay_eviction_batch(guard.len(), MAX_TRACKED_DIRECT_EXECS);
        if evict_count != 0 {
            let mut stale: Vec<StaleDirectExec> = guard
                .iter()
                .filter_map(|(k, v)| {
                    v.lock().ok().and_then(|s| {
                        to_direct_exec_phase(s.phase).is_terminal().then(|| {
                            let idem = s
                                .idempotency_key
                                .as_ref()
                                .map(|ik| (s.tenant.clone(), ik.clone()));
                            (s.last_touched_seq, k.clone(), idem)
                        })
                    })
                })
                .collect();
            stale.sort_by(|l, r| l.0.cmp(&r.0).then_with(|| l.1.cmp(&r.1)));
            for (_, key, idem) in stale.into_iter().take(evict_count) {
                guard.remove(&key);
                if let Some(idem_key) = idem {
                    let _ = idem_guard.compute(idem_key, |current| match current {
                        Some((_, mapped)) if mapped.as_str() == key.as_str() => Operation::Remove,
                        _ => Operation::Abort(()),
                    });
                }
            }
        }
        let stored_idem = idempotency_key.filter(|k| !k.is_empty());
        let idem_lookup_key = stored_idem.as_ref().map(|ik| (tenant.clone(), ik.clone()));
        guard.insert(
            op_id.clone(),
            Arc::new(StdMutex::new(DirectExecState {
                operation_id: op_id.clone(),
                tenant,
                sandbox,
                node_id,
                request_id,
                generation,
                fence_token,
                idempotency_key: stored_idem,
                phase: OperationPhase::Running,
                error: None,
                result: None,
                last_touched_seq: next_lru_seq(),
                notify: Arc::new(Notify::new()),
            })),
        );
        if let Some(idem_key) = idem_lookup_key {
            let outcome = idem_guard.compute(idem_key, |entry| match entry {
                Some((_, existing_op_id)) if guard.get(existing_op_id).is_some() => {
                    Operation::Abort(existing_op_id.clone())
                }
                _ => Operation::Insert(op_id.clone()),
            });
            if let Compute::Aborted(existing_op_id) = outcome {
                guard.remove(&op_id);
                return (existing_op_id, true);
            }
        }
        (op_id, false)
    }

    /// Registers a new in-flight zero-DB direct exec and returns its generated `operation_id`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        &self,
        tenant: String,
        sandbox: String,
        node_id: String,
        request_id: u64,
        generation: u64,
        fence_token: u64,
        idempotency_key: Option<String>,
    ) -> String {
        self.lookup_or_register(
            tenant,
            sandbox,
            node_id,
            request_id,
            generation,
            fence_token,
            idempotency_key,
        )
        .0
    }

    /// Removes a tracked direct exec entry (used when falling back to durable DB execution),
    /// removing its idempotency mapping only if it still points to `operation_id`.
    pub fn remove(&self, operation_id: &str) {
        if let Some(entry) = self.entries.pin().remove(operation_id).cloned()
            && let Ok(guard) = entry.lock()
            && let Some(ik) = &guard.idempotency_key
        {
            let idem_key = (guard.tenant.clone(), ik.clone());
            let _ = self
                .idempotency
                .pin()
                .compute(idem_key, |current| match current {
                    Some((_, mapped)) if mapped.as_str() == operation_id => Operation::Remove,
                    _ => Operation::Abort(()),
                });
        }
    }

    /// Marks `operation_id` completed with guest `stdout`/`stderr`/`exit_code` or error
    /// if it has not already reached a terminal phase.
    pub fn complete(
        &self,
        operation_id: &str,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_code: Option<i32>,
        error: Option<String>,
    ) -> Option<DirectExecSnapshot> {
        self.complete_with_attestation(operation_id, stdout, stderr, exit_code, error, None)
    }

    /// Marks `operation_id` completed with optional host-signed execution attestation.
    pub fn complete_with_attestation(
        &self,
        operation_id: &str,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_code: Option<i32>,
        error: Option<String>,
        attestation: Option<crate::SignedExecutionAttestation>,
    ) -> Option<DirectExecSnapshot> {
        let entry = self.entries.pin().get(operation_id).cloned()?;
        let (snap, notify) = {
            let mut guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(next_phase) = to_direct_exec_phase(guard.phase).finish(error.is_some()) else {
                return Some(guard.snapshot());
            };
            guard.phase = from_direct_exec_phase(next_phase);
            guard.error.clone_from(&error);
            guard.result = Some(PersistedExecResult {
                operation_id: guard.operation_id.clone(),
                request_id: guard.request_id,
                stdout,
                stderr,
                exit_code,
                error,
                attestation,
            });
            (guard.snapshot(), Arc::clone(&guard.notify))
        };
        notify.notify_waiters();
        Some(snap)
    }

    /// Marks `operation_id` failed with a transport/runtime error message if it has
    /// not already reached a terminal phase.
    pub fn fail(&self, operation_id: &str, error: String) -> Option<DirectExecSnapshot> {
        let entry = self.entries.pin().get(operation_id).cloned()?;
        let (snap, notify) = {
            let mut guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(next_phase) = to_direct_exec_phase(guard.phase).finish(true) else {
                return Some(guard.snapshot());
            };
            guard.phase = from_direct_exec_phase(next_phase);
            guard.error = Some(error);
            (guard.snapshot(), Arc::clone(&guard.notify))
        };
        notify.notify_waiters();
        Some(snap)
    }

    /// Returns a point-in-time snapshot of `operation_id`, if tracked in memory.
    #[must_use]
    pub fn get(&self, operation_id: &str) -> Option<DirectExecSnapshot> {
        let entry = self.entries.pin().get(operation_id).cloned()?;
        let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
        Some(guard.snapshot())
    }

    /// Waits up to `wait_ms` for `operation_id` to reach a terminal phase.
    pub async fn wait(&self, operation_id: &str, wait_ms: u64) -> Option<DirectExecSnapshot> {
        let entry = self.entries.pin().get(operation_id).cloned()?;
        let (initial, notify) = {
            let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
            (guard.snapshot(), Arc::clone(&guard.notify))
        };
        if wait_ms == 0
            || matches!(
                initial.phase,
                OperationPhase::Succeeded | OperationPhase::Failed
            )
        {
            return Some(initial);
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let snap = {
                let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
                guard.snapshot()
            };
            if matches!(
                snap.phase,
                OperationPhase::Succeeded | OperationPhase::Failed
            ) {
                return Some(snap);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Some(snap);
            }
            tokio::select! {
                () = notified => {}
                () = tokio::time::sleep(remaining) => {
                    let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
                    return Some(guard.snapshot());
                }
            }
        }
    }
}

/// Decodes a percent-encoded HTTP query parameter value (`%2F` -> `/`, `%20` -> ` `).
#[must_use]
pub fn percent_decode_query_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[idx + 1]), hex_nibble(bytes[idx + 2]))
        {
            out.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_handles_paths_spaces_and_unicode() {
        assert_eq!(
            percent_decode_query_value("%2Fworkspace%2Fhello%20world.txt"),
            "/workspace/hello world.txt"
        );
        assert_eq!(
            percent_decode_query_value("/workspace/plain.rs"),
            "/workspace/plain.rs"
        );
        assert_eq!(percent_decode_query_value("a%ZZb"), "a%ZZb");
    }

    #[tokio::test]
    async fn live_exec_stream_hub_wakes_waiters_incrementally_and_completes() {
        let hub = Arc::new(LiveExecStreamHub::default());
        let state = hub.get_or_create("op-1");

        let hub_writer = Arc::clone(&hub);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            hub_writer.push_chunk("op-1", OutputStream::Stdout, b"chunk-1\n".to_vec());
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            hub_writer.push_chunk("op-1", OutputStream::Stderr, b"warn-2\n".to_vec());
            hub_writer.mark_finished("op-1", b"chunk-1\n", b"warn-2\n", Some(0), None);
        });

        let mut seen = Vec::new();
        let mut cursor = 0_usize;
        let final_exit = loop {
            let (notify, batch, done, code) = {
                let guard = state.lock().expect("lock");
                let batch = guard.chunks[cursor..].to_vec();
                cursor = guard.chunks.len();
                (
                    Arc::clone(&guard.notify),
                    batch,
                    guard.completed,
                    guard.exit_code,
                )
            };
            seen.extend(batch);
            if done {
                break code;
            }
            tokio::time::timeout(std::time::Duration::from_secs(2), notify.notified())
                .await
                .expect("live exec stream waiter timed out before completion");
        };

        assert_eq!(final_exit, Some(0));
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].stream, OutputStream::Stdout);
        assert_eq!(seen[0].data, b"chunk-1\n");
        assert_eq!(seen[1].stream, OutputStream::Stderr);
        assert_eq!(seen[1].data, b"warn-2\n");
    }

    fn sample_record(tenant: &str, sandbox: &str, node: &str) -> SandboxRecord {
        SandboxRecord {
            key: crate::SandboxKey {
                tenant: tenant.to_owned(),
                sandbox: mabox_core::SandboxId::new(sandbox).expect("sb id"),
            },
            spec: mabox_core::SandboxSpec {
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            },
            desired: crate::DesiredState::Running,
            observed: mabox_core::SandboxState::Running,
            runtime_generation: 1,
            fence_token: 1,
            assigned_node: Some(crate::NodeId::new(node).expect("node id")),
            checkpoint: None,
            revision: 3,
            last_activity_unix_ms: 1_000,
            lease: crate::LeaseRecord {
                expires_at_unix_ms: Some(60_000),
                hard_deadline_unix_ms: None,
                renewal_window_ms: 30_000,
            },
            policy: crate::SandboxPolicy::default(),
        }
    }

    #[test]
    fn sandbox_route_cache_hits_invalidates_and_expires() {
        let cache = SandboxRouteCache::new(Duration::from_millis(40));
        assert!(cache.is_enabled());
        assert!(cache.get("sb-1", "t1").is_none());

        let r1 = sample_record("t1", "sb-1", "node-a");
        let r2 = sample_record("t1", "sb-2", "node-a");
        let r3 = sample_record("t2", "sb-3", "node-b");
        cache.put("sb-1", &r1, "node-a");
        cache.put("sb-2", &r2, "node-a");
        cache.put("sb-3", &r3, "node-b");
        assert_eq!(
            cache
                .get("sb-1", "t1")
                .map(|c| (c.node_id, c.record.revision)),
            Some(("node-a".to_owned(), 3))
        );
        // Cross-tenant lookup must never match.
        assert!(cache.get("sb-1", "t2").is_none());

        cache.invalidate("sb-1");
        assert!(cache.get("sb-1", "t1").is_none());
        assert_eq!(
            cache.get("sb-2", "t1").map(|c| c.node_id),
            Some("node-a".to_owned())
        );

        cache.invalidate_node("node-a");
        assert!(cache.get("sb-2", "t1").is_none());
        assert_eq!(
            cache.get("sb-3", "t2").map(|c| c.node_id),
            Some("node-b".to_owned())
        );

        std::thread::sleep(Duration::from_millis(55));
        assert!(cache.get("sb-3", "t2").is_none());

        let disabled = SandboxRouteCache::new(Duration::ZERO);
        assert!(!disabled.is_enabled());
        let r9 = sample_record("t1", "sb-9", "node-a");
        disabled.put("sb-9", &r9, "node-a");
        assert!(disabled.get("sb-9", "t1").is_none());
    }

    #[tokio::test]
    async fn direct_exec_hub_wakes_waiters_and_preserves_result() {
        let hub = Arc::new(DirectExecHub::default());
        let op_id = hub.register(
            "t1".to_owned(),
            "sb-1".to_owned(),
            "node-1".to_owned(),
            42,
            1,
            7,
            Some("idem-1".to_owned()),
        );
        let initial = hub.get(&op_id).expect("registered");
        assert_eq!(initial.phase, OperationPhase::Running);
        assert_eq!(hub.lookup_idempotency("t1", "idem-1"), Some(op_id.clone()));

        let hub_bg = Arc::clone(&hub);
        let op_bg = op_id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            hub_bg.complete(&op_bg, b"fast-ok\n".to_vec(), Vec::new(), Some(0), None);
        });

        let done = hub.wait(&op_id, 2_000).await.expect("completed");
        assert_eq!(done.phase, OperationPhase::Succeeded);
        let res = done.result.expect("result");
        assert_eq!(res.stdout, b"fast-ok\n");
        assert_eq!(res.exit_code, Some(0));
        assert_eq!(done.fence_token, 7);
    }

    #[test]
    fn direct_exec_hub_atomic_lookup_terminal_guards_and_safe_cleanup() {
        let hub = DirectExecHub::default();
        let (op1, replayed1) = hub.lookup_or_register(
            "t1".to_owned(),
            "sb-1".to_owned(),
            "node-1".to_owned(),
            1,
            1,
            1,
            Some("idem-atomic".to_owned()),
        );
        assert!(!replayed1);

        // Concurrent duplicate registration returns the existing op_id without creating a second entry.
        let (op2, replayed2) = hub.lookup_or_register(
            "t1".to_owned(),
            "sb-1".to_owned(),
            "node-1".to_owned(),
            2,
            1,
            1,
            Some("idem-atomic".to_owned()),
        );
        assert!(replayed2);
        assert_eq!(op2, op1);

        // Complete once, then verify subsequent complete/fail cannot overwrite terminal state.
        let done = hub
            .complete(&op1, b"first".to_vec(), Vec::new(), Some(0), None)
            .expect("complete");
        assert_eq!(done.phase, OperationPhase::Succeeded);
        let after_fail = hub
            .fail(&op1, "late transport error".to_owned())
            .expect("still present");
        assert_eq!(after_fail.phase, OperationPhase::Succeeded);
        assert!(after_fail.error.is_none());
        assert_eq!(after_fail.result.expect("res").stdout, b"first");

        // LiveExecStreamHub::mark_finished also refuses to overwrite completed streams.
        let stream_hub = LiveExecStreamHub::default();
        stream_hub.mark_finished("s-1", b"ok", b"", Some(0), None);
        stream_hub.mark_finished("s-1", b"bad", b"err", Some(1), Some("late".to_owned()));
        let st = stream_hub.get_or_create("s-1");
        let guard = st.lock().expect("lock");
        assert!(guard.completed);
        assert_eq!(guard.exit_code, Some(0));
        assert!(guard.error.is_none());
        assert_eq!(guard.chunks.len(), 1);
        assert_eq!(guard.chunks[0].data, b"ok");

        // DataRpcHub::cleanup and ExecSignalHub::drop_waiter purge undelivered node queue entries.
        let rpc_hub = DataRpcHub::default();
        let p = rpc_hub.enqueue(
            "node-offline",
            "t1".to_owned(),
            "sb-1".to_owned(),
            SandboxDataRpcKind::FsWrite {
                path: "/tmp/x".to_owned(),
                mode: None,
                create_parents: false,
            },
            Some(Bytes::from_static(b"data")),
        );
        rpc_hub.cleanup(&p.rpc_id);
        assert_eq!(rpc_hub.drain_for_node("node-offline").len(), 0);

        let sig_hub = ExecSignalHub::default();
        let (sig_id, _rx) = sig_hub.enqueue(
            "node-offline",
            "t1".to_owned(),
            "sb-1".to_owned(),
            "op-1".to_owned(),
            1,
            ExecSignal::Kill,
        );
        sig_hub.drop_waiter(&sig_id);
        assert_eq!(sig_hub.drain_for_node("node-offline").len(), 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mark_finished_enforces_max_buffered_stream_bytes_issue_145() {
        let s1 = next_lru_seq();
        let s2 = next_lru_seq();
        assert!(s2 > s1, "next_lru_seq must be strictly monotonic");

        let hub = LiveExecStreamHub::default();
        let huge_out = vec![b'A'; MAX_BUFFERED_STREAM_BYTES + 4096];
        let huge_err = vec![b'E'; 1024];
        hub.mark_finished("op-huge", &huge_out, &huge_err, Some(0), None);
        let st = hub.get_or_create("op-huge");
        let guard = st.lock().expect("lock");
        assert!(guard.completed);
        assert_eq!(
            guard.chunks.len(),
            1,
            "zero-accepted stderr chunk must NOT be pushed"
        );
        assert_eq!(guard.total_buffered_bytes, MAX_BUFFERED_STREAM_BYTES);
        let stored_bytes: usize = guard.chunks.iter().map(|c| c.data.len()).sum();
        assert_eq!(stored_bytes, MAX_BUFFERED_STREAM_BYTES);
        drop(guard);

        // Partial fallback_stdout + truncated fallback_stderr fits exact remaining budget.
        let near_cap_out = vec![b'O'; MAX_BUFFERED_STREAM_BYTES - 16];
        let err_tail = vec![b'E'; 64];
        hub.mark_finished("op-split", &near_cap_out, &err_tail, Some(1), None);
        let st_split = hub.get_or_create("op-split");
        let g_split = st_split.lock().expect("lock");
        assert_eq!(g_split.chunks.len(), 2);
        assert_eq!(g_split.chunks[1].data.len(), 16);
        assert_eq!(g_split.total_buffered_bytes, MAX_BUFFERED_STREAM_BYTES);
        drop(g_split);

        // When incremental chunks were already streamed, mark_finished MUST NOT append fallback bytes.
        hub.push_chunk("op-inc", OutputStream::Stdout, b"live".to_vec());
        hub.mark_finished("op-inc", b"fallback-out", b"fallback-err", Some(0), None);
        let st_inc = hub.get_or_create("op-inc");
        let g_inc = st_inc.lock().expect("lock");
        assert_eq!(g_inc.chunks.len(), 1);
        assert_eq!(g_inc.chunks[0].data, b"live");
        drop(g_inc);

        // Deterministic LRU eviction in LiveExecStreamHub: oldest completed op is evicted while refreshed op survives.
        let lru_hub = LiveExecStreamHub::default();
        lru_hub.mark_finished("op-keep-hot", b"1", b"", Some(0), None);
        lru_hub.mark_finished("op-evict-cold", b"1", b"", Some(0), None);
        for i in 0..(MAX_TRACKED_EXEC_STREAMS - 2) {
            lru_hub.mark_finished(&format!("op-fill-{i}"), b"1", b"", Some(0), None);
        }
        let _ = lru_hub.get_or_create("op-keep-hot");
        let _ = lru_hub.get_or_create("op-trigger-evict");
        assert!(
            lru_hub.streams.pin().get("op-keep-hot").is_some(),
            "recently touched stream must survive LRU eviction"
        );
        assert!(
            lru_hub.streams.pin().get("op-evict-cold").is_none(),
            "oldest completed stream must be evicted first"
        );

        // Deterministic LRU eviction in SandboxRouteCache::put_with_cap (cap=8 -> evict 8/4=2 live, 8/2=4 expired).
        let cache = SandboxRouteCache::new(Duration::from_secs(60));
        let dummy_rec = SandboxRecord {
            key: crate::SandboxKey::new("acme", mabox_core::SandboxId::new("sb-0").expect("sb-id"))
                .expect("key"),
            spec: mabox_core::SandboxSpec {
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: 1,
                memory_mib: 256,
                hard_ttl: None,
                lease_ttl: None,
                renewal_window: Duration::from_secs(30),
            },
            desired: crate::DesiredState::Running,
            observed: mabox_core::SandboxState::Running,
            runtime_generation: 1,
            fence_token: 1,
            assigned_node: Some(crate::NodeId::new("n-1").expect("nid")),
            checkpoint: None,
            lease: crate::LeaseRecord {
                expires_at_unix_ms: None,
                hard_deadline_unix_ms: None,
                renewal_window_ms: 30_000,
            },
            revision: 1,
            policy: crate::SandboxPolicy::default(),
            last_activity_unix_ms: 0,
        };
        for i in 0..8 {
            cache.put_with_cap(&format!("sb-{i}"), &dummy_rec, "n-1", 8);
        }
        cache.put_with_cap("sb-8", &dummy_rec, "n-1", 8);
        assert!(cache.get("sb-0", "acme").is_none());
        assert!(cache.get("sb-1", "acme").is_none());
        assert!(cache.get("sb-2", "acme").is_some());
        assert_eq!(cache.entries.pin().len(), 7);

        // Expired cleanup branch (8/2 = 4 expired evicted when 8 expired entries present -> remaining == 5).
        let exp_cache = SandboxRouteCache::new(Duration::from_nanos(1));
        for i in 0..8 {
            exp_cache.entries.pin().insert(
                format!("exp-{i}"),
                CachedSandboxRoute {
                    node_id: "n-1".to_owned(),
                    record: dummy_rec.clone(),
                    expires_at: Instant::now()
                        .checked_sub(Duration::from_secs(1))
                        .unwrap_or_else(Instant::now),
                    inserted_seq: next_lru_seq(),
                },
            );
        }
        exp_cache.put_with_cap("exp-new", &dummy_rec, "n-1", 8);
        assert_eq!(
            exp_cache.entries.pin().len(),
            5,
            "expired sweep must evict cap/2=4 entries and insert 1 -> 5 remaining"
        );

        // Deterministic LRU eviction in DirectExecHub::lookup_or_register.
        let dexec = DirectExecHub::default();
        let (first_op, _) = dexec.lookup_or_register(
            "acme".to_owned(),
            "sb-0".to_owned(),
            "n-1".to_owned(),
            1,
            1,
            1,
            Some("idem-first".to_owned()),
        );
        dexec.complete(&first_op, Vec::new(), Vec::new(), Some(0), None);
        for i in 1..MAX_TRACKED_DIRECT_EXECS {
            let (oid, _) = dexec.lookup_or_register(
                "acme".to_owned(),
                "sb-0".to_owned(),
                "n-1".to_owned(),
                (i + 1) as u64,
                1,
                1,
                None,
            );
            dexec.complete(&oid, Vec::new(), Vec::new(), Some(0), None);
        }
        let _ = dexec.lookup_or_register(
            "acme".to_owned(),
            "sb-0".to_owned(),
            "n-1".to_owned(),
            999_999,
            1,
            1,
            None,
        );
        assert!(
            dexec.entries.pin().get(&first_op).is_none(),
            "oldest completed DirectExec entry must be evicted when cap reached"
        );
    }
}
