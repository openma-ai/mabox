//! Zero-DB in-memory relay hubs for real-time streaming `exec`, POSIX process
//! signal delivery, direct binary `fs`, and streaming tar `archive` transfer on
//! `mabox-control-server`.
//!
//! These hubs power live streaming and binary file transfer even when
//! `mabox-edge-proxy` is not deployed, using the exact same worker transport for
//! both remote cloud `mabox-node-agent` (HTTP/HTTPS) and embedded `mabox dev`
//! (zero-copy in-process calls).

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use http_body_util::combinators::BoxBody;
use mabox_protocol::{DirEntry, ExecSignal, OutputStream};
use papaya::HashMap as LockFreeMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, oneshot};

/// Unified hyper response body supporting both buffered (`Full`) and live
/// HTTP/1.1 chunked streaming (`ChannelBody`) responses.
pub type ControlResponseBody = BoxBody<Bytes, Infallible>;

const MAX_BUFFERED_STREAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_TRACKED_EXEC_STREAMS: usize = 4096;

static NEXT_RELAY_ID: AtomicU64 = AtomicU64::new(1);

fn next_relay_id(prefix: &str) -> String {
    let seq = NEXT_RELAY_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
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
            return Arc::clone(existing);
        }
        // Opportunistic bounded cleanup of completed entries if table grows large.
        if guard.len() >= MAX_TRACKED_EXEC_STREAMS {
            let stale: Vec<String> = guard
                .iter()
                .filter_map(|(k, v)| v.lock().ok().and_then(|s| s.completed.then(|| k.clone())))
                .take(MAX_TRACKED_EXEC_STREAMS / 2)
                .collect();
            for key in stale {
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
            if guard.completed {
                return;
            }
            let remaining = MAX_BUFFERED_STREAM_BYTES.saturating_sub(guard.total_buffered_bytes);
            if remaining > 0 {
                if data.len() > remaining {
                    data.truncate(remaining);
                }
                guard.total_buffered_bytes = guard.total_buffered_bytes.saturating_add(data.len());
                guard.chunks.push(ExecStreamChunk { stream, data });
            }
            Arc::clone(&guard.notify)
        };
        notify.notify_waiters();
    }

    /// Marks `operation_id` finished, seeding buffered stdout/stderr only if no
    /// incremental chunks were streamed earlier, and wakes all subscribers immediately.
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
            if guard.chunks.is_empty() {
                if !fallback_stdout.is_empty() {
                    guard.chunks.push(ExecStreamChunk {
                        stream: OutputStream::Stdout,
                        data: fallback_stdout.to_vec(),
                    });
                }
                if !fallback_stderr.is_empty() {
                    guard.chunks.push(ExecStreamChunk {
                        stream: OutputStream::Stderr,
                        data: fallback_stderr.to_vec(),
                    });
                }
            }
            guard.completed = true;
            guard.exit_code = exit_code;
            guard.error = error;
            Arc::clone(&guard.notify)
        };
        notify.notify_waiters();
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

/// In-memory hub queuing POSIX exec signals for worker poll delivery.
#[derive(Default)]
pub struct ExecSignalHub {
    pending_by_node: LockFreeMap<String, Arc<StdMutex<Vec<NodeExecSignalDispatch>>>>,
    waiters: LockFreeMap<String, Arc<StdMutex<Option<oneshot::Sender<ExecSignalEvent>>>>>,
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
        self.waiters
            .pin()
            .insert(signal_id.clone(), Arc::new(StdMutex::new(Some(tx))));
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
        let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *q)
    }

    /// Completes a signal dispatch and wakes its waiting HTTP caller if still listening.
    pub fn complete(&self, event: ExecSignalEvent) -> bool {
        let Some(slot) = self.waiters.pin().remove(&event.signal_id).cloned() else {
            return false;
        };
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tx) = guard.take() {
            let _ = tx.send(event);
            true
        } else {
            false
        }
    }

    /// Cleans up an expired waiter if the caller timed out before the worker replied.
    pub fn drop_waiter(&self, signal_id: &str) {
        self.waiters.pin().remove(signal_id);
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

/// In-memory zero-DB relay for control-plane binary `fs` and streaming tar `archive` RPCs.
#[derive(Default)]
pub struct DataRpcHub {
    pending_by_node: LockFreeMap<String, Arc<StdMutex<Vec<NodeDataRpcDispatch>>>>,
    upload_bodies: LockFreeMap<String, Arc<StdMutex<Option<Bytes>>>>,
    download_senders: LockFreeMap<String, Arc<StdMutex<Option<mpsc::Sender<Bytes>>>>>,
    result_waiters:
        LockFreeMap<String, Arc<StdMutex<Option<oneshot::Sender<DataRpcResultPayload>>>>>,
}

impl DataRpcHub {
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
        let rpc_id = next_relay_id("rpc");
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
        self.result_waiters
            .pin()
            .insert(rpc_id.clone(), Arc::new(StdMutex::new(Some(result_tx))));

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
        let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *q)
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
        if let Some(tx) = guard.take() {
            let _ = tx.send(payload);
            true
        } else {
            false
        }
    }

    /// Cleans up state for an abandoned or timed-out RPC, dropping any channel
    /// senders synchronously.
    pub fn cleanup(&self, rpc_id: &str) {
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
        if let Some(res_slot) = self.result_waiters.pin().remove(rpc_id).cloned() {
            let _ = res_slot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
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
            notify.notified().await;
        };

        assert_eq!(final_exit, Some(0));
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].stream, OutputStream::Stdout);
        assert_eq!(seen[0].data, b"chunk-1\n");
        assert_eq!(seen[1].stream, OutputStream::Stderr);
        assert_eq!(seen[1].data, b"warn-2\n");
    }
}
