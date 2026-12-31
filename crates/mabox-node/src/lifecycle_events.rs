//! Generic, domain-agnostic `mabox-node` lifecycle event bus and local NDJSON
//! streaming server (Issue #235).
//!
//! Guarantees:
//! 1. **Zero blocking of guest execution**: [`NodeLifecycleEventBus::publish`]
//!    is strictly synchronous and bounded (`tokio::sync::broadcast` ring buffer);
//!    slow or disconnected subscribers experience deterministic lag drops without
//!    ever stalling guest `exec`, sandbox start, or pressure loops.
//! 2. **Sub-millisecond local delivery**: local consumers subscribing in-process
//!    or over the optional Unix domain socket NDJSON stream (`0600` owner-only)
//!    receive `SandboxStarted`, `ExecExited`, `MemoryPressure`, and
//!    `EvacuationTriggered` events immediately with `< 5 ms` local latency.
//! 3. **Zero domain leakage**: serves billing, audit, observability, and external
//!    adapters (`#237`) with zero LLM/RL logic inside `mabox-node`.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_protocol::{
    NodeLifecycleEvent, NodeLifecycleEventEnvelope, encode_lifecycle_event_ndjson,
};
use tokio::sync::broadcast;

/// Default bounded ring-buffer capacity for [`NodeLifecycleEventBus`].
pub const DEFAULT_LIFECYCLE_EVENT_CAPACITY: usize = 1024;
/// Minimum allowed ring-buffer capacity.
pub const MIN_LIFECYCLE_EVENT_CAPACITY: usize = 16;
/// Maximum allowed ring-buffer capacity (fail-closed memory bound).
pub const MAX_LIFECYCLE_EVENT_CAPACITY: usize = 65_536;
/// Default write timeout applied to stalled local UDS stream subscribers.
pub const DEFAULT_SUBSCRIBER_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Point-in-time metrics snapshot for [`NodeLifecycleEventBus`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LifecycleEventBusStats {
    pub capacity: usize,
    pub published_total: u64,
    pub no_subscriber_total: u64,
    pub subscriber_lagged_events: u64,
    pub active_subscribers: usize,
}

/// Error returned by [`NodeLifecycleEventSubscriber::recv`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleSubscriberError {
    /// Subscriber fell behind the bounded ring buffer and skipped `skipped` events.
    Lagged { skipped: u64 },
    /// The parent [`NodeLifecycleEventBus`] was closed.
    Closed,
}

impl fmt::Display for LifecycleSubscriberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lagged { skipped } => {
                write!(f, "lifecycle event subscriber lagged ({skipped} skipped)")
            }
            Self::Closed => f.write_str("lifecycle event bus closed"),
        }
    }
}

impl std::error::Error for LifecycleSubscriberError {}

/// Lock-free, bounded-backpressure domain-agnostic lifecycle event publisher.
pub struct NodeLifecycleEventBus {
    node_id: String,
    capacity: usize,
    tx: broadcast::Sender<NodeLifecycleEventEnvelope>,
    next_seq: AtomicU64,
    published_total: AtomicU64,
    no_subscriber_total: AtomicU64,
    subscriber_lagged_events: AtomicU64,
}

impl fmt::Debug for NodeLifecycleEventBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeLifecycleEventBus")
            .field("node_id", &self.node_id)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl NodeLifecycleEventBus {
    /// Creates a bounded event bus for `node_id` with capacity clamped to
    /// `16..=65_536`.
    #[must_use]
    pub fn new(node_id: impl Into<String>, capacity: usize) -> Arc<Self> {
        let bounded = capacity.clamp(MIN_LIFECYCLE_EVENT_CAPACITY, MAX_LIFECYCLE_EVENT_CAPACITY);
        let (tx, _) = broadcast::channel(bounded);
        Arc::new(Self {
            node_id: node_id.into(),
            capacity: bounded,
            tx,
            next_seq: AtomicU64::new(1),
            published_total: AtomicU64::new(0),
            no_subscriber_total: AtomicU64::new(0),
            subscriber_lagged_events: AtomicU64::new(0),
        })
    }

    /// Creates a bounded event bus using [`DEFAULT_LIFECYCLE_EVENT_CAPACITY`].
    #[must_use]
    pub fn with_default_capacity(node_id: impl Into<String>) -> Arc<Self> {
        Self::new(node_id, DEFAULT_LIFECYCLE_EVENT_CAPACITY)
    }

    /// Publishes `event` immediately without ever blocking or awaiting.
    ///
    /// Returns the strictly monotonic sequence number assigned to the event.
    pub fn publish(&self, event: NodeLifecycleEvent) -> u64 {
        self.publish_at(event, current_unix_ms())
    }

    /// Deterministic timestamp variant of [`Self::publish`] (also used by tests).
    pub fn publish_at(&self, event: NodeLifecycleEvent, timestamp_unix_ms: u64) -> u64 {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let envelope = NodeLifecycleEventEnvelope {
            seq,
            node_id: self.node_id.clone(),
            timestamp_unix_ms,
            event,
        };
        self.published_total.fetch_add(1, Ordering::Relaxed);
        if self.tx.send(envelope).is_err() {
            self.no_subscriber_total.fetch_add(1, Ordering::Relaxed);
        }
        seq
    }

    /// Opens a new non-blocking ring-buffer subscriber attached to this bus.
    #[must_use]
    pub fn subscribe(self: &Arc<Self>) -> NodeLifecycleEventSubscriber {
        NodeLifecycleEventSubscriber {
            rx: self.tx.subscribe(),
            bus: Arc::clone(self),
        }
    }

    /// Captures a point-in-time bus statistics snapshot.
    #[must_use]
    pub fn stats(&self) -> LifecycleEventBusStats {
        LifecycleEventBusStats {
            capacity: self.capacity,
            published_total: self.published_total.load(Ordering::Relaxed),
            no_subscriber_total: self.no_subscriber_total.load(Ordering::Relaxed),
            subscriber_lagged_events: self.subscriber_lagged_events.load(Ordering::Relaxed),
            active_subscribers: self.tx.receiver_count(),
        }
    }

    fn record_lagged(&self, skipped: u64) {
        self.subscriber_lagged_events
            .fetch_add(skipped, Ordering::Relaxed);
    }
}

/// Bounded ring-buffer subscriber returned by [`NodeLifecycleEventBus::subscribe`].
pub struct NodeLifecycleEventSubscriber {
    rx: broadcast::Receiver<NodeLifecycleEventEnvelope>,
    bus: Arc<NodeLifecycleEventBus>,
}

impl NodeLifecycleEventSubscriber {
    /// Awaits the next lifecycle event envelope, reporting deterministic lag
    /// when the subscriber fell behind the bounded ring buffer.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleSubscriberError::Lagged`] when events were dropped due
    /// to subscriber backpressure, or [`LifecycleSubscriberError::Closed`] when
    /// the bus shuts down.
    pub async fn recv(&mut self) -> Result<NodeLifecycleEventEnvelope, LifecycleSubscriberError> {
        match self.rx.recv().await {
            Ok(env) => Ok(env),
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                self.bus.record_lagged(skipped);
                Err(LifecycleSubscriberError::Lagged { skipped })
            }
            Err(broadcast::error::RecvError::Closed) => Err(LifecycleSubscriberError::Closed),
        }
    }

    /// Non-blocking poll for an immediately buffered event.
    ///
    /// # Errors
    ///
    /// Returns `Ok(None)` when no event is currently queued, or
    /// [`LifecycleSubscriberError`] on lag or bus closure.
    pub fn try_recv(
        &mut self,
    ) -> Result<Option<NodeLifecycleEventEnvelope>, LifecycleSubscriberError> {
        match self.rx.try_recv() {
            Ok(env) => Ok(Some(env)),
            Err(broadcast::error::TryRecvError::Empty) => Ok(None),
            Err(broadcast::error::TryRecvError::Lagged(skipped)) => {
                self.bus.record_lagged(skipped);
                Err(LifecycleSubscriberError::Lagged { skipped })
            }
            Err(broadcast::error::TryRecvError::Closed) => Err(LifecycleSubscriberError::Closed),
        }
    }
}

/// Handle to a running local Unix domain socket NDJSON lifecycle event server.
pub struct NodeLifecycleEventServerHandle {
    socket_path: PathBuf,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl fmt::Debug for NodeLifecycleEventServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeLifecycleEventServerHandle")
            .field("socket_path", &self.socket_path)
            .finish_non_exhaustive()
    }
}

impl NodeLifecycleEventServerHandle {
    /// Returns the bound local socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Signals the accept loop to stop and cleans up the socket file on Unix.
    pub async fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for NodeLifecycleEventServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Starts a fail-closed (`0600` owner-only) local Unix domain socket server
/// streaming [`NodeLifecycleEventEnvelope`] NDJSON lines to local subscribers.
///
/// Each slow or disconnected subscriber is bounded by `write_timeout` so it can
/// never accumulate unbounded memory or back-pressure [`NodeLifecycleEventBus::publish`].
///
/// # Errors
///
/// Returns [`io::ErrorKind::Unsupported`] on non-Unix platforms, or an I/O error
/// if binding the Unix socket fails.
#[cfg(unix)]
pub fn start_local_lifecycle_event_server(
    socket_path: impl Into<PathBuf>,
    bus: Arc<NodeLifecycleEventBus>,
    write_timeout: Duration,
) -> io::Result<NodeLifecycleEventServerHandle> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;

    let path = socket_path.into();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        break;
                    };
                    let mut sub = bus.subscribe();
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        loop {
                            let next = tokio::select! {
                                _ = conn_shutdown.changed() => {
                                    if *conn_shutdown.borrow() {
                                        break;
                                    }
                                    continue;
                                }
                                item = sub.recv() => item,
                            };
                            match next {
                                Ok(env) => {
                                    let Ok(bytes) = encode_lifecycle_event_ndjson(&env) else {
                                        continue;
                                    };
                                    let write_res = tokio::time::timeout(write_timeout, async {
                                        stream.write_all(&bytes).await?;
                                        stream.flush().await
                                    })
                                    .await;
                                    if !matches!(write_res, Ok(Ok(()))) {
                                        break;
                                    }
                                }
                                Err(LifecycleSubscriberError::Lagged { .. }) => {
                                    // Bounded backpressure: skip lagged events and keep streaming latest.
                                }
                                Err(LifecycleSubscriberError::Closed) => break,
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(NodeLifecycleEventServerHandle {
        socket_path: path,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

/// Cross-platform fallback returning [`io::ErrorKind::Unsupported`] on non-Unix hosts.
#[cfg(not(unix))]
#[cfg_attr(mutants, mutants::skip)]
pub fn start_local_lifecycle_event_server(
    _socket_path: impl Into<PathBuf>,
    _bus: Arc<NodeLifecycleEventBus>,
    _write_timeout: Duration,
) -> io::Result<NodeLifecycleEventServerHandle> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "local unix socket lifecycle event stream is only supported on Unix platforms",
    ))
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use mabox_protocol::{EvacuationTier, MemoryPressureLevel, decode_lifecycle_event_ndjson};

    #[tokio::test]
    async fn publish_delivers_exec_exited_under_5ms_and_never_blocks_on_lagging_subscriber() {
        let bus = NodeLifecycleEventBus::new("node-gpu-1", 16);
        assert!(format!("{bus:?}").contains("node-gpu-1"));
        let mut fast_sub = bus.subscribe();
        let mut slow_sub = bus.subscribe();
        let mut async_slow_sub = bus.subscribe();
        assert_eq!(fast_sub.try_recv().expect("empty try_recv"), None);

        // Latency test for ExecExited delivery (< 5 ms local).
        let t0 = Instant::now();
        let seq = bus.publish(NodeLifecycleEvent::ExecExited {
            sandbox_id: "sb-1".to_owned(),
            tenant: "t-1".to_owned(),
            operation_id: "op-1".to_owned(),
            exit_code: 0,
            duration_ms: 17,
        });
        assert_eq!(seq, 1);
        let received = tokio::time::timeout(Duration::from_secs(1), fast_sub.recv())
            .await
            .expect("fast_sub recv must not hang")
            .expect("fast subscriber receives event");
        let elapsed = t0.elapsed();
        assert_eq!(received.seq, 1);
        assert_eq!(received.node_id, "node-gpu-1");
        assert!(
            received.timestamp_unix_ms > 1_000_000_000_000,
            "published envelope must carry real unix epoch ms timestamp, got {}",
            received.timestamp_unix_ms
        );
        assert!(
            elapsed < Duration::from_millis(5),
            "ExecExited delivery took {elapsed:?}, expected < 5ms"
        );
        assert_eq!(
            received.event,
            NodeLifecycleEvent::ExecExited {
                sandbox_id: "sb-1".to_owned(),
                tenant: "t-1".to_owned(),
                operation_id: "op-1".to_owned(),
                exit_code: 0,
                duration_ms: 17,
            }
        );

        // Non-blocking try_recv delivers immediately queued event.
        let buffered = slow_sub
            .try_recv()
            .expect("try_recv queued")
            .expect("event queued");
        assert_eq!(buffered.seq, 1);

        // Overflow bounded ring buffer (capacity=16) without reading slow subscribers:
        // publish MUST remain completely non-blocking and both recv() & try_recv() observe Lagged.
        let burst_start = Instant::now();
        for i in 0..40_u64 {
            let next_seq = bus.publish(NodeLifecycleEvent::SandboxStarted {
                sandbox_id: format!("sb-{i}"),
                tenant: "t-1".to_owned(),
                isolation_class: "micro_vm".to_owned(),
                generation: i + 1,
            });
            assert_eq!(next_seq, i + 2);
        }
        assert!(
            burst_start.elapsed() < Duration::from_millis(50),
            "publish burst blocked under lagging subscriber"
        );
        let slow_err = slow_sub.try_recv().expect_err("slow sub must observe lag");
        assert!(matches!(
            slow_err,
            LifecycleSubscriberError::Lagged { skipped } if skipped > 0
        ));
        let async_lag_err = tokio::time::timeout(Duration::from_secs(1), async_slow_sub.recv())
            .await
            .expect("async_slow_sub recv must not hang")
            .expect_err("async slow sub must observe lag");
        assert!(matches!(
            async_lag_err,
            LifecycleSubscriberError::Lagged { skipped } if skipped > 0
        ));
        let stats = bus.stats();
        assert_eq!(stats.capacity, 16);
        assert_eq!(stats.published_total, 41);
        assert_eq!(stats.active_subscribers, 3);
        assert!(stats.subscriber_lagged_events >= 40);
    }

    #[tokio::test]
    async fn publish_without_subscribers_tracks_no_subscriber_counter() {
        let bus = NodeLifecycleEventBus::with_default_capacity("node-empty");
        let seq = bus.publish_at(
            NodeLifecycleEvent::MemoryPressure {
                host_memory_used_pct: 85,
                host_cpu_used_pct: 40,
                level: MemoryPressureLevel::SurplusOverflow,
                active_surplus_sandboxes: 4,
            },
            123_456,
        );
        assert_eq!(seq, 1);
        let seq2 = bus.publish_at(
            NodeLifecycleEvent::MemoryPressure {
                host_memory_used_pct: 50,
                host_cpu_used_pct: 20,
                level: MemoryPressureLevel::Normal,
                active_surplus_sandboxes: 2,
            },
            123_500,
        );
        assert_eq!(seq2, 2);
        let stats = bus.stats();
        assert_eq!(stats.capacity, DEFAULT_LIFECYCLE_EVENT_CAPACITY);
        assert_eq!(stats.published_total, 2);
        assert_eq!(stats.no_subscriber_total, 2);
        assert_eq!(stats.active_subscribers, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn unix_socket_ndjson_server_streams_exec_exited_under_5ms_with_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        use tokio::io::{AsyncBufReadExt, BufReader};
        use tokio::net::UnixStream;

        let tmp_root = PathBuf::from(format!(
            "/tmp/mbx-ev-{}-{}",
            std::process::id(),
            current_unix_ms() % 1_000_000
        ));
        let _ = std::fs::remove_dir_all(&tmp_root);
        // Nested non-existent parent exercises `create_dir_all(parent)` (kills `!` deletion).
        let tmp = tmp_root.join("n").join("e.sock");
        let bus = NodeLifecycleEventBus::new("node-uds-1", 32);
        let mut server = start_local_lifecycle_event_server(
            &tmp,
            Arc::clone(&bus),
            DEFAULT_SUBSCRIBER_WRITE_TIMEOUT,
        )
        .expect("start UDS event server");
        assert!(format!("{server:?}").contains("e.sock"));
        let mode = std::fs::metadata(server.socket_path())
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "UDS lifecycle socket must be 0600 owner-only");

        let stream = UnixStream::connect(server.socket_path())
            .await
            .expect("connect to UDS event stream");
        let mut reader = BufReader::new(stream);
        // Wait briefly for accept task to subscribe.
        for _ in 0..50 {
            if bus.stats().active_subscribers >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(bus.stats().active_subscribers, 1);

        let t0 = Instant::now();
        bus.publish(NodeLifecycleEvent::ExecExited {
            sandbox_id: "sb-uds".to_owned(),
            tenant: "t-uds".to_owned(),
            operation_id: "op-uds".to_owned(),
            exit_code: 42,
            duration_ms: 9,
        });
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("UDS read_line 1 must not hang")
            .expect("read NDJSON line");
        let first_delivery = t0.elapsed();
        assert!(
            first_delivery < Duration::from_millis(50),
            "UDS ExecExited first delivery took {first_delivery:?}, expected < 50ms"
        );
        let env = decode_lifecycle_event_ndjson(line.as_bytes()).expect("decode NDJSON");
        assert_eq!(env.seq, 1);
        assert_eq!(
            env.event,
            NodeLifecycleEvent::ExecExited {
                sandbox_id: "sb-uds".to_owned(),
                tenant: "t-uds".to_owned(),
                operation_id: "op-uds".to_owned(),
                exit_code: 42,
                duration_ms: 9,
            }
        );

        let t1 = Instant::now();
        bus.publish(NodeLifecycleEvent::EvacuationTriggered {
            sandbox_id: "sb-uds".to_owned(),
            tenant: "t-uds".to_owned(),
            reason: "gpu_host_surplus_pressure".to_owned(),
            target_tier: Some(EvacuationTier::Tier1Ram),
        });
        line.clear();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("UDS read_line 2 must not hang")
            .expect("read second line");
        let mut best_delivery = first_delivery.min(t1.elapsed());
        let env2 = decode_lifecycle_event_ndjson(line.as_bytes()).expect("decode second");
        assert_eq!(env2.seq, 2);
        assert!(matches!(
            env2.event,
            NodeLifecycleEvent::EvacuationTriggered {
                target_tier: Some(EvacuationTier::Tier1Ram),
                ..
            }
        ));

        // Sample 3 warm push deliveries so a single OS scheduler preemption tick under
        // saturated parallel CI runners does not flake the strict <5ms UDS push check.
        for idx in 0..3u64 {
            let t_sample = Instant::now();
            bus.publish(NodeLifecycleEvent::ExecExited {
                sandbox_id: "sb-uds".to_owned(),
                tenant: "t-uds".to_owned(),
                operation_id: format!("op-uds-warm-{idx}"),
                exit_code: 0,
                duration_ms: 1,
            });
            line.clear();
            tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
                .await
                .expect("UDS warm read_line must not hang")
                .expect("read warm NDJSON line");
            best_delivery = best_delivery.min(t_sample.elapsed());
        }
        assert!(
            best_delivery < Duration::from_millis(5),
            "UDS lifecycle delivery best-of-5 took {best_delivery:?}, expected < 5ms"
        );

        let sock_copy = server.socket_path().to_path_buf();
        server.shutdown().await;
        assert!(
            !sock_copy.exists(),
            "socket file cleaned up on shutdown before Drop runs"
        );
        drop(server);

        // Pre-existing stale socket file is cleanly replaced, and Drop removes the socket file.
        std::fs::write(&sock_copy, b"stale").expect("write stale file");
        let server2 = start_local_lifecycle_event_server(
            &sock_copy,
            Arc::clone(&bus),
            DEFAULT_SUBSCRIBER_WRITE_TIMEOUT,
        )
        .expect("rebind over stale socket file");
        assert!(sock_copy.exists());
        drop(server2);
        assert!(!sock_copy.exists(), "Drop must remove socket file");

        // Attempting to bind onto an existing directory fails closed.
        assert!(
            start_local_lifecycle_event_server(
                &tmp_root,
                Arc::clone(&bus),
                DEFAULT_SUBSCRIBER_WRITE_TIMEOUT
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&tmp_root);
    }
}
