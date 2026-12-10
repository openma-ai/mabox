//! Active-Active Multi-Replica PostgreSQL `LISTEN/NOTIFY` Cross-Replica Wakeup
//! Bus (Issue #195, `INV-S24`, `INV-L11`).
//!
//! Each `NormalizedPostgresStore`-backed `mabox-control` replica maintains one
//! lightweight dedicated `tokio-postgres` `LISTEN` connection subscribed to:
//! - [`PG_NOTIFY_CHANNEL_NODE`] (`mabox_node_wake`)
//! - [`PG_NOTIFY_CHANNEL_OP`] (`mabox_op_wake`)
//! - [`PG_NOTIFY_CHANNEL_CKPT`] (`mabox_ckpt_wake`)
//! - [`PG_NOTIFY_CHANNEL_TPL`] (`mabox_tpl_wake`)
//!
//! All lifecycle transitions, epoch fencing, jittered exponential reconnect
//! backoff, coalescing, and payload bounding (`<= 7500` bytes < 8 KB) delegate
//! directly to the pure Ring-1 Sans-I/O [`PgNotifyBusFsm`] kernel in
//! `mabox_core::fsm::pg_notify` (verified by `formal/ilvm/pg_notify_bus.ilvm`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use deadpool_postgres::{Client, Transaction};
use mabox_core::fsm::PureStateMachine;
pub use mabox_core::fsm::pg_notify::{
    DEFAULT_RECONNECT_BASE_MS, DEFAULT_RECONNECT_MAX_MS, DecodedPgNotifyBatch,
    MAX_PG_NOTIFY_PAYLOAD_BYTES, MAX_RECONNECT_BACKOFF_ATTEMPT, PG_NOTIFY_CHANNEL_CKPT,
    PG_NOTIFY_CHANNEL_NODE, PG_NOTIFY_CHANNEL_OP, PG_NOTIFY_CHANNEL_TPL, PG_NOTIFY_CHANNELS,
    PgNotifyBusEffect, PgNotifyBusError, PgNotifyBusEvent, PgNotifyBusFsm, PgNotifyBusState,
    PgNotifyChannel, PgNotifyConnPhase, PgWakeItem, compute_reconnect_backoff_ms,
    decode_pg_notify_payload, encode_coalesced_payloads,
};
use tokio::sync::{mpsc, watch};
use tokio_postgres::AsyncMessage;

use crate::{NodeVolumeDeleteDispatch, build_postgres_tls};

const LISTEN_CHANNEL_BUFFER: usize = 1_024;
const CONNECT_AND_LISTEN_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(15);

/// Local wakeup target implemented by `ServerRuntime` (and test doubles) so
/// incoming PostgreSQL `NOTIFY` frames and reconnect recovery wake parked
/// waiters without coupling the wakeup bus to HTTP handler internals.
pub trait WakeupSink: Send + Sync {
    /// Marks `node_id` DB-work dirty and wakes any locally parked long-poll.
    fn wake_node(&self, node_id: &str);

    /// Bumps the global DB-work epoch and wakes all locally parked node polls.
    fn wake_all_nodes(&self);

    /// Enqueues an owner-node `BlockUblk` volume cleanup dispatch received from
    /// another replica and wakes `node_id`.
    fn enqueue_volume_delete(&self, node_id: &str, dispatch: NodeVolumeDeleteDispatch);

    /// Wakes waiters parked on `operation_id`.
    fn wake_operation(&self, operation_id: &str);

    /// Wakes all locally parked operation waiters.
    fn wake_all_operations(&self);

    /// Wakes waiters parked on `(tenant, sandbox, checkpoint_id)`.
    fn wake_checkpoint(&self, tenant: &str, sandbox: &str, checkpoint_id: &str);

    /// Wakes all locally parked checkpoint waiters.
    fn wake_all_checkpoints(&self);

    /// Wakes waiters parked on `(tenant, template_id)`.
    fn wake_template(&self, tenant: &str, template_id: &str);

    /// Wakes all locally parked template waiters.
    fn wake_all_templates(&self);

    /// Fail-safe full local wakeup of every parked waiter across all four
    /// notifier maps (`INV-S24`, executed strictly after `LISTEN` succeeds on
    /// connect/reconnect or on shutdown/overflow).
    fn wake_all(&self) {
        self.wake_all_nodes();
        self.wake_all_operations();
        self.wake_all_checkpoints();
        self.wake_all_templates();
    }
}

/// Applies one decoded PostgreSQL `NOTIFY` batch to `sink`, skipping self-origin
/// echoes in O(1) when `batch.origin == local_origin`.
///
/// Returns `true` when the notification was dispatched locally and `false` when
/// it was skipped as a self-echo.
pub fn dispatch_decoded_batch(
    batch: &DecodedPgNotifyBatch,
    local_origin: Option<&str>,
    sink: &dyn WakeupSink,
) -> bool {
    if let (Some(origin), Some(local)) = (batch.origin.as_deref(), local_origin)
        && origin == local
    {
        return false;
    }

    for item in &batch.items {
        match item {
            PgWakeItem::Wildcard => match batch.channel {
                PgNotifyChannel::Node => sink.wake_all_nodes(),
                PgNotifyChannel::Operation => sink.wake_all_operations(),
                PgNotifyChannel::Checkpoint => sink.wake_all_checkpoints(),
                PgNotifyChannel::Template => sink.wake_all_templates(),
            },
            PgWakeItem::Node(node_id) => sink.wake_node(node_id),
            PgWakeItem::VolumeDelete {
                node_id,
                tenant,
                volume_id,
            } => {
                sink.enqueue_volume_delete(
                    node_id,
                    NodeVolumeDeleteDispatch {
                        tenant: tenant.clone(),
                        volume_id: volume_id.clone(),
                    },
                );
                sink.wake_node(node_id);
            }
            PgWakeItem::Operation(op_id) => sink.wake_operation(op_id),
            PgWakeItem::Checkpoint {
                tenant,
                sandbox,
                checkpoint_id,
            } => sink.wake_checkpoint(tenant, sandbox, checkpoint_id),
            PgWakeItem::Template {
                tenant,
                template_id,
            } => sink.wake_template(tenant, template_id),
        }
    }
    true
}

/// Configuration for a replica's dedicated PostgreSQL `LISTEN` task.
#[derive(Clone, Debug)]
pub struct PgNotifyListenerConfig {
    pub dsn: String,
    pub local_origin: Option<String>,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub jitter_seed: u64,
}

impl PgNotifyListenerConfig {
    /// Builds a zero-config listener specification using standard jittered
    /// exponential backoff (`50 ms ..= 5_000 ms`).
    #[must_use]
    pub fn new(dsn: impl Into<String>, local_origin: Option<String>) -> Self {
        let dsn = dsn.into();
        let mut seed = u64::from(std::process::id()).wrapping_mul(0x517C_C1B7_2722_0A95);
        if let Some(origin) = local_origin.as_deref() {
            for b in origin.bytes() {
                seed = seed.rotate_left(7) ^ u64::from(b);
            }
        }
        Self {
            dsn,
            local_origin,
            base_backoff_ms: DEFAULT_RECONNECT_BASE_MS,
            max_backoff_ms: DEFAULT_RECONNECT_MAX_MS,
            jitter_seed: seed,
        }
    }
}

/// Live observability & readiness handle for a replica's PostgreSQL wakeup bus.
#[derive(Clone, Debug)]
pub struct PgNotifyListenerHandle {
    inner: Arc<PgNotifyListenerStatusInner>,
}

#[derive(Debug)]
struct PgNotifyListenerStatusInner {
    connected_tx: watch::Sender<bool>,
    conn_epoch: AtomicU64,
    reconnects: AtomicU64,
    full_wakeups: AtomicU64,
    notifications_received: AtomicU64,
    notifications_dispatched: AtomicU64,
}

impl PgNotifyListenerHandle {
    fn new() -> Self {
        let (connected_tx, _) = watch::channel(false);
        Self {
            inner: Arc::new(PgNotifyListenerStatusInner {
                connected_tx,
                conn_epoch: AtomicU64::new(0),
                reconnects: AtomicU64::new(0),
                full_wakeups: AtomicU64::new(0),
                notifications_received: AtomicU64::new(0),
                notifications_dispatched: AtomicU64::new(0),
            }),
        }
    }

    /// Subscribes to live `LISTEN` connection state changes (`true` once all
    /// four `LISTEN` channels are active and the fail-safe full wakeup has run).
    #[must_use]
    pub fn subscribe_connected(&self) -> watch::Receiver<bool> {
        self.inner.connected_tx.subscribe()
    }

    /// Returns `true` when the dedicated PG `LISTEN` connection is active.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        *self.inner.connected_tx.borrow()
    }

    /// Returns the monotonic connection epoch (`>= 1` after first subscribe).
    #[must_use]
    pub fn conn_epoch(&self) -> u64 {
        self.inner.conn_epoch.load(Ordering::Acquire)
    }

    /// Returns how many reconnects occurred after the initial subscription.
    #[must_use]
    pub fn reconnect_count(&self) -> u64 {
        self.inner.reconnects.load(Ordering::Acquire)
    }

    /// Returns how many fail-safe full local wakeups have fired.
    #[must_use]
    pub fn full_wakeup_count(&self) -> u64 {
        self.inner.full_wakeups.load(Ordering::Acquire)
    }

    /// Returns total PostgreSQL `NOTIFY` messages received on the `LISTEN` link.
    #[must_use]
    pub fn notifications_received(&self) -> u64 {
        self.inner.notifications_received.load(Ordering::Acquire)
    }

    /// Returns total non-self-echo notifications dispatched locally.
    #[must_use]
    pub fn notifications_dispatched(&self) -> u64 {
        self.inner.notifications_dispatched.load(Ordering::Acquire)
    }

    fn set_connected(&self, connected: bool) {
        let _ = self.inner.connected_tx.send(connected);
    }

    fn record_epoch_before_wakeup(&self, epoch: u64) {
        let prev = self.inner.conn_epoch.swap(epoch, Ordering::AcqRel);
        if prev > 0 {
            self.inner.reconnects.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn record_full_wakeup(&self) {
        self.inner.full_wakeups.fetch_add(1, Ordering::Relaxed);
    }

    fn record_notification(&self, dispatched: bool) {
        self.inner
            .notifications_received
            .fetch_add(1, Ordering::Relaxed);
        if dispatched {
            self.inner
                .notifications_dispatched
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Raw notification frame delivered by the `LISTEN` transport.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RawPgNotification {
    channel: String,
    payload: String,
}

/// Active subscribed session returned by [`PgNotifyTransport::connect_and_listen`].
struct PgListenSession {
    rx: mpsc::Receiver<RawPgNotification>,
    overflow_wake_all: Arc<AtomicBool>,
    driver_handle: Option<tokio::task::JoinHandle<()>>,
    _keepalive_client: Option<tokio_postgres::Client>,
}

impl Drop for PgListenSession {
    fn drop(&mut self) {
        if let Some(handle) = self.driver_handle.take() {
            handle.abort();
        }
    }
}

type ConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<PgListenSession, (String, bool)>> + Send + 'a>>;

/// Abstract connection seam allowing deterministic unit tests to drive the
/// exact production listener loop across connect failures, disconnects,
/// reconnects, and burst overflows without an external PostgreSQL daemon.
trait PgNotifyTransport: Send + Sync + 'static {
    fn connect_and_listen(&self) -> ConnectFuture<'_>;
}

struct RealPgNotifyTransport {
    dsn: String,
    application_name: String,
}

impl PgNotifyTransport for RealPgNotifyTransport {
    fn connect_and_listen(&self) -> ConnectFuture<'_> {
        Box::pin(async move {
            let (driver_dsn, tls_connector) =
                build_postgres_tls(&self.dsn).map_err(|e| (e.to_string(), false))?;
            let mut pg_config: tokio_postgres::Config = driver_dsn
                .parse()
                .map_err(|e: tokio_postgres::Error| (e.to_string(), false))?;
            pg_config
                .application_name(&self.application_name)
                .keepalives(true)
                .keepalives_idle(TCP_KEEPALIVE_IDLE)
                .connect_timeout(CONNECT_AND_LISTEN_TIMEOUT);

            let (client, mut connection) =
                tokio::time::timeout(CONNECT_AND_LISTEN_TIMEOUT, pg_config.connect(tls_connector))
                    .await
                    .map_err(|_| ("PostgreSQL LISTEN connect timed out".to_owned(), false))?
                    .map_err(|e| (format!("PostgreSQL LISTEN connect failed: {e}"), false))?;

            let (tx, rx) = mpsc::channel::<RawPgNotification>(LISTEN_CHANNEL_BUFFER);
            let overflow_wake_all = Arc::new(AtomicBool::new(false));
            let overflow_flag = Arc::clone(&overflow_wake_all);

            let driver_handle = tokio::spawn(async move {
                while let Some(msg_res) =
                    std::future::poll_fn(|cx| connection.poll_message(cx)).await
                {
                    match msg_res {
                        Ok(AsyncMessage::Notification(note)) => {
                            let frame = RawPgNotification {
                                channel: note.channel().to_owned(),
                                payload: note.payload().to_owned(),
                            };
                            match tx.try_send(frame) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    overflow_flag.store(true, Ordering::Release);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                        Ok(AsyncMessage::Notice(notice)) => {
                            tracing::debug!(
                                severity = notice.severity(),
                                message = notice.message(),
                                "PostgreSQL LISTEN notice"
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(error = %err, "PostgreSQL LISTEN connection dropped");
                            break;
                        }
                    }
                }
            });

            let listen_sql = format!(
                "LISTEN {PG_NOTIFY_CHANNEL_NODE};\
                 LISTEN {PG_NOTIFY_CHANNEL_OP};\
                 LISTEN {PG_NOTIFY_CHANNEL_CKPT};\
                 LISTEN {PG_NOTIFY_CHANNEL_TPL};"
            );
            match tokio::time::timeout(
                CONNECT_AND_LISTEN_TIMEOUT,
                client.batch_execute(&listen_sql),
            )
            .await
            {
                Ok(Ok(())) => Ok(PgListenSession {
                    rx,
                    overflow_wake_all,
                    driver_handle: Some(driver_handle),
                    _keepalive_client: Some(client),
                }),
                Ok(Err(err)) => {
                    driver_handle.abort();
                    Err((
                        format!("PostgreSQL LISTEN registration failed: {err}"),
                        true,
                    ))
                }
                Err(_) => {
                    driver_handle.abort();
                    Err(("PostgreSQL LISTEN registration timed out".to_owned(), true))
                }
            }
        })
    }
}

/// Spawns the replica's dedicated lightweight `tokio-postgres` `LISTEN` task
/// driven by the formally verified Ring-1 [`PgNotifyBusFsm`].
#[must_use]
pub fn spawn_pg_notify_listener(
    config: PgNotifyListenerConfig,
    sink: Arc<dyn WakeupSink>,
    shutdown: watch::Receiver<bool>,
) -> (PgNotifyListenerHandle, tokio::task::JoinHandle<()>) {
    let application_name = match config.local_origin.as_deref() {
        Some(origin) => format!("mabox-listen-{origin}"),
        None => "mabox-listen".to_owned(),
    };
    let transport = Arc::new(RealPgNotifyTransport {
        dsn: config.dsn.clone(),
        application_name,
    });
    spawn_pg_notify_listener_with_transport(config, transport, sink, shutdown)
}

fn spawn_pg_notify_listener_with_transport<T: PgNotifyTransport>(
    config: PgNotifyListenerConfig,
    transport: Arc<T>,
    sink: Arc<dyn WakeupSink>,
    shutdown: watch::Receiver<bool>,
) -> (PgNotifyListenerHandle, tokio::task::JoinHandle<()>) {
    let handle = PgNotifyListenerHandle::new();
    let task_handle = handle.clone();
    let join = tokio::spawn(run_pg_notify_listener_loop(
        config,
        transport,
        sink,
        task_handle,
        shutdown,
    ));
    (handle, join)
}

#[allow(clippy::too_many_lines)]
async fn run_pg_notify_listener_loop<T: PgNotifyTransport>(
    config: PgNotifyListenerConfig,
    transport: Arc<T>,
    sink: Arc<dyn WakeupSink>,
    handle: PgNotifyListenerHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut fsm = PgNotifyBusState::default();

    loop {
        if *shutdown.borrow() {
            if let Ok(outcome) = PgNotifyBusFsm::step(&fsm, &PgNotifyBusEvent::Shutdown) {
                debug_assert!(PgNotifyBusFsm::check_invariants(&outcome.state).is_ok());
                execute_bus_effects(&outcome.effects, &sink, &handle);
            }
            handle.set_connected(false);
            return;
        }

        // 1. Transition Disconnected -> Connecting via Ring-1 FSM.
        let attempt_epoch =
            if let Ok(outcome) = PgNotifyBusFsm::step(&fsm, &PgNotifyBusEvent::BeginConnect) {
                fsm = outcome.state;
                debug_assert!(PgNotifyBusFsm::check_invariants(&fsm).is_ok());
                match outcome.effects.first().copied() {
                    Some(PgNotifyBusEffect::ConnectAndListen { attempt_epoch }) => attempt_epoch,
                    _ => fsm.conn_epoch,
                }
            } else {
                let delay_ms = compute_reconnect_backoff_ms(
                    fsm.backoff_attempt,
                    config.base_backoff_ms,
                    config.max_backoff_ms,
                    config.jitter_seed,
                );
                if wait_backoff_or_shutdown(delay_ms, &mut shutdown).await {
                    continue;
                }
                if let Ok(outcome) = PgNotifyBusFsm::step(&fsm, &PgNotifyBusEvent::BackoffElapsed) {
                    fsm = outcome.state;
                }
                continue;
            };

        // 2. Establish PG connection and register all 4 LISTEN channels.
        let connect_res = tokio::select! {
            res = transport.connect_and_listen() => Some(res),
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    None
                } else {
                    Some(transport.connect_and_listen().await)
                }
            }
        };

        let Some(connect_res) = connect_res else {
            if let Ok(outcome) = PgNotifyBusFsm::step(&fsm, &PgNotifyBusEvent::Shutdown) {
                debug_assert!(PgNotifyBusFsm::check_invariants(&outcome.state).is_ok());
                execute_bus_effects(&outcome.effects, &sink, &handle);
            }
            handle.set_connected(false);
            return;
        };

        let mut session = match connect_res {
            Ok(session) => {
                let outcome = PgNotifyBusFsm::step(
                    &fsm,
                    &PgNotifyBusEvent::SubscribeSucceeded {
                        expected_epoch: attempt_epoch,
                    },
                );
                match outcome {
                    Ok(step) => {
                        fsm = step.state;
                        debug_assert!(PgNotifyBusFsm::check_invariants(&fsm).is_ok());
                        handle.record_epoch_before_wakeup(fsm.conn_epoch);
                        // Execute WakeAllLocalWaiters strictly AFTER PG LISTEN succeeded.
                        execute_bus_effects(&step.effects, &sink, &handle);
                        handle.set_connected(true);
                        tracing::info!(
                            conn_epoch = fsm.conn_epoch,
                            "PostgreSQL LISTEN/NOTIFY cross-replica wakeup bus subscribed"
                        );
                        session
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "PG wakeup bus FSM rejected SubscribeSucceeded");
                        continue;
                    }
                }
            }
            Err((err_msg, ambiguous)) => {
                handle.set_connected(false);
                let mut backoff_attempt = fsm.backoff_attempt;
                if let Ok(step) = PgNotifyBusFsm::step(
                    &fsm,
                    &PgNotifyBusEvent::SubscribeFailed {
                        expected_epoch: attempt_epoch,
                        ambiguous,
                    },
                ) {
                    fsm = step.state;
                    debug_assert!(PgNotifyBusFsm::check_invariants(&fsm).is_ok());
                    execute_bus_effects(&step.effects, &sink, &handle);
                    backoff_attempt = fsm.backoff_attempt;
                }
                let delay_ms = compute_reconnect_backoff_ms(
                    backoff_attempt,
                    config.base_backoff_ms,
                    config.max_backoff_ms,
                    config.jitter_seed,
                );
                tracing::warn!(
                    error = %err_msg,
                    backoff_attempt,
                    retry_in_ms = delay_ms,
                    "PostgreSQL LISTEN connect/subscribe failed; backing off"
                );
                if wait_backoff_or_shutdown(delay_ms, &mut shutdown).await {
                    continue;
                }
                if let Ok(step) = PgNotifyBusFsm::step(&fsm, &PgNotifyBusEvent::BackoffElapsed) {
                    fsm = step.state;
                }
                continue;
            }
        };

        let live_epoch = fsm.conn_epoch;

        // 3. Pump incoming PostgreSQL NOTIFY messages until disconnect or shutdown.
        loop {
            if session.overflow_wake_all.swap(false, Ordering::AcqRel) {
                tracing::warn!(
                    conn_epoch = live_epoch,
                    "PostgreSQL LISTEN channel saturated; issuing fail-safe full local wakeup"
                );
                sink.wake_all();
                handle.record_full_wakeup();
            }

            tokio::select! {
                maybe_frame = session.rx.recv() => {
                    if let Some(frame) = maybe_frame {
                        if let Some(batch) = decode_pg_notify_payload(&frame.channel, &frame.payload) {
                            let dispatched = dispatch_decoded_batch(
                                &batch,
                                config.local_origin.as_deref(),
                                sink.as_ref(),
                            );
                            handle.record_notification(dispatched);
                        }
                    } else {
                        // Connection dropped or PostgreSQL restarted.
                        handle.set_connected(false);
                        drop(session);
                        let mut backoff_attempt = fsm.backoff_attempt;
                        if let Ok(step) = PgNotifyBusFsm::step(
                            &fsm,
                            &PgNotifyBusEvent::ConnectionDropped {
                                expected_epoch: live_epoch,
                            },
                        ) {
                            fsm = step.state;
                            debug_assert!(PgNotifyBusFsm::check_invariants(&fsm).is_ok());
                            backoff_attempt = fsm.backoff_attempt;
                        }
                        let delay_ms = compute_reconnect_backoff_ms(
                            backoff_attempt,
                            config.base_backoff_ms,
                            config.max_backoff_ms,
                            config.jitter_seed,
                        );
                        tracing::warn!(
                            conn_epoch = live_epoch,
                            backoff_attempt,
                            retry_in_ms = delay_ms,
                            "PostgreSQL LISTEN connection closed; scheduling reconnect"
                        );
                        if !wait_backoff_or_shutdown(delay_ms, &mut shutdown).await
                            && let Ok(step) =
                                PgNotifyBusFsm::step(&fsm, &PgNotifyBusEvent::BackoffElapsed)
                        {
                            fsm = step.state;
                        }
                        break;
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        drop(session);
                        if let Ok(step) = PgNotifyBusFsm::step(&fsm, &PgNotifyBusEvent::Shutdown) {
                            debug_assert!(PgNotifyBusFsm::check_invariants(&step.state).is_ok());
                            execute_bus_effects(&step.effects, &sink, &handle);
                        }
                        handle.set_connected(false);
                        return;
                    }
                }
            }
        }
    }
}

fn execute_bus_effects(
    effects: &[PgNotifyBusEffect],
    sink: &Arc<dyn WakeupSink>,
    handle: &PgNotifyListenerHandle,
) {
    for effect in effects {
        if matches!(effect, PgNotifyBusEffect::WakeAllLocalWaiters { .. }) {
            handle.record_full_wakeup();
            sink.wake_all();
        }
    }
}

/// Sleeps for `delay_ms` or returns `true` early if shutdown was triggered.
async fn wait_backoff_or_shutdown(delay_ms: u64, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        () = tokio::time::sleep(Duration::from_millis(delay_ms)) => false,
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
    }
}

/// Emits coalesced, strictly bounded (`<= 7500` bytes < 8 KB) `pg_notify(...)`
/// payloads on an already-checked-out pooled PostgreSQL client right after a
/// durable write commits.
pub(crate) async fn emit_pg_notify_items_on_client(
    client: &Client,
    channel: PgNotifyChannel,
    origin: Option<&str>,
    items: &[PgWakeItem],
) {
    let payloads = encode_coalesced_payloads(origin, items, MAX_PG_NOTIFY_PAYLOAD_BYTES);
    if payloads.is_empty() {
        return;
    }
    let channel_name = channel.as_str();
    let stmt = match client.prepare_cached("SELECT pg_notify($1, $2)").await {
        Ok(stmt) => stmt,
        Err(err) => {
            tracing::warn!(
                channel = channel_name,
                error = %err,
                "failed to prepare pg_notify statement"
            );
            return;
        }
    };
    for payload in payloads {
        debug_assert!(payload.len() <= MAX_PG_NOTIFY_PAYLOAD_BYTES);
        if let Err(err) = client.execute(&stmt, &[&channel_name, &payload]).await {
            tracing::warn!(
                channel = channel_name,
                payload_bytes = payload.len(),
                error = %err,
                "best-effort pg_notify emission failed after durable commit"
            );
            break;
        }
    }
}

/// Emits coalesced, strictly bounded (`<= 7500` bytes < 8 KB) `pg_notify(...)`
/// payloads inside an active PostgreSQL transaction so delivery happens
/// atomically on transaction commit with zero extra visibility race.
pub(crate) async fn emit_pg_notify_items_in_tx(
    tx: &Transaction<'_>,
    channel: PgNotifyChannel,
    origin: Option<&str>,
    items: &[PgWakeItem],
) {
    let payloads = encode_coalesced_payloads(origin, items, MAX_PG_NOTIFY_PAYLOAD_BYTES);
    if payloads.is_empty() {
        return;
    }
    let channel_name = channel.as_str();
    let stmt = match tx.prepare_cached("SELECT pg_notify($1, $2)").await {
        Ok(stmt) => stmt,
        Err(err) => {
            tracing::warn!(
                channel = channel_name,
                error = %err,
                "failed to prepare transactional pg_notify statement"
            );
            return;
        }
    };
    for payload in payloads {
        debug_assert!(payload.len() <= MAX_PG_NOTIFY_PAYLOAD_BYTES);
        if let Err(err) = tx.execute(&stmt, &[&channel_name, &payload]).await {
            tracing::warn!(
                channel = channel_name,
                payload_bytes = payload.len(),
                error = %err,
                "best-effort transactional pg_notify emission failed"
            );
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use tokio::sync::Notify;

    use super::*;

    #[derive(Default)]
    struct RecordingSink {
        nodes: Mutex<Vec<String>>,
        all_nodes: AtomicU64,
        volume_deletes: Mutex<Vec<(String, NodeVolumeDeleteDispatch)>>,
        ops: Mutex<Vec<String>>,
        all_ops: AtomicU64,
        ckpts: Mutex<Vec<(String, String, String)>>,
        all_ckpts: AtomicU64,
        tpls: Mutex<Vec<(String, String)>>,
        all_tpls: AtomicU64,
        parked_worker_notify: Notify,
        parked_op_notify: Notify,
    }

    impl WakeupSink for RecordingSink {
        fn wake_node(&self, node_id: &str) {
            self.nodes.lock().unwrap().push(node_id.to_owned());
            self.parked_worker_notify.notify_waiters();
        }

        fn wake_all_nodes(&self) {
            self.all_nodes.fetch_add(1, Ordering::AcqRel);
            self.parked_worker_notify.notify_waiters();
        }

        fn enqueue_volume_delete(&self, node_id: &str, dispatch: NodeVolumeDeleteDispatch) {
            self.volume_deletes
                .lock()
                .unwrap()
                .push((node_id.to_owned(), dispatch));
        }

        fn wake_operation(&self, operation_id: &str) {
            self.ops.lock().unwrap().push(operation_id.to_owned());
            self.parked_op_notify.notify_waiters();
        }

        fn wake_all_operations(&self) {
            self.all_ops.fetch_add(1, Ordering::AcqRel);
            self.parked_op_notify.notify_waiters();
        }

        fn wake_checkpoint(&self, tenant: &str, sandbox: &str, checkpoint_id: &str) {
            self.ckpts.lock().unwrap().push((
                tenant.to_owned(),
                sandbox.to_owned(),
                checkpoint_id.to_owned(),
            ));
        }

        fn wake_all_checkpoints(&self) {
            self.all_ckpts.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_template(&self, tenant: &str, template_id: &str) {
            self.tpls
                .lock()
                .unwrap()
                .push((tenant.to_owned(), template_id.to_owned()));
        }

        fn wake_all_templates(&self) {
            self.all_tpls.fetch_add(1, Ordering::AcqRel);
        }
    }

    enum ScriptedConnect {
        Fail(bool),
        Connected(mpsc::Receiver<RawPgNotification>, Arc<AtomicBool>),
    }

    struct MockPgNotifyTransport {
        outcomes: Mutex<VecDeque<ScriptedConnect>>,
    }

    impl PgNotifyTransport for MockPgNotifyTransport {
        fn connect_and_listen(&self) -> ConnectFuture<'_> {
            Box::pin(async move {
                let next = self.outcomes.lock().unwrap().pop_front();
                match next {
                    Some(ScriptedConnect::Connected(rx, overflow)) => Ok(PgListenSession {
                        rx,
                        overflow_wake_all: overflow,
                        driver_handle: None,
                        _keepalive_client: None,
                    }),
                    Some(ScriptedConnect::Fail(ambiguous)) => {
                        Err(("simulated PG restart".to_owned(), ambiguous))
                    }
                    None => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        Err(("exhausted".to_owned(), false))
                    }
                }
            })
        }
    }

    async fn send_encoded(
        tx: &mpsc::Sender<RawPgNotification>,
        channel: &str,
        origin: &str,
        items: &[PgWakeItem],
    ) {
        for payload in encode_coalesced_payloads(Some(origin), items, MAX_PG_NOTIFY_PAYLOAD_BYTES) {
            tx.send(RawPgNotification {
                channel: channel.to_owned(),
                payload,
            })
            .await
            .unwrap();
        }
    }

    fn test_listener_config() -> PgNotifyListenerConfig {
        PgNotifyListenerConfig {
            dsn: "postgres://mock".to_owned(),
            local_origin: Some("replica-a".to_owned()),
            base_backoff_ms: 5,
            max_backoff_ms: 20,
            jitter_seed: 42,
        }
    }

    #[tokio::test]
    async fn wakeup_bus_delivers_cross_replica_and_skips_self() {
        let (tx1, rx1) = mpsc::channel(16);
        let transport = Arc::new(MockPgNotifyTransport {
            outcomes: Mutex::new(VecDeque::from([
                ScriptedConnect::Fail(false),
                ScriptedConnect::Connected(rx1, Arc::new(AtomicBool::new(false))),
            ])),
        });
        let sink = Arc::new(RecordingSink::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (handle, join) = spawn_pg_notify_listener_with_transport(
            test_listener_config(),
            transport,
            Arc::clone(&sink) as Arc<dyn WakeupSink>,
            shutdown_rx,
        );

        let mut connected_rx = handle.subscribe_connected();
        tokio::time::timeout(Duration::from_secs(2), connected_rx.wait_for(|&c| c))
            .await
            .expect("connects after initial retry")
            .expect("watch open");
        assert_eq!((handle.conn_epoch(), handle.full_wakeup_count()), (1, 1));
        assert_eq!(sink.all_nodes.load(Ordering::Acquire), 1);
        assert_eq!(sink.all_ops.load(Ordering::Acquire), 1);
        assert_eq!(sink.all_ckpts.load(Ordering::Acquire), 1);
        assert_eq!(sink.all_tpls.load(Ordering::Acquire), 1);

        // Self-origin echo from replica-a MUST be skipped cleanly.
        send_encoded(
            &tx1,
            PG_NOTIFY_CHANNEL_NODE,
            "replica-a",
            &[PgWakeItem::Node("node-self".to_owned())],
        )
        .await;

        // Cross-replica node + volume delete + op/ckpt/tpl wakes from replica-b.
        let worker_wait = sink.parked_worker_notify.notified();
        tokio::pin!(worker_wait);
        worker_wait.as_mut().enable();
        let node_items = [
            PgWakeItem::Node("node-1".to_owned()),
            PgWakeItem::VolumeDelete {
                node_id: "node-1".to_owned(),
                tenant: "acme".to_owned(),
                volume_id: "vol-9".to_owned(),
            },
        ];
        send_encoded(&tx1, PG_NOTIFY_CHANNEL_NODE, "replica-b", &node_items).await;
        tokio::time::timeout(Duration::from_secs(1), worker_wait)
            .await
            .expect("worker woken by remote replica");

        let op_wait = sink.parked_op_notify.notified();
        tokio::pin!(op_wait);
        op_wait.as_mut().enable();
        send_encoded(
            &tx1,
            PG_NOTIFY_CHANNEL_OP,
            "replica-b",
            &[PgWakeItem::Operation("op-42".to_owned())],
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), op_wait)
            .await
            .expect("op waiter woken by remote replica");

        let ckpt = [PgWakeItem::Checkpoint {
            tenant: "acme".to_owned(),
            sandbox: "sb-1".to_owned(),
            checkpoint_id: "cp-1".to_owned(),
        }];
        let tpl = [PgWakeItem::Template {
            tenant: "acme".to_owned(),
            template_id: "tpl-1".to_owned(),
        }];
        send_encoded(&tx1, PG_NOTIFY_CHANNEL_CKPT, "replica-b", &ckpt).await;
        send_encoded(&tx1, PG_NOTIFY_CHANNEL_TPL, "replica-b", &tpl).await;

        for _ in 0..50 {
            if handle.notifications_received() >= 6 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(!sink.nodes.lock().unwrap().iter().any(|n| n == "node-self"));
        assert!(sink.nodes.lock().unwrap().iter().any(|n| n == "node-1"));
        assert_eq!(sink.volume_deletes.lock().unwrap().len(), 1);
        assert_eq!(sink.ops.lock().unwrap().as_slice(), &["op-42"]);
        assert_eq!(sink.ckpts.lock().unwrap().len(), 1);
        assert_eq!(sink.tpls.lock().unwrap().len(), 1);

        let _ = shutdown_tx.send(true);
        drop(tx1);
        tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("listener stops cleanly on shutdown")
            .expect("join ok");
    }

    #[tokio::test]
    async fn wakeup_bus_wakes_all_parked_waiters_on_reconnect() {
        let (tx1, rx1) = mpsc::channel(16);
        let (tx2, rx2) = mpsc::channel(16);
        let transport = Arc::new(MockPgNotifyTransport {
            outcomes: Mutex::new(VecDeque::from([
                ScriptedConnect::Connected(rx1, Arc::new(AtomicBool::new(false))),
                ScriptedConnect::Connected(rx2, Arc::new(AtomicBool::new(false))),
            ])),
        });
        let sink = Arc::new(RecordingSink::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = PgNotifyListenerConfig {
            dsn: "postgres://mock".to_owned(),
            local_origin: Some("replica-a".to_owned()),
            base_backoff_ms: 5,
            max_backoff_ms: 20,
            jitter_seed: 42,
        };
        let (handle, join) = spawn_pg_notify_listener_with_transport(
            cfg,
            transport,
            Arc::clone(&sink) as Arc<dyn WakeupSink>,
            shutdown_rx,
        );

        let mut connected_rx = handle.subscribe_connected();
        tokio::time::timeout(Duration::from_secs(2), connected_rx.wait_for(|&c| c))
            .await
            .expect("initial connect")
            .expect("watch open");
        assert_eq!(handle.conn_epoch(), 1);
        assert_eq!(handle.full_wakeup_count(), 1);

        // Simulate PG restart by dropping tx1 while a worker is parked.
        let reconnect_wait = sink.parked_worker_notify.notified();
        tokio::pin!(reconnect_wait);
        reconnect_wait.as_mut().enable();
        drop(tx1);
        tokio::time::timeout(Duration::from_secs(2), reconnect_wait)
            .await
            .expect("parked waiter woken by reconnect fail-safe full wakeup");
        for _ in 0..50 {
            if handle.conn_epoch() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(handle.conn_epoch(), 2);
        assert_eq!(handle.reconnect_count(), 1);
        assert!(handle.full_wakeup_count() >= 2);
        assert!(sink.all_nodes.load(Ordering::Acquire) >= 2);
        assert!(sink.all_ops.load(Ordering::Acquire) >= 2);

        drop(tx2);
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("listener stops cleanly on shutdown")
            .expect("join ok");
    }

    #[tokio::test]
    async fn wakeup_bus_recovers_from_ambiguous_connect_and_mpsc_overflow_via_full_wakeup() {
        let (tx1, rx1) = mpsc::channel(4);
        let overflow_flag = Arc::new(AtomicBool::new(false));
        let transport = Arc::new(MockPgNotifyTransport {
            outcomes: Mutex::new(VecDeque::from([
                // Ambiguous connect failure MUST trigger a fail-safe full wakeup immediately.
                ScriptedConnect::Fail(true),
                ScriptedConnect::Connected(rx1, Arc::clone(&overflow_flag)),
            ])),
        });
        let sink = Arc::new(RecordingSink::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let cfg = PgNotifyListenerConfig {
            dsn: "postgres://mock".to_owned(),
            local_origin: Some("replica-a".to_owned()),
            base_backoff_ms: 5,
            max_backoff_ms: 15,
            jitter_seed: 7,
        };
        let (handle, join) = spawn_pg_notify_listener_with_transport(
            cfg,
            transport,
            Arc::clone(&sink) as Arc<dyn WakeupSink>,
            shutdown_rx,
        );

        let mut connected_rx = handle.subscribe_connected();
        tokio::time::timeout(Duration::from_secs(2), connected_rx.wait_for(|&c| c))
            .await
            .expect("connects after ambiguous failure")
            .expect("watch open");

        // 1 full wakeup from Ambiguous failure + 1 full wakeup from SubscribeSucceeded = 2.
        assert!(handle.full_wakeup_count() >= 2);
        assert!(sink.all_nodes.load(Ordering::Acquire) >= 2);

        // Simulate channel saturation overflow followed by any frame -> triggers full wakeup.
        let before_full = handle.full_wakeup_count();
        overflow_flag.store(true, Ordering::Release);
        tx1.send(RawPgNotification {
            channel: PG_NOTIFY_CHANNEL_OP.to_owned(),
            payload: "@replica-b\nop-overflow".to_owned(),
        })
        .await
        .unwrap();
        // Send one more frame to ensure the loop iterates and drains the overflow flag.
        tx1.send(RawPgNotification {
            channel: PG_NOTIFY_CHANNEL_OP.to_owned(),
            payload: "@replica-b\nop-after".to_owned(),
        })
        .await
        .unwrap();

        for _ in 0..50 {
            if handle.full_wakeup_count() > before_full {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            handle.full_wakeup_count() > before_full,
            "mpsc overflow must trigger fail-safe full local wakeup"
        );

        drop(tx1);
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), join)
            .await
            .expect("clean shutdown")
            .expect("join ok");
    }

    #[test]
    fn coalesced_volume_delete_batches_stay_within_8kb_bound_and_dispatch_all_items() {
        let mut items = Vec::new();
        for i in 0..120 {
            items.push(PgWakeItem::VolumeDelete {
                node_id: format!("worker-node-{}", i % 4),
                tenant: format!("tenant-long-name-{i:03}"),
                volume_id: format!("vol-persistent-block-disk-{i:04}"),
            });
        }
        // Use a tight custom ceiling (512 bytes) to verify multi-chunk splitting.
        let payloads = encode_coalesced_payloads(Some("replica-b"), &items, 512);
        assert!(
            payloads.len() > 1,
            "must split into multiple bounded frames"
        );
        let sink = RecordingSink::default();
        for p in &payloads {
            assert!(p.len() <= 512);
            assert!(p.len() <= MAX_PG_NOTIFY_PAYLOAD_BYTES);
            let decoded =
                decode_pg_notify_payload(PG_NOTIFY_CHANNEL_NODE, p).expect("valid node frame");
            assert!(dispatch_decoded_batch(&decoded, Some("replica-a"), &sink));
        }
        assert_eq!(sink.volume_deletes.lock().unwrap().len(), 120);
    }
}
