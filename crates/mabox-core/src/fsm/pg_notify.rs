//! Pure Sans-I/O Active-Active Multi-Replica PostgreSQL `LISTEN/NOTIFY`
//! Cross-Replica Wakeup Bus FSM & Bounded Coalescing Codec (Issue #195,
//! `INV-S24`, `INV-L11`, mirrors `formal/ilvm/pg_notify_bus.ilvm`).
//!
//! Guarantees:
//! - Entering `Subscribed` advances monotonic `conn_epoch`, resets reconnect
//!   backoff to `0`, and emits [`PgNotifyBusEffect::WakeAllLocalWaiters`]
//!   strictly AFTER PG `LISTEN` registration succeeds so no parked waiter can
//!   remain silently wedged across a PostgreSQL restart or missed `NOTIFY`.
//! - Stale `SubscribeSucceeded`, `SubscribeFailed`, and `ConnectionDropped`
//!   events carrying an older `expected_epoch` are rejected fail-closed so
//!   concurrent reconnect races cannot tear down a newer live connection.
//! - Coalesced `pg_notify` payloads remain strictly bounded (`<= 7500` bytes,
//!   well below PostgreSQL's 8000-byte / 8 KiB limit), never contain NUL bytes,
//!   and degrade overflow bursts to a compact wildcard `*` wakeup rather than
//!   dropping signals.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// PostgreSQL `LISTEN/NOTIFY` channel waking long-polling worker nodes.
pub const PG_NOTIFY_CHANNEL_NODE: &str = "mabox_node_wake";
/// PostgreSQL `LISTEN/NOTIFY` channel waking `GET /v1/operation/{id}?wait_ms=...`
/// and `/v1/exec/{id}` waiters.
pub const PG_NOTIFY_CHANNEL_OP: &str = "mabox_op_wake";
/// PostgreSQL `LISTEN/NOTIFY` channel waking checkpoint waiters.
pub const PG_NOTIFY_CHANNEL_CKPT: &str = "mabox_ckpt_wake";
/// PostgreSQL `LISTEN/NOTIFY` channel waking template build waiters.
pub const PG_NOTIFY_CHANNEL_TPL: &str = "mabox_tpl_wake";

/// All four compact cross-replica wakeup channels subscribed by every
/// `NormalizedPostgresStore`-backed `mabox-control` replica.
pub const PG_NOTIFY_CHANNELS: [&str; 4] = [
    PG_NOTIFY_CHANNEL_NODE,
    PG_NOTIFY_CHANNEL_OP,
    PG_NOTIFY_CHANNEL_CKPT,
    PG_NOTIFY_CHANNEL_TPL,
];

/// Hard safety ceiling per `pg_notify` payload in UTF-8 bytes (strictly below
/// PostgreSQL's 8000-byte hard limit and 8 KiB).
pub const MAX_PG_NOTIFY_PAYLOAD_BYTES: usize = 7_500;
/// Default initial reconnect backoff in milliseconds.
pub const DEFAULT_RECONNECT_BASE_MS: u64 = 50;
/// Default maximum reconnect backoff ceiling in milliseconds.
pub const DEFAULT_RECONNECT_MAX_MS: u64 = 5_000;
/// Maximum exponent step used for reconnect backoff saturation.
pub const MAX_RECONNECT_BACKOFF_ATTEMPT: u32 = 8;

/// Logical wakeup channel routed over PostgreSQL `LISTEN/NOTIFY`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PgNotifyChannel {
    Node,
    Operation,
    Checkpoint,
    Template,
}

impl PgNotifyChannel {
    /// Returns the exact PostgreSQL `LISTEN/NOTIFY` channel identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => PG_NOTIFY_CHANNEL_NODE,
            Self::Operation => PG_NOTIFY_CHANNEL_OP,
            Self::Checkpoint => PG_NOTIFY_CHANNEL_CKPT,
            Self::Template => PG_NOTIFY_CHANNEL_TPL,
        }
    }

    /// Parses a PostgreSQL channel identifier into a [`PgNotifyChannel`].
    #[must_use]
    pub fn from_channel_name(name: &str) -> Option<Self> {
        match name {
            PG_NOTIFY_CHANNEL_NODE => Some(Self::Node),
            PG_NOTIFY_CHANNEL_OP => Some(Self::Operation),
            PG_NOTIFY_CHANNEL_CKPT => Some(Self::Checkpoint),
            PG_NOTIFY_CHANNEL_TPL => Some(Self::Template),
            _ => None,
        }
    }
}

/// One typed wakeup signal transported over a [`PgNotifyChannel`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PgWakeItem {
    /// Wake every locally parked waiter on this channel (used on burst overflow,
    /// pool-wide dispatches, and fail-safe recovery).
    Wildcard,
    /// Wake a specific worker node and mark its DB dispatch state dirty.
    Node(String),
    /// Cross-replica owner-node volume disk cleanup dispatch emitted on
    /// `DELETE /v1/volumes/{id}` for `BlockUblk` volumes.
    VolumeDelete {
        node_id: String,
        tenant: String,
        volume_id: String,
    },
    /// Wake waiters parked on a specific operation ID.
    Operation(String),
    /// Wake waiters parked on a specific `(tenant, sandbox, checkpoint_id)`.
    Checkpoint {
        tenant: String,
        sandbox: String,
        checkpoint_id: String,
    },
    /// Wake waiters parked on a specific `(tenant, template_id)`.
    Template { tenant: String, template_id: String },
}

/// Decoded batch received from a single PostgreSQL `NOTIFY` message.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DecodedPgNotifyBatch {
    pub channel: PgNotifyChannel,
    pub origin: Option<String>,
    pub items: Vec<PgWakeItem>,
}

fn is_safe_wire_token(raw: &str) -> bool {
    !raw.is_empty()
        && !raw
            .bytes()
            .any(|b| matches!(b, b'\0' | b'\n' | b'\r' | b'\t'))
}

fn encode_wake_item(item: &PgWakeItem) -> Option<String> {
    match item {
        PgWakeItem::Wildcard => Some("*".to_owned()),
        PgWakeItem::Node(node_id) => {
            if !is_safe_wire_token(node_id) || node_id.starts_with('@') || node_id == "*" {
                return None;
            }
            Some(format!("n:{node_id}"))
        }
        PgWakeItem::VolumeDelete {
            node_id,
            tenant,
            volume_id,
        } => {
            if !is_safe_wire_token(node_id)
                || !is_safe_wire_token(tenant)
                || !is_safe_wire_token(volume_id)
            {
                return None;
            }
            Some(format!("v:{node_id}\t{tenant}\t{volume_id}"))
        }
        PgWakeItem::Operation(op_id) => {
            if !is_safe_wire_token(op_id) || op_id.starts_with('@') || op_id == "*" {
                return None;
            }
            Some(op_id.clone())
        }
        PgWakeItem::Checkpoint {
            tenant,
            sandbox,
            checkpoint_id,
        } => {
            if !is_safe_wire_token(tenant)
                || !is_safe_wire_token(sandbox)
                || !is_safe_wire_token(checkpoint_id)
            {
                return None;
            }
            Some(format!("{tenant}\t{sandbox}\t{checkpoint_id}"))
        }
        PgWakeItem::Template {
            tenant,
            template_id,
        } => {
            if !is_safe_wire_token(tenant) || !is_safe_wire_token(template_id) {
                return None;
            }
            Some(format!("{tenant}\t{template_id}"))
        }
    }
}

fn push_wildcard_payload(payloads: &mut Vec<String>, prefix: &str, effective_limit: usize) {
    let mut wildcard_payload = String::with_capacity(prefix.len() + 1);
    wildcard_payload.push_str(prefix);
    wildcard_payload.push('*');
    if wildcard_payload.len() <= effective_limit {
        payloads.push(wildcard_payload);
    } else {
        payloads.push("*".to_owned());
    }
}

/// Encodes and coalesces a slice of [`PgWakeItem`]s into one or more bounded
/// PostgreSQL `pg_notify` payloads, guaranteeing every emitted payload is
/// strictly `<= max_bytes.min(MAX_PG_NOTIFY_PAYLOAD_BYTES)` bytes and contains
/// zero NUL bytes (`INV-S24`).
///
/// - Duplicate items are deterministically deduplicated.
/// - Pure wakeup targets (`Node`, `Operation`, `Checkpoint`, `Template`)
///   collapse to a single compact `*` wildcard payload if the deduplicated
///   batch exceeds `effective_limit`, so bursts NEVER exceed PostgreSQL's 8 KB
///   limit and NEVER drop wakeups.
/// - `VolumeDelete` items carry `(node_id, tenant, volume_id)` cleanup tuples
///   that cannot be reconstructed from `*`, so they are emitted in bounded chunks
///   (and never dropped unless a single item itself exceeds the byte budget,
///   which degrades to a `Node(node_id)` or `*` wake).
#[must_use]
pub fn encode_coalesced_payloads(
    origin: Option<&str>,
    items: &[PgWakeItem],
    max_bytes: usize,
) -> Vec<String> {
    if items.is_empty() {
        return Vec::new();
    }
    let effective_limit = max_bytes.clamp(16, MAX_PG_NOTIFY_PAYLOAD_BYTES);
    let prefix = origin
        .filter(|o| is_safe_wire_token(o) && o.len() <= 64)
        .map_or_else(String::new, |o| format!("@{o}\n"));

    let mut has_wildcard = false;
    let mut regular_lines: BTreeSet<String> = BTreeSet::new();
    let mut volume_delete_lines: BTreeSet<String> = BTreeSet::new();

    for item in items {
        match item {
            PgWakeItem::Wildcard => {
                has_wildcard = true;
            }
            PgWakeItem::VolumeDelete { .. } => {
                if let Some(encoded) = encode_wake_item(item) {
                    if prefix.len() + encoded.len() <= effective_limit {
                        volume_delete_lines.insert(encoded);
                    } else {
                        has_wildcard = true;
                    }
                } else {
                    has_wildcard = true;
                }
            }
            _ => {
                if let Some(encoded) = encode_wake_item(item) {
                    if prefix.len() + encoded.len() <= effective_limit {
                        regular_lines.insert(encoded);
                    } else {
                        has_wildcard = true;
                    }
                } else {
                    has_wildcard = true;
                }
            }
        }
    }

    let mut payloads = Vec::new();

    // Pack VolumeDelete items first into bounded chunks so none are lost.
    if !volume_delete_lines.is_empty() {
        let mut current = prefix.clone();
        let mut has_body = false;
        for line in volume_delete_lines {
            let needed = usize::from(has_body) + line.len();
            if has_body && current.len() + needed > effective_limit {
                payloads.push(current);
                current = String::new();
                current.clone_from(&prefix);
                has_body = false;
            }
            if has_body {
                current.push('\n');
            }
            current.push_str(&line);
            has_body = true;
        }
        if has_body {
            payloads.push(current);
        }
    }

    if has_wildcard {
        push_wildcard_payload(&mut payloads, &prefix, effective_limit);
        return payloads;
    }

    if regular_lines.is_empty() {
        return payloads;
    }

    // Try to coalesce all regular wakeup targets into a single bounded frame.
    let mut coalesced = prefix.clone();
    let mut has_body = false;
    let mut overflowed = false;
    for line in regular_lines {
        let needed = usize::from(has_body) + line.len();
        if coalesced.len() + needed > effective_limit {
            overflowed = true;
            break;
        }
        if has_body {
            coalesced.push('\n');
        }
        coalesced.push_str(&line);
        has_body = true;
    }

    if overflowed {
        push_wildcard_payload(&mut payloads, &prefix, effective_limit);
    } else if has_body {
        payloads.push(coalesced);
    }

    payloads
}

/// Decodes a raw PostgreSQL `NOTIFY` payload for `channel_name` into a typed
/// [`DecodedPgNotifyBatch`].
///
/// Unknown channels return `None`. For known channels, empty or unrecognized
/// lines fail safe to [`PgWakeItem::Wildcard`] so malformed or future-version
/// payloads never silently drop a wakeup.
#[must_use]
pub fn decode_pg_notify_payload(channel_name: &str, raw: &str) -> Option<DecodedPgNotifyBatch> {
    let channel = PgNotifyChannel::from_channel_name(channel_name)?;
    let mut origin: Option<String> = None;
    let mut items: Vec<PgWakeItem> = Vec::new();
    let mut seen_wildcard = false;

    for (idx, line) in raw.split('\n').enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if idx == 0
            && let Some(rest) = trimmed.strip_prefix('@')
        {
            if !rest.is_empty() {
                origin = Some(rest.to_owned());
            }
            continue;
        }
        if trimmed == "*" {
            seen_wildcard = true;
            continue;
        }
        let parsed = match channel {
            PgNotifyChannel::Node => {
                if let Some(rest) = trimmed.strip_prefix("v:") {
                    let mut parts = rest.split('\t');
                    match (parts.next(), parts.next(), parts.next(), parts.next()) {
                        (Some(node_id), Some(tenant), Some(volume_id), None)
                            if !node_id.is_empty()
                                && !tenant.is_empty()
                                && !volume_id.is_empty() =>
                        {
                            PgWakeItem::VolumeDelete {
                                node_id: node_id.to_owned(),
                                tenant: tenant.to_owned(),
                                volume_id: volume_id.to_owned(),
                            }
                        }
                        _ => PgWakeItem::Wildcard,
                    }
                } else if let Some(node_id) = trimmed.strip_prefix("n:") {
                    if node_id.is_empty() {
                        PgWakeItem::Wildcard
                    } else {
                        PgWakeItem::Node(node_id.to_owned())
                    }
                } else {
                    PgWakeItem::Node(trimmed.to_owned())
                }
            }
            PgNotifyChannel::Operation => PgWakeItem::Operation(trimmed.to_owned()),
            PgNotifyChannel::Checkpoint => {
                let mut parts = trimmed.split('\t');
                match (parts.next(), parts.next(), parts.next(), parts.next()) {
                    (Some(tenant), Some(sandbox), Some(checkpoint_id), None)
                        if !tenant.is_empty()
                            && !sandbox.is_empty()
                            && !checkpoint_id.is_empty() =>
                    {
                        PgWakeItem::Checkpoint {
                            tenant: tenant.to_owned(),
                            sandbox: sandbox.to_owned(),
                            checkpoint_id: checkpoint_id.to_owned(),
                        }
                    }
                    _ => PgWakeItem::Wildcard,
                }
            }
            PgNotifyChannel::Template => {
                let mut parts = trimmed.split('\t');
                match (parts.next(), parts.next(), parts.next()) {
                    (Some(tenant), Some(template_id), None)
                        if !tenant.is_empty() && !template_id.is_empty() =>
                    {
                        PgWakeItem::Template {
                            tenant: tenant.to_owned(),
                            template_id: template_id.to_owned(),
                        }
                    }
                    _ => PgWakeItem::Wildcard,
                }
            }
        };
        if parsed == PgWakeItem::Wildcard {
            seen_wildcard = true;
        } else {
            items.push(parsed);
        }
    }

    if seen_wildcard || items.is_empty() {
        // Preserve any explicit VolumeDelete items alongside Wildcard so cross-replica
        // disk cleanups are never dropped when combined with a wildcard wake.
        items.retain(|item| matches!(item, PgWakeItem::VolumeDelete { .. }));
        items.push(PgWakeItem::Wildcard);
    }

    Some(DecodedPgNotifyBatch {
        channel,
        origin,
        items,
    })
}

/// Computes a deterministic exponential backoff with +/-25% jitter strictly
/// clamped to `[1, max_ms]` (`INV-S24`).
#[must_use]
pub fn compute_reconnect_backoff_ms(
    attempt: u32,
    base_ms: u64,
    max_ms: u64,
    jitter_seed: u64,
) -> u64 {
    let safe_base = base_ms.max(1);
    let safe_max = max_ms.max(safe_base);
    let shift = attempt.min(MAX_RECONNECT_BACKOFF_ATTEMPT);
    let factor = 1_u64.checked_shl(shift).unwrap_or(u64::MAX);
    let raw = safe_base.saturating_mul(factor).min(safe_max);

    // Pure splitmix64 mixing for deterministic cross-replica thundering-herd spread.
    let mut z = jitter_seed
        .wrapping_add(u64::from(attempt).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;

    // Map `z` into `[75, 125]` percent of `raw`.
    let pct = 75_u64 + (z % 51);
    let jittered = raw.saturating_mul(pct) / 100;
    jittered.clamp(1, safe_max)
}

/// Lifecycle phase of a `mabox-control` replica's PostgreSQL `LISTEN` task.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PgNotifyConnPhase {
    #[default]
    Disconnected,
    Connecting,
    Subscribed,
    Stopped,
}

/// Gate controlling whether a disconnected listener may immediately reconnect
/// or must wait for jittered exponential backoff to elapse.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReconnectBackoffGate {
    #[default]
    Ready,
    Waiting,
}

/// Cross-replica durable PG work visibility progression.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CrossReplicaWorkState {
    #[default]
    Idle,
    CommittedInPg,
    Observed,
}

/// Local long-poll waiter state on the listening replica.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WaiterPollState {
    #[default]
    Active,
    Parked,
}

/// Ephemeral PostgreSQL `NOTIFY` delivery queue state for a live `LISTEN` link.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PendingNotifyQueue {
    #[default]
    Empty,
    Coalesced(u8),
    Wildcard,
}

/// Canonical pure Sans-I/O state of the PostgreSQL `LISTEN/NOTIFY` wakeup bus
/// (mirrors `formal/ilvm/pg_notify_bus.ilvm`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PgNotifyBusState {
    pub phase: PgNotifyConnPhase,
    pub conn_epoch: u64,
    pub reconnect_wakeup_epoch: u64,
    pub backoff_attempt: u32,
    pub max_backoff_attempt: u32,
    pub backoff_gate: ReconnectBackoffGate,
    pub work_state: CrossReplicaWorkState,
    pub waiter_state: WaiterPollState,
    pub local_dirty: bool,
    pub notify_queue: PendingNotifyQueue,
    pub max_coalesced_notifies: u8,
}

impl PgNotifyBusState {
    /// Creates a fresh disconnected wakeup bus state ready to connect immediately.
    #[must_use]
    pub const fn new(max_backoff_attempt: u32, max_coalesced_notifies: u8) -> Self {
        Self {
            phase: PgNotifyConnPhase::Disconnected,
            conn_epoch: 0,
            reconnect_wakeup_epoch: 0,
            backoff_attempt: 0,
            max_backoff_attempt,
            backoff_gate: ReconnectBackoffGate::Ready,
            work_state: CrossReplicaWorkState::Idle,
            waiter_state: WaiterPollState::Active,
            local_dirty: false,
            notify_queue: PendingNotifyQueue::Empty,
            max_coalesced_notifies,
        }
    }
}

impl Default for PgNotifyBusState {
    fn default() -> Self {
        Self::new(MAX_RECONNECT_BACKOFF_ATTEMPT, 16)
    }
}

/// Input events driving [`PgNotifyBusFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PgNotifyBusEvent {
    BackoffElapsed,
    BeginConnect,
    SubscribeSucceeded {
        expected_epoch: u64,
    },
    SubscribeFailed {
        expected_epoch: u64,
        ambiguous: bool,
    },
    ConnectionDropped {
        expected_epoch: u64,
    },
    RemoteCommitAndNotify,
    DeliverNotify,
    WaiterPollOrPark,
    LocalNotifyUnpark,
    Shutdown,
}

/// Declarative side-effect intents emitted by [`PgNotifyBusFsm`] for the async
/// `tokio-postgres` I/O shell to execute.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PgNotifyBusEffect {
    ConnectAndListen { attempt_epoch: u64 },
    WakeAllLocalWaiters { conn_epoch: u64 },
    WakeTargetedWaiters,
    ScheduleReconnectBackoff { attempt: u32 },
    ObserveCommittedWork,
    StopListener,
}

/// Deterministic rejection reasons for [`PgNotifyBusFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PgNotifyBusError {
    InvalidTransition,
    BackoffNotElapsed,
    StaleConnectionEpoch { expected: u64, actual: u64 },
    AlreadyStopped,
}

impl fmt::Display for PgNotifyBusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition => f.write_str("invalid pg_notify bus transition"),
            Self::BackoffNotElapsed => f.write_str("reconnect backoff timer has not elapsed"),
            Self::StaleConnectionEpoch { expected, actual } => {
                write!(
                    f,
                    "stale pg_notify connection epoch (expected {expected}, got {actual})"
                )
            }
            Self::AlreadyStopped => f.write_str("pg_notify bus is already stopped"),
        }
    }
}

impl std::error::Error for PgNotifyBusError {}

/// Pure Sans-I/O PostgreSQL `LISTEN/NOTIFY` wakeup bus state machine
/// (`INV-S24`, `INV-L11`).
pub struct PgNotifyBusFsm;

impl PureStateMachine for PgNotifyBusFsm {
    type State = PgNotifyBusState;
    type Event = PgNotifyBusEvent;
    type Effect = PgNotifyBusEffect;
    type Error = PgNotifyBusError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        if state.phase == PgNotifyConnPhase::Stopped {
            return Err(PgNotifyBusError::AlreadyStopped);
        }

        match *event {
            PgNotifyBusEvent::BackoffElapsed => {
                if state.phase != PgNotifyConnPhase::Disconnected
                    || state.backoff_gate == ReconnectBackoffGate::Ready
                {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                let mut next = *state;
                next.backoff_gate = ReconnectBackoffGate::Ready;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            PgNotifyBusEvent::BeginConnect => {
                if state.phase != PgNotifyConnPhase::Disconnected {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                if state.backoff_gate != ReconnectBackoffGate::Ready {
                    return Err(PgNotifyBusError::BackoffNotElapsed);
                }
                let mut next = *state;
                next.phase = PgNotifyConnPhase::Connecting;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PgNotifyBusEffect::ConnectAndListen {
                        attempt_epoch: state.conn_epoch,
                    }],
                })
            }
            PgNotifyBusEvent::SubscribeSucceeded { expected_epoch } => {
                if expected_epoch != state.conn_epoch {
                    return Err(PgNotifyBusError::StaleConnectionEpoch {
                        expected: state.conn_epoch,
                        actual: expected_epoch,
                    });
                }
                if state.phase != PgNotifyConnPhase::Connecting {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                let mut next = *state;
                let new_epoch = next.conn_epoch.saturating_add(1);
                next.conn_epoch = new_epoch;
                next.reconnect_wakeup_epoch = new_epoch;
                next.phase = PgNotifyConnPhase::Subscribed;
                next.backoff_attempt = 0;
                next.backoff_gate = ReconnectBackoffGate::Ready;
                // Fail-safe full local wakeup strictly AFTER LISTEN completes.
                next.local_dirty = true;
                next.waiter_state = WaiterPollState::Active;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PgNotifyBusEffect::WakeAllLocalWaiters {
                        conn_epoch: new_epoch,
                    }],
                })
            }
            PgNotifyBusEvent::SubscribeFailed {
                expected_epoch,
                ambiguous,
            } => {
                if expected_epoch != state.conn_epoch {
                    return Err(PgNotifyBusError::StaleConnectionEpoch {
                        expected: state.conn_epoch,
                        actual: expected_epoch,
                    });
                }
                if state.phase != PgNotifyConnPhase::Connecting {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                let mut next = *state;
                next.phase = PgNotifyConnPhase::Disconnected;
                next.notify_queue = PendingNotifyQueue::Empty;
                next.backoff_gate = ReconnectBackoffGate::Waiting;
                next.backoff_attempt = next
                    .backoff_attempt
                    .saturating_add(1)
                    .min(next.max_backoff_attempt);
                let mut effects = Vec::new();
                if ambiguous {
                    next.local_dirty = true;
                    next.waiter_state = WaiterPollState::Active;
                    effects.push(PgNotifyBusEffect::WakeAllLocalWaiters {
                        conn_epoch: next.conn_epoch,
                    });
                }
                effects.push(PgNotifyBusEffect::ScheduleReconnectBackoff {
                    attempt: next.backoff_attempt,
                });
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            PgNotifyBusEvent::ConnectionDropped { expected_epoch } => {
                if expected_epoch != state.conn_epoch {
                    return Err(PgNotifyBusError::StaleConnectionEpoch {
                        expected: state.conn_epoch,
                        actual: expected_epoch,
                    });
                }
                if state.phase != PgNotifyConnPhase::Subscribed {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                let mut next = *state;
                next.phase = PgNotifyConnPhase::Disconnected;
                next.notify_queue = PendingNotifyQueue::Empty;
                next.backoff_gate = ReconnectBackoffGate::Waiting;
                next.backoff_attempt = next
                    .backoff_attempt
                    .saturating_add(1)
                    .min(next.max_backoff_attempt);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PgNotifyBusEffect::ScheduleReconnectBackoff {
                        attempt: next.backoff_attempt,
                    }],
                })
            }
            PgNotifyBusEvent::RemoteCommitAndNotify => {
                let mut next = *state;
                if next.work_state == CrossReplicaWorkState::Idle {
                    next.work_state = CrossReplicaWorkState::CommittedInPg;
                }
                if next.phase == PgNotifyConnPhase::Subscribed {
                    next.notify_queue = match next.notify_queue {
                        PendingNotifyQueue::Empty => {
                            if next.max_coalesced_notifies == 0 {
                                PendingNotifyQueue::Wildcard
                            } else {
                                PendingNotifyQueue::Coalesced(1)
                            }
                        }
                        PendingNotifyQueue::Coalesced(count)
                            if count < next.max_coalesced_notifies =>
                        {
                            PendingNotifyQueue::Coalesced(count.saturating_add(1))
                        }
                        PendingNotifyQueue::Coalesced(_) | PendingNotifyQueue::Wildcard => {
                            PendingNotifyQueue::Wildcard
                        }
                    };
                }
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            PgNotifyBusEvent::DeliverNotify => {
                if state.phase != PgNotifyConnPhase::Subscribed
                    || state.notify_queue == PendingNotifyQueue::Empty
                {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                let mut next = *state;
                let effect = match next.notify_queue {
                    PendingNotifyQueue::Wildcard => {
                        next.notify_queue = PendingNotifyQueue::Empty;
                        PgNotifyBusEffect::WakeAllLocalWaiters {
                            conn_epoch: next.conn_epoch,
                        }
                    }
                    PendingNotifyQueue::Coalesced(count) => {
                        next.notify_queue = if count <= 1 {
                            PendingNotifyQueue::Empty
                        } else {
                            PendingNotifyQueue::Coalesced(count - 1)
                        };
                        PgNotifyBusEffect::WakeTargetedWaiters
                    }
                    PendingNotifyQueue::Empty => return Err(PgNotifyBusError::InvalidTransition),
                };
                next.local_dirty = true;
                next.waiter_state = WaiterPollState::Active;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![effect],
                })
            }
            PgNotifyBusEvent::WaiterPollOrPark => {
                if state.waiter_state == WaiterPollState::Parked {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                let mut next = *state;
                next.local_dirty = false;
                if next.work_state == CrossReplicaWorkState::Idle {
                    next.waiter_state = WaiterPollState::Parked;
                    Ok(StepOutcome {
                        state: next,
                        effects: Vec::new(),
                    })
                } else {
                    next.work_state = CrossReplicaWorkState::Observed;
                    next.waiter_state = WaiterPollState::Active;
                    Ok(StepOutcome {
                        state: next,
                        effects: vec![PgNotifyBusEffect::ObserveCommittedWork],
                    })
                }
            }
            PgNotifyBusEvent::LocalNotifyUnpark => {
                if state.waiter_state != WaiterPollState::Parked || !state.local_dirty {
                    return Err(PgNotifyBusError::InvalidTransition);
                }
                let mut next = *state;
                next.waiter_state = WaiterPollState::Active;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            PgNotifyBusEvent::Shutdown => {
                let mut next = *state;
                next.phase = PgNotifyConnPhase::Stopped;
                next.notify_queue = PendingNotifyQueue::Empty;
                next.local_dirty = true;
                next.waiter_state = WaiterPollState::Active;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![
                        PgNotifyBusEffect::WakeAllLocalWaiters {
                            conn_epoch: next.conn_epoch,
                        },
                        PgNotifyBusEffect::StopListener,
                    ],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.reconnect_wakeup_epoch > state.conn_epoch {
            return Err("INV-S24: reconnect_wakeup_epoch exceeded conn_epoch");
        }
        if state.backoff_attempt > state.max_backoff_attempt {
            return Err("INV-S24: reconnect backoff attempt exceeded bound");
        }
        if let PendingNotifyQueue::Coalesced(count) = state.notify_queue
            && (count == 0 || count > state.max_coalesced_notifies)
        {
            return Err("INV-S24: pending coalesced notifies out of valid range");
        }
        match state.phase {
            PgNotifyConnPhase::Subscribed => {
                if state.conn_epoch == 0 || state.reconnect_wakeup_epoch != state.conn_epoch {
                    return Err(
                        "INV-S24: Subscribed connection missing fail-safe full local wakeup at current epoch",
                    );
                }
                if state.backoff_attempt != 0 {
                    return Err("INV-S24: Subscribed connection must reset backoff_attempt to 0");
                }
                if state.work_state == CrossReplicaWorkState::CommittedInPg
                    && state.waiter_state == WaiterPollState::Parked
                    && state.notify_queue == PendingNotifyQueue::Empty
                    && !state.local_dirty
                {
                    return Err(
                        "INV-S24: parked waiter silently wedged while Subscribed with committed PG work",
                    );
                }
            }
            PgNotifyConnPhase::Disconnected | PgNotifyConnPhase::Connecting => {
                if state.notify_queue != PendingNotifyQueue::Empty {
                    return Err("INV-S24: unsubscribed listener cannot hold live PG NOTIFY frames");
                }
            }
            PgNotifyConnPhase::Stopped => {
                if state.waiter_state == WaiterPollState::Parked {
                    return Err("INV-S24: Stopped listener must wake all parked waiters");
                }
                if state.notify_queue != PendingNotifyQueue::Empty {
                    return Err("INV-S24: Stopped listener must clear notify queue");
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn exhaustive_bfs_pg_notify_bus_fsm_invariants() {
        let initial = PgNotifyBusState::new(2, 2);
        let actions = |state: &PgNotifyBusState| -> Vec<PgNotifyBusEvent> {
            let mut evs = vec![
                PgNotifyBusEvent::BackoffElapsed,
                PgNotifyBusEvent::SubscribeSucceeded {
                    expected_epoch: state.conn_epoch,
                },
                PgNotifyBusEvent::SubscribeFailed {
                    expected_epoch: state.conn_epoch,
                    ambiguous: false,
                },
                PgNotifyBusEvent::SubscribeFailed {
                    expected_epoch: state.conn_epoch,
                    ambiguous: true,
                },
                PgNotifyBusEvent::RemoteCommitAndNotify,
                PgNotifyBusEvent::DeliverNotify,
                PgNotifyBusEvent::WaiterPollOrPark,
                PgNotifyBusEvent::LocalNotifyUnpark,
                PgNotifyBusEvent::Shutdown,
            ];
            // Bound fault-injection / reconnect epochs to 2 for finite exhaustive exploration.
            if state.conn_epoch < 2 {
                evs.push(PgNotifyBusEvent::BeginConnect);
                evs.push(PgNotifyBusEvent::ConnectionDropped {
                    expected_epoch: state.conn_epoch,
                });
            }
            // Adversarial stale-epoch events must always be rejected without breaking invariants.
            if state.conn_epoch > 0 {
                evs.push(PgNotifyBusEvent::ConnectionDropped {
                    expected_epoch: state.conn_epoch - 1,
                });
                evs.push(PgNotifyBusEvent::SubscribeSucceeded {
                    expected_epoch: state.conn_epoch - 1,
                });
            }
            evs
        };

        let report =
            bfs_verify::<PgNotifyBusFsm, _>(initial, actions, 20_000).expect("PG notify BFS holds");
        assert!(!report.truncated, "BFS must exhaustively finish");
        assert!(report.states_explored >= 100);
        assert!(report.rejected_transitions > 0);
    }

    #[test]
    fn negative_anti_vacuity_catches_wedged_waiter_and_oversized_payload() {
        // 1. Subscribed with committed PG work + parked waiter + zero wakeups MUST fail INV-S24.
        let wedged = PgNotifyBusState {
            phase: PgNotifyConnPhase::Subscribed,
            conn_epoch: 1,
            reconnect_wakeup_epoch: 1,
            backoff_attempt: 0,
            max_backoff_attempt: 2,
            backoff_gate: ReconnectBackoffGate::Ready,
            work_state: CrossReplicaWorkState::CommittedInPg,
            waiter_state: WaiterPollState::Parked,
            local_dirty: false,
            notify_queue: PendingNotifyQueue::Empty,
            max_coalesced_notifies: 2,
        };
        assert!(PgNotifyBusFsm::check_invariants(&wedged).is_err());

        // 2. Subscribed without running fail-safe wakeup for current conn_epoch MUST fail INV-S24.
        let missing_reconnect_wake = PgNotifyBusState {
            phase: PgNotifyConnPhase::Subscribed,
            conn_epoch: 2,
            reconnect_wakeup_epoch: 1,
            backoff_attempt: 0,
            max_backoff_attempt: 2,
            backoff_gate: ReconnectBackoffGate::Ready,
            work_state: CrossReplicaWorkState::Idle,
            waiter_state: WaiterPollState::Active,
            local_dirty: false,
            notify_queue: PendingNotifyQueue::Empty,
            max_coalesced_notifies: 2,
        };
        assert!(PgNotifyBusFsm::check_invariants(&missing_reconnect_wake).is_err());

        // 3. Disconnected state holding live queued notifies MUST fail INV-S24.
        let stale_queue = PgNotifyBusState {
            phase: PgNotifyConnPhase::Disconnected,
            notify_queue: PendingNotifyQueue::Coalesced(1),
            ..PgNotifyBusState::new(2, 2)
        };
        assert!(PgNotifyBusFsm::check_invariants(&stale_queue).is_err());

        // 4. Stale connection epoch drop is rejected fail-closed.
        let live = PgNotifyBusState {
            phase: PgNotifyConnPhase::Subscribed,
            conn_epoch: 3,
            reconnect_wakeup_epoch: 3,
            backoff_attempt: 0,
            max_backoff_attempt: 4,
            backoff_gate: ReconnectBackoffGate::Ready,
            work_state: CrossReplicaWorkState::Idle,
            waiter_state: WaiterPollState::Active,
            local_dirty: true,
            notify_queue: PendingNotifyQueue::Empty,
            max_coalesced_notifies: 4,
        };
        assert_eq!(
            PgNotifyBusFsm::step(
                &live,
                &PgNotifyBusEvent::ConnectionDropped { expected_epoch: 2 }
            ),
            Err(PgNotifyBusError::StaleConnectionEpoch {
                expected: 3,
                actual: 2
            })
        );

        // 5. Burst of 1,000 node wakes strictly bounds payload <= MAX_PG_NOTIFY_PAYLOAD_BYTES
        //    (< 8 KB) by degrading cleanly to wildcard `*`.
        let burst: Vec<PgWakeItem> = (0..1_000)
            .map(|i| PgWakeItem::Node(format!("worker-node-very-long-name-{i:04}")))
            .collect();
        let payloads =
            encode_coalesced_payloads(Some("rep-a"), &burst, MAX_PG_NOTIFY_PAYLOAD_BYTES);
        assert_eq!(payloads.len(), 1);
        assert!(payloads[0].len() <= MAX_PG_NOTIFY_PAYLOAD_BYTES);
        assert!(payloads[0].len() < 8_192);
        let decoded =
            decode_pg_notify_payload(PG_NOTIFY_CHANNEL_NODE, &payloads[0]).expect("decoded");
        assert_eq!(decoded.origin.as_deref(), Some("rep-a"));
        assert_eq!(decoded.items, vec![PgWakeItem::Wildcard]);
    }

    #[test]
    fn coalesced_codec_roundtrips_all_channels_and_volume_deletes() {
        // Node wakes deduplicate and coexist cleanly with VolumeDelete dispatches.
        let items = vec![
            PgWakeItem::Node("node-a".to_owned()),
            PgWakeItem::Node("node-a".to_owned()),
            PgWakeItem::Node("node-b".to_owned()),
            PgWakeItem::VolumeDelete {
                node_id: "node-a".to_owned(),
                tenant: "acme".to_owned(),
                volume_id: "vol-1".to_owned(),
            },
        ];
        let payloads =
            encode_coalesced_payloads(Some("replica-1"), &items, MAX_PG_NOTIFY_PAYLOAD_BYTES);
        assert_eq!(payloads.len(), 2);
        let mut decoded_all = Vec::new();
        for p in &payloads {
            assert!(p.len() <= MAX_PG_NOTIFY_PAYLOAD_BYTES);
            assert!(!p.as_bytes().contains(&0));
            let batch = decode_pg_notify_payload(PG_NOTIFY_CHANNEL_NODE, p).expect("node batch");
            assert_eq!(batch.origin.as_deref(), Some("replica-1"));
            decoded_all.extend(batch.items);
        }
        assert!(decoded_all.contains(&PgWakeItem::Node("node-a".to_owned())));
        assert!(decoded_all.contains(&PgWakeItem::Node("node-b".to_owned())));
        assert!(decoded_all.contains(&PgWakeItem::VolumeDelete {
            node_id: "node-a".to_owned(),
            tenant: "acme".to_owned(),
            volume_id: "vol-1".to_owned(),
        }));

        // Checkpoint & template & operation channels roundtrip cleanly.
        let ckpt_payloads = encode_coalesced_payloads(
            Some("r2"),
            &[PgWakeItem::Checkpoint {
                tenant: "t1".to_owned(),
                sandbox: "sb1".to_owned(),
                checkpoint_id: "cp1".to_owned(),
            }],
            MAX_PG_NOTIFY_PAYLOAD_BYTES,
        );
        let ckpt_decoded =
            decode_pg_notify_payload(PG_NOTIFY_CHANNEL_CKPT, &ckpt_payloads[0]).expect("ckpt");
        assert_eq!(
            ckpt_decoded.items,
            vec![PgWakeItem::Checkpoint {
                tenant: "t1".to_owned(),
                sandbox: "sb1".to_owned(),
                checkpoint_id: "cp1".to_owned(),
            }]
        );

        let tpl_payloads = encode_coalesced_payloads(
            None,
            &[PgWakeItem::Template {
                tenant: "t1".to_owned(),
                template_id: "tpl-py".to_owned(),
            }],
            MAX_PG_NOTIFY_PAYLOAD_BYTES,
        );
        let tpl_decoded =
            decode_pg_notify_payload(PG_NOTIFY_CHANNEL_TPL, &tpl_payloads[0]).expect("tpl");
        assert_eq!(tpl_decoded.origin, None);
        assert_eq!(
            tpl_decoded.items,
            vec![PgWakeItem::Template {
                tenant: "t1".to_owned(),
                template_id: "tpl-py".to_owned(),
            }]
        );

        let op_payloads = encode_coalesced_payloads(
            Some("r3"),
            &[
                PgWakeItem::Operation("op-1".to_owned()),
                PgWakeItem::Operation("op-2".to_owned()),
            ],
            MAX_PG_NOTIFY_PAYLOAD_BYTES,
        );
        let op_decoded =
            decode_pg_notify_payload(PG_NOTIFY_CHANNEL_OP, &op_payloads[0]).expect("op");
        assert_eq!(
            op_decoded.items,
            vec![
                PgWakeItem::Operation("op-1".to_owned()),
                PgWakeItem::Operation("op-2".to_owned()),
            ]
        );

        // Unknown channel returns None; malformed line fails safe to Wildcard.
        assert!(decode_pg_notify_payload("unknown_chan", "abc").is_none());
        let malformed = decode_pg_notify_payload(PG_NOTIFY_CHANNEL_CKPT, "bad-no-tabs").unwrap();
        assert_eq!(malformed.items, vec![PgWakeItem::Wildcard]);
    }

    #[test]
    fn deterministic_jittered_backoff_stays_within_bounds_and_spreads_across_seeds() {
        let mut seen_attempt_0 = BTreeSet::new();
        for seed in 0_u64..32 {
            let d0 = compute_reconnect_backoff_ms(0, 100, 5_000, seed);
            assert!((75..=125).contains(&d0), "d0={d0} out of +/-25% jitter");
            seen_attempt_0.insert(d0);

            let d_high = compute_reconnect_backoff_ms(20, 100, 5_000, seed);
            assert!(
                (3_750..=5_000).contains(&d_high),
                "d_high={d_high} must clamp at max_ms"
            );
        }
        assert!(
            seen_attempt_0.len() >= 8,
            "jitter must spread reconnects across seeds"
        );
    }
}
