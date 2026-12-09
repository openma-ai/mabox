//! Pure Sans-I/O Protocol-Aware Connection Parking FSM (`INV-S8`, `INV-L3`,
//! `ProxyTunnelResumeDrain.tla`, Issue #95).
//!
//! Models two protocol-aware connection parking lifecycles in `mabox-edge-proxy`:
//!
//! 1. **[`WsParkingFsm`] (RFC 6455 WebSocket Hibernation)**:
//!    - Only parks at clean, non-fragmented message boundaries (`WsFramingBoundary::Clean`);
//!      strictly forbids parking mid-fragmented message (`WsParkingPhase::FragmentedFrame`).
//!    - While `Parked`, natively answers client `Ping` frames with unmasked server `Pong`
//!      (when `proxy_ws_ping_pong == true`) with **zero backend wake**.
//!    - Client `Close`, TCP `FIN`/disconnect, oversized wake payload (`> max_wake_buffer_bytes`),
//!      or edge drain while `Parked` immediately cleans up proxy state with **zero backend wake**.
//!    - Parked connections never emit `recent_activity` heartbeats (`emits_active_heartbeat() == false`),
//!      allowing the backend sandbox to transition fully to `SandboxState::Paused`; an incoming
//!      bounded wake frame immediately transitions to `Waking { buffered_bytes }`, registers
//!      activity (`emits_active_heartbeat() == true`), and triggers coalesced auto-resume.
//!
//! 2. **[`PgParkingFsm`] (PostgreSQL v3 Wire-Protocol Idle-Session Hold)**:
//!    - Tracks backend `ReadyForQuery ('Z')` transaction-readiness status bytes:
//!      `'I'` ([`PgTxReadiness::IdleOutsideTx`]), `'T'` ([`PgTxReadiness::InTransaction`]),
//!      and `'E'` ([`PgTxReadiness::FailedTransaction`]), plus optional session-purity
//!      tracking ([`PgSessionPurity::DirtySession`]) for named `Parse` / `SET` caveats.
//!    - Strictly forbids parking in `'T'`, `'E'`, or mid-query [`PgTxReadiness::InFlightOrStartup`];
//!      parking ONLY engages at a clean `'I'` boundary.
//!    - Client `Terminate ('X')`, TCP `FIN`/disconnect, oversized wake query, or edge drain
//!      while `Parked` tears down cleanly with **zero backend wake**.
//!    - Bounded wake queries (`Query 'Q'`, `Parse 'P'`, extended query messages) transition
//!      `Parked -> Waking { buffered_bytes }`, register activity immediately, wake & replay
//!      the backend PG startup handshake, and flush seamlessly on `UpstreamReattached`.
//!
//! Zero I/O, zero wall clock, zero RNG, zero async, zero locks, zero `unsafe`.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default idle duration (milliseconds) at a clean protocol boundary before
/// `mabox-edge-proxy` detaches the upstream socket and parks the client socket.
pub const DEFAULT_IDLE_PARK_TIMEOUT_MS: u64 = 30_000;

/// Default hard upper bound (bytes) on client wake-triggering payload buffered
/// per parked connection while waking a paused backend sandbox (64 KiB).
pub const DEFAULT_MAX_WAKE_BUFFER_BYTES: usize = 65_536;

/// Maximum configurable per-connection wake buffer ceiling (4 MiB) so
/// misconfiguration cannot amplify edge proxy memory consumption.
pub const MAX_ALLOWED_WAKE_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Default HTTP header attached to upstream WebSocket reconnect upgrades
/// carrying the HMAC-SHA256 signed session resume token.
pub const DEFAULT_RESUME_SESSION_HEADER: &str = "X-Mabox-Resume-Session";

const fn default_idle_park_timeout_ms() -> u64 {
    DEFAULT_IDLE_PARK_TIMEOUT_MS
}

const fn default_max_wake_buffer_bytes() -> usize {
    DEFAULT_MAX_WAKE_BUFFER_BYTES
}

const fn default_proxy_ws_ping_pong() -> bool {
    true
}

/// Protocol-aware connection parking mode configured on an `ADR-014` Service
/// revision or sandbox ingress route.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionParkingMode {
    /// Connection parking disabled (standard transparent TCP/WS passthrough).
    #[default]
    Disabled,
    /// RFC 6455 WebSocket Hibernation with clean frame-boundary parking,
    /// optional proxy Ping/Pong replies, and signed session resume headers.
    WebsocketHibernation,
    /// PostgreSQL v3 wire-protocol idle-session hold engaging strictly at
    /// `ReadyForQuery('I')` boundaries outside open transactions.
    Postgres,
}

impl ConnectionParkingMode {
    /// Returns `true` iff connection parking is disabled.
    #[must_use]
    pub const fn is_disabled(self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// Returns `true` iff connection parking is active for a supported protocol.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !self.is_disabled()
    }

    /// Returns the canonical `snake_case` wire label for this mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::WebsocketHibernation => "websocket_hibernation",
            Self::Postgres => "postgres",
        }
    }
}

/// Declarative per-service / per-revision protocol-aware connection parking
/// configuration (backward-compatible via `#[serde(default)]`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ConnectionParkingConfig {
    /// Protocol-specific parking strategy (`disabled` by default).
    #[serde(default)]
    pub mode: ConnectionParkingMode,
    /// Idle period (ms) at a clean protocol boundary before parking.
    #[serde(default = "default_idle_park_timeout_ms")]
    pub idle_park_timeout_ms: u64,
    /// Strict byte ceiling for buffered wake-triggering client frames/queries.
    #[serde(default = "default_max_wake_buffer_bytes")]
    pub max_wake_buffer_bytes: usize,
    /// Whether `mabox-edge-proxy` natively answers RFC 6455 `Ping` with `Pong`
    /// while a WebSocket connection is parked (without waking the backend).
    #[serde(default = "default_proxy_ws_ping_pong")]
    pub proxy_ws_ping_pong: bool,
    /// Optional custom HTTP header name for the HMAC-signed WebSocket session
    /// resume token (defaults to `X-Mabox-Resume-Session`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_session_header: Option<String>,
}

impl Default for ConnectionParkingConfig {
    fn default() -> Self {
        Self {
            mode: ConnectionParkingMode::Disabled,
            idle_park_timeout_ms: DEFAULT_IDLE_PARK_TIMEOUT_MS,
            max_wake_buffer_bytes: DEFAULT_MAX_WAKE_BUFFER_BYTES,
            proxy_ws_ping_pong: true,
            resume_session_header: None,
        }
    }
}

impl ConnectionParkingConfig {
    /// Returns `true` when parking is disabled.
    #[must_use]
    pub const fn is_disabled(&self) -> bool {
        self.mode.is_disabled()
    }

    /// Returns `true` when every field equals [`Self::default`] (used to omit
    /// untouched config from serialized wire JSON for backward compatibility).
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// Returns the effective HTTP header name carrying the signed WebSocket
    /// session resume token.
    #[must_use]
    pub fn effective_resume_header(&self) -> &str {
        self.resume_session_header
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or(DEFAULT_RESUME_SESSION_HEADER)
    }

    /// Validates timeout, wake buffer ceiling, and optional header syntax.
    ///
    /// # Errors
    ///
    /// Returns a static error reason if any bound or header token is invalid.
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(raw_header) = self.resume_session_header.as_deref()
            && !is_valid_http_header_name(raw_header)
        {
            return Err("connection_parking.resume_session_header must be a valid HTTP token");
        }
        if self.mode.is_disabled() {
            return Ok(());
        }
        if self.idle_park_timeout_ms == 0 {
            return Err("connection_parking.idle_park_timeout_ms must be > 0 when enabled");
        }
        if self.max_wake_buffer_bytes == 0
            || self.max_wake_buffer_bytes > MAX_ALLOWED_WAKE_BUFFER_BYTES
        {
            return Err(
                "connection_parking.max_wake_buffer_bytes must be within 1..=4_194_304 when enabled",
            );
        }
        Ok(())
    }
}

/// Validates an RFC 9110 §5.6.2 HTTP field-name token (forbids CRLF, colon,
/// whitespace, control chars, or empty/overlong names).
#[must_use]
pub fn is_valid_http_header_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Pure pause-vs-wake activity signaling gate: parked connections NEVER count
/// toward active sandbox heartbeats, whereas active or waking connections
/// immediately signal activity and cancel autopause races.
#[must_use]
pub const fn should_emit_activity_heartbeat(
    active_non_parked_connections: u64,
    waking_connections: u64,
) -> bool {
    active_non_parked_connections > 0 || waking_connections > 0
}

// ===========================================================================
// 1. WebSocket Hibernation Pure Sans-I/O FSM (`WsParkingFsm`)
// ===========================================================================

/// Tracks whether either side of an RFC 6455 WebSocket stream is currently in
/// the middle of a multi-frame fragmented message (`FIN == 0`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum WsFramingBoundary {
    /// Both directions are at a clean message boundary (`FIN == 1` on last data frame).
    #[default]
    Clean,
    /// Client sent a non-final data frame (`FIN == 0`) and has not yet finished it.
    ClientFragmented,
    /// Upstream server sent a non-final data frame (`FIN == 0`) and has not yet finished it.
    ServerFragmented,
    /// Both client and server have unfinished fragmented messages in flight.
    BothFragmented,
}

impl WsFramingBoundary {
    /// Returns `true` iff neither direction is mid-fragmented message.
    #[must_use]
    pub const fn is_clean(self) -> bool {
        matches!(self, Self::Clean)
    }

    /// Returns `true` iff the client direction currently has a fragmented message open.
    #[must_use]
    pub const fn is_client_fragmented(self) -> bool {
        matches!(self, Self::ClientFragmented | Self::BothFragmented)
    }

    /// Returns `true` iff the server direction currently has a fragmented message open.
    #[must_use]
    pub const fn is_server_fragmented(self) -> bool {
        matches!(self, Self::ServerFragmented | Self::BothFragmented)
    }

    const fn set_client_fragmented(self, fragmented: bool) -> Self {
        match (fragmented, self.is_server_fragmented()) {
            (false, false) => Self::Clean,
            (true, false) => Self::ClientFragmented,
            (false, true) => Self::ServerFragmented,
            (true, true) => Self::BothFragmented,
        }
    }

    const fn set_server_fragmented(self, fragmented: bool) -> Self {
        match (self.is_client_fragmented(), fragmented) {
            (false, false) => Self::Clean,
            (true, false) => Self::ClientFragmented,
            (false, true) => Self::ServerFragmented,
            (true, true) => Self::BothFragmented,
        }
    }
}

/// Lifecycle phase of a hibernatable RFC 6455 WebSocket connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WsParkingPhase {
    /// Attached to upstream backend at a clean message boundary (eligible to park on idle).
    Active,
    /// Attached to upstream backend mid-fragmented WebSocket frame (parking strictly forbidden).
    FragmentedFrame,
    /// Upstream detached (0 backend RAM/CPU, 0 active heartbeat); client socket held in proxy.
    Parked,
    /// Bounded client wake payload buffered (`<= max_wake_buffer_bytes`); waking backend.
    Waking { buffered_bytes: usize },
    /// Terminal closed phase (all buffers released, zero parked slot leak).
    Closed,
}

/// Pure Sans-I/O state of one hibernatable WebSocket connection (`INV-S8`, `INV-L3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct WsParkingState {
    pub phase: WsParkingPhase,
    pub framing: WsFramingBoundary,
    pub max_wake_buffer_bytes: usize,
    pub proxy_ws_ping_pong: bool,
    pub wake_triggers: u32,
}

impl WsParkingState {
    /// Creates an initially active WebSocket connection at a clean frame boundary.
    #[must_use]
    pub fn new(max_wake_buffer_bytes: usize, proxy_ws_ping_pong: bool) -> Self {
        Self {
            phase: WsParkingPhase::Active,
            framing: WsFramingBoundary::Clean,
            max_wake_buffer_bytes: max_wake_buffer_bytes.max(1),
            proxy_ws_ping_pong,
            wake_triggers: 0,
        }
    }

    /// Returns `true` iff this connection currently keeps the backend sandbox
    /// marked active (`false` while `Parked` or `Closed`; `true` on `Active`,
    /// `FragmentedFrame`, and `Waking`).
    #[must_use]
    pub const fn emits_active_heartbeat(&self) -> bool {
        matches!(
            self.phase,
            WsParkingPhase::Active
                | WsParkingPhase::FragmentedFrame
                | WsParkingPhase::Waking { .. }
        )
    }

    /// Returns `true` iff an upstream backend `MuxStream` is currently attached.
    #[must_use]
    pub const fn upstream_attached(&self) -> bool {
        matches!(
            self.phase,
            WsParkingPhase::Active | WsParkingPhase::FragmentedFrame
        )
    }

    /// Returns `true` iff this connection is currently parked in proxy memory.
    #[must_use]
    pub const fn is_parked(&self) -> bool {
        matches!(self.phase, WsParkingPhase::Parked)
    }

    /// Returns `true` iff parking is safe right now (attached + clean frame boundary).
    #[must_use]
    pub const fn can_park(&self) -> bool {
        matches!(self.phase, WsParkingPhase::Active) && self.framing.is_clean()
    }

    /// Returns the number of wake-triggering client bytes currently buffered.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        match self.phase {
            WsParkingPhase::Waking { buffered_bytes } => buffered_bytes,
            WsParkingPhase::Active
            | WsParkingPhase::FragmentedFrame
            | WsParkingPhase::Parked
            | WsParkingPhase::Closed => 0,
        }
    }

    /// Verifies all WebSocket hibernation safety invariants.
    ///
    /// # Errors
    ///
    /// Returns a static invariant label if any safety property is violated.
    pub const fn check_invariants(&self) -> Result<(), &'static str> {
        if self.max_wake_buffer_bytes == 0 {
            return Err("WsMaxWakeBufferPositive");
        }
        match self.phase {
            WsParkingPhase::Active => {
                if !self.framing.is_clean() {
                    return Err("WsActiveRequiresCleanFraming");
                }
            }
            WsParkingPhase::FragmentedFrame => {
                if self.framing.is_clean() {
                    return Err("WsFragmentedRequiresNonCleanFraming");
                }
            }
            WsParkingPhase::Parked => {
                if !self.framing.is_clean() {
                    return Err("WsParkedRequiresCleanFrameBoundary");
                }
                if self.emits_active_heartbeat() {
                    return Err("WsParkedMustNotEmitHeartbeat");
                }
                if self.upstream_attached() {
                    return Err("WsParkedMustNotHoldUpstream");
                }
            }
            WsParkingPhase::Waking { buffered_bytes } => {
                if buffered_bytes == 0 || buffered_bytes > self.max_wake_buffer_bytes {
                    return Err("WsWakeBufferWithinBounds");
                }
                if !self.emits_active_heartbeat() {
                    return Err("WsWakingMustEmitHeartbeat");
                }
            }
            WsParkingPhase::Closed => {
                if self.emits_active_heartbeat() || self.upstream_attached() {
                    return Err("WsClosedReleasesAllResources");
                }
            }
        }
        Ok(())
    }
}

/// Input events driving [`WsParkingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WsParkingEvent {
    /// Client sent a `Text (0x1)` or `Binary (0x2)` WebSocket frame.
    ClientDataFrame { raw_bytes: usize, fin: bool },
    /// Client sent a `Continuation (0x0)` WebSocket frame.
    ClientContinuation { raw_bytes: usize, fin: bool },
    /// Upstream server sent a `Text (0x1)` or `Binary (0x2)` WebSocket frame.
    ServerDataFrame { fin: bool },
    /// Upstream server sent a `Continuation (0x0)` WebSocket frame.
    ServerContinuation { fin: bool },
    /// Client sent a `Ping (0x9)` control frame.
    ClientPing { raw_bytes: usize },
    /// Client sent a `Pong (0xA)` control frame.
    ClientPong,
    /// Idle parking timer elapsed with zero application data frames.
    IdleTimeoutElapsed,
    /// Backend sandbox resumed and upstream WebSocket re-attach handshake (`101`) succeeded.
    UpstreamReattached,
    /// Auto-resume or upstream reconnect failed or timed out.
    WakeFailedOrTimeout,
    /// Client sent an RFC 6455 `Close (0x8)` frame.
    ClientClose,
    /// Client socket sent TCP `FIN` / EOF or experienced a read error.
    ClientDisconnect,
    /// Upstream socket closed while attached.
    UpstreamClosed,
    /// Edge proxy entered graceful drain (`begin_drain`).
    EdgeDrain,
}

/// Declarative side-effect intents emitted by [`WsParkingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WsParkingEffect {
    DetachUpstream,
    ReleaseActiveHeartbeat,
    RegisterActiveHeartbeat,
    SendProxyPong,
    BufferWakePayload,
    TriggerAutoResume,
    FlushWakeBuffer,
    DropWakeBuffer,
    CloseClient,
    CloseClientOversized,
    CloseClientWakeFailed,
    CleanupParkedSlot,
}

/// Rejection errors returned by [`WsParkingFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WsParkingError {
    MidFragmentedFrame,
    InvalidPhaseTransition,
}

/// Pure Sans-I/O RFC 6455 WebSocket Hibernation FSM (`INV-S8`, `INV-L3`).
pub struct WsParkingFsm;

impl WsParkingFsm {
    const fn active_phase_for(framing: WsFramingBoundary) -> WsParkingPhase {
        if framing.is_clean() {
            WsParkingPhase::Active
        } else {
            WsParkingPhase::FragmentedFrame
        }
    }
}

impl PureStateMachine for WsParkingFsm {
    type State = WsParkingState;
    type Event = WsParkingEvent;
    type Effect = WsParkingEffect;
    type Error = WsParkingError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();

        match (state.phase, *event) {
            // --- Active / FragmentedFrame (upstream attached) ---
            (
                WsParkingPhase::Active | WsParkingPhase::FragmentedFrame,
                WsParkingEvent::ClientDataFrame { raw_bytes, fin },
            ) => {
                if raw_bytes == 0 || state.framing.is_client_fragmented() {
                    return Err(WsParkingError::InvalidPhaseTransition);
                }
                next.framing = state.framing.set_client_fragmented(!fin);
                next.phase = Self::active_phase_for(next.framing);
            }
            (
                WsParkingPhase::FragmentedFrame,
                WsParkingEvent::ClientContinuation { raw_bytes, fin },
            ) => {
                if raw_bytes == 0 || !state.framing.is_client_fragmented() {
                    return Err(WsParkingError::InvalidPhaseTransition);
                }
                next.framing = state.framing.set_client_fragmented(!fin);
                next.phase = Self::active_phase_for(next.framing);
            }
            (
                WsParkingPhase::Active | WsParkingPhase::FragmentedFrame,
                WsParkingEvent::ServerDataFrame { fin },
            ) => {
                if state.framing.is_server_fragmented() {
                    return Err(WsParkingError::InvalidPhaseTransition);
                }
                next.framing = state.framing.set_server_fragmented(!fin);
                next.phase = Self::active_phase_for(next.framing);
            }
            (WsParkingPhase::FragmentedFrame, WsParkingEvent::ServerContinuation { fin }) => {
                if !state.framing.is_server_fragmented() {
                    return Err(WsParkingError::InvalidPhaseTransition);
                }
                next.framing = state.framing.set_server_fragmented(!fin);
                next.phase = Self::active_phase_for(next.framing);
            }
            (
                WsParkingPhase::Active | WsParkingPhase::FragmentedFrame,
                WsParkingEvent::ClientPing { .. } | WsParkingEvent::ClientPong,
            )
            | (
                WsParkingPhase::Parked | WsParkingPhase::Waking { .. },
                WsParkingEvent::ClientPong,
            )
            | (
                WsParkingPhase::Closed,
                WsParkingEvent::ClientDisconnect | WsParkingEvent::EdgeDrain,
            ) => {}
            (WsParkingPhase::Active, WsParkingEvent::IdleTimeoutElapsed) => {
                next.phase = WsParkingPhase::Parked;
                next.framing = WsFramingBoundary::Clean;
                effects.push(WsParkingEffect::DetachUpstream);
                effects.push(WsParkingEffect::ReleaseActiveHeartbeat);
            }
            (WsParkingPhase::FragmentedFrame, WsParkingEvent::IdleTimeoutElapsed) => {
                return Err(WsParkingError::MidFragmentedFrame);
            }
            (
                WsParkingPhase::Active | WsParkingPhase::FragmentedFrame,
                WsParkingEvent::ClientClose
                | WsParkingEvent::ClientDisconnect
                | WsParkingEvent::UpstreamClosed
                | WsParkingEvent::EdgeDrain,
            ) => {
                next.phase = WsParkingPhase::Closed;
                next.framing = WsFramingBoundary::Clean;
                effects.push(WsParkingEffect::DetachUpstream);
                effects.push(WsParkingEffect::CloseClient);
                effects.push(WsParkingEffect::ReleaseActiveHeartbeat);
            }

            // --- Parked (upstream detached, zero backend memory, zero heartbeat) ---
            (WsParkingPhase::Parked, WsParkingEvent::ClientPing { raw_bytes }) => {
                if state.proxy_ws_ping_pong {
                    effects.push(WsParkingEffect::SendProxyPong);
                } else if raw_bytes == 0 {
                    return Err(WsParkingError::InvalidPhaseTransition);
                } else if raw_bytes > state.max_wake_buffer_bytes {
                    next.phase = WsParkingPhase::Closed;
                    effects.push(WsParkingEffect::CloseClientOversized);
                    effects.push(WsParkingEffect::CleanupParkedSlot);
                } else {
                    next.phase = WsParkingPhase::Waking {
                        buffered_bytes: raw_bytes,
                    };
                    next.wake_triggers = next.wake_triggers.saturating_add(1);
                    effects.push(WsParkingEffect::RegisterActiveHeartbeat);
                    effects.push(WsParkingEffect::BufferWakePayload);
                    effects.push(WsParkingEffect::TriggerAutoResume);
                }
            }
            (WsParkingPhase::Parked, WsParkingEvent::ClientDataFrame { raw_bytes, fin }) => {
                if raw_bytes == 0 {
                    return Err(WsParkingError::InvalidPhaseTransition);
                }
                if raw_bytes > state.max_wake_buffer_bytes {
                    next.phase = WsParkingPhase::Closed;
                    next.framing = WsFramingBoundary::Clean;
                    effects.push(WsParkingEffect::CloseClientOversized);
                    effects.push(WsParkingEffect::CleanupParkedSlot);
                } else {
                    next.phase = WsParkingPhase::Waking {
                        buffered_bytes: raw_bytes,
                    };
                    next.framing = if fin {
                        WsFramingBoundary::Clean
                    } else {
                        WsFramingBoundary::ClientFragmented
                    };
                    next.wake_triggers = next.wake_triggers.saturating_add(1);
                    effects.push(WsParkingEffect::RegisterActiveHeartbeat);
                    effects.push(WsParkingEffect::BufferWakePayload);
                    effects.push(WsParkingEffect::TriggerAutoResume);
                }
            }
            // RFC 6455 §5.4: unexpected continuation frame outside a fragmented message
            // fails closed without waking the paused sandbox.
            (
                WsParkingPhase::Parked,
                WsParkingEvent::ClientContinuation { .. }
                | WsParkingEvent::ClientClose
                | WsParkingEvent::ClientDisconnect
                | WsParkingEvent::EdgeDrain,
            ) => {
                next.phase = WsParkingPhase::Closed;
                next.framing = WsFramingBoundary::Clean;
                effects.push(WsParkingEffect::CloseClient);
                effects.push(WsParkingEffect::CleanupParkedSlot);
            }

            // --- Waking (bounded client buffer held while backend resumes) ---
            (
                WsParkingPhase::Waking { buffered_bytes },
                WsParkingEvent::ClientDataFrame { raw_bytes, fin },
            ) => {
                if raw_bytes == 0 || state.framing.is_client_fragmented() {
                    return Err(WsParkingError::InvalidPhaseTransition);
                }
                match buffered_bytes.checked_add(raw_bytes) {
                    Some(total) if total <= state.max_wake_buffer_bytes => {
                        next.phase = WsParkingPhase::Waking {
                            buffered_bytes: total,
                        };
                        next.framing = state.framing.set_client_fragmented(!fin);
                        effects.push(WsParkingEffect::BufferWakePayload);
                    }
                    _ => {
                        next.phase = WsParkingPhase::Closed;
                        next.framing = WsFramingBoundary::Clean;
                        effects.push(WsParkingEffect::DropWakeBuffer);
                        effects.push(WsParkingEffect::CloseClientOversized);
                        effects.push(WsParkingEffect::CleanupParkedSlot);
                    }
                }
            }
            (
                WsParkingPhase::Waking { buffered_bytes },
                WsParkingEvent::ClientContinuation { raw_bytes, fin },
            ) => {
                if raw_bytes == 0 || !state.framing.is_client_fragmented() {
                    return Err(WsParkingError::InvalidPhaseTransition);
                }
                match buffered_bytes.checked_add(raw_bytes) {
                    Some(total) if total <= state.max_wake_buffer_bytes => {
                        next.phase = WsParkingPhase::Waking {
                            buffered_bytes: total,
                        };
                        next.framing = state.framing.set_client_fragmented(!fin);
                        effects.push(WsParkingEffect::BufferWakePayload);
                    }
                    _ => {
                        next.phase = WsParkingPhase::Closed;
                        next.framing = WsFramingBoundary::Clean;
                        effects.push(WsParkingEffect::DropWakeBuffer);
                        effects.push(WsParkingEffect::CloseClientOversized);
                        effects.push(WsParkingEffect::CleanupParkedSlot);
                    }
                }
            }
            (WsParkingPhase::Waking { .. }, WsParkingEvent::ClientPing { .. }) => {
                if state.proxy_ws_ping_pong {
                    effects.push(WsParkingEffect::SendProxyPong);
                }
            }
            (WsParkingPhase::Waking { .. }, WsParkingEvent::UpstreamReattached) => {
                next.phase = Self::active_phase_for(state.framing);
                effects.push(WsParkingEffect::FlushWakeBuffer);
            }
            (WsParkingPhase::Waking { .. }, WsParkingEvent::WakeFailedOrTimeout) => {
                next.phase = WsParkingPhase::Closed;
                next.framing = WsFramingBoundary::Clean;
                effects.push(WsParkingEffect::DropWakeBuffer);
                effects.push(WsParkingEffect::CloseClientWakeFailed);
                effects.push(WsParkingEffect::CleanupParkedSlot);
            }
            (
                WsParkingPhase::Waking { .. },
                WsParkingEvent::ClientClose
                | WsParkingEvent::ClientDisconnect
                | WsParkingEvent::EdgeDrain,
            ) => {
                next.phase = WsParkingPhase::Closed;
                next.framing = WsFramingBoundary::Clean;
                effects.push(WsParkingEffect::DropWakeBuffer);
                effects.push(WsParkingEffect::CloseClient);
                effects.push(WsParkingEffect::CleanupParkedSlot);
            }

            // --- Closed / unsupported transitions ---
            _ => return Err(WsParkingError::InvalidPhaseTransition),
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

// ===========================================================================
// 2. PostgreSQL v3 Wire-Protocol Idle-Session Parking FSM (`PgParkingFsm`)
// ===========================================================================

/// PostgreSQL v3 `ReadyForQuery ('Z')` transaction-readiness status tracker.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum PgTxReadiness {
    /// Startup handshake or active query in flight (awaiting backend `ReadyForQuery`).
    #[default]
    InFlightOrStartup,
    /// `'I'`: Idle outside any transaction block — ONLY state safe to park.
    IdleOutsideTx,
    /// `'T'`: Open transaction block (`BEGIN`) — parking strictly forbidden.
    InTransaction,
    /// `'E'`: Failed transaction block (awaiting `ROLLBACK`) — parking strictly forbidden.
    FailedTransaction,
}

impl PgTxReadiness {
    /// Decodes a PostgreSQL v3 `ReadyForQuery ('Z')` 1-byte transaction status indicator.
    #[must_use]
    pub const fn from_ready_for_query_byte(byte: u8) -> Option<Self> {
        match byte {
            b'I' => Some(Self::IdleOutsideTx),
            b'T' => Some(Self::InTransaction),
            b'E' => Some(Self::FailedTransaction),
            _ => None,
        }
    }

    /// Encodes a transaction status back to its wire byte (`'I'`, `'T'`, or `'E'`).
    #[must_use]
    pub const fn as_wire_byte(self) -> Option<u8> {
        match self {
            Self::IdleOutsideTx => Some(b'I'),
            Self::InTransaction => Some(b'T'),
            Self::FailedTransaction => Some(b'E'),
            Self::InFlightOrStartup => None,
        }
    }
}

/// Optional session-state purity tracker detecting named `Parse` prepared
/// statements or session-scoped `SET` / `CREATE TEMP` / `LISTEN` commands.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum PgSessionPurity {
    /// No session-pinned state observed since connection startup.
    #[default]
    Clean,
    /// Client created named prepared statements (`Parse`) or mutated session GUCs (`SET`).
    DirtySession,
}

/// Lifecycle phase of a PostgreSQL v3 wire-protocol parked connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PgParkingPhase {
    /// Upstream backend PG connection attached.
    Active,
    /// Upstream detached at clean `ReadyForQuery('I')`; zero backend RAM/CPU & heartbeat.
    Parked,
    /// Client query buffered (`<= max_wake_buffer_bytes`); waking backend & replaying startup.
    Waking { buffered_bytes: usize },
    /// Terminal closed phase (all buffers & slots cleaned up).
    Closed,
}

/// Pure Sans-I/O state of one PostgreSQL v3 parkable session (`INV-S8`, `INV-L3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PgParkingState {
    pub phase: PgParkingPhase,
    pub tx_readiness: PgTxReadiness,
    pub session_purity: PgSessionPurity,
    pub allow_dirty_session_parking: bool,
    pub max_wake_buffer_bytes: usize,
    pub wake_triggers: u32,
}

impl PgParkingState {
    /// Creates a new PostgreSQL session starting in `Active` + `InFlightOrStartup`.
    #[must_use]
    pub fn new(max_wake_buffer_bytes: usize, allow_dirty_session_parking: bool) -> Self {
        Self {
            phase: PgParkingPhase::Active,
            tx_readiness: PgTxReadiness::InFlightOrStartup,
            session_purity: PgSessionPurity::Clean,
            allow_dirty_session_parking,
            max_wake_buffer_bytes: max_wake_buffer_bytes.max(1),
            wake_triggers: 0,
        }
    }

    /// Returns `true` iff this session keeps the backend sandbox marked active.
    #[must_use]
    pub const fn emits_active_heartbeat(&self) -> bool {
        matches!(
            self.phase,
            PgParkingPhase::Active | PgParkingPhase::Waking { .. }
        )
    }

    /// Returns `true` iff an upstream PostgreSQL `MuxStream` is currently attached.
    #[must_use]
    pub const fn upstream_attached(&self) -> bool {
        matches!(self.phase, PgParkingPhase::Active)
    }

    /// Returns `true` iff this connection is currently parked in proxy memory.
    #[must_use]
    pub const fn is_parked(&self) -> bool {
        matches!(self.phase, PgParkingPhase::Parked)
    }

    /// Returns `true` iff parking is permitted right now:
    /// strictly `Active` AND `ReadyForQuery('I')` (never `'T'`, `'E'`, or mid-query)
    /// AND session purity policy satisfied.
    #[must_use]
    pub const fn can_park(&self) -> bool {
        matches!(self.phase, PgParkingPhase::Active)
            && matches!(self.tx_readiness, PgTxReadiness::IdleOutsideTx)
            && (self.allow_dirty_session_parking
                || matches!(self.session_purity, PgSessionPurity::Clean))
    }

    /// Returns currently buffered client wake bytes.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        match self.phase {
            PgParkingPhase::Waking { buffered_bytes } => buffered_bytes,
            PgParkingPhase::Active | PgParkingPhase::Parked | PgParkingPhase::Closed => 0,
        }
    }

    /// Verifies all PostgreSQL idle-session parking safety invariants.
    ///
    /// # Errors
    ///
    /// Returns a static invariant label if any safety property is violated.
    pub const fn check_invariants(&self) -> Result<(), &'static str> {
        if self.max_wake_buffer_bytes == 0 {
            return Err("PgMaxWakeBufferPositive");
        }
        match self.phase {
            PgParkingPhase::Active => {}
            PgParkingPhase::Parked => {
                if !matches!(self.tx_readiness, PgTxReadiness::IdleOutsideTx) {
                    return Err("PgParkedRequiresReadyForQueryIdle");
                }
                if !self.allow_dirty_session_parking
                    && matches!(self.session_purity, PgSessionPurity::DirtySession)
                {
                    return Err("PgParkedBlockedByDirtySession");
                }
                if self.emits_active_heartbeat() {
                    return Err("PgParkedMustNotEmitHeartbeat");
                }
                if self.upstream_attached() {
                    return Err("PgParkedMustNotHoldUpstream");
                }
            }
            PgParkingPhase::Waking { buffered_bytes } => {
                if buffered_bytes == 0 || buffered_bytes > self.max_wake_buffer_bytes {
                    return Err("PgWakeBufferWithinBounds");
                }
                if !self.emits_active_heartbeat() {
                    return Err("PgWakingMustEmitHeartbeat");
                }
            }
            PgParkingPhase::Closed => {
                if self.emits_active_heartbeat() || self.upstream_attached() {
                    return Err("PgClosedReleasesAllResources");
                }
            }
        }
        Ok(())
    }
}

/// Input events driving [`PgParkingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PgParkingEvent {
    /// Backend emitted a `ReadyForQuery ('Z')` message carrying `'I'`, `'T'`, or `'E'`.
    BackendReadyForQuery(PgTxReadiness),
    /// Frontend sent a Simple `Query ('Q')` message.
    FrontendQuery { raw_bytes: usize, marks_dirty: bool },
    /// Frontend sent an Extended `Parse ('P')` message.
    FrontendParse {
        raw_bytes: usize,
        named_statement: bool,
    },
    /// Frontend sent another extended query / protocol message (`Bind`, `Execute`, `Sync`, etc.).
    FrontendExtendedMessage { raw_bytes: usize },
    /// Idle parking timer elapsed since last `ReadyForQuery('I')`.
    IdleTimeoutElapsed,
    /// Backend sandbox resumed and PG startup handshake replay reached `ReadyForQuery('I')`.
    UpstreamReattached,
    /// Auto-resume or PG startup replay failed or timed out.
    WakeFailedOrTimeout,
    /// Frontend sent `Terminate ('X')`.
    FrontendTerminate,
    /// Client socket closed (TCP `FIN`/EOF or error).
    ClientDisconnect,
    /// Backend PG socket closed while attached.
    UpstreamClosed,
    /// Edge proxy entered graceful drain (`begin_drain`).
    EdgeDrain,
}

/// Declarative side-effect intents emitted by [`PgParkingFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PgParkingEffect {
    DetachUpstream,
    ReleaseActiveHeartbeat,
    RegisterActiveHeartbeat,
    BufferWakePayload,
    TriggerAutoResume,
    FlushWakeBuffer,
    DropWakeBuffer,
    CloseClient,
    CloseClientOversized,
    CloseClientWakeFailed,
    CleanupParkedSlot,
}

/// Rejection errors returned by [`PgParkingFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PgParkingError {
    NotAtIdleBoundary,
    DirtySessionBlocked,
    InvalidReadyForQueryStatus,
    InvalidPhaseTransition,
}

/// Pure Sans-I/O PostgreSQL v3 Idle-Session Parking FSM (`INV-S8`, `INV-L3`).
pub struct PgParkingFsm;

impl PgParkingFsm {
    fn handle_parked_frontend_wake(
        state: &PgParkingState,
        raw_bytes: usize,
        marks_dirty: bool,
    ) -> Result<StepOutcome<PgParkingState, PgParkingEffect>, PgParkingError> {
        if raw_bytes == 0 {
            return Err(PgParkingError::InvalidPhaseTransition);
        }
        let mut next = *state;
        let mut effects = Vec::new();
        if raw_bytes > state.max_wake_buffer_bytes {
            next.phase = PgParkingPhase::Closed;
            effects.push(PgParkingEffect::CloseClientOversized);
            effects.push(PgParkingEffect::CleanupParkedSlot);
        } else {
            next.phase = PgParkingPhase::Waking {
                buffered_bytes: raw_bytes,
            };
            next.tx_readiness = PgTxReadiness::InFlightOrStartup;
            if marks_dirty {
                next.session_purity = PgSessionPurity::DirtySession;
            }
            next.wake_triggers = next.wake_triggers.saturating_add(1);
            effects.push(PgParkingEffect::RegisterActiveHeartbeat);
            effects.push(PgParkingEffect::BufferWakePayload);
            effects.push(PgParkingEffect::TriggerAutoResume);
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn handle_waking_frontend_append(
        state: &PgParkingState,
        buffered_bytes: usize,
        raw_bytes: usize,
        marks_dirty: bool,
    ) -> Result<StepOutcome<PgParkingState, PgParkingEffect>, PgParkingError> {
        if raw_bytes == 0 {
            return Err(PgParkingError::InvalidPhaseTransition);
        }
        let mut next = *state;
        let mut effects = Vec::new();
        match buffered_bytes.checked_add(raw_bytes) {
            Some(total) if total <= state.max_wake_buffer_bytes => {
                next.phase = PgParkingPhase::Waking {
                    buffered_bytes: total,
                };
                if marks_dirty {
                    next.session_purity = PgSessionPurity::DirtySession;
                }
                effects.push(PgParkingEffect::BufferWakePayload);
            }
            _ => {
                next.phase = PgParkingPhase::Closed;
                effects.push(PgParkingEffect::DropWakeBuffer);
                effects.push(PgParkingEffect::CloseClientOversized);
                effects.push(PgParkingEffect::CleanupParkedSlot);
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }
}

impl PureStateMachine for PgParkingFsm {
    type State = PgParkingState;
    type Event = PgParkingEvent;
    type Effect = PgParkingEffect;
    type Error = PgParkingError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();

        match (state.phase, *event) {
            // --- Active (upstream attached) ---
            (PgParkingPhase::Active, PgParkingEvent::BackendReadyForQuery(status)) => {
                if matches!(status, PgTxReadiness::InFlightOrStartup) {
                    return Err(PgParkingError::InvalidReadyForQueryStatus);
                }
                next.tx_readiness = status;
            }
            (
                PgParkingPhase::Active,
                PgParkingEvent::FrontendQuery {
                    raw_bytes,
                    marks_dirty,
                },
            ) => {
                if raw_bytes == 0 {
                    return Err(PgParkingError::InvalidPhaseTransition);
                }
                next.tx_readiness = PgTxReadiness::InFlightOrStartup;
                if marks_dirty {
                    next.session_purity = PgSessionPurity::DirtySession;
                }
            }
            (
                PgParkingPhase::Active,
                PgParkingEvent::FrontendParse {
                    raw_bytes,
                    named_statement,
                },
            ) => {
                if raw_bytes == 0 {
                    return Err(PgParkingError::InvalidPhaseTransition);
                }
                next.tx_readiness = PgTxReadiness::InFlightOrStartup;
                if named_statement {
                    next.session_purity = PgSessionPurity::DirtySession;
                }
            }
            (PgParkingPhase::Active, PgParkingEvent::FrontendExtendedMessage { raw_bytes }) => {
                if raw_bytes == 0 {
                    return Err(PgParkingError::InvalidPhaseTransition);
                }
                next.tx_readiness = PgTxReadiness::InFlightOrStartup;
            }
            (PgParkingPhase::Active, PgParkingEvent::IdleTimeoutElapsed) => {
                if !matches!(state.tx_readiness, PgTxReadiness::IdleOutsideTx) {
                    return Err(PgParkingError::NotAtIdleBoundary);
                }
                if !state.allow_dirty_session_parking
                    && matches!(state.session_purity, PgSessionPurity::DirtySession)
                {
                    return Err(PgParkingError::DirtySessionBlocked);
                }
                next.phase = PgParkingPhase::Parked;
                effects.push(PgParkingEffect::DetachUpstream);
                effects.push(PgParkingEffect::ReleaseActiveHeartbeat);
            }
            (
                PgParkingPhase::Active,
                PgParkingEvent::FrontendTerminate
                | PgParkingEvent::ClientDisconnect
                | PgParkingEvent::UpstreamClosed
                | PgParkingEvent::EdgeDrain,
            ) => {
                next.phase = PgParkingPhase::Closed;
                effects.push(PgParkingEffect::DetachUpstream);
                effects.push(PgParkingEffect::CloseClient);
                effects.push(PgParkingEffect::ReleaseActiveHeartbeat);
            }

            // --- Parked (upstream detached at ReadyForQuery('I')) ---
            (
                PgParkingPhase::Parked,
                PgParkingEvent::FrontendQuery {
                    raw_bytes,
                    marks_dirty,
                },
            ) => return Self::handle_parked_frontend_wake(state, raw_bytes, marks_dirty),
            (
                PgParkingPhase::Parked,
                PgParkingEvent::FrontendParse {
                    raw_bytes,
                    named_statement,
                },
            ) => return Self::handle_parked_frontend_wake(state, raw_bytes, named_statement),
            (PgParkingPhase::Parked, PgParkingEvent::FrontendExtendedMessage { raw_bytes }) => {
                return Self::handle_parked_frontend_wake(state, raw_bytes, false);
            }
            (
                PgParkingPhase::Parked,
                PgParkingEvent::FrontendTerminate
                | PgParkingEvent::ClientDisconnect
                | PgParkingEvent::EdgeDrain,
            ) => {
                next.phase = PgParkingPhase::Closed;
                effects.push(PgParkingEffect::CloseClient);
                effects.push(PgParkingEffect::CleanupParkedSlot);
            }

            // --- Waking (bounded query buffer held while backend resumes & replays startup) ---
            (
                PgParkingPhase::Waking { buffered_bytes },
                PgParkingEvent::FrontendQuery {
                    raw_bytes,
                    marks_dirty,
                },
            ) => {
                return Self::handle_waking_frontend_append(
                    state,
                    buffered_bytes,
                    raw_bytes,
                    marks_dirty,
                );
            }
            (
                PgParkingPhase::Waking { buffered_bytes },
                PgParkingEvent::FrontendParse {
                    raw_bytes,
                    named_statement,
                },
            ) => {
                return Self::handle_waking_frontend_append(
                    state,
                    buffered_bytes,
                    raw_bytes,
                    named_statement,
                );
            }
            (
                PgParkingPhase::Waking { buffered_bytes },
                PgParkingEvent::FrontendExtendedMessage { raw_bytes },
            ) => {
                return Self::handle_waking_frontend_append(
                    state,
                    buffered_bytes,
                    raw_bytes,
                    false,
                );
            }
            (PgParkingPhase::Waking { .. }, PgParkingEvent::UpstreamReattached) => {
                next.phase = PgParkingPhase::Active;
                next.tx_readiness = PgTxReadiness::InFlightOrStartup;
                effects.push(PgParkingEffect::FlushWakeBuffer);
            }
            (PgParkingPhase::Waking { .. }, PgParkingEvent::WakeFailedOrTimeout) => {
                next.phase = PgParkingPhase::Closed;
                effects.push(PgParkingEffect::DropWakeBuffer);
                effects.push(PgParkingEffect::CloseClientWakeFailed);
                effects.push(PgParkingEffect::CleanupParkedSlot);
            }
            (
                PgParkingPhase::Waking { .. },
                PgParkingEvent::FrontendTerminate
                | PgParkingEvent::ClientDisconnect
                | PgParkingEvent::EdgeDrain,
            ) => {
                next.phase = PgParkingPhase::Closed;
                effects.push(PgParkingEffect::DropWakeBuffer);
                effects.push(PgParkingEffect::CloseClient);
                effects.push(PgParkingEffect::CleanupParkedSlot);
            }

            // --- Closed (absorbing terminal phase) ---
            (
                PgParkingPhase::Closed,
                PgParkingEvent::ClientDisconnect | PgParkingEvent::EdgeDrain,
            ) => {}
            _ => return Err(PgParkingError::InvalidPhaseTransition),
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn connection_parking_config_defaults_and_validation() {
        let cfg = ConnectionParkingConfig::default();
        assert!(cfg.is_disabled());
        assert!(cfg.is_default());
        assert_eq!(cfg.mode.as_str(), "disabled");
        assert_eq!(cfg.idle_park_timeout_ms, DEFAULT_IDLE_PARK_TIMEOUT_MS);
        assert_eq!(cfg.max_wake_buffer_bytes, DEFAULT_MAX_WAKE_BUFFER_BYTES);
        assert!(cfg.proxy_ws_ping_pong);
        assert_eq!(cfg.effective_resume_header(), DEFAULT_RESUME_SESSION_HEADER);
        assert_eq!(cfg.validate(), Ok(()));

        let ws = ConnectionParkingConfig {
            mode: ConnectionParkingMode::WebsocketHibernation,
            idle_park_timeout_ms: 5_000,
            max_wake_buffer_bytes: 16_384,
            proxy_ws_ping_pong: true,
            resume_session_header: Some("X-Custom-Resume".to_owned()),
        };
        assert!(!ws.is_disabled());
        assert!(!ws.is_default());
        assert!(ws.mode.is_enabled());
        assert_eq!(ws.mode.as_str(), "websocket_hibernation");
        assert_eq!(ws.effective_resume_header(), "X-Custom-Resume");
        assert_eq!(ws.validate(), Ok(()));

        let pg = ConnectionParkingConfig {
            mode: ConnectionParkingMode::Postgres,
            ..ConnectionParkingConfig::default()
        };
        assert_eq!(pg.mode.as_str(), "postgres");
        assert_eq!(pg.validate(), Ok(()));

        // Zero timeout or out-of-range buffer rejected when enabled.
        let mut zero_timeout = ws.clone();
        zero_timeout.idle_park_timeout_ms = 0;
        assert!(zero_timeout.validate().is_err());

        let mut zero_buf = ws.clone();
        zero_buf.max_wake_buffer_bytes = 0;
        assert!(zero_buf.validate().is_err());

        let mut huge_buf = ws.clone();
        huge_buf.max_wake_buffer_bytes = MAX_ALLOWED_WAKE_BUFFER_BYTES + 1;
        assert!(huge_buf.validate().is_err());

        let mut exact_max_buf = ws.clone();
        exact_max_buf.max_wake_buffer_bytes = MAX_ALLOWED_WAKE_BUFFER_BYTES;
        assert_eq!(exact_max_buf.validate(), Ok(()));

        // Header injection / invalid token characters rejected even when disabled.
        let mut bad_hdr = ConnectionParkingConfig {
            resume_session_header: Some("X-Evil\r\nInject: 1".to_owned()),
            ..ConnectionParkingConfig::default()
        };
        assert!(bad_hdr.validate().is_err());
        bad_hdr.resume_session_header = Some(String::new());
        assert!(bad_hdr.validate().is_err());
        bad_hdr.resume_session_header = Some("Bad Header".to_owned());
        assert!(bad_hdr.validate().is_err());
        bad_hdr.resume_session_header = Some("X-Valid_Token.1".to_owned());
        assert_eq!(bad_hdr.validate(), Ok(()));

        // Activity heartbeat helper ignores parked connections.
        assert!(!should_emit_activity_heartbeat(0, 0));
        assert!(should_emit_activity_heartbeat(1, 0));
        assert!(should_emit_activity_heartbeat(0, 1));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ws_parking_fsm_exhaustive_bfs_and_invariants() {
        for proxy_ping_pong in [true, false] {
            let report = bfs_verify::<WsParkingFsm, _>(
                WsParkingState::new(4, proxy_ping_pong),
                |s| {
                    // Bound wake_triggers to keep the exhaustive state space finite.
                    if s.wake_triggers >= 2 {
                        return vec![
                            WsParkingEvent::ClientPong,
                            WsParkingEvent::ClientClose,
                            WsParkingEvent::ClientDisconnect,
                            WsParkingEvent::UpstreamReattached,
                            WsParkingEvent::WakeFailedOrTimeout,
                            WsParkingEvent::EdgeDrain,
                        ];
                    }
                    vec![
                        WsParkingEvent::ClientDataFrame {
                            raw_bytes: 2,
                            fin: true,
                        },
                        WsParkingEvent::ClientDataFrame {
                            raw_bytes: 2,
                            fin: false,
                        },
                        WsParkingEvent::ClientDataFrame {
                            raw_bytes: 5,
                            fin: true,
                        },
                        WsParkingEvent::ClientContinuation {
                            raw_bytes: 2,
                            fin: true,
                        },
                        WsParkingEvent::ClientContinuation {
                            raw_bytes: 2,
                            fin: false,
                        },
                        WsParkingEvent::ServerDataFrame { fin: true },
                        WsParkingEvent::ServerDataFrame { fin: false },
                        WsParkingEvent::ServerContinuation { fin: true },
                        WsParkingEvent::ClientPing { raw_bytes: 2 },
                        WsParkingEvent::ClientPing { raw_bytes: 5 },
                        WsParkingEvent::ClientPong,
                        WsParkingEvent::IdleTimeoutElapsed,
                        WsParkingEvent::UpstreamReattached,
                        WsParkingEvent::WakeFailedOrTimeout,
                        WsParkingEvent::ClientClose,
                        WsParkingEvent::ClientDisconnect,
                        WsParkingEvent::UpstreamClosed,
                        WsParkingEvent::EdgeDrain,
                    ]
                },
                4096,
            )
            .expect("WsParkingFsm exhaustive BFS must satisfy all invariants");
            assert!(!report.truncated);
            assert!(report.states_explored >= 16);
        }

        // Exact scenario contracts:
        // 1. Mid-fragmented frame strictly blocks parking (both client and server sides).
        let s0 = WsParkingState::new(64, true);
        assert!(s0.can_park());
        assert!(s0.emits_active_heartbeat());
        assert!(s0.upstream_attached());

        let frag_c = WsParkingFsm::step(
            &s0,
            &WsParkingEvent::ClientDataFrame {
                raw_bytes: 10,
                fin: false,
            },
        )
        .unwrap();
        assert_eq!(frag_c.state.phase, WsParkingPhase::FragmentedFrame);
        assert_eq!(frag_c.state.framing, WsFramingBoundary::ClientFragmented);
        assert!(!frag_c.state.can_park());
        assert_eq!(
            WsParkingFsm::step(&frag_c.state, &WsParkingEvent::IdleTimeoutElapsed),
            Err(WsParkingError::MidFragmentedFrame)
        );
        // Simultaneous server fragment -> BothFragmented.
        let frag_both = WsParkingFsm::step(
            &frag_c.state,
            &WsParkingEvent::ServerDataFrame { fin: false },
        )
        .unwrap();
        assert_eq!(frag_both.state.framing, WsFramingBoundary::BothFragmented);
        let frag_s = WsParkingFsm::step(
            &frag_both.state,
            &WsParkingEvent::ClientContinuation {
                raw_bytes: 4,
                fin: true,
            },
        )
        .unwrap();
        assert_eq!(frag_s.state.framing, WsFramingBoundary::ServerFragmented);
        assert_eq!(
            WsParkingFsm::step(&frag_s.state, &WsParkingEvent::IdleTimeoutElapsed),
            Err(WsParkingError::MidFragmentedFrame)
        );
        let clean = WsParkingFsm::step(
            &frag_s.state,
            &WsParkingEvent::ServerContinuation { fin: true },
        )
        .unwrap();
        assert_eq!(clean.state.phase, WsParkingPhase::Active);
        assert!(clean.state.can_park());

        // 2. Clean idle parks, stops heartbeats, answers Ping -> Pong with 0 wakes!
        let parked = WsParkingFsm::step(&clean.state, &WsParkingEvent::IdleTimeoutElapsed).unwrap();
        assert!(parked.state.is_parked());
        assert!(!parked.state.emits_active_heartbeat());
        assert!(!parked.state.upstream_attached());
        assert_eq!(
            parked.effects,
            vec![
                WsParkingEffect::DetachUpstream,
                WsParkingEffect::ReleaseActiveHeartbeat
            ]
        );

        let pong = WsParkingFsm::step(&parked.state, &WsParkingEvent::ClientPing { raw_bytes: 6 })
            .unwrap();
        assert!(pong.state.is_parked());
        assert_eq!(pong.state.wake_triggers, 0);
        assert_eq!(pong.effects, vec![WsParkingEffect::SendProxyPong]);

        // 3. Close / FIN / oversized payload while Parked MUST NOT wake backend!
        for ev in [
            WsParkingEvent::ClientClose,
            WsParkingEvent::ClientDisconnect,
            WsParkingEvent::EdgeDrain,
        ] {
            let closed = WsParkingFsm::step(&parked.state, &ev).unwrap();
            assert_eq!(closed.state.phase, WsParkingPhase::Closed);
            assert_eq!(closed.state.wake_triggers, 0);
            assert!(!closed.effects.contains(&WsParkingEffect::TriggerAutoResume));
            assert!(closed.effects.contains(&WsParkingEffect::CleanupParkedSlot));
        }

        let oversized = WsParkingFsm::step(
            &parked.state,
            &WsParkingEvent::ClientDataFrame {
                raw_bytes: 65,
                fin: true,
            },
        )
        .unwrap();
        assert_eq!(oversized.state.phase, WsParkingPhase::Closed);
        assert_eq!(oversized.state.wake_triggers, 0);
        assert_eq!(
            oversized.effects,
            vec![
                WsParkingEffect::CloseClientOversized,
                WsParkingEffect::CleanupParkedSlot
            ]
        );

        // 4. Bounded data frame wakes immediately, signals activity, buffers, and flushes on reattach.
        let waking = WsParkingFsm::step(
            &parked.state,
            &WsParkingEvent::ClientDataFrame {
                raw_bytes: 32,
                fin: false,
            },
        )
        .unwrap();
        assert_eq!(
            waking.state.phase,
            WsParkingPhase::Waking { buffered_bytes: 32 }
        );
        assert_eq!(waking.state.buffered_bytes(), 32);
        assert_eq!(waking.state.wake_triggers, 1);
        assert!(waking.state.emits_active_heartbeat());
        assert_eq!(
            waking.effects,
            vec![
                WsParkingEffect::RegisterActiveHeartbeat,
                WsParkingEffect::BufferWakePayload,
                WsParkingEffect::TriggerAutoResume,
            ]
        );
        // Second continuation while waking fits exactly at cap (32 + 32 == 64).
        let waking2 = WsParkingFsm::step(
            &waking.state,
            &WsParkingEvent::ClientContinuation {
                raw_bytes: 32,
                fin: true,
            },
        )
        .unwrap();
        assert_eq!(waking2.state.buffered_bytes(), 64);
        assert_eq!(waking2.state.framing, WsFramingBoundary::Clean);
        // Overflow while waking fails closed.
        let waking_over = WsParkingFsm::step(
            &waking2.state,
            &WsParkingEvent::ClientDataFrame {
                raw_bytes: 1,
                fin: true,
            },
        )
        .unwrap();
        assert_eq!(waking_over.state.phase, WsParkingPhase::Closed);
        assert_eq!(
            waking_over.effects,
            vec![
                WsParkingEffect::DropWakeBuffer,
                WsParkingEffect::CloseClientOversized,
                WsParkingEffect::CleanupParkedSlot,
            ]
        );
        // Reattach restores Active and flushes buffer.
        let active =
            WsParkingFsm::step(&waking2.state, &WsParkingEvent::UpstreamReattached).unwrap();
        assert_eq!(active.state.phase, WsParkingPhase::Active);
        assert_eq!(active.state.buffered_bytes(), 0);
        assert_eq!(active.effects, vec![WsParkingEffect::FlushWakeBuffer]);

        // 5. Anti-vacuity invariant checks on corrupted states.
        let bad_parked_frag = WsParkingState {
            phase: WsParkingPhase::Parked,
            framing: WsFramingBoundary::ClientFragmented,
            max_wake_buffer_bytes: 64,
            proxy_ws_ping_pong: true,
            wake_triggers: 0,
        };
        assert_eq!(
            WsParkingFsm::check_invariants(&bad_parked_frag),
            Err("WsParkedRequiresCleanFrameBoundary")
        );
        let bad_wake_cap = WsParkingState {
            phase: WsParkingPhase::Waking {
                buffered_bytes: 100,
            },
            framing: WsFramingBoundary::Clean,
            max_wake_buffer_bytes: 64,
            proxy_ws_ping_pong: true,
            wake_triggers: 1,
        };
        assert_eq!(
            WsParkingFsm::check_invariants(&bad_wake_cap),
            Err("WsWakeBufferWithinBounds")
        );
        let bad_zero_cap = WsParkingState {
            phase: WsParkingPhase::Active,
            framing: WsFramingBoundary::Clean,
            max_wake_buffer_bytes: 0,
            proxy_ws_ping_pong: true,
            wake_triggers: 0,
        };
        assert_eq!(
            WsParkingFsm::check_invariants(&bad_zero_cap),
            Err("WsMaxWakeBufferPositive")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pg_parking_fsm_exhaustive_bfs_and_tx_boundary_invariants() {
        assert_eq!(
            PgTxReadiness::from_ready_for_query_byte(b'I'),
            Some(PgTxReadiness::IdleOutsideTx)
        );
        assert_eq!(
            PgTxReadiness::from_ready_for_query_byte(b'T'),
            Some(PgTxReadiness::InTransaction)
        );
        assert_eq!(
            PgTxReadiness::from_ready_for_query_byte(b'E'),
            Some(PgTxReadiness::FailedTransaction)
        );
        assert_eq!(PgTxReadiness::from_ready_for_query_byte(b'?'), None);
        assert_eq!(PgTxReadiness::IdleOutsideTx.as_wire_byte(), Some(b'I'));
        assert_eq!(PgTxReadiness::InTransaction.as_wire_byte(), Some(b'T'));
        assert_eq!(PgTxReadiness::FailedTransaction.as_wire_byte(), Some(b'E'));
        assert_eq!(PgTxReadiness::InFlightOrStartup.as_wire_byte(), None);

        for allow_dirty in [false, true] {
            let report = bfs_verify::<PgParkingFsm, _>(
                PgParkingState::new(4, allow_dirty),
                |s| {
                    if s.wake_triggers >= 2 {
                        return vec![
                            PgParkingEvent::UpstreamReattached,
                            PgParkingEvent::WakeFailedOrTimeout,
                            PgParkingEvent::FrontendTerminate,
                            PgParkingEvent::ClientDisconnect,
                            PgParkingEvent::EdgeDrain,
                        ];
                    }
                    vec![
                        PgParkingEvent::BackendReadyForQuery(PgTxReadiness::IdleOutsideTx),
                        PgParkingEvent::BackendReadyForQuery(PgTxReadiness::InTransaction),
                        PgParkingEvent::BackendReadyForQuery(PgTxReadiness::FailedTransaction),
                        PgParkingEvent::BackendReadyForQuery(PgTxReadiness::InFlightOrStartup),
                        PgParkingEvent::FrontendQuery {
                            raw_bytes: 2,
                            marks_dirty: false,
                        },
                        PgParkingEvent::FrontendQuery {
                            raw_bytes: 2,
                            marks_dirty: true,
                        },
                        PgParkingEvent::FrontendQuery {
                            raw_bytes: 5,
                            marks_dirty: false,
                        },
                        PgParkingEvent::FrontendParse {
                            raw_bytes: 2,
                            named_statement: false,
                        },
                        PgParkingEvent::FrontendParse {
                            raw_bytes: 2,
                            named_statement: true,
                        },
                        PgParkingEvent::FrontendExtendedMessage { raw_bytes: 2 },
                        PgParkingEvent::IdleTimeoutElapsed,
                        PgParkingEvent::UpstreamReattached,
                        PgParkingEvent::WakeFailedOrTimeout,
                        PgParkingEvent::FrontendTerminate,
                        PgParkingEvent::ClientDisconnect,
                        PgParkingEvent::UpstreamClosed,
                        PgParkingEvent::EdgeDrain,
                    ]
                },
                4096,
            )
            .expect("PgParkingFsm exhaustive BFS must satisfy all invariants");
            assert!(!report.truncated);
            assert!(report.states_explored >= 16);
        }

        // Exact PostgreSQL transaction-safety contracts:
        let s0 = PgParkingState::new(64, false);
        assert!(!s0.can_park());
        assert_eq!(
            PgParkingFsm::step(&s0, &PgParkingEvent::IdleTimeoutElapsed),
            Err(PgParkingError::NotAtIdleBoundary)
        );

        // ReadyForQuery('T') and ('E') strictly block parking!
        let in_tx = PgParkingFsm::step(
            &s0,
            &PgParkingEvent::BackendReadyForQuery(PgTxReadiness::InTransaction),
        )
        .unwrap();
        assert!(!in_tx.state.can_park());
        assert_eq!(
            PgParkingFsm::step(&in_tx.state, &PgParkingEvent::IdleTimeoutElapsed),
            Err(PgParkingError::NotAtIdleBoundary)
        );
        let failed_tx = PgParkingFsm::step(
            &in_tx.state,
            &PgParkingEvent::BackendReadyForQuery(PgTxReadiness::FailedTransaction),
        )
        .unwrap();
        assert!(!failed_tx.state.can_park());
        assert_eq!(
            PgParkingFsm::step(&failed_tx.state, &PgParkingEvent::IdleTimeoutElapsed),
            Err(PgParkingError::NotAtIdleBoundary)
        );

        // ReadyForQuery('I') permits parking.
        let idle = PgParkingFsm::step(
            &failed_tx.state,
            &PgParkingEvent::BackendReadyForQuery(PgTxReadiness::IdleOutsideTx),
        )
        .unwrap();
        assert!(idle.state.can_park());

        // Named Parse marks DirtySession and blocks parking when allow_dirty_session_parking == false.
        let parsed_named = PgParkingFsm::step(
            &idle.state,
            &PgParkingEvent::FrontendParse {
                raw_bytes: 12,
                named_statement: true,
            },
        )
        .unwrap();
        assert_eq!(
            parsed_named.state.session_purity,
            PgSessionPurity::DirtySession
        );
        let dirty_idle = PgParkingFsm::step(
            &parsed_named.state,
            &PgParkingEvent::BackendReadyForQuery(PgTxReadiness::IdleOutsideTx),
        )
        .unwrap();
        assert!(!dirty_idle.state.can_park());
        assert_eq!(
            PgParkingFsm::step(&dirty_idle.state, &PgParkingEvent::IdleTimeoutElapsed),
            Err(PgParkingError::DirtySessionBlocked)
        );

        // Clean ReadyForQuery('I') parks, stops heartbeats, and does NOT wake on Terminate/FIN/oversized!
        let parked = PgParkingFsm::step(&idle.state, &PgParkingEvent::IdleTimeoutElapsed).unwrap();
        assert!(parked.state.is_parked());
        assert!(!parked.state.emits_active_heartbeat());
        assert!(!parked.state.upstream_attached());

        for ev in [
            PgParkingEvent::FrontendTerminate,
            PgParkingEvent::ClientDisconnect,
            PgParkingEvent::EdgeDrain,
        ] {
            let closed = PgParkingFsm::step(&parked.state, &ev).unwrap();
            assert_eq!(closed.state.phase, PgParkingPhase::Closed);
            assert_eq!(closed.state.wake_triggers, 0);
            assert!(!closed.effects.contains(&PgParkingEffect::TriggerAutoResume));
            assert!(closed.effects.contains(&PgParkingEffect::CleanupParkedSlot));
        }

        let oversized = PgParkingFsm::step(
            &parked.state,
            &PgParkingEvent::FrontendQuery {
                raw_bytes: 65,
                marks_dirty: false,
            },
        )
        .unwrap();
        assert_eq!(oversized.state.phase, PgParkingPhase::Closed);
        assert_eq!(oversized.state.wake_triggers, 0);
        assert_eq!(
            oversized.effects,
            vec![
                PgParkingEffect::CloseClientOversized,
                PgParkingEffect::CleanupParkedSlot
            ]
        );

        // Bounded SELECT wakes, registers activity, accepts pipelined extended message, and reattaches.
        let waking = PgParkingFsm::step(
            &parked.state,
            &PgParkingEvent::FrontendQuery {
                raw_bytes: 20,
                marks_dirty: false,
            },
        )
        .unwrap();
        assert_eq!(
            waking.state.phase,
            PgParkingPhase::Waking { buffered_bytes: 20 }
        );
        assert!(waking.state.emits_active_heartbeat());
        assert_eq!(waking.state.wake_triggers, 1);
        assert_eq!(
            waking.effects,
            vec![
                PgParkingEffect::RegisterActiveHeartbeat,
                PgParkingEffect::BufferWakePayload,
                PgParkingEffect::TriggerAutoResume,
            ]
        );
        let reattached =
            PgParkingFsm::step(&waking.state, &PgParkingEvent::UpstreamReattached).unwrap();
        assert_eq!(reattached.state.phase, PgParkingPhase::Active);
        assert_eq!(
            reattached.state.tx_readiness,
            PgTxReadiness::InFlightOrStartup
        );
        assert_eq!(reattached.effects, vec![PgParkingEffect::FlushWakeBuffer]);

        // Anti-vacuity invariant checks on corrupted states.
        let bad_parked_tx = PgParkingState {
            phase: PgParkingPhase::Parked,
            tx_readiness: PgTxReadiness::InTransaction,
            session_purity: PgSessionPurity::Clean,
            allow_dirty_session_parking: false,
            max_wake_buffer_bytes: 64,
            wake_triggers: 0,
        };
        assert_eq!(
            PgParkingFsm::check_invariants(&bad_parked_tx),
            Err("PgParkedRequiresReadyForQueryIdle")
        );
        let bad_parked_dirty = PgParkingState {
            phase: PgParkingPhase::Parked,
            tx_readiness: PgTxReadiness::IdleOutsideTx,
            session_purity: PgSessionPurity::DirtySession,
            allow_dirty_session_parking: false,
            max_wake_buffer_bytes: 64,
            wake_triggers: 0,
        };
        assert_eq!(
            PgParkingFsm::check_invariants(&bad_parked_dirty),
            Err("PgParkedBlockedByDirtySession")
        );
    }
}
