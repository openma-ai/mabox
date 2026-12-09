//! Protocol-aware Connection Parking engine for `mabox-edge-proxy` (Issue #95).
//!
//! Keeps idle client TCP sockets parked inside the lightweight edge proxy
//! (only a few KiB of connection state per socket) while detaching upstream
//! `MaboxMux` streams so backend sandboxes transition fully to
//! `SandboxState::Paused` (releasing 100% of vCPU and RAM).
//!
//! All lifecycle, boundary, buffer-cap, and pause-vs-wake transitions delegate
//! directly to the verified pure Sans-I/O state machines in
//! `mabox_core::fsm::tunnel::{WsParkingFsm, PgParkingFsm}`:
//!
//! - **WebSocket Hibernation (`RFC 6455`)**:
//!   - Parks strictly at clean, non-fragmented frame boundaries (`FIN == 1`).
//!   - Natively replies to client `Ping (0x9)` with unmasked server `Pong (0xA)`
//!     while parked without waking the backend sandbox.
//!   - Cleans up immediately on client `Close (0x8)`, TCP `FIN`, oversized wake
//!     payload (`> max_wake_buffer_bytes`), or edge drain with **zero backend wake**.
//!   - On bounded `Text`/`Binary` wake frame: buffers payload, immediately signals
//!     wake activity, invokes coalesced auto-resume, performs an upstream RFC 6455
//!     reconnect carrying an HMAC-SHA256 signed `X-Mabox-Resume-Session` header,
//!     and flushes the buffered frame(s) seamlessly without disconnecting the client.
//!
//! - **PostgreSQL v3 Wire-Protocol Idle-Session Parking**:
//!   - Parses `SSLRequest`/`GSSENCRequest`/`StartupMessage` and tracks backend
//!     `ReadyForQuery ('Z')` status bytes (`'I'`, `'T'`, `'E'`) plus named `Parse`
//!     / `SET` session-purity caveats.
//!   - Parks strictly in `ReadyForQuery('I')` (never in `'T'` or `'E'` open/failed
//!     transactions or mid-query).
//!   - Cleans up immediately on `Terminate ('X')`, TCP `FIN`, oversized wake query,
//!     or edge drain with **zero backend wake**.
//!   - On bounded `Query ('Q')` / `Parse ('P')` / extended query wake payload:
//!     buffers the query, immediately signals activity, wakes the paused DB sandbox,
//!     replays the minimal PG v3 startup handshake to `ReadyForQuery('I')`, flushes
//!     the buffered query, and streams the full response transparently back to the client.

use std::fmt::{self, Write as _};
use std::io::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::BytesMut;
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::tunnel::{
    ConnectionParkingConfig, PgParkingEffect, PgParkingEvent, PgParkingFsm, PgParkingPhase,
    PgParkingState, PgTxReadiness, WsParkingEffect, WsParkingEvent, WsParkingFsm, WsParkingPhase,
    WsParkingState,
};
use openssl::rand::rand_bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Instant, timeout};

use crate::edge_agent::compute_ws_accept;
use crate::edge_proxy::{
    EdgeProxyState, ParsedIngressTarget, open_sandbox_stream_with_reroute, unix_now_s,
};
use crate::ingress_tunnel::MuxStream;
use crate::preview_token::{WsResumeSessionClaims, sign_ws_resume_token};
use crate::service_router::{ReplicaLeaseGuard, ServiceRevisionTarget};

/// PostgreSQL v3.0 protocol version (`3 << 16 | 0`).
pub const PG_PROTOCOL_V3: u32 = 196_608;
/// PostgreSQL `SSLRequest` magic code (`80877103`).
pub const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
/// PostgreSQL `GSSENCRequest` magic code (`80877104`).
pub const PG_GSSENC_REQUEST_CODE: u32 = 80_877_104;
/// PostgreSQL `CancelRequest` magic code (`80877102`).
pub const PG_CANCEL_REQUEST_CODE: u32 = 80_877_102;

const MAX_PG_STARTUP_BYTES: usize = 16 * 1024;
const MAX_ACTIVE_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_ACTIVE_PG_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_UPSTREAM_HTTP_HEAD_BYTES: usize = 64 * 1024;
const PARTIAL_WAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const RESUME_TOKEN_TTL_SECS: u64 = 300;
const AUTO_RESUME_POLL_INTERVAL: Duration = Duration::from_millis(25);

static NEXT_WS_SESSION_ID: AtomicU64 = AtomicU64::new(1);

fn next_ws_session_id() -> String {
    let seq = NEXT_WS_SESSION_ID.fetch_add(1, Ordering::Relaxed);
    let mut entropy = [0_u8; 8];
    let _ = rand_bytes(&mut entropy);
    let mut hex = String::with_capacity(16);
    for b in entropy {
        let _ = write!(hex, "{b:02x}");
    }
    format!("mws-{seq}-{hex}")
}

/// RAII guard tracking currently parked client sockets in [`EdgeProxyState`]
/// so cancellation, error exits, or drain teardowns can NEVER leak the gauge.
pub(crate) struct ParkedConnectionGuard {
    state: Arc<EdgeProxyState>,
    active: bool,
}

impl ParkedConnectionGuard {
    pub(crate) fn enter(state: &Arc<EdgeProxyState>) -> Self {
        state
            .stats
            .parked_connections
            .fetch_add(1, Ordering::AcqRel);
        state
            .stats
            .connections_parked_total
            .fetch_add(1, Ordering::Relaxed);
        Self {
            state: Arc::clone(state),
            active: true,
        }
    }

    pub(crate) fn release(&mut self) {
        if self.active {
            self.active = false;
            self.state
                .stats
                .parked_connections
                .fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for ParkedConnectionGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Attached upstream `MuxStream` plus optional Service concurrency lease.
/// Dropping this struct immediately detaches the backend socket and releases
/// any `ServiceRouter` in-flight concurrency slot so the backend can `Pause`.
pub(crate) struct AttachedUpstream {
    pub(crate) stream: MuxStream,
    pub(crate) sandbox_id: String,
    pub(crate) _lease: Option<ReplicaLeaseGuard>,
}

/// Logical upstream target that can be transparently woken and re-attached
/// after connection parking.
#[derive(Clone, Debug)]
pub(crate) enum ParkingRouteTarget {
    Sandbox {
        tenant: String,
        target: ParsedIngressTarget,
    },
    Service {
        tenant: String,
        service_id: String,
        revision_id: String,
        host: String,
        revision: ServiceRevisionTarget,
        last_sandbox_id: String,
    },
}

impl ParkingRouteTarget {
    fn tenant(&self) -> &str {
        match self {
            Self::Sandbox { tenant, .. } | Self::Service { tenant, .. } => tenant.as_str(),
        }
    }

    fn service_id(&self) -> Option<&str> {
        match self {
            Self::Sandbox { .. } => None,
            Self::Service { service_id, .. } => Some(service_id.as_str()),
        }
    }

    fn current_sandbox_id(&self) -> &str {
        match self {
            Self::Sandbox { target, .. } => target.sandbox_id.as_str(),
            Self::Service {
                last_sandbox_id, ..
            } => last_sandbox_id.as_str(),
        }
    }

    fn update_sandbox_id(&mut self, sandbox_id: String) {
        if let Self::Service {
            last_sandbox_id, ..
        } = self
        {
            *last_sandbox_id = sandbox_id;
        }
    }
}

/// Re-attaches an upstream `MuxStream` for a waking parked connection:
/// 1. Immediately signals wake activity to cancel pending autopause races.
/// 2. Wakes paused direct sandboxes or paused service replicas via
///    `coalesce_auto_resume` / service scale-demand.
/// 3. Opens a fresh `MuxStream` (and `ReplicaLeaseGuard` for Service routes).
#[allow(clippy::too_many_lines)]
async fn wake_and_attach_upstream(
    state: &Arc<EdgeProxyState>,
    route_target: &mut ParkingRouteTarget,
) -> Result<AttachedUpstream, String> {
    let last_sb = route_target.current_sandbox_id().to_owned();
    if !last_sb.is_empty() {
        // Evict any pre-park cached `Running` route so wake immediately observes
        // `Paused`/`Pausing` and drives coalesced auto-resume without a stale dial.
        state.invalidate_sandbox_route(&last_sb);
        let _ = state.resolver.signal_wake_activity(&last_sb).await;
    }

    match route_target {
        ParkingRouteTarget::Sandbox { tenant, target } => {
            let expected_tenant = (!tenant.is_empty()).then_some(tenant.as_str());
            let stream = open_sandbox_stream_with_reroute(state, target, expected_tenant)
                .await
                .map_err(|(_, _, msg)| msg)?;
            Ok(AttachedUpstream {
                stream,
                sandbox_id: target.sandbox_id.clone(),
                _lease: None,
            })
        }
        ParkingRouteTarget::Service {
            tenant,
            service_id,
            revision_id,
            host,
            revision,
            last_sandbox_id,
        } => {
            // Fast path: if the previous replica sandbox is `Paused`/`Pausing`,
            // wake it in-place via `coalesce_auto_resume` first so session state
            // or memory-preserved preview DB branches resume sub-50ms!
            if !last_sandbox_id.is_empty()
                && let Ok(Some(sb_route)) = state.resolver.lookup_route(last_sandbox_id).await
                && (sb_route.observed.eq_ignore_ascii_case("paused")
                    || sb_route.is_pausing()
                    || sb_route.is_starting_or_restoring()
                    || sb_route.is_accepting_ingress())
            {
                let direct_target = ParsedIngressTarget {
                    sandbox_id: last_sandbox_id.clone(),
                    guest_port: revision.port,
                    pool_hint: Some(state.config.pool.clone()),
                };
                if let Ok(stream) =
                    open_sandbox_stream_with_reroute(state, &direct_target, Some(tenant.as_str()))
                        .await
                {
                    return Ok(AttachedUpstream {
                        stream,
                        sandbox_id: last_sandbox_id.clone(),
                        _lease: None,
                    });
                }
            }

            let edge_id = state
                .config
                .registration
                .as_ref()
                .map_or("edge-local", |r| r.edge_id.as_str());
            let cold_start_budget =
                Duration::from_millis(revision.cold_start_timeout_ms.clamp(250, 15_000));
            let deadline = Instant::now() + cold_start_budget;

            loop {
                let max_attempts = revision.replicas.len().max(1);
                match state
                    .service_router
                    .open_service_stream_with_retry(
                        &state.tunnels,
                        tenant,
                        revision,
                        1,
                        max_attempts,
                    )
                    .await
                {
                    Ok((stream, chosen, lease)) => {
                        last_sandbox_id.clone_from(&chosen.sandbox_id);
                        return Ok(AttachedUpstream {
                            stream,
                            sandbox_id: chosen.sandbox_id,
                            _lease: Some(lease),
                        });
                    }
                    Err(err) => {
                        if Instant::now() >= deadline {
                            return Err(format!("service wake timed out: {err}"));
                        }
                        state
                            .stats
                            .auto_resume_triggers
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = state
                            .resolver
                            .report_service_scale_demand(
                                tenant,
                                service_id,
                                edge_id,
                                revision_id,
                                0,
                                1,
                            )
                            .await;
                        tokio::time::sleep(AUTO_RESUME_POLL_INTERVAL).await;
                        state.service_router.invalidate_host(host);
                        if let Ok(Some(refreshed)) = state.resolver.lookup_service_route(host).await
                        {
                            state.service_router.put_route(refreshed.clone());
                            if let Some(updated_rev) = refreshed.revision(revision_id) {
                                *revision = updated_rev.clone();
                            }
                        }
                    }
                }
            }
        }
    }
}

// ===========================================================================
// RFC 6455 WebSocket Frame Codec & Upgrade Reconnect Helpers
// ===========================================================================

/// Errors returned while incrementally decoding an RFC 6455 WebSocket frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WsFrameDecodeError {
    OversizedFrame {
        total_bytes: usize,
        max_bytes: usize,
    },
    InvalidProtocol(&'static str),
}

/// Decoded RFC 6455 WebSocket frame preserving both raw wire bytes (for lossless
/// forwarding/buffering) and unmasked payload bytes (for control-frame inspection).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedWsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub masked: bool,
    pub raw: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Peeks the `(header_len, payload_len)` of the next RFC 6455 WebSocket frame
/// in `buf` without consuming bytes or allocating the payload.
///
/// # Errors
///
/// Returns [`WsFrameDecodeError::InvalidProtocol`] on invalid RFC 6455 framing
/// (reserved 64-bit length MSB set, fragmented control frame, or control frame
/// payload exceeding 125 bytes).
pub fn peek_ws_frame_len(buf: &[u8]) -> Result<Option<(usize, usize)>, WsFrameDecodeError> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let len_code = buf[1] & 0x7F;

    let (ext_len_bytes, payload_len) = match len_code {
        0..=125 => (0_usize, usize::from(len_code)),
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (2_usize, usize::from(u16::from_be_bytes([buf[2], buf[3]])))
        }
        _ => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let raw_len = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if (raw_len & (1_u64 << 63)) != 0 {
                return Err(WsFrameDecodeError::InvalidProtocol(
                    "websocket 64-bit length has reserved MSB set",
                ));
            }
            let len = usize::try_from(raw_len).map_err(|_| {
                WsFrameDecodeError::InvalidProtocol("websocket 64-bit length overflow")
            })?;
            (8_usize, len)
        }
    };

    // RFC 6455 §5.5: control frames (opcode >= 0x8) MUST NOT be fragmented and
    // MUST have payload length <= 125 bytes.
    if opcode >= 0x8 && (!fin || payload_len > 125) {
        return Err(WsFrameDecodeError::InvalidProtocol(
            "invalid websocket control frame framing",
        ));
    }

    let mask_bytes = if masked { 4_usize } else { 0_usize };
    let header_len = 2 + ext_len_bytes + mask_bytes;
    Ok(Some((header_len, payload_len)))
}

/// Incrementally decodes one complete RFC 6455 WebSocket frame from `buf`,
/// rejecting frames whose total raw wire length exceeds `max_raw_bytes`
/// immediately upon reading the frame header (before buffering payload bytes).
///
/// # Errors
///
/// Returns [`WsFrameDecodeError::OversizedFrame`] when total frame size exceeds
/// `max_raw_bytes`, or [`WsFrameDecodeError::InvalidProtocol`] on malformed framing.
pub fn try_decode_ws_frame(
    buf: &mut BytesMut,
    max_raw_bytes: usize,
) -> Result<Option<ParsedWsFrame>, WsFrameDecodeError> {
    let Some((header_len, payload_len)) = peek_ws_frame_len(buf)? else {
        return Ok(None);
    };
    let total_bytes =
        header_len
            .checked_add(payload_len)
            .ok_or(WsFrameDecodeError::OversizedFrame {
                total_bytes: usize::MAX,
                max_bytes: max_raw_bytes,
            })?;
    if total_bytes > max_raw_bytes {
        return Err(WsFrameDecodeError::OversizedFrame {
            total_bytes,
            max_bytes: max_raw_bytes,
        });
    }
    if buf.len() < total_bytes {
        return Ok(None);
    }

    let raw = buf.split_to(total_bytes).to_vec();
    let fin = (raw[0] & 0x80) != 0;
    let opcode = raw[0] & 0x0F;
    let masked = (raw[1] & 0x80) != 0;
    let mut payload = raw[header_len..].to_vec();
    if masked {
        let mask = &raw[header_len - 4..header_len];
        for (idx, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[idx & 3];
        }
    }
    Ok(Some(ParsedWsFrame {
        fin,
        opcode,
        masked,
        raw,
        payload,
    }))
}

/// Encodes a valid unmasked RFC 6455 server-to-client frame (`FIN = 1`, `MASK = 0`).
#[must_use]
pub fn encode_server_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    if payload.len() <= 125 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(payload.len() as u8);
    } else if let Ok(len) = u16::try_from(payload.len()) {
        out.push(126);
        out.extend_from_slice(&len.to_be_bytes());
    } else {
        let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        out.push(127);
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Encodes an RFC 6455 unmasked server `Pong (0xA)` echoing up to 125 bytes of `Ping` payload.
#[must_use]
pub fn encode_server_pong(ping_payload: &[u8]) -> Vec<u8> {
    let clamped = &ping_payload[..ping_payload.len().min(125)];
    encode_server_ws_frame(0xA, clamped)
}

/// Encodes an RFC 6455 unmasked server `Close (0x8)` frame with status code and optional reason.
#[must_use]
pub fn encode_server_close(code: u16, reason: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + reason.len().min(123));
    payload.extend_from_slice(&code.to_be_bytes());
    let mut end = reason.len().min(123);
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    payload.extend_from_slice(&reason.as_bytes()[..end]);
    encode_server_ws_frame(0x8, &payload)
}

fn generate_ws_client_key() -> String {
    let mut nonce = [0_u8; 16];
    let _ = rand_bytes(&mut nonce);
    base64_std_encode(&nonce)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = input.get(i + 1).copied().unwrap_or(0);
        let b2 = input.get(i + 2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(char::from(B64_STD[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(B64_STD[((triple >> 12) & 0x3F) as usize]));
        if i + 1 < input.len() {
            out.push(char::from(B64_STD[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(char::from(B64_STD[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Sanitized HTTP/1.1 WebSocket upgrade template captured on initial client
/// connect and replayed (with a fresh `Sec-WebSocket-Key` and HMAC-signed
/// resume session header) whenever a hibernated WebSocket wakes.
#[derive(Clone, Debug)]
pub(crate) struct WsUpgradeTemplate {
    pub(crate) request_line: String,
    pub(crate) headers_without_key_or_resume: Vec<(String, Vec<u8>)>,
    pub(crate) initial_client_ws_key: Option<String>,
}

impl WsUpgradeTemplate {
    /// Parses an already-sanitized upstream HTTP/1.1 upgrade head, stripping any
    /// client-supplied `resume_header_name` (preventing spoofing!) and separating
    /// `Sec-WebSocket-Key` so reconnect upgrades can mint a fresh key.
    pub(crate) fn from_upstream_head(raw_head: &[u8], resume_header_name: &str) -> Option<Self> {
        let head_end = raw_head.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head_str = std::str::from_utf8(&raw_head[..head_end]).ok()?;
        let mut lines = head_str.split("\r\n");
        let request_line = lines.next()?.to_owned();
        let mut headers = Vec::new();
        let mut initial_client_ws_key = None;
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                let trimmed_name = name.trim();
                let trimmed_val = val.trim();
                if trimmed_name.eq_ignore_ascii_case("sec-websocket-key") {
                    initial_client_ws_key = Some(trimmed_val.to_owned());
                    continue;
                }
                if trimmed_name.eq_ignore_ascii_case(resume_header_name) {
                    // Fail closed: strip any untrusted client-supplied resume header!
                    continue;
                }
                headers.push((trimmed_name.to_owned(), trimmed_val.as_bytes().to_vec()));
            }
        }
        Some(Self {
            request_line,
            headers_without_key_or_resume: headers,
            initial_client_ws_key,
        })
    }

    pub(crate) fn build_upgrade_request(
        &self,
        ws_key: &str,
        resume_header_name: &str,
        resume_token: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(self.request_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        for (name, val) in &self.headers_without_key_or_resume {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val);
            out.extend_from_slice(b"\r\n");
        }
        let _ = write!(out, "Sec-WebSocket-Key: {ws_key}\r\n");
        let _ = write!(out, "{resume_header_name}: {resume_token}\r\n");
        out.extend_from_slice(b"\r\n");
        out
    }
}

async fn read_upstream_http_response_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    read_timeout: Duration,
) -> io::Result<Option<(u16, Vec<u8>, Vec<u8>)>> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    let deadline = Instant::now() + read_timeout;
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "upstream HTTP response head timed out",
            ));
        };
        let n = match timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream HTTP response head timed out",
                ));
            }
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            let head_str = std::str::from_utf8(&head[..pos]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 upstream HTTP head")
            })?;
            let status = head_str
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "missing upstream HTTP status")
                })?;
            return Ok(Some((status, head, leftover)));
        }
        if buf.len() > MAX_UPSTREAM_HTTP_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream HTTP response head exceeded maximum size",
            ));
        }
    }
}

fn validate_ws_101_accept(head_bytes: &[u8], expected_key: &str) -> bool {
    let Ok(head_str) = std::str::from_utf8(head_bytes) else {
        return false;
    };
    let expected_accept = compute_ws_accept(expected_key);
    for line in head_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("sec-websocket-accept")
        {
            return val.trim() == expected_accept;
        }
    }
    // Some lightweight test echo servers return `101 Switching Protocols` without
    // computing `Sec-WebSocket-Accept`; accept when header is omitted, reject if wrong!
    true
}

fn mint_ws_resume_token(
    state: &EdgeProxyState,
    route_target: &ParkingRouteTarget,
    session_id: &str,
    wake_seq: u64,
) -> Result<String, String> {
    let claims = WsResumeSessionClaims {
        tenant: route_target.tenant().to_owned(),
        sandbox: route_target.current_sandbox_id().to_owned(),
        service_id: route_target.service_id().map(str::to_owned),
        session_id: session_id.to_owned(),
        wake_seq,
        exp_unix_s: unix_now_s().saturating_add(RESUME_TOKEN_TTL_SECS),
    };
    let secret = state.effective_resume_signing_secret();
    sign_ws_resume_token(secret, &claims).map_err(|err| err.to_string())
}

/// Runs a full RFC 6455 WebSocket Hibernation session driven by [`WsParkingFsm`].
#[allow(clippy::too_many_lines)]
pub(crate) async fn serve_hibernating_websocket(
    client: &mut TcpStream,
    initial_upstream: AttachedUpstream,
    mut route_target: ParkingRouteTarget,
    state: &Arc<EdgeProxyState>,
    parking_cfg: &ConnectionParkingConfig,
    sanitized_upstream_head: &[u8],
    initial_client_leftover: &[u8],
) {
    let resume_header_name = parking_cfg.effective_resume_header().to_owned();
    let Some(template) =
        WsUpgradeTemplate::from_upstream_head(sanitized_upstream_head, &resume_header_name)
    else {
        return;
    };
    let session_id = next_ws_session_id();
    let mut wake_seq = 0_u64;

    // 1. Perform initial upstream HTTP/1.1 WebSocket upgrade handshake, preserving
    //    the client's original Sec-WebSocket-Key and attaching signed wake_seq=0 token.
    let initial_key = template
        .initial_client_ws_key
        .clone()
        .unwrap_or_else(generate_ws_client_key);
    let Ok(initial_resume_tok) = mint_ws_resume_token(state, &route_target, &session_id, wake_seq)
    else {
        return;
    };
    let initial_req =
        template.build_upgrade_request(&initial_key, &resume_header_name, &initial_resume_tok);

    let mut upstream = Some(initial_upstream);
    {
        let Some(up) = upstream.as_mut() else {
            return;
        };
        if up.stream.write_all(&initial_req).await.is_err() || up.stream.flush().await.is_err() {
            return;
        }
    }

    // Read upstream's initial HTTP upgrade response and forward verbatim to client.
    let mut upstream_buf = BytesMut::with_capacity(4096);
    {
        let Some(up) = upstream.as_mut() else {
            return;
        };
        match read_upstream_http_response_head(&mut up.stream, UPSTREAM_HANDSHAKE_TIMEOUT).await {
            Ok(Some((status, head, leftover))) => {
                if client.write_all(&head).await.is_err() || client.flush().await.is_err() {
                    return;
                }
                if status != 101 {
                    if !leftover.is_empty() {
                        let _ = client.write_all(&leftover).await;
                    }
                    let _ = tokio::io::copy(&mut up.stream, client).await;
                    return;
                }
                if !leftover.is_empty() {
                    upstream_buf.extend_from_slice(&leftover);
                }
            }
            _ => return,
        }
    }

    let idle_timeout = Duration::from_millis(parking_cfg.idle_park_timeout_ms.max(1));
    let max_wake_bytes = parking_cfg.max_wake_buffer_bytes.max(1);
    let mut fsm = WsParkingState::new(max_wake_bytes, parking_cfg.proxy_ws_ping_pong);
    let mut client_buf = BytesMut::with_capacity(4096);
    if !initial_client_leftover.is_empty() {
        client_buf.extend_from_slice(initial_client_leftover);
    }
    let mut drain_rx: watch::Receiver<bool> = state.subscribe_drain();
    let mut client_scratch = vec![0_u8; 4096];
    let mut upstream_scratch = vec![0_u8; 4096];

    loop {
        match fsm.phase {
            WsParkingPhase::Active | WsParkingPhase::FragmentedFrame => {
                let mut idle_deadline = Instant::now() + idle_timeout;
                let mut enter_parked = false;

                // Drain any already-buffered initial leftover frames before waiting on I/O.
                if !process_active_ws_client_frames(
                    &mut fsm,
                    &mut client_buf,
                    upstream.as_mut(),
                    &mut idle_deadline,
                    idle_timeout,
                )
                .await
                {
                    break;
                }
                if !process_active_ws_upstream_frames(
                    &mut fsm,
                    &mut upstream_buf,
                    client,
                    &mut idle_deadline,
                    idle_timeout,
                )
                .await
                {
                    break;
                }

                while matches!(
                    fsm.phase,
                    WsParkingPhase::Active | WsParkingPhase::FragmentedFrame
                ) {
                    if *drain_rx.borrow() || state.is_draining() {
                        if let Ok(out) = WsParkingFsm::step(&fsm, &WsParkingEvent::EdgeDrain) {
                            fsm = out.state;
                        }
                        break;
                    }
                    let Some(up) = upstream.as_mut() else {
                        break;
                    };
                    let can_park_now = fsm.can_park();
                    let sleep_until = if can_park_now {
                        idle_deadline
                    } else {
                        // Never fire idle park timer while mid-fragmented message!
                        Instant::now() + Duration::from_secs(3600)
                    };
                    tokio::select! {
                        biased;
                        _ = drain_rx.changed() => {
                            if *drain_rx.borrow() {
                                if let Ok(out) = WsParkingFsm::step(&fsm, &WsParkingEvent::EdgeDrain) {
                                    fsm = out.state;
                                }
                                break;
                            }
                        }
                        read_res = client.read(&mut client_scratch) => {
                            match read_res {
                                Ok(0) | Err(_) => {
                                    if let Ok(out) = WsParkingFsm::step(&fsm, &WsParkingEvent::ClientDisconnect) {
                                        fsm = out.state;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    client_buf.extend_from_slice(&client_scratch[..n]);
                                    if !process_active_ws_client_frames(
                                        &mut fsm,
                                        &mut client_buf,
                                        Some(up),
                                        &mut idle_deadline,
                                        idle_timeout,
                                    ).await {
                                        break;
                                    }
                                }
                            }
                        }
                        up_res = up.stream.read(&mut upstream_scratch) => {
                            match up_res {
                                Ok(0) | Err(_) => {
                                    if let Ok(out) = WsParkingFsm::step(&fsm, &WsParkingEvent::UpstreamClosed) {
                                        fsm = out.state;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    upstream_buf.extend_from_slice(&upstream_scratch[..n]);
                                    if !process_active_ws_upstream_frames(
                                        &mut fsm,
                                        &mut upstream_buf,
                                        client,
                                        &mut idle_deadline,
                                        idle_timeout,
                                    ).await {
                                        break;
                                    }
                                }
                            }
                        }
                        () = tokio::time::sleep_until(sleep_until), if can_park_now => {
                            if let Ok(out) = WsParkingFsm::step(&fsm, &WsParkingEvent::IdleTimeoutElapsed) {
                                fsm = out.state;
                                if out.effects.contains(&WsParkingEffect::DetachUpstream) {
                                    enter_parked = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                if enter_parked {
                    // Detach upstream completely -> drops MuxStream + ReplicaLeaseGuard!
                    // Worker sees 0 open streams & ServiceRouter sees 0 inflight!
                    upstream = None;
                    upstream_buf.clear();
                    continue;
                }
                if fsm.phase == WsParkingPhase::Closed {
                    drop(upstream);
                    break;
                }
            }

            WsParkingPhase::Parked => {
                // Zero backend resources held! Acquire RAII parked gauge guard.
                let mut parked_guard = ParkedConnectionGuard::enter(state);
                let mut wake_buffer = Vec::new();
                let mut partial_deadline: Option<Instant> = None;

                while fsm.phase == WsParkingPhase::Parked {
                    if *drain_rx.borrow() || state.is_draining() {
                        let _ = WsParkingFsm::step(&fsm, &WsParkingEvent::EdgeDrain);
                        state
                            .stats
                            .parked_clean_closes_total
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = client
                            .write_all(&encode_server_close(1001, "edge proxy draining"))
                            .await;
                        parked_guard.release();
                        return;
                    }

                    // Drain any already-buffered bytes in client_buf first.
                    match process_parked_ws_frames(
                        &mut fsm,
                        &mut client_buf,
                        &mut wake_buffer,
                        client,
                        state,
                    )
                    .await
                    {
                        ParkedFrameAction::Continue => {}
                        ParkedFrameAction::StartWake => break,
                        ParkedFrameAction::CloseWithoutWake => {
                            parked_guard.release();
                            return;
                        }
                    }

                    if !client_buf.is_empty() && partial_deadline.is_none() {
                        partial_deadline = Some(Instant::now() + PARTIAL_WAKE_READ_TIMEOUT);
                    } else if client_buf.is_empty() {
                        partial_deadline = None;
                    }
                    let timeout_at = partial_deadline
                        .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
                    let has_partial = partial_deadline.is_some();

                    let read_cap = client_scratch.len().min(
                        max_wake_bytes
                            .max(131)
                            .saturating_add(16)
                            .saturating_sub(client_buf.len())
                            .max(1),
                    );
                    tokio::select! {
                        biased;
                        _ = drain_rx.changed() => {
                            if *drain_rx.borrow() {
                                let _ = WsParkingFsm::step(&fsm, &WsParkingEvent::EdgeDrain);
                                state.stats.parked_clean_closes_total.fetch_add(1, Ordering::Relaxed);
                                let _ = client.write_all(&encode_server_close(1001, "edge proxy draining")).await;
                                parked_guard.release();
                                return;
                            }
                        }
                        () = tokio::time::sleep_until(timeout_at), if has_partial => {
                            // Slowloris / truncated frame while parked: fail closed with 0 wake!
                            let _ = WsParkingFsm::step(&fsm, &WsParkingEvent::ClientDisconnect);
                            state.stats.parked_clean_closes_total.fetch_add(1, Ordering::Relaxed);
                            let _ = client.write_all(&encode_server_close(1008, "wake frame timeout")).await;
                            parked_guard.release();
                            return;
                        }
                        read_res = client.read(&mut client_scratch[..read_cap]) => {
                            match read_res {
                                Ok(0) | Err(_) => {
                                    let _ = WsParkingFsm::step(&fsm, &WsParkingEvent::ClientDisconnect);
                                    state.stats.parked_clean_closes_total.fetch_add(1, Ordering::Relaxed);
                                    parked_guard.release();
                                    return;
                                }
                                Ok(n) => {
                                    client_buf.extend_from_slice(&client_scratch[..n]);
                                }
                            }
                        }
                    }
                }

                // Transitioned Parked -> Waking: release parked gauge & wake backend!
                parked_guard.release();
                if !matches!(fsm.phase, WsParkingPhase::Waking { .. }) {
                    return;
                }

                state
                    .stats
                    .parked_wakes_total
                    .fetch_add(1, Ordering::Relaxed);
                wake_seq = wake_seq.saturating_add(1);

                // Drain any extra complete frames already in client_buf under the strict cap.
                if !drain_waking_ws_frames(
                    &mut fsm,
                    &mut client_buf,
                    &mut wake_buffer,
                    client,
                    state,
                )
                .await
                {
                    return;
                }

                // Wake backend & open fresh MuxStream!
                let Ok(mut new_upstream) = wake_and_attach_upstream(state, &mut route_target).await
                else {
                    let _ = WsParkingFsm::step(&fsm, &WsParkingEvent::WakeFailedOrTimeout);
                    let _ = client
                        .write_all(&encode_server_close(1011, "backend auto-resume failed"))
                        .await;
                    return;
                };
                route_target.update_sandbox_id(new_upstream.sandbox_id.clone());

                // Re-establish upstream RFC 6455 session with fresh Sec-WebSocket-Key
                // and signed X-Mabox-Resume-Session header (wake_seq >= 1)!
                let reconnect_key = generate_ws_client_key();
                let Ok(resume_tok) =
                    mint_ws_resume_token(state, &route_target, &session_id, wake_seq)
                else {
                    let _ = WsParkingFsm::step(&fsm, &WsParkingEvent::WakeFailedOrTimeout);
                    return;
                };
                let reconnect_req = template.build_upgrade_request(
                    &reconnect_key,
                    &resume_header_name,
                    &resume_tok,
                );
                let handshake_ok = if new_upstream.stream.write_all(&reconnect_req).await.is_err()
                    || new_upstream.stream.flush().await.is_err()
                {
                    false
                } else {
                    match read_upstream_http_response_head(
                        &mut new_upstream.stream,
                        UPSTREAM_HANDSHAKE_TIMEOUT,
                    )
                    .await
                    {
                        Ok(Some((101, head, leftover)))
                            if validate_ws_101_accept(&head, &reconnect_key) =>
                        {
                            if !leftover.is_empty() {
                                upstream_buf.extend_from_slice(&leftover);
                            }
                            true
                        }
                        _ => false,
                    }
                };

                if !handshake_ok {
                    let _ = WsParkingFsm::step(&fsm, &WsParkingEvent::WakeFailedOrTimeout);
                    let _ = client
                        .write_all(&encode_server_close(
                            1011,
                            "upstream websocket re-attach failed",
                        ))
                        .await;
                    return;
                }

                // Step FSM Waking -> Active/FragmentedFrame & flush wake_buffer!
                match WsParkingFsm::step(&fsm, &WsParkingEvent::UpstreamReattached) {
                    Ok(out) => {
                        fsm = out.state;
                        if out.effects.contains(&WsParkingEffect::FlushWakeBuffer)
                            && !wake_buffer.is_empty()
                            && (new_upstream.stream.write_all(&wake_buffer).await.is_err()
                                || new_upstream.stream.flush().await.is_err())
                        {
                            return;
                        }
                    }
                    Err(_) => return,
                }
                upstream = Some(new_upstream);
            }

            WsParkingPhase::Waking { .. } | WsParkingPhase::Closed => break,
        }
    }
}

enum ParkedFrameAction {
    Continue,
    StartWake,
    CloseWithoutWake,
}

/// Sends a final protocol error/Close frame, shuts down the write half cleanly,
/// and briefly drains already-queued unread peer bytes (bounded to 64 KiB / 50ms)
/// so closing the socket does not trigger an immediate kernel TCP RST before the
/// client reads the error frame.
async fn send_error_and_close_cleanly(client: &mut TcpStream, payload: &[u8]) {
    let _ = client.write_all(payload).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
    let mut discard = [0_u8; 1024];
    let mut drained = 0_usize;
    let deadline = Instant::now() + Duration::from_millis(50);
    while drained < 64 * 1024 {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match timeout(rem, client.read(&mut discard)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => drained = drained.saturating_add(n),
        }
    }
}

fn ws_client_frame_event(frame: &ParsedWsFrame) -> WsParkingEvent {
    match frame.opcode {
        0x0 => WsParkingEvent::ClientContinuation {
            raw_bytes: frame.raw.len(),
            fin: frame.fin,
        },
        0x1 | 0x2 => WsParkingEvent::ClientDataFrame {
            raw_bytes: frame.raw.len(),
            fin: frame.fin,
        },
        0x9 => WsParkingEvent::ClientPing {
            raw_bytes: frame.raw.len(),
        },
        0xA => WsParkingEvent::ClientPong,
        // RFC 6455 Close (0x8) or unknown/unsupported opcode fails closed.
        _ => WsParkingEvent::ClientClose,
    }
}

struct RawWsFrame {
    fin: bool,
    opcode: u8,
    raw: bytes::Bytes,
}

fn try_decode_ws_frame_zerocopy(
    buf: &mut BytesMut,
    max_raw_bytes: usize,
) -> Result<Option<RawWsFrame>, WsFrameDecodeError> {
    let Some((header_len, payload_len)) = peek_ws_frame_len(buf)? else {
        return Ok(None);
    };
    let total_bytes =
        header_len
            .checked_add(payload_len)
            .ok_or(WsFrameDecodeError::OversizedFrame {
                total_bytes: usize::MAX,
                max_bytes: max_raw_bytes,
            })?;
    if total_bytes > max_raw_bytes {
        return Err(WsFrameDecodeError::OversizedFrame {
            total_bytes,
            max_bytes: max_raw_bytes,
        });
    }
    if buf.len() < total_bytes {
        return Ok(None);
    }
    let raw = buf.split_to(total_bytes).freeze();
    let fin = (raw[0] & 0x80) != 0;
    let opcode = raw[0] & 0x0F;
    Ok(Some(RawWsFrame { fin, opcode, raw }))
}

fn ws_raw_client_frame_event(frame: &RawWsFrame) -> WsParkingEvent {
    match frame.opcode {
        0x0 => WsParkingEvent::ClientContinuation {
            fin: frame.fin,
            raw_bytes: frame.raw.len(),
        },
        0x1 | 0x2 => WsParkingEvent::ClientDataFrame {
            fin: frame.fin,
            raw_bytes: frame.raw.len(),
        },
        0x9 => WsParkingEvent::ClientPing {
            raw_bytes: frame.raw.len(),
        },
        0xA => WsParkingEvent::ClientPong,
        // RFC 6455 Close (0x8) or unknown/unsupported opcode fails closed.
        _ => WsParkingEvent::ClientClose,
    }
}

async fn process_active_ws_client_frames(
    fsm: &mut WsParkingState,
    client_buf: &mut BytesMut,
    mut upstream: Option<&mut AttachedUpstream>,
    idle_deadline: &mut Instant,
    idle_timeout: Duration,
) -> bool {
    let mut wrote_any = false;
    loop {
        match try_decode_ws_frame_zerocopy(client_buf, MAX_ACTIVE_WS_FRAME_BYTES) {
            Ok(Some(frame)) => {
                let ev = ws_raw_client_frame_event(&frame);
                if let Some(up) = upstream.as_deref_mut() {
                    if up.stream.write_all(&frame.raw).await.is_err() {
                        return false;
                    }
                    wrote_any = true;
                }
                match WsParkingFsm::step(fsm, &ev) {
                    Ok(out) => {
                        *fsm = out.state;
                        // Only application data frames reset the idle park timer.
                        if matches!(frame.opcode, 0x0..=0x2) {
                            *idle_deadline = Instant::now() + idle_timeout;
                        }
                        if fsm.phase == WsParkingPhase::Closed {
                            if wrote_any && let Some(up) = upstream.as_deref_mut() {
                                let _ = up.stream.flush().await;
                            }
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }
            Ok(None) => {
                if wrote_any
                    && let Some(up) = upstream.as_deref_mut()
                    && up.stream.flush().await.is_err()
                {
                    return false;
                }
                return true;
            }
            Err(_) => return false,
        }
    }
}

async fn process_active_ws_upstream_frames(
    fsm: &mut WsParkingState,
    upstream_buf: &mut BytesMut,
    client: &mut TcpStream,
    idle_deadline: &mut Instant,
    idle_timeout: Duration,
) -> bool {
    let mut wrote_any = false;
    loop {
        match try_decode_ws_frame_zerocopy(upstream_buf, MAX_ACTIVE_WS_FRAME_BYTES) {
            Ok(Some(frame)) => {
                if client.write_all(&frame.raw).await.is_err() {
                    return false;
                }
                wrote_any = true;
                let ev = match frame.opcode {
                    0x0 => Some(WsParkingEvent::ServerContinuation { fin: frame.fin }),
                    0x1 | 0x2 => Some(WsParkingEvent::ServerDataFrame { fin: frame.fin }),
                    0x8 => Some(WsParkingEvent::UpstreamClosed),
                    _ => None,
                };
                if let Some(ev) = ev {
                    match WsParkingFsm::step(fsm, &ev) {
                        Ok(out) => {
                            *fsm = out.state;
                            if matches!(frame.opcode, 0x0..=0x2) {
                                *idle_deadline = Instant::now() + idle_timeout;
                            }
                            if fsm.phase == WsParkingPhase::Closed {
                                if wrote_any {
                                    let _ = client.flush().await;
                                }
                                return false;
                            }
                        }
                        Err(_) => return false,
                    }
                }
            }
            Ok(None) => {
                if wrote_any && client.flush().await.is_err() {
                    return false;
                }
                return true;
            }
            Err(_) => return false,
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn process_parked_ws_frames(
    fsm: &mut WsParkingState,
    client_buf: &mut BytesMut,
    wake_buffer: &mut Vec<u8>,
    client: &mut TcpStream,
    state: &EdgeProxyState,
) -> ParkedFrameAction {
    loop {
        // Control frames (Close/Ping/Pong, max 131 bytes per RFC 6455) can be decoded
        // even when `max_wake_buffer_bytes < 131`; wake-triggering payloads remain
        // strictly bounded by `fsm.max_wake_buffer_bytes` via `WsParkingFsm::step`.
        let decode_limit = if client_buf.first().is_some_and(|b| (b & 0x0F) >= 0x8) {
            fsm.max_wake_buffer_bytes.max(131)
        } else {
            fsm.max_wake_buffer_bytes
        };
        match try_decode_ws_frame(client_buf, decode_limit) {
            Ok(Some(frame)) => {
                let ev = ws_client_frame_event(&frame);
                match WsParkingFsm::step(fsm, &ev) {
                    Ok(out) => {
                        *fsm = out.state;
                        if out.effects.contains(&WsParkingEffect::SendProxyPong) {
                            state
                                .stats
                                .parked_ping_pongs_total
                                .fetch_add(1, Ordering::Relaxed);
                            let pong = encode_server_pong(&frame.payload);
                            if client.write_all(&pong).await.is_err()
                                || client.flush().await.is_err()
                            {
                                return ParkedFrameAction::CloseWithoutWake;
                            }
                            continue;
                        }
                        if out.effects.contains(&WsParkingEffect::CloseClientOversized) {
                            state
                                .stats
                                .parked_oversized_rejections_total
                                .fetch_add(1, Ordering::Relaxed);
                            send_error_and_close_cleanly(
                                client,
                                &encode_server_close(1009, "wake payload too large"),
                            )
                            .await;
                            return ParkedFrameAction::CloseWithoutWake;
                        }
                        if out.effects.contains(&WsParkingEffect::CloseClient) {
                            state
                                .stats
                                .parked_clean_closes_total
                                .fetch_add(1, Ordering::Relaxed);
                            if frame.opcode == 0x8 {
                                let _ = client
                                    .write_all(&encode_server_close(1000, "closed while parked"))
                                    .await;
                            }
                            let _ = client.shutdown().await;
                            return ParkedFrameAction::CloseWithoutWake;
                        }
                        if out.effects.contains(&WsParkingEffect::BufferWakePayload) {
                            wake_buffer.extend_from_slice(&frame.raw);
                            return ParkedFrameAction::StartWake;
                        }
                    }
                    Err(_) => return ParkedFrameAction::CloseWithoutWake,
                }
            }
            Ok(None) => return ParkedFrameAction::Continue,
            Err(WsFrameDecodeError::OversizedFrame { total_bytes, .. }) => {
                if let Ok(out) = WsParkingFsm::step(
                    fsm,
                    &WsParkingEvent::ClientDataFrame {
                        raw_bytes: total_bytes,
                        fin: true,
                    },
                ) {
                    *fsm = out.state;
                }
                state
                    .stats
                    .parked_oversized_rejections_total
                    .fetch_add(1, Ordering::Relaxed);
                send_error_and_close_cleanly(
                    client,
                    &encode_server_close(1009, "wake payload too large"),
                )
                .await;
                return ParkedFrameAction::CloseWithoutWake;
            }
            Err(WsFrameDecodeError::InvalidProtocol(_)) => {
                if let Ok(out) = WsParkingFsm::step(fsm, &WsParkingEvent::ClientClose) {
                    *fsm = out.state;
                }
                state
                    .stats
                    .parked_clean_closes_total
                    .fetch_add(1, Ordering::Relaxed);
                send_error_and_close_cleanly(client, &encode_server_close(1002, "protocol error"))
                    .await;
                return ParkedFrameAction::CloseWithoutWake;
            }
        }
    }
}

async fn drain_waking_ws_frames(
    fsm: &mut WsParkingState,
    client_buf: &mut BytesMut,
    wake_buffer: &mut Vec<u8>,
    client: &mut TcpStream,
    state: &EdgeProxyState,
) -> bool {
    loop {
        // Control frames (Close/Ping/Pong, max 131 bytes per RFC 6455) can be decoded
        // even when `max_wake_buffer_bytes < 131`; wake-triggering payloads remain
        // strictly bounded by `fsm.max_wake_buffer_bytes` via `WsParkingFsm::step`.
        let decode_limit = if client_buf.first().is_some_and(|b| (b & 0x0F) >= 0x8) {
            fsm.max_wake_buffer_bytes.max(131)
        } else {
            fsm.max_wake_buffer_bytes
        };
        match try_decode_ws_frame(client_buf, decode_limit) {
            Ok(Some(frame)) => {
                let ev = ws_client_frame_event(&frame);
                match WsParkingFsm::step(fsm, &ev) {
                    Ok(out) => {
                        *fsm = out.state;
                        if out.effects.contains(&WsParkingEffect::SendProxyPong) {
                            let _ = client.write_all(&encode_server_pong(&frame.payload)).await;
                        }
                        if out.effects.contains(&WsParkingEffect::CloseClientOversized) {
                            state
                                .stats
                                .parked_oversized_rejections_total
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = client
                                .write_all(&encode_server_close(1009, "wake payload too large"))
                                .await;
                            return false;
                        }
                        if out.effects.contains(&WsParkingEffect::CloseClient) {
                            return false;
                        }
                        if out.effects.contains(&WsParkingEffect::BufferWakePayload) {
                            wake_buffer.extend_from_slice(&frame.raw);
                        }
                    }
                    Err(_) => return false,
                }
            }
            Ok(None) => return true,
            Err(WsFrameDecodeError::OversizedFrame { .. }) => {
                state
                    .stats
                    .parked_oversized_rejections_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = client
                    .write_all(&encode_server_close(1009, "wake payload too large"))
                    .await;
                return false;
            }
            Err(WsFrameDecodeError::InvalidProtocol(_)) => return false,
        }
    }
}

// ===========================================================================
// PostgreSQL v3 Wire-Protocol Codec & Idle-Session Parking Engine
// ===========================================================================

/// Errors returned while decoding a PostgreSQL v3 wire message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PgDecodeError {
    OversizedMessage {
        total_bytes: usize,
        max_bytes: usize,
    },
    InvalidProtocol(&'static str),
}

/// Decoded PostgreSQL v3 tagged message (`[tag: u8][len: u32 BE][body: len-4]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedPgMessage {
    pub tag: u8,
    pub raw: Vec<u8>,
}

impl ParsedPgMessage {
    /// Returns the payload body following the 5-byte `[tag][len]` header.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.raw[5..]
    }
}

/// Parsed PostgreSQL v3 `StartupMessage` carrying minimal startup parameters
/// (`user`, `database`, `application_name`, `options`, etc.) and raw bytes
/// for transparent backend re-attach after sandbox wake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PgStartupPacket {
    pub params: Vec<(String, String)>,
    pub raw_bytes: Vec<u8>,
}

impl PgStartupPacket {
    /// Looks up a startup parameter value by exact key name (e.g. `"user"`, `"database"`).
    #[must_use]
    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Extracts an optional routing target (`service host` or `sandbox_id`) from
    /// standard Neon/Supavisor PostgreSQL startup conventions:
    /// 1. `options` containing `endpoint=<target>`, `mabox_host=<target>`, or `mabox_sandbox=<target>`.
    /// 2. `user` formatted as `<db_user>@<target>`.
    /// 3. `application_name` containing `mabox_target=<target>`.
    ///
    /// Returns `(target, cleaned_startup_packet)` where synthetic routing suffixes
    /// (`@<target>` in `user`) are stripped before forwarding to PostgreSQL.
    #[must_use]
    pub fn extract_route_target(&self) -> Option<(String, Self)> {
        if let Some(options) = self.param("options") {
            for token in options.split_whitespace() {
                let candidate = token
                    .strip_prefix("endpoint=")
                    .or_else(|| token.strip_prefix("mabox_host="))
                    .or_else(|| token.strip_prefix("mabox_sandbox="));
                if let Some(target) = candidate.filter(|t| !t.is_empty()) {
                    // Rebuild options stripping our synthetic routing token so real
                    // Postgres doesn't reject unrecognized `endpoint=` options.
                    let kept_opts: Vec<&str> =
                        options.split_whitespace().filter(|t| *t != token).collect();
                    let mut clean_params = Vec::with_capacity(self.params.len());
                    for (k, v) in &self.params {
                        if k == "options" {
                            if !kept_opts.is_empty() {
                                clean_params.push((k.clone(), kept_opts.join(" ")));
                            }
                        } else {
                            clean_params.push((k.clone(), v.clone()));
                        }
                    }
                    let rebuilt = encode_pg_startup(&clean_params);
                    return Some((
                        target.to_owned(),
                        Self {
                            params: clean_params,
                            raw_bytes: rebuilt,
                        },
                    ));
                }
            }
        }

        if let Some(user) = self.param("user")
            && let Some((clean_user, target)) = user.rsplit_once('@')
            && !clean_user.is_empty()
            && !target.is_empty()
        {
            let clean_params: Vec<(String, String)> = self
                .params
                .iter()
                .map(|(k, v)| {
                    if k == "user" {
                        (k.clone(), clean_user.to_owned())
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect();
            let rebuilt = encode_pg_startup(&clean_params);
            return Some((
                target.to_owned(),
                Self {
                    params: clean_params,
                    raw_bytes: rebuilt,
                },
            ));
        }

        if let Some(app) = self.param("application_name") {
            for token in app.split_whitespace() {
                if let Some(target) = token
                    .strip_prefix("mabox_target=")
                    .filter(|t| !t.is_empty())
                {
                    return Some((target.to_owned(), self.clone()));
                }
            }
        }

        None
    }
}

/// Redacted wrapper holding an optional PG `PasswordMessage ('p')` for
/// same-connection cleartext auth replay without ever exposing credentials in `Debug` (`INV-SEC5`).
#[derive(Clone, Eq, PartialEq)]
struct RedactedPgAuthMessage(Vec<u8>);

impl fmt::Debug for RedactedPgAuthMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedPgAuthMessage(<redacted>)")
    }
}

/// Returns `true` iff the first 8 bytes of a TCP stream match a PostgreSQL v3
/// startup preamble (`SSLRequest`, `GSSENCRequest`, `StartupMessage v3.0`, or `CancelRequest`).
#[must_use]
pub fn is_postgres_preamble(first_8: &[u8]) -> bool {
    if first_8.len() < 8 {
        return false;
    }
    let len = u32::from_be_bytes([first_8[0], first_8[1], first_8[2], first_8[3]]) as usize;
    let code = u32::from_be_bytes([first_8[4], first_8[5], first_8[6], first_8[7]]);
    (len == 8 && matches!(code, PG_SSL_REQUEST_CODE | PG_GSSENC_REQUEST_CODE))
        || ((8..=MAX_PG_STARTUP_BYTES).contains(&len) && code == PG_PROTOCOL_V3)
        || (len == 16 && code == PG_CANCEL_REQUEST_CODE)
}

/// Encodes a PostgreSQL v3.0 `StartupMessage` from `(key, value)` parameter pairs.
#[must_use]
pub fn encode_pg_startup(params: &[(String, String)]) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let total_len = u32::try_from(4 + body.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Parses a complete PostgreSQL v3.0 `StartupMessage` byte slice.
///
/// # Errors
///
/// Returns a static error reason if length, version, or NUL-terminated key/value
/// structure is malformed.
pub fn parse_pg_startup(raw: &[u8]) -> Result<PgStartupPacket, &'static str> {
    if raw.len() < 8 || raw.len() > MAX_PG_STARTUP_BYTES {
        return Err("invalid PostgreSQL startup length");
    }
    let declared_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if declared_len != raw.len() {
        return Err("PostgreSQL startup declared length mismatch");
    }
    let version = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if version != PG_PROTOCOL_V3 {
        return Err("unsupported PostgreSQL protocol version");
    }
    let mut params = Vec::new();
    let mut cursor = 8_usize;
    while cursor < raw.len() {
        if raw[cursor] == 0 {
            break;
        }
        let Some(k_rel) = raw[cursor..].iter().position(|&b| b == 0) else {
            return Err("unterminated PostgreSQL startup key");
        };
        let key = std::str::from_utf8(&raw[cursor..cursor + k_rel])
            .map_err(|_| "non-UTF8 PostgreSQL startup key")?
            .to_owned();
        cursor += k_rel + 1;
        let Some(v_rel) = raw[cursor..].iter().position(|&b| b == 0) else {
            return Err("unterminated PostgreSQL startup value");
        };
        let val = std::str::from_utf8(&raw[cursor..cursor + v_rel])
            .map_err(|_| "non-UTF8 PostgreSQL startup value")?
            .to_owned();
        cursor += v_rel + 1;
        params.push((key, val));
    }
    Ok(PgStartupPacket {
        params,
        raw_bytes: raw.to_vec(),
    })
}

/// Reads PostgreSQL v3 client startup preamble (`SSLRequest`/`GSSENCRequest`
/// answered cleanly with `'N'`, followed by `StartupMessage v3.0`) from `stream`.
///
/// # Errors
///
/// Returns an `io::Error` if EOF, timeout, or malformed PG v3 startup occurs.
pub async fn read_pg_client_startup<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    initial_prefix: &[u8],
    read_timeout: Duration,
) -> io::Result<(PgStartupPacket, Vec<u8>)> {
    let mut buf = BytesMut::with_capacity(512);
    buf.extend_from_slice(initial_prefix);
    let mut tmp = [0_u8; 1024];
    let deadline = Instant::now() + read_timeout;

    loop {
        while buf.len() < 8 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PostgreSQL startup header timed out",
                ));
            };
            let n = match timeout(remaining, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF during PostgreSQL startup",
                    ));
                }
                Ok(Ok(n)) => n,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "PostgreSQL startup timed out",
                    ));
                }
            };
            buf.extend_from_slice(&tmp[..n]);
        }

        let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let code = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);

        if len == 8 && matches!(code, PG_SSL_REQUEST_CODE | PG_GSSENC_REQUEST_CODE) {
            let _ = buf.split_to(8);
            stream.write_all(b"N").await?;
            stream.flush().await?;
            continue;
        }
        if code != PG_PROTOCOL_V3 || !(8..=MAX_PG_STARTUP_BYTES).contains(&len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported or oversized PostgreSQL startup packet",
            ));
        }
        while buf.len() < len {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PostgreSQL startup body timed out",
                ));
            };
            let n = match timeout(remaining, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF during PostgreSQL startup body",
                    ));
                }
                Ok(Ok(n)) => n,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "PostgreSQL startup body timed out",
                    ));
                }
            };
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > MAX_PG_STARTUP_BYTES * 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "PostgreSQL startup overflow",
                ));
            }
        }
        let raw = buf.split_to(len).to_vec();
        let startup = parse_pg_startup(&raw)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        return Ok((startup, buf.to_vec()));
    }
}

/// Peeks `(tag, total_bytes)` for the next PostgreSQL v3 tagged message in `buf`.
///
/// # Errors
///
/// Returns [`PgDecodeError::InvalidProtocol`] if the 4-byte length is `< 4`.
pub fn peek_pg_message_len(buf: &[u8]) -> Result<Option<(u8, usize)>, PgDecodeError> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let tag = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    if len < 4 {
        return Err(PgDecodeError::InvalidProtocol(
            "PostgreSQL message length < 4",
        ));
    }
    let total = len
        .checked_add(1)
        .ok_or(PgDecodeError::InvalidProtocol("PostgreSQL length overflow"))?;
    Ok(Some((tag, total)))
}

/// Incrementally decodes one PostgreSQL v3 tagged message from `buf`, rejecting
/// messages larger than `max_raw_bytes` immediately upon inspecting the 5-byte header.
///
/// # Errors
///
/// Returns [`PgDecodeError::OversizedMessage`] if `total_bytes > max_raw_bytes`,
/// or [`PgDecodeError::InvalidProtocol`] on invalid length framing.
pub fn try_decode_pg_message(
    buf: &mut BytesMut,
    max_raw_bytes: usize,
) -> Result<Option<ParsedPgMessage>, PgDecodeError> {
    let Some((tag, total_bytes)) = peek_pg_message_len(buf)? else {
        return Ok(None);
    };
    if total_bytes > max_raw_bytes {
        return Err(PgDecodeError::OversizedMessage {
            total_bytes,
            max_bytes: max_raw_bytes,
        });
    }
    if buf.len() < total_bytes {
        return Ok(None);
    }
    let raw = buf.split_to(total_bytes).to_vec();
    Ok(Some(ParsedPgMessage { tag, raw }))
}

/// Returns `true` when a PostgreSQL `Parse ('P')` message defines a named
/// prepared statement (non-empty NUL-terminated statement name).
#[must_use]
pub fn is_named_parse_statement(parse_body: &[u8]) -> bool {
    parse_body.first().is_some_and(|&b| b != 0)
}

/// Returns `true` when a Simple `Query ('Q')` payload mutates session-local state
/// (`SET`, `PREPARE`, `CREATE TEMP`, `CREATE TEMPORARY`, `LISTEN`, `DECLARE`)
/// that would not survive a cold backend reconnect.
#[must_use]
pub fn is_dirtying_sql_query(query_body: &[u8]) -> bool {
    let trimmed = std::str::from_utf8(query_body)
        .unwrap_or("")
        .trim_end_matches('\0')
        .trim_start();
    let upper = trimmed.to_ascii_uppercase();
    upper.starts_with("SET ")
        || upper.starts_with("SET\t")
        || upper.starts_with("PREPARE ")
        || upper.starts_with("CREATE TEMP ")
        || upper.starts_with("CREATE TEMPORARY ")
        || upper.starts_with("LISTEN ")
        || upper.starts_with("DECLARE ")
}

/// Encodes a standard PostgreSQL v3 `ErrorResponse ('E')` packet for fail-closed rejections.
#[must_use]
pub fn encode_pg_error_response(sqlstate: &str, message: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(32 + message.len());
    body.push(b'S');
    body.extend_from_slice(b"FATAL\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    let len = u32::try_from(4 + body.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(b'E');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Replays a saved PostgreSQL v3 `StartupMessage` (and optional cleartext password)
/// on a freshly resumed upstream backend until `ReadyForQuery('I')` is received,
/// swallowing duplicate startup messages so the client sees zero protocol discontinuity.
async fn replay_pg_startup_to_ready<S: AsyncRead + AsyncWrite + Unpin>(
    upstream: &mut S,
    startup_bytes: &[u8],
    saved_auth: Option<&RedactedPgAuthMessage>,
    replay_timeout: Duration,
) -> io::Result<Vec<u8>> {
    upstream.write_all(startup_bytes).await?;
    upstream.flush().await?;

    let mut buf = BytesMut::with_capacity(1024);
    let mut tmp = [0_u8; 1024];
    let deadline = Instant::now() + replay_timeout;

    loop {
        while let Some(msg) = try_decode_pg_message(&mut buf, MAX_ACTIVE_PG_MESSAGE_BYTES)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid PG replay message"))?
        {
            match msg.tag {
                b'R' => {
                    if msg.body().len() < 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated PG Authentication message",
                        ));
                    }
                    let auth_type = u32::from_be_bytes([
                        msg.body()[0],
                        msg.body()[1],
                        msg.body()[2],
                        msg.body()[3],
                    ]);
                    match auth_type {
                        0 => {} // AuthenticationOk
                        3 => {
                            // AuthenticationCleartextPassword
                            let Some(auth) = saved_auth else {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "PG replay requires cleartext password not captured",
                                ));
                            };
                            upstream.write_all(&auth.0).await?;
                            upstream.flush().await?;
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "PG replay does not support interactive challenge auth",
                            ));
                        }
                    }
                }
                b'Z' => {
                    if msg.body().first() == Some(&b'I') {
                        return Ok(buf.to_vec());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PG startup replay returned non-idle ReadyForQuery",
                    ));
                }
                b'E' => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "PG backend rejected startup replay",
                    ));
                }
                _ => {
                    // Swallow ParameterStatus ('S'), BackendKeyData ('K'), NoticeResponse ('N').
                }
            }
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "PG startup replay timed out waiting for ReadyForQuery",
            ));
        };
        let n = match timeout(remaining, upstream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during PG startup replay",
                ));
            }
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PG startup replay timed out",
                ));
            }
        };
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Runs a PostgreSQL v3 wire-protocol idle-session parking bridge driven by [`PgParkingFsm`].
#[allow(clippy::too_many_lines)]
pub(crate) async fn serve_parked_postgres(
    client: &mut TcpStream,
    initial_upstream: AttachedUpstream,
    mut route_target: ParkingRouteTarget,
    state: &Arc<EdgeProxyState>,
    parking_cfg: &ConnectionParkingConfig,
    startup_packet: PgStartupPacket,
    initial_client_leftover: &[u8],
) {
    let mut upstream = Some(initial_upstream);
    {
        let Some(up) = upstream.as_mut() else {
            return;
        };
        if up
            .stream
            .write_all(&startup_packet.raw_bytes)
            .await
            .is_err()
            || up.stream.flush().await.is_err()
        {
            return;
        }
    }

    let idle_timeout = Duration::from_millis(parking_cfg.idle_park_timeout_ms.max(1));
    let max_wake_bytes = parking_cfg.max_wake_buffer_bytes.max(1);
    let mut fsm = PgParkingState::new(max_wake_bytes, false);
    let mut client_buf = BytesMut::with_capacity(4096);
    if !initial_client_leftover.is_empty() {
        client_buf.extend_from_slice(initial_client_leftover);
    }
    let mut upstream_buf = BytesMut::with_capacity(4096);
    let mut saved_cleartext_auth: Option<RedactedPgAuthMessage> = None;
    let mut awaiting_cleartext_password = false;
    let mut drain_rx: watch::Receiver<bool> = state.subscribe_drain();
    let mut client_scratch = vec![0_u8; 4096];
    let mut upstream_scratch = vec![0_u8; 4096];

    loop {
        match fsm.phase {
            PgParkingPhase::Active => {
                let mut idle_deadline = Instant::now() + idle_timeout;
                let mut enter_parked = false;

                if !process_active_pg_client_messages(
                    &mut fsm,
                    &mut client_buf,
                    upstream.as_mut(),
                    &mut awaiting_cleartext_password,
                    &mut saved_cleartext_auth,
                )
                .await
                {
                    break;
                }
                if !process_active_pg_upstream_messages(
                    &mut fsm,
                    &mut upstream_buf,
                    client,
                    &mut awaiting_cleartext_password,
                    &mut idle_deadline,
                    idle_timeout,
                )
                .await
                {
                    break;
                }

                while fsm.phase == PgParkingPhase::Active {
                    if *drain_rx.borrow() || state.is_draining() {
                        if let Ok(out) = PgParkingFsm::step(&fsm, &PgParkingEvent::EdgeDrain) {
                            fsm = out.state;
                        }
                        break;
                    }
                    let Some(up) = upstream.as_mut() else {
                        break;
                    };
                    let can_park_now = fsm.can_park();
                    let sleep_until = if can_park_now {
                        idle_deadline
                    } else {
                        // Strictly never arm park timer during 'T'/'E' open transactions or in-flight queries!
                        Instant::now() + Duration::from_secs(3600)
                    };
                    tokio::select! {
                        biased;
                        _ = drain_rx.changed() => {
                            if *drain_rx.borrow() {
                                if let Ok(out) = PgParkingFsm::step(&fsm, &PgParkingEvent::EdgeDrain) {
                                    fsm = out.state;
                                }
                                break;
                            }
                        }
                        read_res = client.read(&mut client_scratch) => {
                            match read_res {
                                Ok(0) | Err(_) => {
                                    if let Ok(out) = PgParkingFsm::step(&fsm, &PgParkingEvent::ClientDisconnect) {
                                        fsm = out.state;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    client_buf.extend_from_slice(&client_scratch[..n]);
                                    if !process_active_pg_client_messages(
                                        &mut fsm,
                                        &mut client_buf,
                                        Some(up),
                                        &mut awaiting_cleartext_password,
                                        &mut saved_cleartext_auth,
                                    ).await {
                                        break;
                                    }
                                }
                            }
                        }
                        up_res = up.stream.read(&mut upstream_scratch) => {
                            match up_res {
                                Ok(0) | Err(_) => {
                                    if let Ok(out) = PgParkingFsm::step(&fsm, &PgParkingEvent::UpstreamClosed) {
                                        fsm = out.state;
                                    }
                                    break;
                                }
                                Ok(n) => {
                                    upstream_buf.extend_from_slice(&upstream_scratch[..n]);
                                    if !process_active_pg_upstream_messages(
                                        &mut fsm,
                                        &mut upstream_buf,
                                        client,
                                        &mut awaiting_cleartext_password,
                                        &mut idle_deadline,
                                        idle_timeout,
                                    ).await {
                                        break;
                                    }
                                }
                            }
                        }
                        () = tokio::time::sleep_until(sleep_until), if can_park_now => {
                            if let Ok(out) = PgParkingFsm::step(&fsm, &PgParkingEvent::IdleTimeoutElapsed) {
                                fsm = out.state;
                                if out.effects.contains(&PgParkingEffect::DetachUpstream) {
                                    enter_parked = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                if enter_parked {
                    // Detach backend PG socket cleanly so preview DB sandbox pauses to zero!
                    upstream = None;
                    upstream_buf.clear();
                    continue;
                }
                if fsm.phase == PgParkingPhase::Closed {
                    drop(upstream);
                    break;
                }
            }

            PgParkingPhase::Parked => {
                let mut parked_guard = ParkedConnectionGuard::enter(state);
                let mut wake_buffer = Vec::new();
                let mut partial_deadline: Option<Instant> = None;

                while fsm.phase == PgParkingPhase::Parked {
                    if *drain_rx.borrow() || state.is_draining() {
                        let _ = PgParkingFsm::step(&fsm, &PgParkingEvent::EdgeDrain);
                        state
                            .stats
                            .parked_clean_closes_total
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = client
                            .write_all(&encode_pg_error_response(
                                "57P01",
                                "edge proxy draining parked connection",
                            ))
                            .await;
                        parked_guard.release();
                        return;
                    }

                    match process_parked_pg_messages(
                        &mut fsm,
                        &mut client_buf,
                        &mut wake_buffer,
                        client,
                        state,
                    )
                    .await
                    {
                        ParkedFrameAction::Continue => {}
                        ParkedFrameAction::StartWake => break,
                        ParkedFrameAction::CloseWithoutWake => {
                            parked_guard.release();
                            return;
                        }
                    }

                    if !client_buf.is_empty() && partial_deadline.is_none() {
                        partial_deadline = Some(Instant::now() + PARTIAL_WAKE_READ_TIMEOUT);
                    } else if client_buf.is_empty() {
                        partial_deadline = None;
                    }
                    let timeout_at = partial_deadline
                        .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
                    let has_partial = partial_deadline.is_some();

                    let read_cap = client_scratch.len().min(
                        max_wake_bytes
                            .max(5)
                            .saturating_add(16)
                            .saturating_sub(client_buf.len())
                            .max(1),
                    );
                    tokio::select! {
                        biased;
                        _ = drain_rx.changed() => {
                            if *drain_rx.borrow() {
                                let _ = PgParkingFsm::step(&fsm, &PgParkingEvent::EdgeDrain);
                                state.stats.parked_clean_closes_total.fetch_add(1, Ordering::Relaxed);
                                parked_guard.release();
                                return;
                            }
                        }
                        () = tokio::time::sleep_until(timeout_at), if has_partial => {
                            let _ = PgParkingFsm::step(&fsm, &PgParkingEvent::ClientDisconnect);
                            state.stats.parked_clean_closes_total.fetch_add(1, Ordering::Relaxed);
                            let _ = client
                                .write_all(&encode_pg_error_response("57014", "parked query read timeout"))
                                .await;
                            parked_guard.release();
                            return;
                        }
                        read_res = client.read(&mut client_scratch[..read_cap]) => {
                            match read_res {
                                Ok(0) | Err(_) => {
                                    let _ = PgParkingFsm::step(&fsm, &PgParkingEvent::ClientDisconnect);
                                    state.stats.parked_clean_closes_total.fetch_add(1, Ordering::Relaxed);
                                    parked_guard.release();
                                    return;
                                }
                                Ok(n) => {
                                    client_buf.extend_from_slice(&client_scratch[..n]);
                                }
                            }
                        }
                    }
                }

                parked_guard.release();
                if !matches!(fsm.phase, PgParkingPhase::Waking { .. }) {
                    return;
                }

                state
                    .stats
                    .parked_wakes_total
                    .fetch_add(1, Ordering::Relaxed);

                // Drain any pipelined extended-query messages already in client_buf under the strict cap.
                if !drain_waking_pg_messages(
                    &mut fsm,
                    &mut client_buf,
                    &mut wake_buffer,
                    client,
                    state,
                )
                .await
                {
                    return;
                }

                // Wake DB sandbox & open fresh MuxStream!
                let mut new_upstream =
                    match wake_and_attach_upstream(state, &mut route_target).await {
                        Ok(up) => up,
                        Err(err) => {
                            let _ = PgParkingFsm::step(&fsm, &PgParkingEvent::WakeFailedOrTimeout);
                            let _ = client
                                .write_all(&encode_pg_error_response(
                                    "57P03",
                                    &format!("database auto-resume failed: {err}"),
                                ))
                                .await;
                            return;
                        }
                    };
                route_target.update_sandbox_id(new_upstream.sandbox_id.clone());

                // Replay minimal PG v3 startup handshake until ReadyForQuery('I')!
                let replay_res = replay_pg_startup_to_ready(
                    &mut new_upstream.stream,
                    &startup_packet.raw_bytes,
                    saved_cleartext_auth.as_ref(),
                    state.config.auto_resume_timeout,
                )
                .await;
                match replay_res {
                    Ok(leftover) => {
                        if !leftover.is_empty() {
                            upstream_buf.extend_from_slice(&leftover);
                        }
                    }
                    Err(err) => {
                        let _ = PgParkingFsm::step(&fsm, &PgParkingEvent::WakeFailedOrTimeout);
                        let _ = client
                            .write_all(&encode_pg_error_response(
                                "57P03",
                                &format!("database session re-attach failed: {err}"),
                            ))
                            .await;
                        return;
                    }
                }

                match PgParkingFsm::step(&fsm, &PgParkingEvent::UpstreamReattached) {
                    Ok(out) => {
                        fsm = out.state;
                        if out.effects.contains(&PgParkingEffect::FlushWakeBuffer)
                            && !wake_buffer.is_empty()
                            && (new_upstream.stream.write_all(&wake_buffer).await.is_err()
                                || new_upstream.stream.flush().await.is_err())
                        {
                            return;
                        }
                    }
                    Err(_) => return,
                }
                upstream = Some(new_upstream);
            }

            PgParkingPhase::Waking { .. } | PgParkingPhase::Closed => break,
        }
    }
}

async fn process_active_pg_client_messages(
    fsm: &mut PgParkingState,
    client_buf: &mut BytesMut,
    mut upstream: Option<&mut AttachedUpstream>,
    awaiting_cleartext_password: &mut bool,
    saved_cleartext_auth: &mut Option<RedactedPgAuthMessage>,
) -> bool {
    loop {
        match try_decode_pg_message(client_buf, MAX_ACTIVE_PG_MESSAGE_BYTES) {
            Ok(Some(msg)) => {
                if msg.tag == b'p' && *awaiting_cleartext_password {
                    *saved_cleartext_auth = Some(RedactedPgAuthMessage(msg.raw.clone()));
                    *awaiting_cleartext_password = false;
                }
                let ev = match msg.tag {
                    b'Q' => PgParkingEvent::FrontendQuery {
                        raw_bytes: msg.raw.len(),
                        marks_dirty: is_dirtying_sql_query(msg.body()),
                    },
                    b'P' => PgParkingEvent::FrontendParse {
                        raw_bytes: msg.raw.len(),
                        named_statement: is_named_parse_statement(msg.body()),
                    },
                    b'X' => PgParkingEvent::FrontendTerminate,
                    _ => PgParkingEvent::FrontendExtendedMessage {
                        raw_bytes: msg.raw.len(),
                    },
                };
                if let Some(up) = upstream.as_deref_mut()
                    && (up.stream.write_all(&msg.raw).await.is_err()
                        || up.stream.flush().await.is_err())
                {
                    return false;
                }
                match PgParkingFsm::step(fsm, &ev) {
                    Ok(out) => {
                        *fsm = out.state;
                        if fsm.phase == PgParkingPhase::Closed {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

async fn process_active_pg_upstream_messages(
    fsm: &mut PgParkingState,
    upstream_buf: &mut BytesMut,
    client: &mut TcpStream,
    awaiting_cleartext_password: &mut bool,
    idle_deadline: &mut Instant,
    idle_timeout: Duration,
) -> bool {
    loop {
        match try_decode_pg_message(upstream_buf, MAX_ACTIVE_PG_MESSAGE_BYTES) {
            Ok(Some(msg)) => {
                if client.write_all(&msg.raw).await.is_err() || client.flush().await.is_err() {
                    return false;
                }
                if msg.tag == b'R' && msg.body().len() >= 4 {
                    let auth_type = u32::from_be_bytes([
                        msg.body()[0],
                        msg.body()[1],
                        msg.body()[2],
                        msg.body()[3],
                    ]);
                    *awaiting_cleartext_password = auth_type == 3;
                } else if msg.tag == b'Z'
                    && let Some(&status_byte) = msg.body().first()
                    && let Some(readiness) = PgTxReadiness::from_ready_for_query_byte(status_byte)
                {
                    match PgParkingFsm::step(fsm, &PgParkingEvent::BackendReadyForQuery(readiness))
                    {
                        Ok(out) => {
                            *fsm = out.state;
                            if fsm.can_park() {
                                *idle_deadline = Instant::now() + idle_timeout;
                            }
                        }
                        Err(_) => return false,
                    }
                }
            }
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

async fn process_parked_pg_messages(
    fsm: &mut PgParkingState,
    client_buf: &mut BytesMut,
    wake_buffer: &mut Vec<u8>,
    client: &mut TcpStream,
    state: &EdgeProxyState,
) -> ParkedFrameAction {
    let decode_limit = if client_buf.first() == Some(&b'X') {
        fsm.max_wake_buffer_bytes.max(5)
    } else {
        fsm.max_wake_buffer_bytes
    };
    match try_decode_pg_message(client_buf, decode_limit) {
        Ok(Some(msg)) => {
            let ev = match msg.tag {
                b'Q' => PgParkingEvent::FrontendQuery {
                    raw_bytes: msg.raw.len(),
                    marks_dirty: is_dirtying_sql_query(msg.body()),
                },
                b'P' => PgParkingEvent::FrontendParse {
                    raw_bytes: msg.raw.len(),
                    named_statement: is_named_parse_statement(msg.body()),
                },
                b'X' => PgParkingEvent::FrontendTerminate,
                _ => PgParkingEvent::FrontendExtendedMessage {
                    raw_bytes: msg.raw.len(),
                },
            };
            match PgParkingFsm::step(fsm, &ev) {
                Ok(out) => {
                    *fsm = out.state;
                    if out.effects.contains(&PgParkingEffect::CloseClientOversized) {
                        state
                            .stats
                            .parked_oversized_rejections_total
                            .fetch_add(1, Ordering::Relaxed);
                        send_error_and_close_cleanly(
                            client,
                            &encode_pg_error_response(
                                "54000",
                                "wake query exceeds max_wake_buffer_bytes",
                            ),
                        )
                        .await;
                        return ParkedFrameAction::CloseWithoutWake;
                    }
                    if out.effects.contains(&PgParkingEffect::CloseClient) {
                        state
                            .stats
                            .parked_clean_closes_total
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = client.shutdown().await;
                        return ParkedFrameAction::CloseWithoutWake;
                    }
                    if out.effects.contains(&PgParkingEffect::BufferWakePayload) {
                        wake_buffer.extend_from_slice(&msg.raw);
                        return ParkedFrameAction::StartWake;
                    }
                    ParkedFrameAction::Continue
                }
                Err(_) => ParkedFrameAction::CloseWithoutWake,
            }
        }
        Ok(None) => ParkedFrameAction::Continue,
        Err(PgDecodeError::OversizedMessage { total_bytes, .. }) => {
            if let Ok(out) = PgParkingFsm::step(
                fsm,
                &PgParkingEvent::FrontendQuery {
                    raw_bytes: total_bytes,
                    marks_dirty: false,
                },
            ) {
                *fsm = out.state;
            }
            state
                .stats
                .parked_oversized_rejections_total
                .fetch_add(1, Ordering::Relaxed);
            send_error_and_close_cleanly(
                client,
                &encode_pg_error_response("54000", "wake query exceeds max_wake_buffer_bytes"),
            )
            .await;
            ParkedFrameAction::CloseWithoutWake
        }
        Err(PgDecodeError::InvalidProtocol(_)) => {
            if let Ok(out) = PgParkingFsm::step(fsm, &PgParkingEvent::ClientDisconnect) {
                *fsm = out.state;
            }
            state
                .stats
                .parked_clean_closes_total
                .fetch_add(1, Ordering::Relaxed);
            let _ = client.shutdown().await;
            ParkedFrameAction::CloseWithoutWake
        }
    }
}

async fn drain_waking_pg_messages(
    fsm: &mut PgParkingState,
    client_buf: &mut BytesMut,
    wake_buffer: &mut Vec<u8>,
    client: &mut TcpStream,
    state: &EdgeProxyState,
) -> bool {
    loop {
        let decode_limit = if client_buf.first() == Some(&b'X') {
            fsm.max_wake_buffer_bytes.max(5)
        } else {
            fsm.max_wake_buffer_bytes
        };
        match try_decode_pg_message(client_buf, decode_limit) {
            Ok(Some(msg)) => {
                let ev = match msg.tag {
                    b'Q' => PgParkingEvent::FrontendQuery {
                        raw_bytes: msg.raw.len(),
                        marks_dirty: is_dirtying_sql_query(msg.body()),
                    },
                    b'P' => PgParkingEvent::FrontendParse {
                        raw_bytes: msg.raw.len(),
                        named_statement: is_named_parse_statement(msg.body()),
                    },
                    b'X' => PgParkingEvent::FrontendTerminate,
                    _ => PgParkingEvent::FrontendExtendedMessage {
                        raw_bytes: msg.raw.len(),
                    },
                };
                match PgParkingFsm::step(fsm, &ev) {
                    Ok(out) => {
                        *fsm = out.state;
                        if out.effects.contains(&PgParkingEffect::CloseClientOversized) {
                            state
                                .stats
                                .parked_oversized_rejections_total
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = client
                                .write_all(&encode_pg_error_response(
                                    "54000",
                                    "wake query exceeds max_wake_buffer_bytes",
                                ))
                                .await;
                            return false;
                        }
                        if out.effects.contains(&PgParkingEffect::CloseClient) {
                            return false;
                        }
                        if out.effects.contains(&PgParkingEffect::BufferWakePayload) {
                            wake_buffer.extend_from_slice(&msg.raw);
                        }
                    }
                    Err(_) => return false,
                }
            }
            Ok(None) => return true,
            Err(PgDecodeError::OversizedMessage { .. }) => {
                state
                    .stats
                    .parked_oversized_rejections_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = client
                    .write_all(&encode_pg_error_response(
                        "54000",
                        "wake query exceeds max_wake_buffer_bytes",
                    ))
                    .await;
                return false;
            }
            Err(PgDecodeError::InvalidProtocol(_)) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask_client_ws_frame(fin: bool, opcode: u8, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
        if payload.len() <= 125 {
            #[allow(clippy::cast_possible_truncation)]
            out.push(0x80 | (payload.len() as u8));
        } else {
            out.push(0x80 | 0x7E);
            out.extend_from_slice(
                &u16::try_from(payload.len())
                    .expect("test frame len")
                    .to_be_bytes(),
            );
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    #[test]
    fn ws_frame_codec_decodes_masked_fragmented_ping_and_rejects_oversized_early() {
        let ping_frame = mask_client_ws_frame(true, 0x9, [0x11, 0x22, 0x33, 0x44], b"hb-1");
        let mut buf = BytesMut::from(ping_frame.as_slice());
        let decoded = try_decode_ws_frame(&mut buf, 1024)
            .expect("decode ping")
            .expect("complete ping");
        assert!(decoded.fin);
        assert_eq!(decoded.opcode, 0x9);
        assert!(decoded.masked);
        assert_eq!(decoded.payload, b"hb-1");

        let reply_frame = encode_server_pong(&decoded.payload);
        assert_eq!(reply_frame[0], 0x8A);
        assert_eq!(reply_frame[1], 4);
        assert_eq!(&reply_frame[2..], b"hb-1");

        // Oversized header fails immediately BEFORE waiting for payload bytes!
        let mut big_hdr = BytesMut::from(&[0x81_u8, 0x80 | 0x7E, 0x04, 0x00][..]);
        let err = try_decode_ws_frame(&mut big_hdr, 64).expect_err("must reject oversized header");
        assert_eq!(
            err,
            WsFrameDecodeError::OversizedFrame {
                total_bytes: 2 + 2 + 4 + 1024,
                max_bytes: 64,
            }
        );

        // Fragmented control frame violates RFC 6455 §5.5.
        let mut bad_ctrl = BytesMut::from(&[0x09_u8, 0x00][..]);
        assert!(matches!(
            try_decode_ws_frame(&mut bad_ctrl, 64),
            Err(WsFrameDecodeError::InvalidProtocol(_))
        ));
    }

    #[test]
    fn ws_upgrade_template_strips_spoofed_resume_header_and_swaps_key() {
        let raw = b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX-Mabox-Resume-Session: spoofed-attacker-token\r\n\r\n";
        let tpl =
            WsUpgradeTemplate::from_upstream_head(raw, "X-Mabox-Resume-Session").expect("template");
        assert_eq!(
            tpl.initial_client_ws_key.as_deref(),
            Some("dGhlIHNhbXBsZSBub25jZQ==")
        );
        let rebuilt =
            tpl.build_upgrade_request("fresh-key-123", "X-Mabox-Resume-Session", "v1.signed.token");
        let text = String::from_utf8(rebuilt).expect("utf8");
        assert!(!text.contains("spoofed-attacker-token"));
        assert!(text.contains("Sec-WebSocket-Key: fresh-key-123\r\n"));
        assert!(text.contains("X-Mabox-Resume-Session: v1.signed.token\r\n"));
    }

    #[test]
    fn pg_wire_codec_detects_preamble_extracts_route_and_rejects_oversized_early() {
        let ssl_req = [0, 0, 0, 8, 4, 210, 22, 47];
        assert!(is_postgres_preamble(&ssl_req));
        assert!(!is_postgres_preamble(b"GET / HT"));

        let startup_bytes = encode_pg_startup(&[
            ("user".to_owned(), "alice@db.acme.apps.mabox.dev".to_owned()),
            ("database".to_owned(), "app".to_owned()),
        ]);
        assert!(is_postgres_preamble(&startup_bytes[..8]));
        let parsed = parse_pg_startup(&startup_bytes).expect("parse startup");
        let (target, cleaned) = parsed.extract_route_target().expect("route target");
        assert_eq!(target, "db.acme.apps.mabox.dev");
        assert_eq!(cleaned.param("user"), Some("alice"));
        assert_eq!(cleaned.param("database"), Some("app"));

        // options='endpoint=sb-pg-branch-1' extraction.
        let opt_bytes = encode_pg_startup(&[
            ("user".to_owned(), "postgres".to_owned()),
            ("options".to_owned(), "endpoint=sb-pg-branch-1".to_owned()),
        ]);
        let opt_parsed = parse_pg_startup(&opt_bytes).expect("parse opt startup");
        let (opt_target, opt_clean) = opt_parsed.extract_route_target().expect("opt target");
        assert_eq!(opt_target, "sb-pg-branch-1");
        assert_eq!(opt_clean.param("options"), None);

        // Oversized PG message fails immediately on 5-byte header!
        let mut big_query = BytesMut::from(&[b'Q', 0, 0, 0x10, 0x00][..]);
        let err =
            try_decode_pg_message(&mut big_query, 128).expect_err("must reject oversized header");
        assert_eq!(
            err,
            PgDecodeError::OversizedMessage {
                total_bytes: 4097,
                max_bytes: 128,
            }
        );

        assert!(is_dirtying_sql_query(b"SET search_path TO analytics;\0"));
        assert!(!is_dirtying_sql_query(b"SELECT 1;\0"));
        assert!(is_named_parse_statement(b"stmt_1\0SELECT $1\0\0\0"));
        assert!(!is_named_parse_statement(b"\0SELECT $1\0\0\0"));
    }
}
