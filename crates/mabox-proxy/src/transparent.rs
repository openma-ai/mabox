//! Transparent L7 egress interception (`Issue #286`):
//!
//! 1. **Host-Wide Shared `TPROXY` Server (`SharedTransparentEgressServer`)**:
//!    runs a single host-level `IP_TRANSPARENT` TCP listener + managed UDP/TCP
//!    DNS responder for all Linux TAP/veth sandboxes on the host. Each sandbox
//!    registers its unique source IP (`guest_ip`) in a lock-free `papaya`
//!    routing table (`src_ip -> Arc<ProxyState>`), preserving per-sandbox
//!    policy, ephemeral CA, atomic fencing/drain, stats, and audit isolation
//!    with O(1) host sockets and O(1) `nftables tproxy` rules.
//! 2. **First-Byte Protocol Sniffing (Any Port)**: inspects initial TCP bytes
//!    without modifying packet headers (`getsockname()` recovers the untouched
//!    original destination `IP:Port` under Linux `TPROXY`):
//!    - **TLS `ClientHello` (`0x16 0x03`)**: extracts SNI across fragmented
//!      records. When `!requires_mitm(sni)` (no secret bound to that host),
//!      forwards the exact `ClientHello` and splices raw encrypted TLS bytes
//!      with **zero CA injection** (preserving TLS 1.3, HTTP/2, gRPC, and cert
//!      pinning). When `requires_mitm(sni)`, terminates TLS via `PrefixedStream`
//!      and ephemeral CA, enforces `Host == SNI` (present and matching) before
//!      secret substitution, and forwards over upstream TLS to `orig_dst_port`.
//!    - **HTTP/1.x**: rejects `CONNECT` (`405`), preserves `orig_dst_port`
//!      when `Host:` omits `:port`, enforces host/SSRF/anti-exfil policy.
//!    - **Unknown / raw TCP**: fails closed so raw tunneling cannot bypass
//!      domain allowlists.
//! 3. **Managed Egress DNS Resolver (UDP + TCP)**: enforces per-sandbox
//!    fencing, domain allowlist/blocklist (`REFUSED`), and SSRF/IMDS filtering
//!    (silently dropping unregistered source IPs on UDP to prevent
//!    amplification).

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use bytes::BytesMut;
use papaya::HashMap as ConcurrentHashMap;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::{
    AuditCallback, AuditRouteContext, CompiledProxyRuntime, EgressProxyPolicy, EphemeralCa,
    FENCE_DRAIN_TIMEOUT, PrefixedStream, ProxyDecision, ProxyError, ProxyServerHandle, ProxyState,
    ResolveError, SHUTDOWN_TIMEOUT, TargetRoute, build_worker_runtime, connect_upstream_tls,
    connect_validated_addrs, evaluate_rewrite_or_respond, extract_inner_target,
    forward_rewritten_request, handle_plain_http_request_with_default_port, normalize_host,
    read_full_inner_request, read_http_head, reject_fenced_connection, resolve_and_validate_host,
    upstream, verify_host_header_matches, wait_for_fence_drain_or_shutdown, write_json_error,
};

const MAX_TLS_CLIENT_HELLO_BYTES: usize = 16 * 1024;
const MAX_PROTOCOL_SNIFF_BYTES: usize = 8 * 1024;
const MAX_DNS_UDP_PACKET_BYTES: usize = 4096;
const MAX_DNS_TCP_MESSAGE_BYTES: usize = 8192;
const DEFAULT_DNS_ANSWER_TTL_SECS: u32 = 30;

const DNS_RCODE_NOERROR: u8 = 0;
const DNS_RCODE_FORMERR: u8 = 1;
const DNS_RCODE_NXDOMAIN: u8 = 3;
const DNS_RCODE_REFUSED: u8 = 5;

const DNS_QTYPE_A: u16 = 1;
const DNS_QTYPE_AAAA: u16 = 28;
const DNS_QTYPE_ANY: u16 = 255;

/// Bound host socket addresses for transparent L7 egress interception
/// (managed UDP/TCP DNS + unified first-byte-sniffing `TPROXY` TCP listener).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransparentEgressAddrs {
    /// Bound address for the managed UDP + TCP DNS responder.
    pub dns_addr: SocketAddr,
    /// Bound address for the unified transparent L7 TCP listener (any port:
    /// HTTP, TLS SNI zero-CA passthrough, and on-demand secret MITM).
    pub tproxy_addr: SocketAddr,
}

/// Configuration for spawning a host-wide [`SharedTransparentEgressServer`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedTransparentConfig {
    /// Local IP to bind the shared `TPROXY` TCP listener on (typically
    /// `127.0.0.1` on Linux with `nftables tproxy ip to 127.0.0.1:<port>`).
    pub tproxy_bind_ip: IpAddr,
    /// Port for the shared `TPROXY` TCP listener (`0` for ephemeral).
    pub tproxy_port: u16,
    /// Local IP to bind the shared UDP+TCP managed DNS responder on (typically
    /// `0.0.0.0` on Linux so all sandbox `/30` host gateway IPs receive DNAT
    /// DNS queries; `127.0.0.1` in loopback tests).
    pub dns_bind_ip: IpAddr,
    /// Port for the shared UDP+TCP managed DNS responder (`0` for ephemeral).
    pub dns_port: u16,
    /// Sets `IP_TRANSPARENT` on the TCP listener socket (Linux only; required
    /// for real kernel `nftables tproxy`, disabled in `DryRun`/loopback tests).
    pub enable_ip_transparent: bool,
}

/// Pre-bound standard-library sockets for transparent egress listeners, ready
/// to be adopted by the proxy Tokio runtime before returning to the caller.
pub(crate) struct BoundTransparentSockets {
    pub(crate) addrs: TransparentEgressAddrs,
    pub(crate) dns_udp: std::net::UdpSocket,
    pub(crate) dns_tcp: std::net::TcpListener,
    pub(crate) tproxy_tcp: std::net::TcpListener,
}

impl BoundTransparentSockets {
    /// Synchronously binds UDP+TCP DNS (sharing one port) and the unified
    /// transparent L7 TCP listener (optionally with `IP_TRANSPARENT`).
    pub(crate) fn bind(
        tproxy_bind_ip: IpAddr,
        tproxy_port: u16,
        dns_bind_ip: IpAddr,
        dns_port: u16,
        enable_ip_transparent: bool,
    ) -> Result<Self, ProxyError> {
        let (dns_udp, dns_tcp, dns_addr) = bind_udp_and_tcp_same_port(dns_bind_ip, dns_port)?;
        let tproxy_tcp =
            bind_tproxy_tcp_listener(tproxy_bind_ip, tproxy_port, enable_ip_transparent)?;
        let tproxy_addr = tproxy_tcp.local_addr()?;

        Ok(Self {
            addrs: TransparentEgressAddrs {
                dns_addr,
                tproxy_addr,
            },
            dns_udp,
            dns_tcp,
            tproxy_tcp,
        })
    }
}

fn bind_tproxy_tcp_listener(
    bind_ip: IpAddr,
    port: u16,
    enable_ip_transparent: bool,
) -> Result<std::net::TcpListener, ProxyError> {
    let addr = SocketAddr::new(bind_ip, port);
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if enable_ip_transparent {
        enable_socket_ip_transparent(&socket, addr.is_ipv6())?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

fn enable_socket_ip_transparent(socket: &Socket, is_ipv6: bool) -> Result<(), ProxyError> {
    #[cfg(target_os = "linux")]
    {
        if is_ipv6 {
            socket.set_ip_transparent_v6(true)?;
        } else {
            socket.set_ip_transparent_v4(true)?;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, is_ipv6);
        Err(ProxyError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "IP_TRANSPARENT TPROXY listener requires Linux",
        )))
    }
}

const fn udp_tcp_bind_attempts(requested_port: u16) -> usize {
    if requested_port == 0 { 16 } else { 1 }
}

fn bind_udp_and_tcp_same_port(
    bind_ip: IpAddr,
    requested_port: u16,
) -> Result<(std::net::UdpSocket, std::net::TcpListener, SocketAddr), ProxyError> {
    let attempts = udp_tcp_bind_attempts(requested_port);
    let mut last_err = None;
    for _ in 0..attempts {
        let udp = std::net::UdpSocket::bind(SocketAddr::new(bind_ip, requested_port))?;
        let addr = udp.local_addr()?;
        match std::net::TcpListener::bind(addr) {
            Ok(tcp) => {
                udp.set_nonblocking(true)?;
                tcp.set_nonblocking(true)?;
                return Ok((udp, tcp, addr));
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }
    Err(ProxyError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            "failed to bind matching UDP+TCP DNS port",
        )
    })))
}

/// Drop guard stored inside a [`ProxyServerHandle`] returned by
/// [`SharedTransparentEgressServer::register_sandbox`] that unregisters the
/// sandbox's source IP route without disturbing any newer registration reusing
/// the same IP.
pub(crate) struct SharedSandboxRegistration {
    sandbox_ip: IpAddr,
    routes: Arc<ConcurrentHashMap<IpAddr, Arc<ProxyState>>>,
}

impl SharedSandboxRegistration {
    pub(crate) fn unregister(self, expected: &Arc<ProxyState>) {
        let guard = self.routes.pin();
        let _ = guard.remove_if(&self.sandbox_ip, |_, current| {
            Arc::ptr_eq(current, expected)
        });
    }
}

struct SharedServerLifecycle {
    shutdown_tx: Option<watch::Sender<bool>>,
    join_handle: Option<JoinHandle<()>>,
}

/// Host-wide shared transparent L7 egress server (`IP_TRANSPARENT` TCP
/// listener + managed UDP/TCP DNS responder) multiplexing all sandboxes on a
/// node by source IP (`guest_ip`) with O(1) sockets and zero `HTTP_PROXY`.
pub struct SharedTransparentEgressServer {
    addrs: TransparentEgressAddrs,
    routes: Arc<ConcurrentHashMap<IpAddr, Arc<ProxyState>>>,
    lifecycle: Mutex<SharedServerLifecycle>,
}

impl fmt::Debug for SharedTransparentEgressServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedTransparentEgressServer")
            .field("addrs", &self.addrs)
            .field("registered_sandboxes", &self.routes.len())
            .finish_non_exhaustive()
    }
}

impl SharedTransparentEgressServer {
    /// Synchronously binds the host-wide `TPROXY` TCP listener and managed DNS
    /// sockets and starts the shared Tokio worker runtime.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if socket binding (`IP_TRANSPARENT` requires
    /// `CAP_NET_ADMIN` on Linux) or Tokio runtime initialization fails.
    pub fn spawn(config: SharedTransparentConfig) -> Result<Self, ProxyError> {
        let bound = BoundTransparentSockets::bind(
            config.tproxy_bind_ip,
            config.tproxy_port,
            config.dns_bind_ip,
            config.dns_port,
            config.enable_ip_transparent,
        )?;
        let addrs = bound.addrs;
        let routes = Arc::new(ConcurrentHashMap::new());
        let thread_routes = Arc::clone(&routes);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel::<Result<(), ProxyError>>(1);

        let join_handle = thread::Builder::new()
            .name("mabox-proxy-tproxy-shared".to_owned())
            .spawn(move || {
                let runtime = match build_worker_runtime() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let dns_udp = match UdpSocket::from_std(bound.dns_udp) {
                        Ok(s) => s,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let dns_tcp = match TcpListener::from_std(bound.dns_tcp) {
                        Ok(l) => l,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let tproxy_tcp = match TcpListener::from_std(bound.tproxy_tcp) {
                        Ok(l) => l,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(()));

                    run_shared_transparent_accept_loops(
                        dns_udp,
                        dns_tcp,
                        tproxy_tcp,
                        addrs.tproxy_addr,
                        thread_routes,
                        shutdown_rx,
                    )
                    .await;
                });
                runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
            })
            .map_err(|err| ProxyError::Runtime(err.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                addrs,
                routes,
                lifecycle: Mutex::new(SharedServerLifecycle {
                    shutdown_tx: Some(shutdown_tx),
                    join_handle: Some(join_handle),
                }),
            }),
            Ok(Err(err)) => {
                let _ = join_handle.join();
                Err(err)
            }
            Err(err) => {
                let _ = join_handle.join();
                Err(ProxyError::Runtime(format!(
                    "shared transparent proxy startup channel closed unexpectedly: {err}"
                )))
            }
        }
    }

    /// Returns the bound host-wide `TPROXY` TCP and managed DNS addresses.
    #[must_use]
    pub fn addrs(&self) -> TransparentEgressAddrs {
        self.addrs
    }

    /// Returns the number of sandboxes currently registered in the lock-free
    /// `src_ip -> ProxyState` routing table.
    #[must_use]
    pub fn registered_count(&self) -> usize {
        self.routes.len()
    }

    /// Registers a sandbox's unique source IP (`guest_ip`) in the shared L7
    /// transparent proxy table and returns an owning [`ProxyServerHandle`].
    ///
    /// Dropping or calling [`ProxyServerHandle::shutdown`] fences active
    /// connections for this sandbox and removes only its route entry.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if per-sandbox CA generation or policy
    /// compilation fails.
    pub fn register_sandbox(
        &self,
        sandbox_ip: IpAddr,
        policy: EgressProxyPolicy,
        audit: Option<AuditCallback>,
    ) -> Result<ProxyServerHandle, ProxyError> {
        let ca = EphemeralCa::generate()?;
        let compiled = CompiledProxyRuntime::compile(1, policy)?;
        let state = Arc::new(ProxyState::new(compiled, ca, audit));
        let previous = self
            .routes
            .pin()
            .insert(sandbox_ip, Arc::clone(&state))
            .cloned();
        if let Some(stale) = previous {
            stale.fence_and_drain(FENCE_DRAIN_TIMEOUT);
        }
        Ok(ProxyServerHandle::from_shared_transparent(
            self.addrs,
            state,
            SharedSandboxRegistration {
                sandbox_ip,
                routes: Arc::clone(&self.routes),
            },
        ))
    }

    /// Shuts down the shared server, fencing all registered sandboxes and
    /// joining the background worker thread.
    pub fn shutdown(&self) {
        {
            let guard = self.routes.pin();
            let states: Vec<Arc<ProxyState>> = guard.values().cloned().collect();
            guard.clear();
            for st in states {
                st.fence_and_drain(FENCE_DRAIN_TIMEOUT);
            }
        }
        let (tx, handle) = {
            let mut lock = self
                .lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (lock.shutdown_tx.take(), lock.join_handle.take())
        };
        if let Some(tx) = tx {
            let _ = tx.send(true);
        }
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl Drop for SharedTransparentEgressServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Application-layer protocol classified from the first buffered TCP bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransparentTcpProtocol {
    /// TLS record-layer handshake (`0x16 0x03 0x00..=0x04`).
    Tls,
    /// HTTP/1.x request method prefix (`GET `, `POST `, etc.).
    Http,
    /// More bytes are required before classifying definitively.
    NeedMore,
    /// Unrecognized non-HTTP / non-TLS binary protocol (rejected fail-closed).
    Unknown,
}

const HTTP_METHOD_PREFIXES: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
    b"CONNECT ",
];

/// Pure Sans-I/O first-byte TCP payload protocol classifier for transparent L7
/// interception on arbitrary destination ports.
#[must_use]
pub fn classify_transparent_tcp_preface(input: &[u8]) -> TransparentTcpProtocol {
    if input.is_empty() {
        return TransparentTcpProtocol::NeedMore;
    }
    if input[0] == 0x16 {
        if input.len() < 3 {
            return TransparentTcpProtocol::NeedMore;
        }
        if input[1] == 0x03 && input[2] <= 0x04 {
            return TransparentTcpProtocol::Tls;
        }
        return TransparentTcpProtocol::Unknown;
    }
    for prefix in HTTP_METHOD_PREFIXES {
        if input.starts_with(prefix) {
            return TransparentTcpProtocol::Http;
        }
    }
    if HTTP_METHOD_PREFIXES
        .iter()
        .any(|prefix| prefix.starts_with(input))
    {
        return TransparentTcpProtocol::NeedMore;
    }
    TransparentTcpProtocol::Unknown
}

/// Result of incrementally parsing a TLS `ClientHello` SNI extension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TlsSniParseResult {
    /// Full `ClientHello` parsed; `Some(host)` is the normalized lowercase SNI
    /// hostname, or `None` if no `server_name` extension was present.
    Complete(Option<String>),
    /// More bytes are required from the TCP stream before deciding.
    NeedMore,
    /// Record or handshake framing is not a valid TLS `ClientHello`.
    Invalid(&'static str),
}

/// Pure Sans-I/O RFC 5246 / RFC 8446 TLS `ClientHello` SNI parser.
///
/// Reassembles fragmented TLS Handshake records (`0x16`) without terminating
/// TLS or copying secrets. Rejects non-TLS traffic and malformed extensions
/// fail-closed.
#[must_use]
pub fn parse_tls_client_hello_sni(input: &[u8]) -> TlsSniParseResult {
    if input.len() < 5 {
        return TlsSniParseResult::NeedMore;
    }
    if input[0] != 0x16 {
        return TlsSniParseResult::Invalid("not a TLS handshake record");
    }
    if input[1] != 0x03 || input[2] > 0x04 {
        return TlsSniParseResult::Invalid("unsupported TLS record version");
    }

    // Reassemble handshake payload across one or more TLS records (handles
    // fragmented ClientHello segments cleanly).
    let mut handshake = Vec::new();
    let mut rest = input;
    let mut expected_hs_len: Option<usize> = None;

    while let Some((&[content_type, major, minor, len_hi, len_lo], after_hdr)) =
        rest.split_first_chunk::<5>()
    {
        if content_type != 0x16 || major != 0x03 || minor > 0x04 {
            return TlsSniParseResult::Invalid("unexpected TLS record inside ClientHello");
        }
        let rec_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if rec_len == 0 || rec_len > MAX_TLS_CLIENT_HELLO_BYTES {
            return TlsSniParseResult::Invalid("invalid TLS record length");
        }
        let Some((payload, tail)) = after_hdr.split_at_checked(rec_len) else {
            return TlsSniParseResult::NeedMore;
        };
        handshake.extend_from_slice(payload);
        rest = tail;

        if handshake.len() >= 4 && expected_hs_len.is_none() {
            if handshake[0] != 0x01 {
                return TlsSniParseResult::Invalid(
                    "first TLS handshake message is not ClientHello",
                );
            }
            let hs_len = usize::try_from(u32::from_be_bytes([
                0,
                handshake[1],
                handshake[2],
                handshake[3],
            ]))
            .unwrap_or(usize::MAX);
            if hs_len > MAX_TLS_CLIENT_HELLO_BYTES {
                return TlsSniParseResult::Invalid("oversized TLS ClientHello");
            }
            expected_hs_len = Some(hs_len);
        }
        if let Some(hs_len) = expected_hs_len
            && handshake.len() >= 4 + hs_len
        {
            return parse_client_hello_body(&handshake[4..4 + hs_len]);
        }
        if handshake.len() > MAX_TLS_CLIENT_HELLO_BYTES {
            return TlsSniParseResult::Invalid("oversized TLS ClientHello stream");
        }
    }

    TlsSniParseResult::NeedMore
}

fn parse_client_hello_body(body: &[u8]) -> TlsSniParseResult {
    // legacy_version (2) + random (32) + session_id_len (1)
    let mut pos = 0_usize;
    if body.len() < 35 {
        return TlsSniParseResult::Invalid("truncated ClientHello header");
    }
    pos += 34;

    let session_id_len = usize::from(body[pos]);
    pos += 1;
    if body.len().saturating_sub(pos) < session_id_len + 2 {
        return TlsSniParseResult::Invalid("truncated ClientHello session_id");
    }
    pos += session_id_len;

    let cipher_suites_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if cipher_suites_len == 0
        || cipher_suites_len % 2 != 0
        || body.len().saturating_sub(pos) < cipher_suites_len + 1
    {
        return TlsSniParseResult::Invalid("invalid ClientHello cipher_suites");
    }
    pos += cipher_suites_len;

    let comp_methods_len = usize::from(body[pos]);
    pos += 1;
    if comp_methods_len == 0 || body.len().saturating_sub(pos) < comp_methods_len {
        return TlsSniParseResult::Invalid("invalid ClientHello compression_methods");
    }
    pos += comp_methods_len;

    if pos == body.len() {
        return TlsSniParseResult::Complete(None);
    }
    if body.len().saturating_sub(pos) < 2 {
        return TlsSniParseResult::Invalid("truncated ClientHello extensions length");
    }
    let ext_total_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if body.len().saturating_sub(pos) < ext_total_len {
        return TlsSniParseResult::Invalid("truncated ClientHello extensions");
    }
    let ext_end = pos + ext_total_len;

    while pos < ext_end {
        if ext_end - pos < 4 {
            return TlsSniParseResult::Invalid("truncated ClientHello extension header");
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if ext_end - pos < ext_len {
            return TlsSniParseResult::Invalid("truncated ClientHello extension payload");
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        if ext_type == 0x0000 {
            return parse_sni_extension(ext_data);
        }
    }

    TlsSniParseResult::Complete(None)
}

fn parse_sni_extension(ext_data: &[u8]) -> TlsSniParseResult {
    if ext_data.len() < 2 {
        return TlsSniParseResult::Invalid("truncated SNI extension");
    }
    let list_len = usize::from(u16::from_be_bytes([ext_data[0], ext_data[1]]));
    if ext_data.len() - 2 < list_len {
        return TlsSniParseResult::Invalid("truncated SNI server_name_list");
    }
    let mut pos = 2_usize;
    let end = 2 + list_len;
    while pos < end {
        if end - pos < 3 {
            return TlsSniParseResult::Invalid("truncated SNI entry");
        }
        let name_type = ext_data[pos];
        let name_len = usize::from(u16::from_be_bytes([ext_data[pos + 1], ext_data[pos + 2]]));
        pos += 3;
        if end - pos < name_len {
            return TlsSniParseResult::Invalid("truncated SNI hostname");
        }
        let raw_bytes = &ext_data[pos..pos + name_len];
        pos += name_len;
        if name_type == 0x00 {
            let Ok(raw_str) = std::str::from_utf8(raw_bytes) else {
                return TlsSniParseResult::Invalid("non-UTF8 SNI hostname");
            };
            let Some(normalized) = normalize_host(raw_str) else {
                return TlsSniParseResult::Invalid("invalid SNI hostname");
            };
            return TlsSniParseResult::Complete(Some(normalized));
        }
    }
    TlsSniParseResult::Complete(None)
}

/// Parsed first question of an RFC 1035 DNS query message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsQuestion {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Parses an RFC 1035 DNS query packet (UDP payload or TCP frame body).
///
/// # Errors
///
/// Returns a static error string when the packet is truncated, not a query,
/// uses pointer compression in the question section, or has an invalid QNAME.
pub fn parse_dns_query(packet: &[u8]) -> Result<DnsQuestion, &'static str> {
    if packet.len() < 12 {
        return Err("DNS packet shorter than 12-byte header");
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        return Err("DNS packet is a response, not a query");
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err("DNS query has zero questions");
    }

    let mut pos = 12_usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total_name_len = 0_usize;
    loop {
        if pos >= packet.len() {
            return Err("truncated DNS QNAME");
        }
        let len = packet[pos];
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 {
            return Err("compressed labels are not permitted in DNS question");
        }
        let label_len = usize::from(len);
        if packet.len() - pos < label_len {
            return Err("truncated DNS label");
        }
        total_name_len += label_len + 1;
        if total_name_len > 255 {
            return Err("DNS QNAME exceeds 255 bytes");
        }
        let raw_label =
            std::str::from_utf8(&packet[pos..pos + label_len]).map_err(|_| "non-UTF8 DNS label")?;
        if raw_label.is_empty()
            || raw_label
                .bytes()
                .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("invalid character in DNS label");
        }
        labels.push(raw_label.to_ascii_lowercase());
        pos += label_len;
    }

    if packet.len() - pos < 4 {
        return Err("truncated DNS QTYPE/QCLASS");
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    pos += 4;

    Ok(DnsQuestion {
        id,
        name: labels.join("."),
        qtype,
        qclass,
        question_end: pos,
    })
}

/// Builds a wire-format RFC 1035 DNS response for `query`.
#[must_use]
pub fn build_dns_response(
    query: &[u8],
    question_end: usize,
    qtype: u16,
    rcode: u8,
    ips: &[IpAddr],
    ttl: u32,
) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let q_end = question_end.clamp(12, query.len());
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    // QR=1, preserve OPCODE (bits 14..11) and RD (bit 8), set RA=1 (bit 7), RCODE (bits 3..0).
    let resp_flags = 0x8080 + (req_flags & 0x7900) + u16::from(rcode & 0x0F);

    let matching_ips: Vec<IpAddr> = if rcode == DNS_RCODE_NOERROR {
        ips.iter()
            .copied()
            .filter(|ip| match qtype {
                DNS_QTYPE_A => ip.is_ipv4(),
                DNS_QTYPE_AAAA => ip.is_ipv6(),
                DNS_QTYPE_ANY => true,
                _ => false,
            })
            .take(16)
            .collect()
    } else {
        Vec::new()
    };

    let ancount = u16::try_from(matching_ips.len()).unwrap_or(u16::MAX);
    let qdcount = u16::from(q_end > 12);
    let mut out = Vec::with_capacity(q_end + matching_ips.len() * 28);
    out.extend_from_slice(&query[0..2]); // ID
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query[12..q_end]);

    for ip in matching_ips {
        // Compressed pointer to QNAME at offset 12 (0xC00C).
        out.extend_from_slice(&[0xC0, 0x0C]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
                out.extend_from_slice(&1_u16.to_be_bytes()); // IN
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4_u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&DNS_QTYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&1_u16.to_be_bytes()); // IN
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16_u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

/// Runs the managed DNS (UDP+TCP), transparent HTTP (TCP 80), and transparent
/// Runs standalone managed DNS (UDP+TCP) and unified first-byte-sniffing
/// transparent TCP accept loops until `shutdown_rx` fires.
pub(crate) async fn run_transparent_accept_loops(
    dns_udp: UdpSocket,
    dns_tcp: TcpListener,
    tproxy_tcp: TcpListener,
    bound_tproxy_addr: SocketAddr,
    state: Arc<ProxyState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let dns_udp_task = run_dns_udp_loop(dns_udp, Arc::clone(&state), shutdown_rx.clone());
    let dns_tcp_task = run_dns_tcp_loop(dns_tcp, Arc::clone(&state), shutdown_rx.clone());
    let tcp_task = run_transparent_tcp_loop(tproxy_tcp, bound_tproxy_addr, state, shutdown_rx);
    tokio::join!(dns_udp_task, dns_tcp_task, tcp_task);
}

/// Runs the host-wide shared managed DNS (UDP+TCP) and `IP_TRANSPARENT`
/// (`TPROXY`) TCP accept loops, routing every packet/connection by source IP
/// (`peer.ip()`) through `routes` (fail-closed on unregistered peers).
async fn run_shared_transparent_accept_loops(
    dns_udp: UdpSocket,
    dns_tcp: TcpListener,
    tproxy_tcp: TcpListener,
    bound_tproxy_addr: SocketAddr,
    routes: Arc<ConcurrentHashMap<IpAddr, Arc<ProxyState>>>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let dns_udp_task = run_shared_dns_udp_loop(dns_udp, Arc::clone(&routes), shutdown_rx.clone());
    let dns_tcp_task = run_shared_dns_tcp_loop(dns_tcp, Arc::clone(&routes), shutdown_rx.clone());
    let tcp_task = run_shared_tproxy_tcp_loop(tproxy_tcp, bound_tproxy_addr, routes, shutdown_rx);
    tokio::join!(dns_udp_task, dns_tcp_task, tcp_task);
}

async fn run_shared_dns_udp_loop(
    socket: UdpSocket,
    routes: Arc<ConcurrentHashMap<IpAddr, Arc<ProxyState>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let socket = Arc::new(socket);
    let mut buf = vec![0_u8; MAX_DNS_UDP_PACKET_BYTES];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((n, peer)) => {
                        // Fail-closed and amplification-safe: silently drop
                        // UDP queries from unregistered source IPs.
                        let Some(st) = routes.pin().get(&peer.ip()).cloned() else {
                            continue;
                        };
                        let packet = buf[..n].to_vec();
                        let sock = Arc::clone(&socket);
                        tokio::spawn(async move {
                            let response = handle_dns_packet(&packet, &st).await;
                            if !response.is_empty() {
                                let _ = sock.send_to(&response, peer).await;
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn run_shared_dns_tcp_loop(
    listener: TcpListener,
    routes: Arc<ConcurrentHashMap<IpAddr, Arc<ProxyState>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, peer)) => {
                        let Some(st) = routes.pin().get(&peer.ip()).cloned() else {
                            let _ = stream.shutdown().await;
                            continue;
                        };
                        tokio::spawn(async move {
                            handle_dns_tcp_connection(stream, st).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn run_shared_tproxy_tcp_loop(
    listener: TcpListener,
    bound_tproxy_addr: SocketAddr,
    routes: Arc<ConcurrentHashMap<IpAddr, Arc<ProxyState>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, peer)) => {
                        let Some(st) = routes.pin().get(&peer.ip()).cloned() else {
                            let _ = stream.shutdown().await;
                            continue;
                        };
                        dispatch_transparent_tcp_stream(
                            stream,
                            bound_tproxy_addr,
                            st,
                            shutdown_rx.clone(),
                        );
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn run_dns_udp_loop(
    socket: UdpSocket,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let socket = Arc::new(socket);
    let mut buf = vec![0_u8; MAX_DNS_UDP_PACKET_BYTES];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((n, peer)) => {
                        let packet = buf[..n].to_vec();
                        let sock = Arc::clone(&socket);
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            let response = handle_dns_packet(&packet, &st).await;
                            if !response.is_empty() {
                                let _ = sock.send_to(&response, peer).await;
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn run_dns_tcp_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_dns_tcp_connection(stream, st).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn handle_dns_tcp_connection(mut stream: TcpStream, state: Arc<ProxyState>) {
    let runtime = state.current_runtime();
    let io_timeout = runtime.policy.io_timeout;
    let mut len_buf = [0_u8; 2];
    let Ok(Ok(_)) = timeout(io_timeout, stream.read_exact(&mut len_buf)).await else {
        return;
    };
    let msg_len = usize::from(u16::from_be_bytes(len_buf));
    if msg_len == 0 || msg_len > MAX_DNS_TCP_MESSAGE_BYTES {
        return;
    }
    let mut packet = vec![0_u8; msg_len];
    let Ok(Ok(_)) = timeout(io_timeout, stream.read_exact(&mut packet)).await else {
        return;
    };
    let response = handle_dns_packet(&packet, &state).await;
    if let Ok(resp_len) = u16::try_from(response.len()) {
        let _ = stream.write_all(&resp_len.to_be_bytes()).await;
        let _ = stream.write_all(&response).await;
        let _ = stream.flush().await;
    }
}

async fn handle_dns_packet(packet: &[u8], state: &ProxyState) -> Vec<u8> {
    let Ok(question) = parse_dns_query(packet) else {
        return build_dns_response(packet, 12, 0, DNS_RCODE_FORMERR, &[], 0);
    };
    state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
    if state.is_fenced() {
        state.stats.blocked_fenced.fetch_add(1, Ordering::Relaxed);
        state.emit_audit(
            "DNS",
            &question.name,
            53,
            ProxyDecision::BlockedFenced,
            Vec::new(),
            Vec::new(),
        );
        return build_dns_response(
            packet,
            question.question_end,
            question.qtype,
            DNS_RCODE_REFUSED,
            &[],
            0,
        );
    }

    let runtime = state.current_runtime();
    if question.name.is_empty() || !runtime.policy.is_host_allowed(&question.name) {
        state.stats.blocked_host.fetch_add(1, Ordering::Relaxed);
        state.emit_audit(
            "DNS",
            &question.name,
            53,
            ProxyDecision::BlockedHost,
            Vec::new(),
            Vec::new(),
        );
        return build_dns_response(
            packet,
            question.question_end,
            question.qtype,
            DNS_RCODE_REFUSED,
            &[],
            0,
        );
    }

    match resolve_and_validate_host(&question.name, 443, &runtime.policy).await {
        Ok(addrs) => {
            let ips: Vec<IpAddr> = addrs.into_iter().map(|sa| sa.ip()).collect();
            state.emit_audit(
                "DNS",
                &question.name,
                53,
                ProxyDecision::AllowedHttp,
                Vec::new(),
                Vec::new(),
            );
            build_dns_response(
                packet,
                question.question_end,
                question.qtype,
                DNS_RCODE_NOERROR,
                &ips,
                DEFAULT_DNS_ANSWER_TTL_SECS,
            )
        }
        Err(ResolveError::BlockedIp) => {
            state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
            state.emit_audit(
                "DNS",
                &question.name,
                53,
                ProxyDecision::BlockedIp,
                Vec::new(),
                Vec::new(),
            );
            build_dns_response(
                packet,
                question.question_end,
                question.qtype,
                DNS_RCODE_REFUSED,
                &[],
                0,
            )
        }
        Err(ResolveError::Upstream(_)) => build_dns_response(
            packet,
            question.question_end,
            question.qtype,
            DNS_RCODE_NXDOMAIN,
            &[],
            0,
        ),
    }
}

async fn run_transparent_tcp_loop(
    listener: TcpListener,
    bound_tproxy_addr: SocketAddr,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        dispatch_transparent_tcp_stream(
                            stream,
                            bound_tproxy_addr,
                            Arc::clone(&state),
                            shutdown_rx.clone(),
                        );
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

const fn should_reject_after_guard_registration(
    is_fenced: bool,
    current_epoch: u64,
    accepted_epoch: u64,
) -> bool {
    is_fenced || current_epoch != accepted_epoch
}

fn dispatch_transparent_tcp_stream(
    stream: TcpStream,
    bound_tproxy_addr: SocketAddr,
    state: Arc<ProxyState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    if state.is_fenced() {
        tokio::spawn(async move {
            reject_fenced_transparent_connection(stream, state).await;
        });
        return;
    }
    let mut fence_rx = state.fence_receiver();
    let accepted_epoch = *fence_rx.borrow_and_update();
    let mut drain_rx = state.drain_receiver();
    let conn_runtime = state.current_runtime();
    let conn_generation = conn_runtime.generation;
    let active_guard = state.enter_active_connection(Arc::clone(&conn_runtime));
    if should_reject_after_guard_registration(state.is_fenced(), *fence_rx.borrow(), accepted_epoch)
    {
        drop(active_guard);
        tokio::spawn(async move {
            reject_fenced_transparent_connection(stream, state).await;
        });
        return;
    }
    let mut abort_sd = shutdown_rx.clone();
    tokio::spawn(async move {
        let _guard = active_guard;
        tokio::select! {
            biased;
            () = wait_for_fence_drain_or_shutdown(
                &mut fence_rx,
                &mut drain_rx,
                &mut abort_sd,
                accepted_epoch,
                conn_generation,
            ) => {}
            () = handle_transparent_tcp_connection(
                stream,
                bound_tproxy_addr,
                state,
                conn_runtime,
                shutdown_rx,
            ) => {}
        }
    });
}

async fn reject_fenced_transparent_connection(mut stream: TcpStream, state: Arc<ProxyState>) {
    // Peek a few bytes briefly so plaintext HTTP clients get an explicit
    // 503 `egress_fenced` response while TLS/binary clients fail closed
    // cleanly without waiting for a full timeout.
    let mut peek = [0_u8; 8];
    let n = timeout(
        std::time::Duration::from_millis(150),
        stream.peek(&mut peek),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or(0);
    if classify_transparent_tcp_preface(&peek[..n]) == TransparentTcpProtocol::Http {
        reject_fenced_connection(stream, state).await;
        return;
    }
    state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
    state.stats.blocked_fenced.fetch_add(1, Ordering::Relaxed);
    state.emit_audit(
        "TLS_SNI",
        "<fenced>",
        0,
        ProxyDecision::BlockedFenced,
        Vec::new(),
        Vec::new(),
    );
    let _ = stream.shutdown().await;
}

/// Inspects the original TPROXY destination (`getsockname()`) and sniffs the
/// first application-layer bytes to dispatch HTTP vs TLS (SNI passthrough or
/// on-demand MITM) on arbitrary destination ports.
async fn handle_transparent_tcp_connection(
    mut client: TcpStream,
    bound_tproxy_addr: SocketAddr,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    // Under Linux `IP_TRANSPARENT` + `nftables tproxy`, `local_addr()`
    // (`getsockname`) yields the untouched original destination `IP:Port`.
    // In loopback/DryRun tests, `local_addr()` equals `bound_tproxy_addr`.
    let orig_dst = client
        .local_addr()
        .ok()
        .filter(|la| *la != bound_tproxy_addr);
    if let Some(dst) = orig_dst
        && upstream::is_link_local_or_metadata_ip(dst.ip())
    {
        state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
        state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
        state.emit_audit(
            "TPROXY",
            &dst.ip().to_string(),
            dst.port(),
            ProxyDecision::BlockedIp,
            Vec::new(),
            Vec::new(),
        );
        let _ = client.shutdown().await;
        return;
    }

    let mut buf = BytesMut::with_capacity(4096);
    let mut scratch = [0_u8; 2048];
    let protocol = loop {
        match classify_transparent_tcp_preface(&buf) {
            TransparentTcpProtocol::NeedMore => {
                if buf.len() >= MAX_PROTOCOL_SNIFF_BYTES {
                    break TransparentTcpProtocol::Unknown;
                }
                let Ok(Ok(n)) = timeout(runtime.policy.io_timeout, client.read(&mut scratch)).await
                else {
                    let _ = client.shutdown().await;
                    return;
                };
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            classified => break classified,
        }
    };

    match protocol {
        TransparentTcpProtocol::Tls => {
            let upstream_port = orig_dst.map_or(443, |sa| sa.port());
            handle_transparent_tls_from_buf(
                client,
                buf,
                upstream_port,
                state,
                runtime,
                shutdown_rx,
            )
            .await;
        }
        TransparentTcpProtocol::Http => {
            let default_port = orig_dst.map_or(80, |sa| sa.port());
            handle_transparent_http_from_buf(
                client,
                buf,
                default_port,
                state,
                runtime,
                shutdown_rx,
            )
            .await;
        }
        TransparentTcpProtocol::Unknown | TransparentTcpProtocol::NeedMore => {
            state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
            state.stats.blocked_host.fetch_add(1, Ordering::Relaxed);
            state.emit_audit(
                "TPROXY",
                "<unknown-protocol>",
                orig_dst.map_or(0, |sa| sa.port()),
                ProxyDecision::BlockedHost,
                Vec::new(),
                Vec::new(),
            );
            let _ = client.shutdown().await;
        }
    }
}

async fn handle_transparent_http_from_buf(
    mut client: TcpStream,
    mut buf: BytesMut,
    default_port: u16,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let head = match read_http_head(&mut client, &mut buf, runtime.policy.io_timeout).await {
        Ok(Some(head)) => head,
        Ok(None) => return,
        Err(err) => {
            let _ = write_json_error(
                &mut client,
                400,
                "Bad Request",
                "invalid_request",
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
    if head.method.eq_ignore_ascii_case("CONNECT") {
        let _ = write_json_error(
            &mut client,
            405,
            "Method Not Allowed",
            "connect_not_allowed",
            "CONNECT is not accepted on the transparent HTTP listener",
        )
        .await;
        return;
    }
    handle_plain_http_request_with_default_port(
        client,
        buf,
        head,
        default_port,
        state,
        runtime,
        shutdown_rx,
    )
    .await;
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
async fn handle_transparent_tls_connection_to_port(
    client: TcpStream,
    upstream_port: u16,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    handle_transparent_tls_from_buf(
        client,
        BytesMut::with_capacity(2048),
        upstream_port,
        state,
        runtime,
        shutdown_rx,
    )
    .await;
}

#[allow(clippy::too_many_lines)]
async fn handle_transparent_tls_from_buf(
    mut client: TcpStream,
    mut buf: BytesMut,
    upstream_port: u16,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let mut scratch = [0_u8; 2048];
    let sni = loop {
        match parse_tls_client_hello_sni(&buf) {
            TlsSniParseResult::Complete(Some(host)) => break host,
            TlsSniParseResult::Complete(None) | TlsSniParseResult::Invalid(_) => {
                state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
                state.stats.blocked_host.fetch_add(1, Ordering::Relaxed);
                state.emit_audit(
                    "TLS_SNI",
                    "<missing-sni>",
                    upstream_port,
                    ProxyDecision::BlockedHost,
                    Vec::new(),
                    Vec::new(),
                );
                let _ = client.shutdown().await;
                return;
            }
            TlsSniParseResult::NeedMore => {
                if buf.len() >= MAX_TLS_CLIENT_HELLO_BYTES {
                    let _ = client.shutdown().await;
                    return;
                }
                let Ok(Ok(n)) = timeout(runtime.policy.io_timeout, client.read(&mut scratch)).await
                else {
                    let _ = client.shutdown().await;
                    return;
                };
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&scratch[..n]);
            }
        }
    };

    state.stats.requests_total.fetch_add(1, Ordering::Relaxed);

    if state.is_fenced() {
        state.stats.blocked_fenced.fetch_add(1, Ordering::Relaxed);
        state.emit_audit(
            "TLS_SNI",
            &sni,
            upstream_port,
            ProxyDecision::BlockedFenced,
            Vec::new(),
            Vec::new(),
        );
        let _ = client.shutdown().await;
        return;
    }

    if !runtime.policy.is_host_allowed(&sni) {
        state.stats.blocked_host.fetch_add(1, Ordering::Relaxed);
        state.emit_audit(
            "TLS_SNI",
            &sni,
            upstream_port,
            ProxyDecision::BlockedHost,
            Vec::new(),
            Vec::new(),
        );
        let _ = client.shutdown().await;
        return;
    }

    let Some(route) = resolve_transparent_tls_route(&sni, upstream_port, &state, &runtime).await
    else {
        let _ = client.shutdown().await;
        return;
    };

    if runtime.policy.requires_mitm(&sni) {
        handle_transparent_tls_mitm(
            client,
            buf,
            &sni,
            upstream_port,
            route,
            state,
            runtime,
            shutdown_rx,
        )
        .await;
    } else {
        handle_transparent_tls_passthrough(
            client,
            buf,
            &sni,
            upstream_port,
            route,
            state,
            runtime,
            shutdown_rx,
        )
        .await;
    }
}

async fn resolve_transparent_tls_route(
    host: &str,
    upstream_port: u16,
    state: &ProxyState,
    runtime: &CompiledProxyRuntime,
) -> Option<TargetRoute> {
    if let Some(compiled) = &runtime.upstream_proxy
        && !compiled.should_bypass(host)
    {
        let target_kind = upstream::classify_target_host_pre_upstream(host, &runtime.policy);
        let verdict = mabox_core::fsm::policy::evaluate_upstream_route_decision(
            mabox_core::fsm::policy::UpstreamRouteInput {
                target: mabox_core::fsm::policy::EgressPolicyInput {
                    egress_fenced: false,
                    host_kind: target_kind,
                    allow_private_ips: runtime.policy.allow_private_ips,
                    default_allow: true,
                    matched_blocklist: false,
                    matched_allowlist: true,
                },
                selection: mabox_core::fsm::policy::UpstreamProxySelection::Chained,
                upstream_host_kind: mabox_core::fsm::policy::EgressHostKind::Public,
                private_upstream_access: mabox_core::fsm::policy::PrivateUpstreamAccess::Denied,
            },
        );
        if verdict != mabox_core::fsm::policy::UpstreamRouteVerdict::ChainUpstream {
            state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
            state.emit_audit(
                "TLS_SNI",
                host,
                443,
                ProxyDecision::BlockedIp,
                Vec::new(),
                Vec::new(),
            );
            return None;
        }
        return Some(TargetRoute::UpstreamProxy);
    }

    let bypassed_upstream = runtime.upstream_proxy.is_some();
    match resolve_and_validate_host(host, upstream_port, &runtime.policy).await {
        Ok(addrs) => Some(TargetRoute::Direct {
            addrs,
            bypassed_upstream,
        }),
        Err(ResolveError::BlockedIp) => {
            state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
            state.emit_audit(
                "TLS_SNI",
                host,
                443,
                ProxyDecision::BlockedIp,
                Vec::new(),
                Vec::new(),
            );
            None
        }
        Err(ResolveError::Upstream(msg)) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            state.emit_audit_with_route(
                "TLS_SNI",
                host,
                443,
                ProxyDecision::UpstreamError,
                Vec::new(),
                Vec::new(),
                AuditRouteContext::default().with_error(msg),
            );
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
async fn handle_transparent_tls_passthrough(
    mut client: TcpStream,
    client_hello: BytesMut,
    host: &str,
    upstream_port: u16,
    route: TargetRoute,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let opened = match &route {
        TargetRoute::Direct {
            addrs,
            bypassed_upstream,
        } => match connect_validated_addrs(addrs, runtime.policy.connect_timeout).await {
            Ok(stream) => (
                PrefixedStream {
                    prefix: BytesMut::new(),
                    inner: upstream::UpstreamTransport::Tcp(stream),
                },
                AuditRouteContext::default(),
                false,
                *bypassed_upstream,
            ),
            Err(err) => {
                state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                state.emit_audit_with_route(
                    "TLS_SNI",
                    host,
                    443,
                    ProxyDecision::UpstreamError,
                    Vec::new(),
                    Vec::new(),
                    AuditRouteContext::default().with_error(err.to_string()),
                );
                let _ = client.shutdown().await;
                return;
            }
        },
        TargetRoute::UpstreamProxy => {
            let Some(compiled) = runtime.upstream_proxy.as_ref() else {
                let _ = client.shutdown().await;
                return;
            };
            let route_ctx = AuditRouteContext::from_upstream(compiled);
            match upstream::establish_upstream_tunnel(
                compiled,
                host,
                upstream_port,
                &runtime.policy,
            )
            .await
            {
                Ok(stream) => (stream, route_ctx, true, false),
                Err(upstream::UpstreamDialError::BlockedIp(msg)) => {
                    state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
                    state.emit_audit_with_route(
                        "TLS_SNI",
                        host,
                        upstream_port,
                        ProxyDecision::BlockedIp,
                        Vec::new(),
                        Vec::new(),
                        route_ctx.with_error(msg),
                    );
                    let _ = client.shutdown().await;
                    return;
                }
                Err(upstream::UpstreamDialError::Upstream(msg)) => {
                    state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    state.emit_audit_with_route(
                        "TLS_SNI",
                        host,
                        upstream_port,
                        ProxyDecision::UpstreamError,
                        Vec::new(),
                        Vec::new(),
                        route_ctx.with_error(msg),
                    );
                    let _ = client.shutdown().await;
                    return;
                }
            }
        }
    };

    let (mut upstream_stream, route_ctx, chained, bypassed) = opened;
    if state.is_fenced() {
        let _ = client.shutdown().await;
        return;
    }

    if upstream_stream.write_all(&client_hello).await.is_err()
        || upstream_stream.flush().await.is_err()
    {
        let _ = client.shutdown().await;
        return;
    }

    state.stats.allowed_tunnel.fetch_add(1, Ordering::Relaxed);
    if chained {
        state
            .stats
            .upstream_chained_requests
            .fetch_add(1, Ordering::Relaxed);
    }
    if bypassed {
        state
            .stats
            .upstream_bypassed_requests
            .fetch_add(1, Ordering::Relaxed);
    }
    state.stats.bytes_tx.fetch_add(
        u64::try_from(client_hello.len()).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    state.emit_audit_with_route(
        "TLS_SNI",
        host,
        upstream_port,
        ProxyDecision::AllowedTunnel,
        Vec::new(),
        Vec::new(),
        route_ctx,
    );

    let copy_result = tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            return;
        }
        res = tokio::io::copy_bidirectional(&mut client, &mut upstream_stream) => res,
    };

    if let Ok((tx, rx)) = copy_result {
        state.stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        state.stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_transparent_tls_mitm(
    client: TcpStream,
    client_hello: BytesMut,
    host: &str,
    upstream_port: u16,
    route: TargetRoute,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let server_config = match state.ca.server_config_for_host(host) {
        Ok(cfg) => cfg,
        Err(err) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            state.emit_audit_with_route(
                "TLS_MITM",
                host,
                upstream_port,
                ProxyDecision::UpstreamError,
                Vec::new(),
                Vec::new(),
                AuditRouteContext::default().with_error(err.to_string()),
            );
            return;
        }
    };

    let acceptor = TlsAcceptor::from(server_config);
    let prefixed = PrefixedStream {
        prefix: client_hello,
        inner: client,
    };
    let Ok(Ok(mut tls_client)) =
        timeout(runtime.policy.io_timeout, acceptor.accept(prefixed)).await
    else {
        return;
    };

    let Some((inner_head, body)) =
        read_full_inner_request(&mut tls_client, runtime.policy.io_timeout).await
    else {
        let _ = tls_client.shutdown().await;
        return;
    };

    let has_host_header = inner_head
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"));
    if !has_host_header {
        let _ = write_json_error(
            &mut tls_client,
            400,
            "Bad Request",
            "missing_host_header",
            "HTTPS request requires a Host header matching TLS SNI",
        )
        .await;
        let _ = tls_client.shutdown().await;
        return;
    }
    if let Err(err) = verify_host_header_matches(&inner_head.headers, host, upstream_port) {
        let _ = write_json_error(
            &mut tls_client,
            400,
            "Bad Request",
            "host_header_mismatch",
            &err.to_string(),
        )
        .await;
        let _ = tls_client.shutdown().await;
        return;
    }

    let origin_target = extract_inner_target(&inner_head.target);
    let Some(rewritten) = evaluate_rewrite_or_respond(
        &mut tls_client,
        &inner_head.method,
        host,
        upstream_port,
        origin_target.as_bytes(),
        &inner_head.headers,
        &body,
        &state,
        &runtime.policy,
        true,
    )
    .await
    else {
        let _ = tls_client.shutdown().await;
        return;
    };

    let Some((upstream_tls, route_ctx, chained, bypassed)) = connect_upstream_tls(
        &mut tls_client,
        &inner_head.method,
        host,
        upstream_port,
        &route,
        &state,
        &runtime,
    )
    .await
    else {
        let _ = tls_client.shutdown().await;
        return;
    };

    forward_rewritten_request(
        &mut tls_client,
        upstream_tls,
        &inner_head.method,
        host,
        upstream_port,
        upstream_port,
        &rewritten,
        None,
        &[],
        ProxyDecision::AllowedMitm,
        route_ctx,
        chained,
        bypassed,
        &state,
        &runtime.policy,
        shutdown_rx,
    )
    .await;
    let _ = tls_client.flush().await;
    let _ = tls_client.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build_minimal_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(host) = sni {
            let host_bytes = host.as_bytes();
            let list_len = u16::try_from(1 + 2 + host_bytes.len()).expect("len");
            let ext_len = list_len + 2;
            extensions.extend_from_slice(&0x0000_u16.to_be_bytes()); // server_name
            extensions.extend_from_slice(&ext_len.to_be_bytes());
            extensions.extend_from_slice(&list_len.to_be_bytes());
            extensions.push(0x00); // host_name
            extensions
                .extend_from_slice(&u16::try_from(host_bytes.len()).expect("len").to_be_bytes());
            extensions.extend_from_slice(host_bytes);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2_u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1); // compression_methods_len
        body.push(0); // null compression
        if !extensions.is_empty() {
            body.extend_from_slice(&u16::try_from(extensions.len()).expect("len").to_be_bytes());
            body.extend_from_slice(&extensions);
        }

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(u8::try_from((hs_len >> 16) & 0xFF).expect("b"));
        hs.push(u8::try_from((hs_len >> 8) & 0xFF).expect("b"));
        hs.push(u8::try_from(hs_len & 0xFF).expect("b"));
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record header
        rec.extend_from_slice(&u16::try_from(hs.len()).expect("len").to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_dns_query_packet(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&0x0100_u16.to_be_bytes()); // standard query, RD=1
        out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        for label in name.split('.') {
            out.push(u8::try_from(label.len()).expect("label len"));
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1_u16.to_be_bytes()); // IN
        out
    }

    #[test]
    fn tls_sni_parser_extracts_hostname_handles_fragmentation_and_rejects_garbage() {
        let hello = build_minimal_client_hello(Some("API.GitHub.COM."));
        assert_eq!(
            parse_tls_client_hello_sni(&hello),
            TlsSniParseResult::Complete(Some("api.github.com".to_owned()))
        );
        // Partial prefix -> NeedMore.
        assert_eq!(
            parse_tls_client_hello_sni(&hello[..12]),
            TlsSniParseResult::NeedMore
        );
        // Fragmented across two TLS handshake records.
        let hs = &hello[5..];
        let split = hs.len() / 2;
        let mut fragmented = Vec::new();
        for chunk in [&hs[..split], &hs[split..]] {
            fragmented.push(0x16);
            fragmented.extend_from_slice(&[0x03, 0x03]);
            fragmented.extend_from_slice(&u16::try_from(chunk.len()).expect("len").to_be_bytes());
            fragmented.extend_from_slice(chunk);
        }
        assert_eq!(
            parse_tls_client_hello_sni(&fragmented),
            TlsSniParseResult::Complete(Some("api.github.com".to_owned()))
        );

        let no_sni = build_minimal_client_hello(None);
        assert_eq!(
            parse_tls_client_hello_sni(&no_sni),
            TlsSniParseResult::Complete(None)
        );
        assert!(matches!(
            parse_tls_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n"),
            TlsSniParseResult::Invalid(_)
        ));
    }

    #[test]
    fn dns_query_parser_and_response_builder_roundtrip_v4_and_v6() {
        let query_a = build_dns_query_packet(0x1234, "Api.Example.COM", DNS_QTYPE_A);
        let q = parse_dns_query(&query_a).expect("parse A query");
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name, "api.example.com");
        assert_eq!(q.qtype, DNS_QTYPE_A);

        let ips = [
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        let resp = build_dns_response(
            &query_a,
            q.question_end,
            q.qtype,
            DNS_RCODE_NOERROR,
            &ips,
            30,
        );
        assert_eq!(&resp[0..2], &0x1234_u16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // only 1 A record
        assert_eq!(&resp[resp.len() - 4..], &[93, 184, 216, 34]);

        let refused =
            build_dns_response(&query_a, q.question_end, q.qtype, DNS_RCODE_REFUSED, &[], 0);
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(refused[3] & 0x0F, DNS_RCODE_REFUSED);
        assert_eq!(u16::from_be_bytes([refused[6], refused[7]]), 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn live_transparent_dns_http_sni_passthrough_and_mitm_secret_injection_e2e() {
        use std::collections::BTreeMap;
        use std::net::TcpListener as StdTcpListener;
        use std::net::UdpSocket as StdUdpSocket;
        use std::time::Duration;

        use crate::{EgressProxyPolicy, EgressProxyServer, EphemeralCa, ProxySecretBinding};

        // 1. Local plaintext HTTP origin echoing request line + headers.
        let http_origin = StdTcpListener::bind("127.0.0.1:0").expect("bind http origin");
        let http_origin_port = http_origin.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in http_origin.incoming().flatten() {
                let mut s = stream;
                let mut buf = [0_u8; 4096];
                if let Ok(n) = std::io::Read::read(&mut s, &mut buf) {
                    let body = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = std::io::Write::write_all(&mut s, resp.as_bytes());
                }
            }
        });

        // 2. Spawn live transparent proxy (managed DNS + HTTP + TLS) without explicit proxy.
        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert("allowed.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        dns_overrides.insert("secret.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        dns_overrides.insert("blocked.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        dns_overrides.insert(
            "imds.test".to_owned(),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        );

        let policy = EgressProxyPolicy {
            default_allow: false,
            allowed_hosts: vec![
                "allowed.test".to_owned(),
                "secret.test".to_owned(),
                "imds.test".to_owned(),
            ],
            blocked_hosts: vec!["blocked.test".to_owned()],
            allow_private_ips: true,
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            dns_overrides: dns_overrides.clone(),
            secrets: vec![ProxySecretBinding {
                env_name: "API_KEY".to_owned(),
                placeholder: "mabox_secret_demo_123".to_owned(),
                secret_value: "sk-REAL-HOST-SECRET".to_owned(),
                allowed_hosts: vec!["secret.test".to_owned()],
            }],
            ..EgressProxyPolicy::default()
        };

        let mut handle =
            EgressProxyServer::spawn_transparent(IpAddr::V4(Ipv4Addr::LOCALHOST), policy, None)
                .expect("spawn transparent proxy");
        let addrs = handle.transparent_addrs().expect("transparent addrs");
        assert!(handle.local_addr().is_none());

        // 3. Managed UDP DNS: allowed -> NOERROR with 127.0.0.1; blocked & IMDS -> REFUSED!
        let udp = StdUdpSocket::bind("127.0.0.1:0").expect("bind client udp");
        udp.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let q_ok = build_dns_query_packet(0x0042, "allowed.test", DNS_QTYPE_A);
        udp.send_to(&q_ok, addrs.dns_addr).expect("send udp ok");
        let mut rbuf = [0_u8; 512];
        let (n, _) = udp.recv_from(&mut rbuf).expect("recv udp ok");
        assert_eq!(rbuf[3] & 0x0F, DNS_RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([rbuf[6], rbuf[7]]), 1);
        assert_eq!(&rbuf[n - 4..n], &[127, 0, 0, 1]);

        let q_denied = build_dns_query_packet(0x0043, "blocked.test", DNS_QTYPE_A);
        udp.send_to(&q_denied, addrs.dns_addr)
            .expect("send udp blocked");
        let _ = udp.recv_from(&mut rbuf).expect("recv udp blocked");
        assert_eq!(rbuf[3] & 0x0F, DNS_RCODE_REFUSED);

        // Even with allow_private_ips=true, IMDS 169.254.169.254 MUST return REFUSED!
        let q_imds = build_dns_query_packet(0x0044, "imds.test", DNS_QTYPE_A);
        udp.send_to(&q_imds, addrs.dns_addr).expect("send udp imds");
        let _ = udp.recv_from(&mut rbuf).expect("recv udp imds");
        assert_eq!(rbuf[3] & 0x0F, DNS_RCODE_REFUSED);

        // 4. Managed TCP DNS: allowed -> NOERROR!
        let mut dns_tcp = std::net::TcpStream::connect(addrs.dns_addr).expect("connect tcp dns");
        dns_tcp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        std::io::Write::write_all(
            &mut dns_tcp,
            &u16::try_from(q_ok.len()).expect("len").to_be_bytes(),
        )
        .expect("write len");
        std::io::Write::write_all(&mut dns_tcp, &q_ok).expect("write body");
        let mut lbuf = [0_u8; 2];
        std::io::Read::read_exact(&mut dns_tcp, &mut lbuf).expect("read resp len");
        let mut tbuf = vec![0_u8; usize::from(u16::from_be_bytes(lbuf))];
        std::io::Read::read_exact(&mut dns_tcp, &mut tbuf).expect("read resp body");
        assert_eq!(tbuf[3] & 0x0F, DNS_RCODE_NOERROR);

        // 5. Transparent HTTP (origin-form request, zero HTTP_PROXY!):
        //    - allowed host -> 200 OK
        //    - blocked host -> 403 blocked_host
        //    - cross-host secret placeholder -> 403 blocked_cross_host_exfil
        //    - CONNECT -> 405 Method Not Allowed
        let send_raw_http = |req: &str| -> String {
            let mut s = std::net::TcpStream::connect(addrs.tproxy_addr).expect("connect tproxy");
            s.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            std::io::Write::write_all(&mut s, req.as_bytes()).expect("write");
            let mut out = String::new();
            let _ = std::io::Read::read_to_string(&mut s, &mut out);
            out
        };
        let ok_http = send_raw_http(&format!(
            "GET /ping HTTP/1.1\r\nHost: allowed.test:{http_origin_port}\r\nConnection: close\r\n\r\n"
        ));
        assert!(ok_http.starts_with("HTTP/1.1 200 OK"), "got: {ok_http}");
        let blocked_http = send_raw_http(&format!(
            "GET /ping HTTP/1.1\r\nHost: blocked.test:{http_origin_port}\r\nConnection: close\r\n\r\n"
        ));
        assert!(
            blocked_http.starts_with("HTTP/1.1 403"),
            "got: {blocked_http}"
        );
        let exfil_http = send_raw_http(&format!(
            "GET /steal HTTP/1.1\r\nHost: allowed.test:{http_origin_port}\r\nX-Leak: mabox_secret_demo_123\r\nConnection: close\r\n\r\n"
        ));
        assert!(
            exfil_http.starts_with("HTTP/1.1 403")
                && exfil_http.contains("blocked_cross_host_exfil"),
            "got: {exfil_http}"
        );
        let connect_http =
            send_raw_http("CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n");
        assert!(
            connect_http.starts_with("HTTP/1.1 405"),
            "got: {connect_http}"
        );

        // 6. Live fence immediately blocks DNS with REFUSED!
        handle.fence();
        udp.send_to(&q_ok, addrs.dns_addr).expect("send udp fenced");
        let _ = udp.recv_from(&mut rbuf).expect("recv udp fenced");
        assert_eq!(rbuf[3] & 0x0F, DNS_RCODE_REFUSED);
        handle.unfence();
        handle.shutdown();

        // 7. Transparent TLS SNI Passthrough (ZERO CA injection) AND Transparent TLS MITM
        //    (with CA + secret injection + domain-fronting rejection) over real tokio_rustls!
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async move {
            let origin_ca = EphemeralCa::generate().expect("origin ca");
            let origin_allowed_cfg = origin_ca.server_config_for_host("allowed.test").expect("leaf");
            let origin_secret_cfg = origin_ca.server_config_for_host("secret.test").expect("leaf");

            // Origin TLS server for `allowed.test` (SNI passthrough, client trusts ONLY origin_ca!)
            let allowed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls origin");
            let allowed_port = allowed_listener.local_addr().expect("addr").port();
            let allowed_acceptor = TlsAcceptor::from(origin_allowed_cfg);
            tokio::spawn(async move {
                if let Ok((stream, _)) = allowed_listener.accept().await
                    && let Ok(mut tls) = allowed_acceptor.accept(stream).await
                {
                    let mut req_buf = [0_u8; 2048];
                    let _ = tls.read(&mut req_buf).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\npassthrough")
                        .await;
                    let _ = tls.shutdown().await;
                }
            });

            // Origin TLS server for `secret.test` (MITM secret injection target)
            let secret_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind secret origin");
            let secret_port = secret_listener.local_addr().expect("addr").port();
            let secret_acceptor = TlsAcceptor::from(origin_secret_cfg);
            tokio::spawn(async move {
                if let Ok((stream, _)) = secret_listener.accept().await
                    && let Ok(mut tls) = secret_acceptor.accept(stream).await
                {
                    let mut req_buf = [0_u8; 4096];
                    if let Ok(n) = tls.read(&mut req_buf).await {
                        let got = String::from_utf8_lossy(&req_buf[..n]).into_owned();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            got.len(),
                            got
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                    }
                    let _ = tls.shutdown().await;
                }
            });

            let proxy_ca = EphemeralCa::generate().expect("proxy ca");
            let proxy_ca_pem = proxy_ca.ca_cert_pem().to_owned();
            let compiled = CompiledProxyRuntime::compile(
                1,
                EgressProxyPolicy {
                    default_allow: false,
                    allowed_hosts: vec!["allowed.test".to_owned(), "secret.test".to_owned()],
                    blocked_hosts: vec!["blocked.test".to_owned()],
                    allow_private_ips: true,
                    connect_timeout: Duration::from_secs(2),
                    io_timeout: Duration::from_secs(2),
                    extra_upstream_ca_pem: Some(origin_ca.ca_cert_pem().to_owned()),
                    dns_overrides,
                    secrets: vec![ProxySecretBinding {
                        env_name: "API_KEY".to_owned(),
                        placeholder: "mabox_secret_demo_123".to_owned(),
                        secret_value: "sk-REAL-HOST-SECRET".to_owned(),
                        allowed_hosts: vec!["secret.test".to_owned()],
                    }],
                    ..EgressProxyPolicy::default()
                },
            )
            .expect("compile runtime");
            let state = Arc::new(ProxyState::new(compiled, proxy_ca, None));
            let (_sd_tx, sd_rx) = watch::channel(false);

            // Helper to build a rustls ClientConfig trusting ONLY the supplied CA PEM.
            let make_tls_client = |ca_pem: &str| {
                let mut roots = rustls::RootCertStore::empty();
                for cert in openssl::x509::X509::stack_from_pem(ca_pem.as_bytes()).expect("pem") {
                    roots
                        .add(rustls_pki_types::CertificateDer::from(
                            cert.to_der().expect("der"),
                        ))
                        .expect("add cert");
                }
                let cfg = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                tokio_rustls::TlsConnector::from(Arc::new(cfg))
            };

            // (a) Transparent TLS SNI Passthrough: client trusts ONLY origin_ca (NOT proxy_ca!).
            let passthrough_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let passthrough_addr = passthrough_listener.local_addr().expect("addr");
            let passthrough_state = Arc::clone(&state);
            let passthrough_rt = passthrough_state.current_runtime();
            let passthrough_shutdown = sd_rx.clone();
            tokio::spawn(async move {
                if let Ok((s, _)) = passthrough_listener.accept().await {
                    handle_transparent_tls_connection_to_port(
                        s,
                        allowed_port,
                        passthrough_state,
                        passthrough_rt,
                        passthrough_shutdown,
                    )
                    .await;
                }
            });
            let connector_origin_only = make_tls_client(origin_ca.ca_cert_pem());
            let tcp = TcpStream::connect(passthrough_addr).await.expect("connect");
            let mut tls = timeout(
                Duration::from_secs(2),
                connector_origin_only.connect(
                    rustls_pki_types::ServerName::try_from("allowed.test").expect("sni"),
                    tcp,
                ),
            )
            .await
            .expect("passthrough handshake timed out")
            .expect("zero-CA SNI passthrough handshake must succeed using origin cert");
            tls.write_all(b"GET / HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
                .await
                .expect("write");
            let mut resp = String::new();
            tls.read_to_string(&mut resp).await.expect("read");
            assert!(resp.contains("passthrough"), "got: {resp}");

            // (b) Transparent TLS SNI Blocked: disallowed SNI closed before upstream connect!
            let blocked_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let blocked_addr = blocked_listener.local_addr().expect("addr");
            let blocked_state = Arc::clone(&state);
            let blocked_rt = blocked_state.current_runtime();
            let blocked_shutdown = sd_rx.clone();
            tokio::spawn(async move {
                if let Ok((s, _)) = blocked_listener.accept().await {
                    handle_transparent_tls_connection_to_port(
                        s,
                        allowed_port,
                        blocked_state,
                        blocked_rt,
                        blocked_shutdown,
                    )
                    .await;
                }
            });
            let tcp_blocked = TcpStream::connect(blocked_addr).await.expect("connect");
            let blocked_res = timeout(
                Duration::from_secs(2),
                connector_origin_only.connect(
                    rustls_pki_types::ServerName::try_from("blocked.test").expect("sni"),
                    tcp_blocked,
                ),
            )
            .await
            .expect("blocked SNI handshake timed out");
            assert!(blocked_res.is_err(), "blocked SNI must fail handshake closed");

            // (c) Transparent TLS MITM Secret Injection: client trusts proxy_ca, placeholder replaced!
            let mitm_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let mitm_addr = mitm_listener.local_addr().expect("addr");
            let mitm_state = Arc::clone(&state);
            let mitm_rt = mitm_state.current_runtime();
            let mitm_shutdown = sd_rx.clone();
            tokio::spawn(async move {
                if let Ok((s, _)) = mitm_listener.accept().await {
                    handle_transparent_tls_connection_to_port(
                        s,
                        secret_port,
                        mitm_state,
                        mitm_rt,
                        mitm_shutdown,
                    )
                    .await;
                }
            });
            let connector_proxy_ca = make_tls_client(&proxy_ca_pem);
            let tcp_secret = TcpStream::connect(mitm_addr).await.expect("connect");
            let mut tls_secret = timeout(
                Duration::from_secs(2),
                connector_proxy_ca.connect(
                    rustls_pki_types::ServerName::try_from("secret.test").expect("sni"),
                    tcp_secret,
                ),
            )
            .await
            .expect("transparent TLS MITM handshake timed out")
            .expect("transparent TLS MITM handshake");
            tls_secret
                .write_all(
                    b"GET /v1/models HTTP/1.1\r\nHost: secret.test\r\nAuthorization: Bearer mabox_secret_demo_123\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write");
            let mut secret_resp = String::new();
            tls_secret.read_to_string(&mut secret_resp).await.expect("read");
            assert!(
                secret_resp.contains("Bearer sk-REAL-HOST-SECRET"),
                "origin must receive injected host secret, got: {secret_resp}"
            );
            assert!(
                !secret_resp.contains("mabox_secret_demo_123"),
                "placeholder must be replaced before reaching origin"
            );
        });
    }

    #[test]
    fn tcp_preface_classifier_identifies_tls_http_fragmentation_and_unknown_binary() {
        assert_eq!(
            classify_transparent_tcp_preface(b""),
            TransparentTcpProtocol::NeedMore
        );
        assert_eq!(
            classify_transparent_tcp_preface(&[0x16]),
            TransparentTcpProtocol::NeedMore
        );
        assert_eq!(
            classify_transparent_tcp_preface(&[0x16, 0x03]),
            TransparentTcpProtocol::NeedMore
        );
        assert_eq!(
            classify_transparent_tcp_preface(&[0x16, 0x03, 0x01, 0x00, 0x20]),
            TransparentTcpProtocol::Tls
        );
        assert_eq!(
            classify_transparent_tcp_preface(&[0x16, 0x03, 0x03]),
            TransparentTcpProtocol::Tls
        );
        assert_eq!(
            classify_transparent_tcp_preface(&[0x16, 0x05, 0x01]),
            TransparentTcpProtocol::Unknown
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"GE"),
            TransparentTcpProtocol::NeedMore
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"GET / HTTP/1.1\r\n"),
            TransparentTcpProtocol::Http
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"POST /v1/chat HTTP/1.1\r\n"),
            TransparentTcpProtocol::Http
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"CONNECT example.com:443 HTTP/1.1\r\n"),
            TransparentTcpProtocol::Http
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"SSH-2.0-OpenSSH_9.7\r\n"),
            TransparentTcpProtocol::Unknown
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"\x00\x00\x00\x08\x04\xd2\x16\x2f"),
            TransparentTcpProtocol::Unknown
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn shared_transparent_server_routes_by_src_ip_fences_and_unregisters_fail_closed() {
        use std::collections::BTreeMap;
        use std::net::TcpListener as StdTcpListener;
        use std::net::UdpSocket as StdUdpSocket;
        use std::time::Duration;

        let origin = StdTcpListener::bind("127.0.0.1:0").expect("bind origin");
        let origin_port = origin.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            for stream in origin.incoming().flatten() {
                let mut s = stream;
                let mut buf = [0_u8; 2048];
                let _ = std::io::Read::read(&mut s, &mut buf);
                let _ = std::io::Write::write_all(
                    &mut s,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nshared",
                );
            }
        });

        let server = SharedTransparentEgressServer::spawn(SharedTransparentConfig {
            tproxy_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            tproxy_port: 0,
            dns_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dns_port: 0,
            enable_ip_transparent: false,
        })
        .expect("spawn shared transparent server");
        let addrs = server.addrs();
        assert_eq!(server.registered_count(), 0);

        // 1. Unregistered source IP fails closed (TCP closed immediately with 0 bytes).
        {
            let mut s = std::net::TcpStream::connect(addrs.tproxy_addr).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(2)))
                .expect("timeout");
            let _ = std::io::Write::write_all(
                &mut s,
                format!(
                    "GET / HTTP/1.1\r\nHost: shared.test:{origin_port}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            );
            let mut out = String::new();
            let _ = std::io::Read::read_to_string(&mut s, &mut out);
            assert!(
                out.is_empty(),
                "unregistered peer must fail closed, got: {out}"
            );
        }

        // 2. Register 127.0.0.1 as a sandbox route on the shared server.
        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert("shared.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let policy = EgressProxyPolicy {
            default_allow: false,
            allowed_hosts: vec!["shared.test".to_owned()],
            allow_private_ips: true,
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            dns_overrides,
            ..EgressProxyPolicy::default()
        };
        let handle = server
            .register_sandbox(IpAddr::V4(Ipv4Addr::LOCALHOST), policy, None)
            .expect("register sandbox");
        assert_eq!(server.registered_count(), 1);
        assert_eq!(handle.transparent_addrs(), Some(addrs));

        // 3. Allowed HTTP on arbitrary origin port succeeds through unified TPROXY socket.
        let send_http = |req: &str| -> String {
            let mut s = std::net::TcpStream::connect(addrs.tproxy_addr).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            std::io::Write::write_all(&mut s, req.as_bytes()).expect("write");
            let mut out = String::new();
            let _ = std::io::Read::read_to_string(&mut s, &mut out);
            out
        };
        let ok = send_http(&format!(
            "GET /ok HTTP/1.1\r\nHost: shared.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ));
        assert!(
            ok.starts_with("HTTP/1.1 200 OK") && ok.ends_with("shared"),
            "got: {ok}"
        );

        // 4. Unknown raw binary protocol fails closed.
        let raw_ssh = send_http("SSH-2.0-OpenSSH_9.7\r\n");
        assert!(
            raw_ssh.is_empty(),
            "raw non-HTTP/TLS must fail closed: {raw_ssh}"
        );

        // 5. Managed UDP DNS resolves for registered sandbox IP.
        let udp = StdUdpSocket::bind("127.0.0.1:0").expect("udp");
        udp.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let q = build_dns_query_packet(0x7777, "shared.test", DNS_QTYPE_A);
        udp.send_to(&q, addrs.dns_addr).expect("send dns");
        let mut rbuf = [0_u8; 512];
        let (n, _) = udp.recv_from(&mut rbuf).expect("recv dns");
        assert_eq!(rbuf[3] & 0x0F, DNS_RCODE_NOERROR);
        assert_eq!(&rbuf[n - 4..n], &[127, 0, 0, 1]);

        // 6. Per-sandbox fence immediately blocks HTTP with 503 egress_fenced; unfence restores.
        handle.fence();
        let fenced = send_http(&format!(
            "GET /fenced HTTP/1.1\r\nHost: shared.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ));
        assert!(
            fenced.starts_with("HTTP/1.1 503") && fenced.contains("egress_fenced"),
            "got: {fenced}"
        );
        handle.unfence();
        let resumed = send_http(&format!(
            "GET /resumed HTTP/1.1\r\nHost: shared.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ));
        assert!(resumed.starts_with("HTTP/1.1 200 OK"), "got: {resumed}");

        // 7. Dropping the handle unregisters the route fail-closed without stopping the shared server.
        drop(handle);
        assert_eq!(server.registered_count(), 0);
        let after_drop = send_http(&format!(
            "GET /gone HTTP/1.1\r\nHost: shared.test:{origin_port}\r\nConnection: close\r\n\r\n"
        ));
        assert!(
            after_drop.is_empty(),
            "dropped sandbox route must fail closed, got: {after_drop}"
        );
        server.shutdown();
    }

    #[test]
    fn transparent_constants_and_pure_helpers_hold_exact_invariants() {
        assert_eq!(MAX_TLS_CLIENT_HELLO_BYTES, 16_384);
        assert_eq!(MAX_PROTOCOL_SNIFF_BYTES, 8_192);
        assert_eq!(udp_tcp_bind_attempts(0), 16);
        assert_eq!(udp_tcp_bind_attempts(5353), 1);

        assert!(!should_reject_after_guard_registration(false, 1, 1));
        assert!(should_reject_after_guard_registration(true, 1, 1));
        assert!(should_reject_after_guard_registration(false, 2, 1));
        assert!(should_reject_after_guard_registration(true, 2, 1));

        let (udp, tcp, addr) =
            bind_udp_and_tcp_same_port(IpAddr::V4(Ipv4Addr::LOCALHOST), 0).expect("ephemeral bind");
        assert_eq!(udp.local_addr().expect("udp addr"), addr);
        assert_eq!(tcp.local_addr().expect("tcp addr"), addr);
        drop(udp);
        // TCP listener still occupies `addr.port()`, so binding the exact same port must fail.
        assert!(bind_udp_and_tcp_same_port(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port()).is_err());
        drop(tcp);
    }

    #[test]
    fn enable_socket_ip_transparent_enforces_platform_behavior() {
        let sock_v4 =
            Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("ipv4 tcp socket");
        #[cfg(target_os = "linux")]
        {
            match enable_socket_ip_transparent(&sock_v4, false) {
                Ok(()) => {
                    assert!(
                        sock_v4
                            .ip_transparent_v4()
                            .expect("getsockopt IP_TRANSPARENT"),
                        "IP_TRANSPARENT must be enabled when Ok(()) is returned"
                    );
                }
                Err(ProxyError::Io(err)) => {
                    assert!(
                        matches!(
                            err.kind(),
                            io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                        ),
                        "unexpected IP_TRANSPARENT error: {err}"
                    );
                }
                Err(other) => panic!("unexpected error variant: {other:?}"),
            }
            if let Ok(sock_v6) = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
                match enable_socket_ip_transparent(&sock_v6, true) {
                    Ok(()) => {
                        assert!(
                            sock_v6
                                .ip_transparent_v6()
                                .expect("getsockopt IPV6_TRANSPARENT"),
                            "IPV6_TRANSPARENT must be enabled when Ok(()) is returned"
                        );
                    }
                    Err(ProxyError::Io(err)) => {
                        assert!(
                            matches!(
                                err.kind(),
                                io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                            ),
                            "unexpected IPV6_TRANSPARENT error: {err}"
                        );
                    }
                    Err(other) => panic!("unexpected error variant: {other:?}"),
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let err = enable_socket_ip_transparent(&sock_v4, false)
                .expect_err("non-Linux must reject IP_TRANSPARENT");
            assert!(
                matches!(err, ProxyError::Io(ref io_err) if io_err.kind() == io::ErrorKind::Unsupported),
                "unexpected error: {err:?}"
            );
            assert!(bind_tproxy_tcp_listener(IpAddr::V4(Ipv4Addr::LOCALHOST), 0, true).is_err());
        }
    }

    #[test]
    fn shared_transparent_server_debug_tcp_dns_shutdown_and_drop() {
        use std::collections::BTreeMap;
        use std::time::Duration;

        let server = SharedTransparentEgressServer::spawn(SharedTransparentConfig {
            tproxy_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            tproxy_port: 0,
            dns_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dns_port: 0,
            enable_ip_transparent: false,
        })
        .expect("spawn shared server");
        let addrs = server.addrs();

        let debug_str = format!("{server:?}");
        assert!(
            debug_str.contains("SharedTransparentEgressServer"),
            "got: {debug_str}"
        );
        assert!(
            debug_str.contains(&addrs.tproxy_addr.to_string()),
            "got: {debug_str}"
        );
        assert!(
            debug_str.contains("registered_sandboxes"),
            "got: {debug_str}"
        );

        let query = build_dns_query_packet(0x55AA, "shared.test", DNS_QTYPE_A);
        let send_tcp_dns = |addr: SocketAddr| -> Vec<u8> {
            let mut stream = std::net::TcpStream::connect(addr).expect("connect tcp dns");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("timeout");
            let len = u16::try_from(query.len()).expect("len").to_be_bytes();
            let _ = std::io::Write::write_all(&mut stream, &len);
            let _ = std::io::Write::write_all(&mut stream, &query);
            let mut resp = Vec::new();
            let _ = std::io::Read::read_to_end(&mut stream, &mut resp);
            resp
        };

        // Unregistered source IP fails closed over TCP DNS.
        assert_eq!(send_tcp_dns(addrs.dns_addr), Vec::<u8>::new());

        // Registered source IP resolves over TCP DNS on SharedTransparentEgressServer.
        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert("shared.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let policy = EgressProxyPolicy {
            default_allow: false,
            allowed_hosts: vec!["shared.test".to_owned()],
            allow_private_ips: true,
            connect_timeout: Duration::from_secs(2),
            io_timeout: Duration::from_secs(2),
            dns_overrides,
            ..EgressProxyPolicy::default()
        };
        let _handle = server
            .register_sandbox(IpAddr::V4(Ipv4Addr::LOCALHOST), policy.clone(), None)
            .expect("register");
        let raw_resp = send_tcp_dns(addrs.dns_addr);
        assert!(raw_resp.len() > 14, "expected TCP DNS response");
        let resp_len = usize::from(u16::from_be_bytes([raw_resp[0], raw_resp[1]]));
        assert_eq!(resp_len, raw_resp.len() - 2);
        let body = &raw_resp[2..];
        assert_eq!(body[3] & 0x0F, DNS_RCODE_NOERROR);
        assert_eq!(&body[body.len() - 4..], &[127, 0, 0, 1]);

        // Explicit shutdown clears routes and closes listeners synchronously.
        server.shutdown();
        assert_eq!(server.registered_count(), 0);
        assert!(std::net::TcpStream::connect(addrs.tproxy_addr).is_err());
        assert!(std::net::TcpStream::connect(addrs.dns_addr).is_err());

        // Dropping SharedTransparentEgressServer without calling shutdown() must clean up.
        let server2 = SharedTransparentEgressServer::spawn(SharedTransparentConfig {
            tproxy_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            tproxy_port: 0,
            dns_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dns_port: 0,
            enable_ip_transparent: false,
        })
        .expect("spawn shared server 2");
        let addrs2 = server2.addrs();
        let routes2 = Arc::clone(&server2.routes);
        let _handle2 = server2
            .register_sandbox(IpAddr::V4(Ipv4Addr::LOCALHOST), policy, None)
            .expect("register 2");
        assert_eq!(routes2.len(), 1);
        drop(server2);
        assert!(routes2.is_empty());
        assert!(std::net::TcpStream::connect(addrs2.tproxy_addr).is_err());
        assert!(std::net::TcpStream::connect(addrs2.dns_addr).is_err());
    }

    #[test]
    fn tcp_preface_classifier_boundary_cases() {
        assert_eq!(
            classify_transparent_tcp_preface(b"XYZ"),
            TransparentTcpProtocol::Unknown
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"CONNEC"),
            TransparentTcpProtocol::NeedMore
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"CONNECT"),
            TransparentTcpProtocol::NeedMore
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"CONNECTX"),
            TransparentTcpProtocol::Unknown
        );
        assert_eq!(
            classify_transparent_tcp_preface(b"OPTIONS "),
            TransparentTcpProtocol::Http
        );
        assert_eq!(
            classify_transparent_tcp_preface(&[0x16, 0x03, 0x04]),
            TransparentTcpProtocol::Tls
        );
        assert_eq!(
            classify_transparent_tcp_preface(&[0x16, 0x03, 0x05]),
            TransparentTcpProtocol::Unknown
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tls_sni_parser_body_and_extension_exhaustive_boundaries() {
        fn wrap_record(content_type: u8, major: u8, minor: u8, payload: &[u8]) -> Vec<u8> {
            let mut rec = Vec::with_capacity(5 + payload.len());
            rec.push(content_type);
            rec.push(major);
            rec.push(minor);
            rec.extend_from_slice(&u16::try_from(payload.len()).expect("len").to_be_bytes());
            rec.extend_from_slice(payload);
            rec
        }

        // Exact length boundaries on parse_tls_client_hello_sni.
        assert_eq!(parse_tls_client_hello_sni(&[]), TlsSniParseResult::NeedMore);
        assert_eq!(
            parse_tls_client_hello_sni(&[0x16, 0x03, 0x03, 0x00]),
            TlsSniParseResult::NeedMore
        );
        assert_eq!(
            parse_tls_client_hello_sni(b"GET /"),
            TlsSniParseResult::Invalid("not a TLS handshake record")
        );
        assert_eq!(
            parse_tls_client_hello_sni(&[0x16, 0x02, 0x03, 0x00, 0x01, 0x01]),
            TlsSniParseResult::Invalid("unsupported TLS record version")
        );
        assert_eq!(
            parse_tls_client_hello_sni(&[0x16, 0x03, 0x05, 0x00, 0x01, 0x01]),
            TlsSniParseResult::Invalid("unsupported TLS record version")
        );

        // Record minor == 0x04 is the upper inclusive bound and must be accepted.
        let mut hello_minor4 = build_minimal_client_hello(Some("api.github.com"));
        hello_minor4[2] = 0x04;
        assert_eq!(
            parse_tls_client_hello_sni(&hello_minor4),
            TlsSniParseResult::Complete(Some("api.github.com".to_owned()))
        );

        // Fragmented ClientHello: record 1 has only 2 bytes (< 4 handshake header bytes).
        let hello = build_minimal_client_hello(Some("api.github.com"));
        let hs = &hello[5..];
        let mut tiny_first_frag = wrap_record(0x16, 0x03, 0x03, &hs[..2]);
        tiny_first_frag.extend_from_slice(&wrap_record(0x16, 0x03, 0x04, &hs[2..]));
        assert_eq!(
            parse_tls_client_hello_sni(&tiny_first_frag),
            TlsSniParseResult::Complete(Some("api.github.com".to_owned()))
        );

        // Record 2 header validation: bad content_type, bad major, bad minor.
        let rec1 = wrap_record(0x16, 0x03, 0x03, &hs[..6]);
        let mut bad_rec2_type = rec1.clone();
        bad_rec2_type.extend_from_slice(&wrap_record(0x17, 0x03, 0x03, &hs[6..]));
        assert_eq!(
            parse_tls_client_hello_sni(&bad_rec2_type),
            TlsSniParseResult::Invalid("unexpected TLS record inside ClientHello")
        );
        let mut bad_rec2_major = rec1.clone();
        bad_rec2_major.extend_from_slice(&wrap_record(0x16, 0x02, 0x03, &hs[6..]));
        assert_eq!(
            parse_tls_client_hello_sni(&bad_rec2_major),
            TlsSniParseResult::Invalid("unexpected TLS record inside ClientHello")
        );
        let mut bad_rec2_minor = rec1;
        bad_rec2_minor.extend_from_slice(&wrap_record(0x16, 0x03, 0x05, &hs[6..]));
        assert_eq!(
            parse_tls_client_hello_sni(&bad_rec2_minor),
            TlsSniParseResult::Invalid("unexpected TLS record inside ClientHello")
        );

        // Record length boundaries: 0, exact MAX (16384 -> NeedMore), MAX + 1 (16385 -> Invalid).
        assert_eq!(
            parse_tls_client_hello_sni(&[0x16, 0x03, 0x03, 0x00, 0x00]),
            TlsSniParseResult::Invalid("invalid TLS record length")
        );
        assert_eq!(
            parse_tls_client_hello_sni(&[0x16, 0x03, 0x03, 0x40, 0x00]),
            TlsSniParseResult::NeedMore
        );
        assert_eq!(
            parse_tls_client_hello_sni(&[0x16, 0x03, 0x03, 0x40, 0x01]),
            TlsSniParseResult::Invalid("invalid TLS record length")
        );

        // Non-ClientHello handshake message type.
        let non_ch = wrap_record(0x16, 0x03, 0x03, &[0x02, 0x00, 0x00, 0x04]);
        assert_eq!(
            parse_tls_client_hello_sni(&non_ch),
            TlsSniParseResult::Invalid("first TLS handshake message is not ClientHello")
        );

        // Handshake length boundaries: MAX (16384), MAX + 1 (16385), high byte set (65536),
        // and stream length boundary (16384 -> NeedMore, 16386 -> oversized stream).
        let hs_oversized_plus1 = wrap_record(0x16, 0x03, 0x03, &[0x01, 0x00, 0x40, 0x01]);
        assert_eq!(
            parse_tls_client_hello_sni(&hs_oversized_plus1),
            TlsSniParseResult::Invalid("oversized TLS ClientHello")
        );
        let hs_oversized_hi = wrap_record(0x16, 0x03, 0x03, &[0x01, 0x01, 0x00, 0x00]);
        assert_eq!(
            parse_tls_client_hello_sni(&hs_oversized_hi),
            TlsSniParseResult::Invalid("oversized TLS ClientHello")
        );
        let mut max_hs_payload = vec![0_u8; MAX_TLS_CLIENT_HELLO_BYTES];
        max_hs_payload[0] = 0x01;
        max_hs_payload[1] = 0x00;
        max_hs_payload[2] = 0x40;
        max_hs_payload[3] = 0x00; // hs_len == 16384; need 16388 bytes total
        let exact_max_stream = wrap_record(0x16, 0x03, 0x03, &max_hs_payload);
        assert_eq!(
            parse_tls_client_hello_sni(&exact_max_stream),
            TlsSniParseResult::NeedMore
        );
        let mut oversized_stream = exact_max_stream;
        oversized_stream.extend_from_slice(&wrap_record(0x16, 0x03, 0x03, &[0x00, 0x00]));
        assert_eq!(
            parse_tls_client_hello_sni(&oversized_stream),
            TlsSniParseResult::Invalid("oversized TLS ClientHello stream")
        );

        // Large ClientHello (> 256 bytes so hs_len middle byte is non-zero).
        let mut big_body = vec![0x03, 0x03];
        big_body.extend_from_slice(&[0xBB; 32]);
        big_body.push(0); // session_id_len
        big_body.extend_from_slice(&2_u16.to_be_bytes());
        big_body.extend_from_slice(&[0x13, 0x01]);
        big_body.push(1);
        big_body.push(0);
        let mut big_exts = Vec::new();
        big_exts.extend_from_slice(&0x0015_u16.to_be_bytes()); // padding ext
        big_exts.extend_from_slice(&300_u16.to_be_bytes());
        big_exts.extend_from_slice(&[0_u8; 300]);
        let host = b"large.example.com";
        let list_len = u16::try_from(3 + host.len()).expect("len");
        big_exts.extend_from_slice(&0x0000_u16.to_be_bytes());
        big_exts.extend_from_slice(&(list_len + 2).to_be_bytes());
        big_exts.extend_from_slice(&list_len.to_be_bytes());
        big_exts.push(0x00);
        big_exts.extend_from_slice(&u16::try_from(host.len()).expect("len").to_be_bytes());
        big_exts.extend_from_slice(host);
        big_body.extend_from_slice(&u16::try_from(big_exts.len()).expect("len").to_be_bytes());
        big_body.extend_from_slice(&big_exts);
        let mut big_hs = vec![
            0x01,
            0x00,
            u8::try_from((big_body.len() >> 8) & 0xFF).expect("mid"),
            u8::try_from(big_body.len() & 0xFF).expect("lo"),
        ];
        big_hs.extend_from_slice(&big_body);
        assert_eq!(
            parse_tls_client_hello_sni(&wrap_record(0x16, 0x03, 0x03, &big_hs)),
            TlsSniParseResult::Complete(Some("large.example.com".to_owned()))
        );

        // Exhaustive parse_client_hello_body boundary tests.
        let mut base = vec![0x03, 0x03];
        base.extend_from_slice(&[0xAA; 32]); // 34 bytes
        assert_eq!(
            parse_client_hello_body(&base),
            TlsSniParseResult::Invalid("truncated ClientHello header")
        );
        let mut b35 = base.clone();
        b35.push(0); // 35 bytes, session_id_len=0, remaining=0 < 2
        assert_eq!(
            parse_client_hello_body(&b35),
            TlsSniParseResult::Invalid("truncated ClientHello session_id")
        );
        let mut b36 = b35.clone();
        b36.push(0); // 36 bytes, remaining=1 < 2
        assert_eq!(
            parse_client_hello_body(&b36),
            TlsSniParseResult::Invalid("truncated ClientHello session_id")
        );
        let mut exact_sid = base.clone();
        exact_sid.push(4);
        exact_sid.extend_from_slice(&[1, 2, 3, 4]);
        exact_sid.extend_from_slice(&0_u16.to_be_bytes()); // exact remaining == sid_len + 2
        assert_eq!(
            parse_client_hello_body(&exact_sid),
            TlsSniParseResult::Invalid("invalid ClientHello cipher_suites")
        );
        // cipher_suites_len == 0 with trailing bytes.
        let mut cs_zero = b35.clone();
        cs_zero.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]);
        assert_eq!(
            parse_client_hello_body(&cs_zero),
            TlsSniParseResult::Invalid("invalid ClientHello cipher_suites")
        );
        // Odd cipher_suites_len with trailing bytes.
        let mut cs_odd = b35.clone();
        cs_odd.extend_from_slice(&[0x00, 0x03, 0x13, 0x01, 0x00, 0x01, 0x00]);
        assert_eq!(
            parse_client_hello_body(&cs_odd),
            TlsSniParseResult::Invalid("invalid ClientHello cipher_suites")
        );
        // cipher_suites_len == 2 with missing compression_methods_len byte.
        let mut cs_trunc = b35.clone();
        cs_trunc.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        assert_eq!(
            parse_client_hello_body(&cs_trunc),
            TlsSniParseResult::Invalid("invalid ClientHello cipher_suites")
        );
        // Exact remaining == cipher_suites_len + 1, then missing compression method byte.
        let mut comp_trunc = cs_trunc.clone();
        comp_trunc.push(1);
        assert_eq!(
            parse_client_hello_body(&comp_trunc),
            TlsSniParseResult::Invalid("invalid ClientHello compression_methods")
        );
        // comp_methods_len == 0 with trailing byte.
        let mut comp_zero = cs_trunc.clone();
        comp_zero.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(
            parse_client_hello_body(&comp_zero),
            TlsSniParseResult::Invalid("invalid ClientHello compression_methods")
        );
        // comp_methods_len == 2 with only 1 byte left.
        let mut comp_short = cs_trunc.clone();
        comp_short.extend_from_slice(&[0x02, 0x00]);
        assert_eq!(
            parse_client_hello_body(&comp_short),
            TlsSniParseResult::Invalid("invalid ClientHello compression_methods")
        );

        let mut valid_prefix = cs_trunc;
        valid_prefix.extend_from_slice(&[0x01, 0x00]); // comp_methods_len=1, null
        // 1 trailing byte -> truncated extensions length.
        let mut ext_len_1 = valid_prefix.clone();
        ext_len_1.push(0x00);
        assert_eq!(
            parse_client_hello_body(&ext_len_1),
            TlsSniParseResult::Invalid("truncated ClientHello extensions length")
        );
        // Exact 2 bytes [0, 0] -> empty extensions -> Complete(None).
        let mut ext_empty = valid_prefix.clone();
        ext_empty.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(
            parse_client_hello_body(&ext_empty),
            TlsSniParseResult::Complete(None)
        );
        // Extra trailing bytes after ext_total_len=0 -> Complete(None).
        let mut ext_trailing = valid_prefix.clone();
        ext_trailing.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
        assert_eq!(
            parse_client_hello_body(&ext_trailing),
            TlsSniParseResult::Complete(None)
        );
        // Truncated extensions block.
        let mut ext_trunc = valid_prefix.clone();
        ext_trunc.extend_from_slice(&[0x00, 0x0A, 0x00, 0x17, 0x00, 0x00]);
        assert_eq!(
            parse_client_hello_body(&ext_trunc),
            TlsSniParseResult::Invalid("truncated ClientHello extensions")
        );
        // Truncated extension header (< 4 bytes).
        let mut ext_hdr_trunc = valid_prefix.clone();
        ext_hdr_trunc.extend_from_slice(&[0x00, 0x02, 0x00, 0x17]);
        assert_eq!(
            parse_client_hello_body(&ext_hdr_trunc),
            TlsSniParseResult::Invalid("truncated ClientHello extension header")
        );
        // Exact 4-byte non-SNI extension (ext_len = 0).
        let mut ext_non_sni = valid_prefix.clone();
        ext_non_sni.extend_from_slice(&[0x00, 0x04, 0x00, 0x17, 0x00, 0x00]);
        assert_eq!(
            parse_client_hello_body(&ext_non_sni),
            TlsSniParseResult::Complete(None)
        );
        // Truncated extension payload.
        let mut ext_payload_trunc = valid_prefix;
        ext_payload_trunc.extend_from_slice(&[0x00, 0x06, 0x00, 0x17, 0x00, 0x05, 0xAA, 0xBB]);
        assert_eq!(
            parse_client_hello_body(&ext_payload_trunc),
            TlsSniParseResult::Invalid("truncated ClientHello extension payload")
        );

        // Exhaustive parse_sni_extension boundary tests.
        assert_eq!(
            parse_sni_extension(&[]),
            TlsSniParseResult::Invalid("truncated SNI extension")
        );
        assert_eq!(
            parse_sni_extension(&[0x00]),
            TlsSniParseResult::Invalid("truncated SNI extension")
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x00]),
            TlsSniParseResult::Complete(None)
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x00, 0xFF]),
            TlsSniParseResult::Complete(None)
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x05, 0x00, 0x00]),
            TlsSniParseResult::Invalid("truncated SNI server_name_list")
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x02, 0x00, 0x00]),
            TlsSniParseResult::Invalid("truncated SNI entry")
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x03, 0x01, 0x00, 0x00]),
            TlsSniParseResult::Complete(None)
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x04, 0x01, 0x00, 0x01, b'x']),
            TlsSniParseResult::Complete(None)
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x05, 0x00, 0x00, 0x0A, b'a', b'b']),
            TlsSniParseResult::Invalid("truncated SNI hostname")
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x05, 0x00, 0x00, 0x02, 0xFF, 0xFE]),
            TlsSniParseResult::Invalid("non-UTF8 SNI hostname")
        );
        assert_eq!(
            parse_sni_extension(&[0x00, 0x03, 0x00, 0x00, 0x00]),
            TlsSniParseResult::Invalid("invalid SNI hostname")
        );
        // Non-0x00 entry skipped before 0x00 host_name entry.
        let sni_host = b"example.com";
        let mut multi_sni = Vec::new();
        let total_list_len = u16::try_from(4 + 3 + sni_host.len()).expect("len");
        multi_sni.extend_from_slice(&total_list_len.to_be_bytes());
        multi_sni.extend_from_slice(&[0x01, 0x00, 0x01, b'x']);
        multi_sni.push(0x00);
        multi_sni.extend_from_slice(&u16::try_from(sni_host.len()).expect("len").to_be_bytes());
        multi_sni.extend_from_slice(sni_host);
        assert_eq!(
            parse_sni_extension(&multi_sni),
            TlsSniParseResult::Complete(Some("example.com".to_owned()))
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dns_parser_and_response_builder_exhaustive_boundaries() {
        // Short headers: 11 bytes vs exact 12 bytes.
        assert_eq!(
            parse_dns_query(&[0_u8; 11]),
            Err("DNS packet shorter than 12-byte header")
        );
        let mut hdr12 = [0_u8; 12];
        hdr12[5] = 1; // QDCOUNT=1
        assert_eq!(parse_dns_query(&hdr12), Err("truncated DNS QNAME"));

        // Response flag and zero QDCOUNT.
        let mut resp_pkt = hdr12;
        resp_pkt[2] = 0x80;
        assert_eq!(
            parse_dns_query(&resp_pkt),
            Err("DNS packet is a response, not a query")
        );
        let mut qd0 = hdr12;
        qd0[5] = 0;
        assert_eq!(parse_dns_query(&qd0), Err("DNS query has zero questions"));

        // Compressed label pointer rejected.
        let mut comp = hdr12.to_vec();
        comp.extend_from_slice(&[0xC0, 0x0C]);
        assert_eq!(
            parse_dns_query(&comp),
            Err("compressed labels are not permitted in DNS question")
        );

        // Truncated label vs exact-fit label without root NUL terminator.
        let mut trunc_lbl = hdr12.to_vec();
        trunc_lbl.extend_from_slice(&[5, b'a', b'b']);
        assert_eq!(parse_dns_query(&trunc_lbl), Err("truncated DNS label"));
        let mut exact_lbl = hdr12.to_vec();
        exact_lbl.extend_from_slice(&[3, b'a', b'b', b'c']);
        assert_eq!(parse_dns_query(&exact_lbl), Err("truncated DNS QNAME"));

        // 255-byte QNAME (3 * 64 + 63 = 255) succeeds; 256-byte QNAME (4 * 64) fails.
        let mut pkt_255 = hdr12.to_vec();
        for _ in 0..3 {
            pkt_255.push(63);
            pkt_255.extend_from_slice(&[b'a'; 63]);
        }
        pkt_255.push(62);
        pkt_255.extend_from_slice(&[b'b'; 62]);
        pkt_255.push(0);
        pkt_255.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
        pkt_255.extend_from_slice(&1_u16.to_be_bytes());
        assert!(parse_dns_query(&pkt_255).is_ok());

        let mut pkt_256 = hdr12.to_vec();
        for _ in 0..4 {
            pkt_256.push(63);
            pkt_256.extend_from_slice(&[b'a'; 63]);
        }
        pkt_256.push(0);
        pkt_256.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
        pkt_256.extend_from_slice(&1_u16.to_be_bytes());
        assert_eq!(
            parse_dns_query(&pkt_256),
            Err("DNS QNAME exceeds 255 bytes")
        );

        // Invalid label characters: control (0x01), whitespace (0x20), NUL (0x00).
        for bad_byte in [0x01_u8, b' ', 0x00_u8] {
            let mut bad_lbl = hdr12.to_vec();
            bad_lbl.extend_from_slice(&[3, b'a', bad_byte, b'b', 0, 0, 1, 0, 1]);
            assert_eq!(
                parse_dns_query(&bad_lbl),
                Err("invalid character in DNS label")
            );
        }

        // Truncated QTYPE/QCLASS (only 2 bytes left).
        let mut trunc_qt = hdr12.to_vec();
        trunc_qt.extend_from_slice(&[3, b'f', b'o', b'o', 0, 0x00, 0x01]);
        assert_eq!(
            parse_dns_query(&trunc_qt),
            Err("truncated DNS QTYPE/QCLASS")
        );

        // Distinct qtype/qclass + trailing additional section bytes.
        let mut custom = hdr12.to_vec();
        custom.extend_from_slice(&[3, b'f', b'o', b'o', 0]);
        custom.extend_from_slice(&0x0102_u16.to_be_bytes()); // qtype
        custom.extend_from_slice(&0x0304_u16.to_be_bytes()); // qclass
        let expected_end = custom.len();
        custom.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]); // trailing bytes
        let parsed = parse_dns_query(&custom).expect("parse custom");
        assert_eq!(parsed.name, "foo");
        assert_eq!(parsed.qtype, 0x0102);
        assert_eq!(parsed.qclass, 0x0304);
        assert_eq!(parsed.question_end, expected_end);

        // build_dns_response boundaries.
        assert_eq!(
            build_dns_response(&[1, 2, 3, 4], 12, DNS_QTYPE_A, DNS_RCODE_NOERROR, &[], 0),
            Vec::<u8>::new()
        );

        // Exact 12-byte header (q_end == 12), RD=1, FORMERR=1.
        let mut hdr_rd1 = [0_u8; 12];
        hdr_rd1[0..2].copy_from_slice(&0xBEEF_u16.to_be_bytes());
        hdr_rd1[2..4].copy_from_slice(&0x0100_u16.to_be_bytes());
        let resp_12 = build_dns_response(&hdr_rd1, 12, DNS_QTYPE_A, DNS_RCODE_FORMERR, &[], 0);
        assert_eq!(resp_12.len(), 12);
        assert_eq!(u16::from_be_bytes([resp_12[2], resp_12[3]]), 0x8181);
        assert_eq!(u16::from_be_bytes([resp_12[4], resp_12[5]]), 0);

        // Full query with RD=0 -> resp_flags == 0x8080, qdcount == 1, question copied.
        let mut q_rd0 = build_dns_query_packet(0x4242, "dual.test", DNS_QTYPE_AAAA);
        q_rd0[2] = 0x00;
        q_rd0[3] = 0x00;
        let q = parse_dns_query(&q_rd0).expect("parse");
        let ips = [
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ];
        let resp_aaaa = build_dns_response(
            &q_rd0,
            q.question_end,
            DNS_QTYPE_AAAA,
            DNS_RCODE_NOERROR,
            &ips,
            60,
        );
        assert_eq!(u16::from_be_bytes([resp_aaaa[2], resp_aaaa[3]]), 0x8080);
        assert_eq!(u16::from_be_bytes([resp_aaaa[4], resp_aaaa[5]]), 1);
        assert_eq!(u16::from_be_bytes([resp_aaaa[6], resp_aaaa[7]]), 1);
        assert_eq!(&resp_aaaa[12..q.question_end], &q_rd0[12..q.question_end]);
        assert_eq!(
            &resp_aaaa[resp_aaaa.len() - 16..],
            &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets()
        );

        // DNS_QTYPE_ANY returns both A and AAAA; unknown qtype returns 0; REFUSED checks rcode bits.
        let resp_any = build_dns_response(
            &q_rd0,
            q.question_end,
            DNS_QTYPE_ANY,
            DNS_RCODE_NOERROR,
            &ips,
            60,
        );
        assert_eq!(u16::from_be_bytes([resp_any[6], resp_any[7]]), 2);

        let resp_txt = build_dns_response(&q_rd0, q.question_end, 16, DNS_RCODE_NOERROR, &ips, 60);
        assert_eq!(u16::from_be_bytes([resp_txt[6], resp_txt[7]]), 0);

        let q_rd1 = build_dns_query_packet(0x4243, "dual.test", DNS_QTYPE_A);
        let resp_refused = build_dns_response(
            &q_rd1,
            q.question_end,
            DNS_QTYPE_A,
            DNS_RCODE_REFUSED,
            &ips,
            0,
        );
        assert_eq!(
            u16::from_be_bytes([resp_refused[2], resp_refused[3]]),
            0x8185
        );
        assert_eq!(u16::from_be_bytes([resp_refused[6], resp_refused[7]]), 0);
    }

    #[tokio::test]
    async fn dns_tcp_handler_enforces_message_length_boundaries() {
        use std::collections::BTreeMap;
        use std::time::Duration;

        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert("ok.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let compiled = CompiledProxyRuntime::compile(
            1,
            EgressProxyPolicy {
                default_allow: false,
                allowed_hosts: vec!["ok.test".to_owned()],
                allow_private_ips: true,
                io_timeout: Duration::from_secs(2),
                dns_overrides,
                ..EgressProxyPolicy::default()
            },
        )
        .expect("compile");
        let state = Arc::new(ProxyState::new(
            compiled,
            EphemeralCa::generate().expect("ca"),
            None,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv_state = Arc::clone(&state);
        tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept().await {
                    let st = Arc::clone(&srv_state);
                    tokio::spawn(async move {
                        handle_dns_tcp_connection(stream, st).await;
                    });
                }
            }
        });

        let query = build_dns_query_packet(0x1111, "ok.test", DNS_QTYPE_A);

        // 1. msg_len == 0 must close cleanly with zero response bytes.
        {
            let mut s = TcpStream::connect(addr).await.expect("connect 0");
            s.write_all(&0_u16.to_be_bytes()).await.expect("write 0");
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.expect("read 0");
            assert!(out.is_empty(), "msg_len=0 must return empty, got {out:?}");
        }

        // 2. msg_len == MAX_DNS_TCP_MESSAGE_BYTES (8192) must be accepted.
        {
            let mut padded = query.clone();
            padded.resize(MAX_DNS_TCP_MESSAGE_BYTES, 0);
            let mut s = TcpStream::connect(addr).await.expect("connect max");
            s.write_all(&u16::try_from(padded.len()).expect("max len").to_be_bytes())
                .await
                .expect("write max len");
            s.write_all(&padded).await.expect("write max body");
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.expect("read max");
            assert!(out.len() > 14, "exact max DNS TCP frame must succeed");
            assert_eq!(out[5] & 0x0F, DNS_RCODE_NOERROR);
        }

        // 3. msg_len == MAX_DNS_TCP_MESSAGE_BYTES + 1 (8193) must be rejected fail-closed.
        {
            let mut padded = query;
            padded.resize(MAX_DNS_TCP_MESSAGE_BYTES + 1, 0);
            let mut s = TcpStream::connect(addr).await.expect("connect over");
            s.write_all(&u16::try_from(padded.len()).expect("over len").to_be_bytes())
                .await
                .expect("write over len");
            let _ = s.write_all(&padded).await;
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out).await;
            assert!(
                out.is_empty(),
                "oversized DNS TCP frame must close with 0 bytes, got {} bytes",
                out.len()
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn transparent_tcp_orig_dst_fenced_tls_route_and_passthrough_write_err() {
        use std::collections::BTreeMap;
        use std::time::Duration;

        use crate::{ProxyAuditEvent, UpstreamProxyConfig};

        // 1. handle_transparent_tcp_connection distinguishes local_addr == vs != bound_tproxy_addr.
        let events: Arc<Mutex<Vec<ProxyAuditEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let audit: AuditCallback = Arc::new(move |ev| {
            events_cb
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(ev);
        });
        let compiled = CompiledProxyRuntime::compile(
            1,
            EgressProxyPolicy {
                io_timeout: Duration::from_secs(2),
                connect_timeout: Duration::from_secs(2),
                ..EgressProxyPolicy::default()
            },
        )
        .expect("compile");
        let state = Arc::new(ProxyState::new(
            compiled,
            EphemeralCa::generate().expect("ca"),
            Some(audit),
        ));
        let (_sd_tx, sd_rx) = watch::channel(false);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let listener_addr = listener.local_addr().expect("addr");
        let rt = state.current_runtime();

        // (a) bound_tproxy_addr == listener_addr -> orig_dst is None -> audited port is 0.
        let (srv_a, mut cli_a) = tokio::join!(
            async { listener.accept().await.expect("accept a").0 },
            async { TcpStream::connect(listener_addr).await.expect("connect a") }
        );
        cli_a.write_all(b"SSH-2.0-test\r\n").await.expect("write a");
        let _ = cli_a.shutdown().await;
        handle_transparent_tcp_connection(
            srv_a,
            listener_addr,
            Arc::clone(&state),
            Arc::clone(&rt),
            sd_rx.clone(),
        )
        .await;

        // (b) bound_tproxy_addr != listener_addr -> orig_dst is Some(listener_addr) -> audited port == listener_addr.port().
        let (srv_b, mut cli_b) = tokio::join!(
            async { listener.accept().await.expect("accept b").0 },
            async { TcpStream::connect(listener_addr).await.expect("connect b") }
        );
        cli_b.write_all(b"SSH-2.0-test\r\n").await.expect("write b");
        let _ = cli_b.shutdown().await;
        let other_bound = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        handle_transparent_tcp_connection(
            srv_b,
            other_bound,
            Arc::clone(&state),
            Arc::clone(&rt),
            sd_rx.clone(),
        )
        .await;

        // (c) reject_fenced_transparent_connection fails closed cleanly for TLS ClientHello.
        let (srv_fenced, mut cli_fenced) = tokio::join!(
            async { listener.accept().await.expect("accept fenced").0 },
            async {
                TcpStream::connect(listener_addr)
                    .await
                    .expect("connect fenced")
            }
        );
        let hello = build_minimal_client_hello(Some("example.com"));
        cli_fenced.write_all(&hello).await.expect("write hello");
        reject_fenced_transparent_connection(srv_fenced, Arc::clone(&state)).await;
        let mut fenced_out = Vec::new();
        let _ = cli_fenced.read_to_end(&mut fenced_out).await;
        assert_eq!(fenced_out, Vec::<u8>::new());

        {
            let recorded = events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(recorded.len(), 3);
            assert_eq!(recorded[0].port, 0);
            assert_eq!(recorded[1].port, listener_addr.port());
            assert_eq!(recorded[2].method, "TLS_SNI");
            assert_eq!(recorded[2].decision, ProxyDecision::BlockedFenced);
        }

        // 2. resolve_transparent_tls_route upstream chaining, bypass, and SSRF rejection.
        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert(
            "direct.test".to_owned(),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        );
        let upstream_compiled = CompiledProxyRuntime::compile(
            1,
            EgressProxyPolicy {
                default_allow: true,
                allow_private_ips: false,
                dns_overrides,
                upstream_proxy: Some(UpstreamProxyConfig {
                    endpoint: "http://proxy.corp:8080".to_owned(),
                    bypass_hosts: vec!["direct.test".to_owned()],
                    ..UpstreamProxyConfig::default()
                }),
                ..EgressProxyPolicy::default()
            },
        )
        .expect("compile upstream policy");
        let upstream_state = Arc::new(ProxyState::new(
            upstream_compiled,
            EphemeralCa::generate().expect("ca"),
            None,
        ));
        let upstream_rt = upstream_state.current_runtime();

        let chained =
            resolve_transparent_tls_route("api.github.com", 443, &upstream_state, &upstream_rt)
                .await;
        assert!(matches!(chained, Some(TargetRoute::UpstreamProxy)));

        let blocked_imds =
            resolve_transparent_tls_route("169.254.169.254", 443, &upstream_state, &upstream_rt)
                .await;
        assert!(blocked_imds.is_none());
        assert_eq!(upstream_state.stats.blocked_ip.load(Ordering::Relaxed), 1);

        let bypassed =
            resolve_transparent_tls_route("direct.test", 443, &upstream_state, &upstream_rt).await;
        assert!(matches!(
            bypassed,
            Some(TargetRoute::Direct {
                bypassed_upstream: true,
                ..
            })
        ));

        // 3. handle_transparent_tls_passthrough must NOT count allowed_tunnel when write_all fails.
        let rst_origin = TcpListener::bind("127.0.0.1:0").await.expect("bind rst");
        let rst_addr = rst_origin.local_addr().expect("rst addr");
        tokio::spawn(async move {
            if let Ok((stream, _)) = rst_origin.accept().await {
                let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                drop(stream);
            }
        });
        let (srv_pt, _cli_pt) = tokio::join!(
            async { listener.accept().await.expect("accept pt").0 },
            async { TcpStream::connect(listener_addr).await.expect("connect pt") }
        );
        let pt_state = Arc::new(ProxyState::new(
            CompiledProxyRuntime::compile(
                1,
                EgressProxyPolicy {
                    allow_private_ips: true,
                    connect_timeout: Duration::from_secs(2),
                    io_timeout: Duration::from_secs(2),
                    ..EgressProxyPolicy::default()
                },
            )
            .expect("compile pt"),
            EphemeralCa::generate().expect("ca"),
            None,
        ));
        let pt_rt = pt_state.current_runtime();
        let big_hello = BytesMut::from(vec![0x16_u8; 8 * 1024 * 1024].as_slice());
        handle_transparent_tls_passthrough(
            srv_pt,
            big_hello,
            "broken.test",
            rst_addr.port(),
            TargetRoute::Direct {
                addrs: vec![rst_addr],
                bypassed_upstream: false,
            },
            Arc::clone(&pt_state),
            pt_rt,
            sd_rx,
        )
        .await;
        assert_eq!(
            pt_state.stats.allowed_tunnel.load(Ordering::Relaxed),
            0,
            "failed ClientHello write_all must abort before incrementing allowed_tunnel"
        );
    }
}
