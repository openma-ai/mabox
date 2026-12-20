//! Transparent L7 egress interception listeners (`Issue #286`):
//!
//! 1. **Managed Egress DNS Resolver** (UDP + TCP on one bound port): parses RFC
//!    1035 queries, enforces `ProxyState` fencing and domain allowlist/blocklist
//!    (`REFUSED` on denied domains), resolves upstream with SSRF IP filtering
//!    (IMDS always blocked; private IPs blocked unless `allow_private_ips`), and
//!    returns validated `A`/`AAAA` answers.
//! 2. **Transparent HTTP Listener** (receives `nftables` DNAT/REDIRECT TCP 80):
//!    extracts target from the `Host:` header (rejecting `CONNECT`), enforces
//!    full L7 policy, SSRF validation, and secret exfiltration blocking without
//!    requiring `HTTP_PROXY`.
//! 3. **Transparent TLS/HTTPS Listener** (receives `nftables` DNAT/REDIRECT TCP
//!    443; pair with `udp dport 443 drop` in `nftables` to block QUIC bypass):
//!    - Peeks the raw TLS `ClientHello` SNI extension without terminating TLS.
//!    - **Domain allowlist / audit only (`!requires_mitm(sni)`)**: zero CA
//!      injection and zero TLS termination — forwards the exact `ClientHello`
//!      and splices raw encrypted TLS bytes to the validated origin (or
//!      upstream proxy).
//!    - **Secret placeholder injection / explicit MITM (`requires_mitm(sni)`)**:
//!      terminates TLS using the ephemeral CA via `PrefixedStream`, verifies
//!      `Host == SNI` to prevent domain fronting, rewrites authorized secret
//!      placeholders, blocks cross-host exfiltration, and forwards over upstream
//!      TLS.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::{
    AuditRouteContext, CompiledProxyRuntime, PrefixedStream, ProxyDecision, ProxyError, ProxyState,
    ResolveError, TargetRoute, connect_upstream_tls, connect_validated_addrs,
    evaluate_rewrite_or_respond, extract_inner_target, forward_rewritten_request,
    handle_plain_http_request, normalize_host, read_full_inner_request, read_http_head,
    reject_fenced_connection, resolve_and_validate_host, upstream, verify_host_header_matches,
    wait_for_fence_drain_or_shutdown, write_json_error,
};

const MAX_TLS_CLIENT_HELLO_BYTES: usize = 16 * 1024;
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

/// Bound host socket addresses for transparent L7 egress interception.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransparentEgressAddrs {
    /// Bound address for the managed UDP + TCP DNS responder.
    pub dns_addr: SocketAddr,
    /// Bound address for transparent HTTP (TCP 80 DNAT) interception.
    pub http_addr: SocketAddr,
    /// Bound address for transparent TLS SNI / MITM (TCP 443 DNAT) interception.
    pub tls_addr: SocketAddr,
}

/// Pre-bound standard-library sockets for transparent egress listeners, ready
/// to be adopted by the proxy Tokio runtime before returning to the caller.
pub(crate) struct BoundTransparentSockets {
    pub(crate) addrs: TransparentEgressAddrs,
    pub(crate) dns_udp: std::net::UdpSocket,
    pub(crate) dns_tcp: std::net::TcpListener,
    pub(crate) http_tcp: std::net::TcpListener,
    pub(crate) tls_tcp: std::net::TcpListener,
}

impl BoundTransparentSockets {
    /// Synchronously binds UDP+TCP DNS (sharing one port), HTTP TCP, and TLS
    /// TCP listeners on `bind_ip`.
    pub(crate) fn bind(bind_ip: IpAddr) -> Result<Self, ProxyError> {
        let (dns_udp, dns_tcp, dns_addr) = bind_udp_and_tcp_same_port(bind_ip)?;
        let http_tcp = std::net::TcpListener::bind(SocketAddr::new(bind_ip, 0))?;
        http_tcp.set_nonblocking(true)?;
        let http_addr = http_tcp.local_addr()?;

        let tls_tcp = std::net::TcpListener::bind(SocketAddr::new(bind_ip, 0))?;
        tls_tcp.set_nonblocking(true)?;
        let tls_addr = tls_tcp.local_addr()?;

        Ok(Self {
            addrs: TransparentEgressAddrs {
                dns_addr,
                http_addr,
                tls_addr,
            },
            dns_udp,
            dns_tcp,
            http_tcp,
            tls_tcp,
        })
    }
}

fn bind_udp_and_tcp_same_port(
    bind_ip: IpAddr,
) -> Result<(std::net::UdpSocket, std::net::TcpListener, SocketAddr), ProxyError> {
    let mut last_err = None;
    for _ in 0..16 {
        let udp = std::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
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
    let mut offset = 0_usize;
    let mut expected_hs_len: Option<usize> = None;

    while offset < input.len() {
        if input.len() - offset < 5 {
            return TlsSniParseResult::NeedMore;
        }
        let content_type = input[offset];
        let major = input[offset + 1];
        let minor = input[offset + 2];
        if content_type != 0x16 || major != 0x03 || minor > 0x04 {
            return TlsSniParseResult::Invalid("unexpected TLS record inside ClientHello");
        }
        let rec_len = usize::from(u16::from_be_bytes([input[offset + 3], input[offset + 4]]));
        if rec_len == 0 || rec_len > MAX_TLS_CLIENT_HELLO_BYTES {
            return TlsSniParseResult::Invalid("invalid TLS record length");
        }
        offset += 5;
        if input.len() - offset < rec_len {
            return TlsSniParseResult::NeedMore;
        }
        handshake.extend_from_slice(&input[offset..offset + rec_len]);
        offset += rec_len;

        if handshake.len() >= 4 && expected_hs_len.is_none() {
            if handshake[0] != 0x01 {
                return TlsSniParseResult::Invalid(
                    "first TLS handshake message is not ClientHello",
                );
            }
            let hs_len = (usize::from(handshake[1]) << 16)
                | (usize::from(handshake[2]) << 8)
                | usize::from(handshake[3]);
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
    let resp_flags = 0x8000 | (req_flags & 0x7900) | 0x0080 | u16::from(rcode & 0x0F);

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
    if q_end > 12 {
        out.extend_from_slice(&query[12..q_end]);
    }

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
/// TLS SNI/MITM (TCP 443) accept loops concurrently until `shutdown_rx` fires.
pub(crate) async fn run_transparent_accept_loops(
    dns_udp: UdpSocket,
    dns_tcp: TcpListener,
    http_tcp: TcpListener,
    tls_tcp: TcpListener,
    state: Arc<ProxyState>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let dns_udp_task = run_dns_udp_loop(dns_udp, Arc::clone(&state), shutdown_rx.clone());
    let dns_tcp_task = run_dns_tcp_loop(dns_tcp, Arc::clone(&state), shutdown_rx.clone());
    let http_task = run_transparent_http_loop(http_tcp, Arc::clone(&state), shutdown_rx.clone());
    let tls_task = run_transparent_tls_loop(tls_tcp, state, shutdown_rx);
    tokio::join!(dns_udp_task, dns_tcp_task, http_task, tls_task);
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

async fn run_transparent_http_loop(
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
                        let _ = stream.set_nodelay(true);
                        let st = Arc::clone(&state);
                        let sd = shutdown_rx.clone();
                        if st.is_fenced() {
                            tokio::spawn(async move {
                                reject_fenced_connection(stream, st).await;
                            });
                            continue;
                        }
                        let mut fence_rx = st.fence_receiver();
                        let accepted_epoch = *fence_rx.borrow_and_update();
                        let mut drain_rx = st.drain_receiver();
                        let conn_runtime = st.current_runtime();
                        let conn_generation = conn_runtime.generation;
                        let active_guard = st.enter_active_connection(Arc::clone(&conn_runtime));
                        if st.is_fenced() || *fence_rx.borrow() != accepted_epoch {
                            drop(active_guard);
                            tokio::spawn(async move {
                                reject_fenced_connection(stream, st).await;
                            });
                            continue;
                        }
                        let mut abort_sd = sd.clone();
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
                                () = handle_transparent_http_connection(stream, st, conn_runtime, sd) => {}
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

async fn handle_transparent_http_connection(
    mut client: TcpStream,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = BytesMut::with_capacity(4096);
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
    handle_plain_http_request(client, buf, head, state, runtime, shutdown_rx).await;
}

async fn run_transparent_tls_loop(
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
                        let _ = stream.set_nodelay(true);
                        let st = Arc::clone(&state);
                        let sd = shutdown_rx.clone();
                        if st.is_fenced() {
                            tokio::spawn(async move {
                                st.stats.requests_total.fetch_add(1, Ordering::Relaxed);
                                st.stats.blocked_fenced.fetch_add(1, Ordering::Relaxed);
                                st.emit_audit(
                                    "TLS_SNI",
                                    "<fenced>",
                                    443,
                                    ProxyDecision::BlockedFenced,
                                    Vec::new(),
                                    Vec::new(),
                                );
                                let mut s = stream;
                                let _ = s.shutdown().await;
                            });
                            continue;
                        }
                        let mut fence_rx = st.fence_receiver();
                        let accepted_epoch = *fence_rx.borrow_and_update();
                        let mut drain_rx = st.drain_receiver();
                        let conn_runtime = st.current_runtime();
                        let conn_generation = conn_runtime.generation;
                        let active_guard = st.enter_active_connection(Arc::clone(&conn_runtime));
                        if st.is_fenced() || *fence_rx.borrow() != accepted_epoch {
                            drop(active_guard);
                            tokio::spawn(async move {
                                st.stats.requests_total.fetch_add(1, Ordering::Relaxed);
                                st.stats.blocked_fenced.fetch_add(1, Ordering::Relaxed);
                                st.emit_audit(
                                    "TLS_SNI",
                                    "<fenced>",
                                    443,
                                    ProxyDecision::BlockedFenced,
                                    Vec::new(),
                                    Vec::new(),
                                );
                                let mut s = stream;
                                let _ = s.shutdown().await;
                            });
                            continue;
                        }
                        let mut abort_sd = sd.clone();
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
                                () = handle_transparent_tls_connection(stream, st, conn_runtime, sd) => {}
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_transparent_tls_connection(
    client: TcpStream,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    handle_transparent_tls_connection_to_port(client, 443, state, runtime, shutdown_rx).await;
}

#[allow(clippy::too_many_lines)]
async fn handle_transparent_tls_connection_to_port(
    mut client: TcpStream,
    upstream_port: u16,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = BytesMut::with_capacity(2048);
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
                    443,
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
            443,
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
            443,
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
        443,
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

#[allow(clippy::too_many_arguments)]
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

    if let Err(err) = verify_host_header_matches(&inner_head.headers, host, 443) {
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
        443,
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
            dns_overrides: dns_overrides.clone(),
            secrets: vec![ProxySecretBinding {
                env_name: "API_KEY".to_owned(),
                placeholder: "mabox_secret_demo_123".to_owned(),
                secret_value: "sk-REAL-HOST-SECRET".to_owned(),
                allowed_hosts: vec!["secret.test".to_owned()],
            }],
            ..EgressProxyPolicy::default()
        };

        let mut handle = EgressProxyServer::spawn_transparent(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
            policy,
            None,
        )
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
            let mut s = std::net::TcpStream::connect(addrs.http_addr).expect("connect http");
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
            let mut tls = connector_origin_only
                .connect(
                    rustls_pki_types::ServerName::try_from("allowed.test").expect("sni"),
                    tcp,
                )
                .await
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
            let blocked_res = connector_origin_only
                .connect(
                    rustls_pki_types::ServerName::try_from("blocked.test").expect("sni"),
                    tcp_blocked,
                )
                .await;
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
            let mut tls_secret = connector_proxy_ca
                .connect(
                    rustls_pki_types::ServerName::try_from("secret.test").expect("sni"),
                    tcp_secret,
                )
                .await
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
}
