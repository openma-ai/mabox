//! Minimal lock-free HTTP/1.1 + HTTPS/TLS (`rustls`) client shared by
//! `mabox-autoscaler` and `mabox-node-agent`.
//!
//! Built directly on `std::net::TcpStream` and native `rustls` with full SNI,
//! certificate verification, optional `MABOX_TLS_CA_FILE` custom CA bundles,
//! and optional mTLS client certificates (`MABOX_TLS_CLIENT_CERT_FILE` /
//! `MABOX_TLS_CLIENT_KEY_FILE`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, StreamOwned};
use rustls_pki_types::ServerName;

use crate::tls::{
    TlsClientCacheKey, TlsClientOptions, build_rustls_client_config, tls_client_cache_key,
};

const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_POOLED_IDLE_CONNS_PER_KEY: usize = 8;
const MAX_POOLED_KEYS: usize = 64;
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);

/// Parsed HTTP or HTTPS control-plane endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpEndpoint {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
}

impl HttpEndpoint {
    /// Parses an `http://` or `https://` endpoint URL (also accepting bare `host:port` as HTTP).
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when the URL scheme, host, or port is invalid.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.contains(['\r', '\n']) {
            return Err("control endpoint must not contain CR or LF".to_owned());
        }
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("control endpoint must not be empty".to_owned());
        }
        let (use_tls, default_port, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
            (true, 443_u16, after)
        } else if let Some(after) = trimmed.strip_prefix("http://") {
            (false, 80_u16, after)
        } else if trimmed.contains("://") {
            return Err(format!(
                "unsupported endpoint scheme in {raw:?}; use http:// or https://"
            ));
        } else {
            (false, 80_u16, trimmed)
        };
        if rest.is_empty() {
            return Err("control endpoint host must not be empty".to_owned());
        }

        let (authority, base_path) = match rest.split_once('/') {
            Some((auth, path)) => {
                let clean = path.trim_end_matches('/');
                if clean.is_empty() {
                    (auth, String::new())
                } else {
                    (auth, format!("/{clean}"))
                }
            }
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(format!("invalid control endpoint: {raw:?}"));
        }

        let (host, port) = parse_host_port(authority, default_port)?;
        let host_header = if port == default_port {
            if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            }
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        Ok(Self {
            use_tls,
            host,
            port,
            host_header,
            base_path,
        })
    }

    /// Returns `host:port` suitable for socket resolution.
    #[must_use]
    pub fn socket_addr_string(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, remainder)) = after_bracket.split_once(']') else {
            return Err(format!("unclosed IPv6 host bracket in {authority:?}"));
        };
        if ipv6.is_empty() {
            return Err("IPv6 host must not be empty".to_owned());
        }
        if remainder.is_empty() {
            return Ok((ipv6.to_owned(), default_port));
        }
        let Some(port_str) = remainder.strip_prefix(':') else {
            return Err(format!("invalid port suffix in {authority:?}"));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|error| format!("invalid port {port_str:?}: {error}"))?;
        return Ok((ipv6.to_owned(), port));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err(format!("empty host in {authority:?}"));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|error| format!("invalid port {port_str:?}: {error}"))?;
        return Ok((host.to_owned(), port));
    }

    Ok((authority.to_owned(), default_port))
}

/// Unified plain TCP or native `rustls` TLS/mTLS stream supporting HTTP/1.1 keep-alive.
pub enum TransportStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl TransportStream {
    /// Returns the remote peer socket address of the underlying TCP connection.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if querying the socket peer address fails.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(stream) => stream.peer_addr(),
            Self::Tls(stream) => stream.sock.peer_addr(),
        }
    }

    /// Returns whether `TCP_NODELAY` is enabled on the underlying TCP socket.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if querying `TCP_NODELAY` fails.
    pub fn nodelay(&self) -> io::Result<bool> {
        match self {
            Self::Plain(stream) => stream.nodelay(),
            Self::Tls(stream) => stream.sock.nodelay(),
        }
    }

    fn set_timeouts(&self, read_timeout: Duration, write_timeout: Duration) {
        let tcp = match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => &stream.sock,
        };
        let _ = tcp.set_read_timeout(Some(read_timeout));
        let _ = tcp.set_write_timeout(Some(write_timeout));
    }

    /// Performs a fast non-blocking liveness probe before reusing a pooled
    /// keep-alive stream.
    ///
    /// - For plain TCP, any readable data (`Ok(n > 0)`) or FIN (`Ok(0)`) on an
    ///   idle HTTP/1.1 connection marks it unusable.
    /// - For TLS, `Ok(0)` (TCP FIN) marks it dead immediately, while `Ok(n > 0)`
    ///   is allowed through so TLS 1.3 post-handshake messages such as
    ///   `NewSessionTicket` are not misclassified as errors (and any
    ///   `close_notify` alert is handled cleanly by stale-connection retry).
    fn is_idle_alive(&self) -> bool {
        let (tcp, is_tls) = match self {
            Self::Plain(stream) => (stream, false),
            Self::Tls(stream) => (&stream.sock, true),
        };
        if tcp.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0_u8; 1];
        let alive = match tcp.peek(&mut probe) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => true,
            Ok(n) if n > 0 && is_tls => true,
            _ => false,
        };
        if tcp.set_nonblocking(false).is_err() {
            return false;
        }
        alive
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct PoolKey {
    use_tls: bool,
    host: String,
    port: u16,
    tls_key: Option<TlsClientCacheKey>,
}

struct PooledConn {
    reader: BufReader<TransportStream>,
    last_used: Instant,
    timeout: Duration,
}

static HTTP_CLIENT_POOL: OnceLock<Mutex<HashMap<PoolKey, Vec<PooledConn>>>> = OnceLock::new();

fn client_pool() -> &'static Mutex<HashMap<PoolKey, Vec<PooledConn>>> {
    HTTP_CLIENT_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn take_pooled_conn(key: &PoolKey, timeout: Duration) -> Option<BufReader<TransportStream>> {
    let mut guard = client_pool().lock().ok()?;
    let now = Instant::now();
    let bucket = guard.get_mut(key)?;
    while let Some(conn) = bucket.pop() {
        if now.duration_since(conn.last_used) >= POOL_IDLE_TTL {
            continue;
        }
        if !conn.reader.buffer().is_empty() || !conn.reader.get_ref().is_idle_alive() {
            continue;
        }
        if conn.timeout != timeout {
            conn.reader.get_ref().set_timeouts(timeout, timeout);
        }
        return Some(conn.reader);
    }
    if bucket.is_empty() {
        guard.remove(key);
    }
    None
}

fn return_pooled_conn(key: PoolKey, reader: BufReader<TransportStream>, timeout: Duration) {
    if !reader.buffer().is_empty() {
        return;
    }
    let Ok(mut guard) = client_pool().lock() else {
        return;
    };
    if !guard.contains_key(&key) && guard.len() >= MAX_POOLED_KEYS {
        let now = Instant::now();
        guard.retain(|_, conns| {
            conns.retain(|c| now.duration_since(c.last_used) < POOL_IDLE_TTL);
            !conns.is_empty()
        });
        if guard.len() >= MAX_POOLED_KEYS
            && let Some(evict_key) = guard.keys().next().cloned()
        {
            guard.remove(&evict_key);
        }
    }
    let bucket = guard.entry(key).or_default();
    if bucket.len() >= MAX_POOLED_IDLE_CONNS_PER_KEY {
        bucket.remove(0);
    }
    bucket.push(PooledConn {
        reader,
        last_used: Instant::now(),
        timeout,
    });
}

impl std::fmt::Debug for TransportStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(_) => formatter.write_str("TransportStream::Plain"),
            Self::Tls(_) => formatter.write_str("TransportStream::Tls"),
        }
    }
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// Builds a native `rustls` [`ClientConfig`] honoring `ca_file` (or `MABOX_TLS_CA_FILE`)
/// and optional mTLS client certificates (`MABOX_TLS_CLIENT_CERT_FILE` / `MABOX_TLS_CLIENT_KEY_FILE`).
///
/// # Errors
///
/// Returns an `io::Error` if CA or client certificate files cannot be loaded.
pub fn build_tls_connector_with_ca(
    ca_file: Option<&std::path::Path>,
) -> io::Result<Arc<ClientConfig>> {
    let mut opts = TlsClientOptions::from_env().map_err(io::Error::other)?;
    if let Some(ca) = ca_file {
        opts.ca_file = Some(ca.to_path_buf());
    }
    build_rustls_client_config(&opts).map_err(io::Error::other)
}

/// Builds a native `rustls` [`ClientConfig`] honoring `MABOX_TLS_*` environment variables.
///
/// # Errors
///
/// Returns an `io::Error` if TLS configuration fails.
pub fn build_tls_connector() -> io::Result<Arc<ClientConfig>> {
    build_tls_connector_with_ca(None)
}

/// Opens a connected [`TransportStream`] (plain TCP or verified `rustls` TLS/mTLS
/// with SNI) using explicit [`TlsClientOptions`].
///
/// # Errors
///
/// Returns an `io::Error` on TCP connect, timeout configuration, or TLS/mTLS handshake failure.
pub fn connect_transport_with_tls(
    host: &str,
    use_tls: bool,
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
    tls_options: &TlsClientOptions,
) -> io::Result<TransportStream> {
    let tcp = TcpStream::connect_timeout(&addr, connect_timeout)?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(read_timeout));
    let _ = tcp.set_write_timeout(Some(write_timeout));
    if !use_tls {
        return Ok(TransportStream::Plain(tcp));
    }
    let config = build_rustls_client_config(tls_options).map_err(io::Error::other)?;
    let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS host {host:?}: {err}"),
        )
    })?;
    let conn = ClientConnection::new(config, server_name)
        .map_err(|err| io::Error::other(format!("rustls client init failed for {host}: {err}")))?;
    let mut tls = StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|err| io::Error::other(format!("TLS handshake with {host} failed: {err}")))?;
    }
    Ok(TransportStream::Tls(Box::new(tls)))
}

/// Opens a connected [`TransportStream`] (plain TCP or verified TLS with SNI)
/// to `addr` using `host` as the TLS server name and optional `ca_file`.
///
/// # Errors
///
/// Returns an `io::Error` on TCP connect, timeout configuration, or TLS handshake failure.
pub fn connect_transport_with_ca(
    host: &str,
    use_tls: bool,
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
    ca_file: Option<&std::path::Path>,
) -> io::Result<TransportStream> {
    let mut opts = TlsClientOptions::from_env().map_err(io::Error::other)?;
    if let Some(ca) = ca_file {
        opts.ca_file = Some(ca.to_path_buf());
    }
    connect_transport_with_tls(
        host,
        use_tls,
        addr,
        connect_timeout,
        read_timeout,
        write_timeout,
        &opts,
    )
}

/// Opens a connected [`TransportStream`] (plain TCP or verified TLS with SNI)
/// to `addr` using `host` as the TLS server name.
///
/// # Errors
///
/// Returns an `io::Error` on TCP connect, timeout configuration, or TLS handshake failure.
pub fn connect_transport(
    host: &str,
    use_tls: bool,
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
) -> io::Result<TransportStream> {
    connect_transport_with_ca(
        host,
        use_tls,
        addr,
        connect_timeout,
        read_timeout,
        write_timeout,
        None,
    )
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body.
///
/// # Errors
///
/// Returns a descriptive error on malformed or truncated chunks.
pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf_offset) = raw[pos..].windows(2).position(|pair| pair == b"\r\n") else {
            return Err("malformed chunked HTTP body: missing size delimiter".to_owned());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf_offset])
            .map_err(|error| format!("invalid chunk size line: {error}"))?;
        let hex_part = size_line.split(';').next().unwrap_or(size_line).trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|error| format!("invalid chunk length {hex_part:?}: {error}"))?;
        pos += crlf_offset + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("truncated chunked HTTP body".to_owned());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

/// Parses a raw HTTP/1.1 response buffer into `(status_code, decoded_body)`.
///
/// # Errors
///
/// Returns a descriptive error when headers or body framing are malformed.
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let Some(header_end) = raw.windows(4).position(|win| win == b"\r\n\r\n") else {
        return Err("malformed HTTP response: missing header terminator".to_owned());
    };
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|error| format!("non-UTF8 HTTP response headers: {error}"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response status line".to_owned())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?
        .parse::<u16>()
        .map_err(|error| format!("invalid HTTP status code in {status_line:?}: {error}"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let body_slice = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_length {
        body_slice[..len.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };
    Ok((status_code, body))
}

/// Executes a one-shot HTTP/1.1 or HTTPS/TLS request and returns `(status_code, body)`.
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS handshake,
/// I/O, or HTTP framing failure.
pub fn request(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), String> {
    request_with_ca(endpoint, bearer_token, method, path, body, timeout, None)
}

/// Executes a one-shot HTTP/1.1 or HTTPS/TLS request with an explicit optional CA bundle.
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS handshake,
/// I/O, or HTTP framing failure.
pub fn request_with_ca(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    ca_file: Option<&std::path::Path>,
) -> Result<(u16, Vec<u8>), String> {
    request_with_headers_and_ca(
        endpoint,
        bearer_token,
        &[],
        method,
        path,
        body,
        timeout,
        ca_file,
    )
}

/// Executes an HTTP/1.1 or HTTPS/TLS/mTLS request using cached `rustls`
/// client configuration and bounded HTTP/1.1 keep-alive connection pooling.
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS/mTLS handshake,
/// I/O, or HTTP framing failure.
#[allow(clippy::too_many_arguments)]
pub fn request_with_headers_and_tls(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    tls_options: &TlsClientOptions,
) -> Result<(u16, Vec<u8>), String> {
    validate_http_request_parts(endpoint, bearer_token, extra_headers, method, path)?;
    let tls_key = if endpoint.use_tls {
        Some(tls_client_cache_key(tls_options)?)
    } else {
        None
    };
    let pool_key = PoolKey {
        use_tls: endpoint.use_tls,
        host: endpoint.host.clone(),
        port: endpoint.port,
        tls_key,
    };

    if let Some(mut pooled_reader) = take_pooled_conn(&pool_key, timeout) {
        match send_request_on_reader(
            &mut pooled_reader,
            endpoint,
            bearer_token,
            extra_headers,
            method,
            path,
            body,
        ) {
            Ok((status, resp_body, reusable)) => {
                if reusable {
                    return_pooled_conn(pool_key, pooled_reader, timeout);
                }
                return Ok((status, resp_body));
            }
            Err(SendRequestError::StaleBeforeResponse(_)) => {
                // Server closed the idle keep-alive socket before processing
                // this request; fall through and dial a fresh connection once.
            }
            Err(SendRequestError::Fatal(msg)) => return Err(msg),
        }
    }

    let mut fresh_reader = BufReader::new(dial_endpoint(endpoint, timeout, tls_options)?);
    match send_request_on_reader(
        &mut fresh_reader,
        endpoint,
        bearer_token,
        extra_headers,
        method,
        path,
        body,
    ) {
        Ok((status, resp_body, reusable)) => {
            if reusable {
                return_pooled_conn(pool_key, fresh_reader, timeout);
            }
            Ok((status, resp_body))
        }
        Err(SendRequestError::StaleBeforeResponse(msg) | SendRequestError::Fatal(msg)) => Err(msg),
    }
}

fn dial_endpoint(
    endpoint: &HttpEndpoint,
    timeout: Duration,
    tls_options: &TlsClientOptions,
) -> Result<TransportStream, String> {
    let addr_str = endpoint.socket_addr_string();
    let addrs: Vec<SocketAddr> = addr_str
        .to_socket_addrs()
        .map_err(|error| format!("failed to resolve {addr_str}: {error}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for {addr_str}"));
    }

    let mut last_err = None;
    for addr in addrs {
        match connect_transport_with_tls(
            &endpoint.host,
            endpoint.use_tls,
            addr,
            timeout,
            timeout,
            timeout,
            tls_options,
        ) {
            Ok(connected) => return Ok(connected),
            Err(error) => {
                last_err = Some(error);
            }
        }
    }
    Err(format!(
        "failed to connect to {addr_str}: {}",
        last_err.map_or_else(|| "unknown error".to_owned(), |e| e.to_string())
    ))
}

/// Executes a one-shot HTTP/1.1 or HTTPS/TLS request with custom headers and an optional CA bundle.
///
/// # Errors
///
/// Returns a descriptive error on DNS resolution, TCP connect, TLS handshake,
/// I/O, or HTTP framing failure.
#[allow(clippy::too_many_arguments)]
pub fn request_with_headers_and_ca(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    ca_file: Option<&std::path::Path>,
) -> Result<(u16, Vec<u8>), String> {
    let mut opts = TlsClientOptions::from_env()?;
    if let Some(ca) = ca_file {
        opts.ca_file = Some(ca.to_path_buf());
    }
    request_with_headers_and_tls(
        endpoint,
        bearer_token,
        extra_headers,
        method,
        path,
        body,
        timeout,
        &opts,
    )
}

fn validate_http_request_parts(
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
) -> Result<(), String> {
    if method.is_empty()
        || method.contains(['\r', '\n', ' ', '\t'])
        || method.bytes().any(|b| b.is_ascii_control())
    {
        return Err(format!("invalid HTTP method: {method:?}"));
    }
    if endpoint.host_header.contains(['\r', '\n']) || endpoint.base_path.contains(['\r', '\n']) {
        return Err("invalid HTTP endpoint containing CR/LF".to_owned());
    }
    if path.contains(['\r', '\n']) {
        return Err("invalid HTTP path containing CR/LF".to_owned());
    }
    if let Some(bearer) = bearer_token
        && bearer.contains(['\r', '\n'])
    {
        return Err("invalid HTTP bearer token containing CR/LF".to_owned());
    }
    for (name, value) in extra_headers {
        if name.is_empty() || name.contains(['\r', '\n', ':']) {
            return Err(format!("invalid HTTP header name: {name:?}"));
        }
        if value.contains(['\r', '\n']) {
            return Err(format!(
                "invalid HTTP header value for {name:?} containing CR/LF"
            ));
        }
    }
    Ok(())
}

enum SendRequestError {
    StaleBeforeResponse(String),
    Fatal(String),
}

fn is_stale_socket_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

fn header_has_token(value: &str, target: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(target))
}

fn send_request_on_reader(
    reader: &mut BufReader<TransportStream>,
    endpoint: &HttpEndpoint,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>, bool), SendRequestError> {
    validate_http_request_parts(endpoint, bearer_token, extra_headers, method, path)
        .map_err(SendRequestError::Fatal)?;
    let full_path = format!("{}{}", endpoint.base_path, path);
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nAccept: application/json\r\n",
        endpoint.host_header
    );
    if let Some(bearer) = bearer_token.filter(|value| !value.trim().is_empty()) {
        req.push_str("Authorization: Bearer ");
        req.push_str(bearer.trim());
        req.push_str("\r\n");
    }
    let has_content_type = extra_headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
    for (name, value) in extra_headers {
        let _ = write!(req, "{name}: {value}\r\n");
    }
    if body.is_some() {
        if !has_content_type {
            req.push_str("Content-Type: application/json\r\n");
        }
        let _ = write!(req, "Content-Length: {}\r\n", payload.len());
    }
    req.push_str("\r\n");

    let stream = reader.get_mut();
    if let Err(error) = stream
        .write_all(req.as_bytes())
        .and_then(|()| {
            if payload.is_empty() {
                Ok(())
            } else {
                stream.write_all(payload)
            }
        })
        .and_then(|()| stream.flush())
    {
        let msg = format!("failed to send {method} {full_path}: {error}");
        return Err(if is_stale_socket_error(&error) {
            SendRequestError::StaleBeforeResponse(msg)
        } else {
            SendRequestError::Fatal(msg)
        });
    }

    read_http_response_keepalive(reader, method, MAX_RESPONSE_BYTES).map_err(|err| match err {
        SendRequestError::StaleBeforeResponse(detail) => SendRequestError::StaleBeforeResponse(
            format!("failed to read {method} {full_path} response: {detail}"),
        ),
        SendRequestError::Fatal(detail) => SendRequestError::Fatal(format!(
            "failed to read {method} {full_path} response: {detail}"
        )),
    })
}

struct ResponseHeaders {
    status_code: u16,
    is_chunked: bool,
    content_length: Option<usize>,
    keep_alive_allows: bool,
}

fn read_response_headers<R: Read>(
    reader: &mut BufReader<R>,
) -> Result<ResponseHeaders, SendRequestError> {
    let mut header_bytes = 0usize;
    let mut status_line = String::new();
    let n = match reader.read_line(&mut status_line) {
        Ok(n) => n,
        Err(error) => {
            let msg = error.to_string();
            return Err(if is_stale_socket_error(&error) {
                SendRequestError::StaleBeforeResponse(msg)
            } else {
                SendRequestError::Fatal(msg)
            });
        }
    };
    if n == 0 {
        return Err(SendRequestError::StaleBeforeResponse(
            "empty HTTP response status line".to_owned(),
        ));
    }
    header_bytes += n;
    let mut status_parts = status_line.split_whitespace();
    let http_version = status_parts.next().unwrap_or("");
    let status_code = status_parts
        .next()
        .ok_or_else(|| {
            SendRequestError::Fatal(format!("malformed HTTP status line: {status_line:?}"))
        })?
        .parse::<u16>()
        .map_err(|error| {
            SendRequestError::Fatal(format!(
                "invalid HTTP status code in {status_line:?}: {error}"
            ))
        })?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|error| SendRequestError::Fatal(error.to_string()))?;
        if read == 0 {
            return Err(SendRequestError::Fatal(
                "unexpected EOF while reading HTTP headers".to_owned(),
            ));
        }
        header_bytes += read;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(SendRequestError::Fatal(format!(
                "HTTP headers exceeded {MAX_HEADER_BYTES} bytes"
            )));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("connection") {
                if header_has_token(value, "close") {
                    connection_close = true;
                }
                if header_has_token(value, "keep-alive") {
                    connection_keep_alive = true;
                }
            }
        }
    }

    let keep_alive_allows = if connection_close {
        false
    } else if http_version.eq_ignore_ascii_case("HTTP/1.1") {
        true
    } else {
        connection_keep_alive
    };

    Ok(ResponseHeaders {
        status_code,
        is_chunked,
        content_length,
        keep_alive_allows,
    })
}

fn read_http_response_keepalive<R: Read>(
    reader: &mut BufReader<R>,
    method: &str,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>, bool), SendRequestError> {
    let hdrs = read_response_headers(reader)?;

    if method.eq_ignore_ascii_case("HEAD") || matches!(hdrs.status_code, 204 | 304) {
        let reusable = hdrs.keep_alive_allows && reader.buffer().is_empty();
        return Ok((hdrs.status_code, Vec::new(), reusable));
    }

    if hdrs.is_chunked {
        let (out, trailer_complete) =
            read_chunked_body(reader, max_bytes).map_err(SendRequestError::Fatal)?;
        let reusable = hdrs.keep_alive_allows && trailer_complete && reader.buffer().is_empty();
        return Ok((hdrs.status_code, out, reusable));
    }

    if let Some(len) = hdrs.content_length {
        if len > max_bytes {
            return Err(SendRequestError::Fatal(format!(
                "HTTP response exceeded {max_bytes} bytes"
            )));
        }
        let mut body = vec![0_u8; len];
        reader
            .read_exact(&mut body)
            .map_err(|error| SendRequestError::Fatal(error.to_string()))?;
        let reusable = hdrs.keep_alive_allows && reader.buffer().is_empty();
        return Ok((hdrs.status_code, body, reusable));
    }

    let mut body = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    limited
        .read_to_end(&mut body)
        .map_err(|error| SendRequestError::Fatal(error.to_string()))?;
    if body.len() > max_bytes {
        return Err(SendRequestError::Fatal(format!(
            "HTTP response exceeded {max_bytes} bytes"
        )));
    }
    Ok((hdrs.status_code, body, false))
}

fn read_chunked_body<R: Read>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    let mut trailer_complete = false;
    loop {
        let mut size_line = String::new();
        let read = reader
            .read_line(&mut size_line)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("truncated chunked HTTP body".to_owned());
        }
        let hex_part = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|error| format!("invalid chunk length {hex_part:?}: {error}"))?;
        if chunk_len == 0 {
            // Drain optional HTTP trailer lines through the terminal empty line
            // so the keep-alive stream is aligned on the next response boundary.
            let mut trailer_bytes = 0usize;
            loop {
                let mut trailer = String::new();
                let n = reader
                    .read_line(&mut trailer)
                    .map_err(|error| error.to_string())?;
                if n == 0 {
                    break;
                }
                trailer_bytes += n;
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(format!(
                        "chunked trailers exceeded {MAX_HEADER_BYTES} bytes"
                    ));
                }
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    trailer_complete = true;
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("chunked HTTP response exceeded {max_bytes} bytes"));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|error| error.to_string())?;
        let mut crlf = [0_u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|error| error.to_string())?;
    }
    Ok((out, trailer_complete))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_parser_supports_http_https_default_ports_and_ipv6() {
        let http = HttpEndpoint::parse("http://127.0.0.1:8080/api/").expect("http");
        assert!(!http.use_tls);
        assert_eq!(http.host, "127.0.0.1");
        assert_eq!(http.port, 8080);
        assert_eq!(http.host_header, "127.0.0.1:8080");
        assert_eq!(http.base_path, "/api");

        let https = HttpEndpoint::parse("https://mabox-control.a.run.app/").expect("https");
        assert!(https.use_tls);
        assert_eq!(https.host, "mabox-control.a.run.app");
        assert_eq!(https.port, 443);
        assert_eq!(https.host_header, "mabox-control.a.run.app");
        assert_eq!(https.base_path, "");

        let https_custom = HttpEndpoint::parse("https://control.internal:8443/v2").expect("8443");
        assert!(https_custom.use_tls);
        assert_eq!(https_custom.port, 8443);
        assert_eq!(https_custom.host_header, "control.internal:8443");
        assert_eq!(https_custom.base_path, "/v2");

        let ipv6 = HttpEndpoint::parse("https://[::1]:9443").expect("ipv6");
        assert!(ipv6.use_tls);
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 9443);
        assert_eq!(ipv6.socket_addr_string(), "[::1]:9443");

        assert!(HttpEndpoint::parse("ftp://example.com").is_err());
        assert!(HttpEndpoint::parse("").is_err());
        assert!(HttpEndpoint::parse("http://127.0.0.1:8080/api\r\nX-Injected: 1").is_err());
    }

    #[test]
    fn http_client_rejects_crlf_injection_in_request_line_bearer_and_headers() {
        let ep = HttpEndpoint::parse("http://127.0.0.1:8080").expect("endpoint");
        assert!(
            validate_http_request_parts(&ep, Some("tok"), &[("X-Ok", "1")], "GET", "/v1").is_ok()
        );
        assert!(validate_http_request_parts(&ep, None, &[], "GET\r\nEvil", "/v1").is_err());
        assert!(validate_http_request_parts(&ep, None, &[], "GET", "/v1\r\nX-Evil: 1").is_err());
        assert!(validate_http_request_parts(&ep, None, &[], "GET", "/v1\nX-Evil: 1").is_err());
        assert!(
            validate_http_request_parts(&ep, Some("tok\r\nX-Evil: 1"), &[], "GET", "/v1").is_err()
        );
        assert!(
            validate_http_request_parts(&ep, None, &[("X-Bad\r\n", "1")], "GET", "/v1").is_err()
        );
        assert!(
            validate_http_request_parts(&ep, None, &[("X-Bad", "ok\r\nX-Evil: 1")], "GET", "/v1")
                .is_err()
        );
    }

    #[test]
    fn http_client_reuses_keepalive_handles_chunked_trailers_and_recovers_on_idle_close() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = Arc::clone(&accepts);

        let server = thread::spawn(move || {
            // Connection 1: serves 3 keep-alive responses (Content-Length, chunked + trailer,
            // Content-Length), then closes the idle socket without sending Connection: close.
            let (sock1, _) = listener.accept().expect("accept 1");
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut r1 = BufReader::new(sock1);
            for idx in 0..3 {
                let mut line = String::new();
                assert!(r1.read_line(&mut line).expect("req line") > 0);
                loop {
                    let mut hdr = String::new();
                    assert!(r1.read_line(&mut hdr).expect("hdr") > 0);
                    if hdr.trim().is_empty() {
                        break;
                    }
                }
                let resp: &[u8] = match idx {
                    0 => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
                    1 => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecond\r\n0\r\nX-Trailer: ok\r\n\r\n",
                    _ => b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nthird",
                };
                r1.get_mut().write_all(resp).expect("write");
                r1.get_mut().flush().expect("flush");
            }
            drop(r1);

            // Connection 2: client detects idle close and redials cleanly, receives Connection: close.
            let (sock2, _) = listener.accept().expect("accept 2");
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut r2 = BufReader::new(sock2);
            let mut line = String::new();
            assert!(r2.read_line(&mut line).expect("req line 2") > 0);
            loop {
                let mut hdr = String::new();
                assert!(r2.read_line(&mut hdr).expect("hdr 2") > 0);
                if hdr.trim().is_empty() {
                    break;
                }
            }
            r2.get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nfourth",
                )
                .expect("write 2");
            r2.get_mut().flush().expect("flush 2");
            drop(r2);

            // Connection 3: because Connection: close was respected, next call dials a fresh socket.
            let (sock3, _) = listener.accept().expect("accept 3");
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut r3 = BufReader::new(sock3);
            let mut line = String::new();
            assert!(r3.read_line(&mut line).expect("req line 3") > 0);
            loop {
                let mut hdr = String::new();
                assert!(r3.read_line(&mut hdr).expect("hdr 3") > 0);
                if hdr.trim().is_empty() {
                    break;
                }
            }
            r3.get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfifth",
                )
                .expect("write 3");
            r3.get_mut().flush().expect("flush 3");
        });

        let ep = HttpEndpoint::parse(&format!("http://{addr}")).expect("ep");
        let timeout = Duration::from_secs(5);
        assert_eq!(
            request(&ep, None, "GET", "/1", None, timeout).expect("req 1"),
            (200, b"first".to_vec())
        );
        assert_eq!(
            request(&ep, None, "GET", "/2", None, timeout).expect("req 2"),
            (200, b"second".to_vec())
        );
        assert_eq!(
            request(&ep, None, "GET", "/3", None, timeout).expect("req 3"),
            (200, b"third".to_vec())
        );
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "first three keep-alive requests (including chunked + trailer) must share 1 TCP socket"
        );

        // Give server a brief moment to drop sock1 so we verify transparent idle-close recovery.
        thread::sleep(Duration::from_millis(15));
        assert_eq!(
            request(&ep, None, "GET", "/4", None, timeout).expect("req 4"),
            (200, b"fourth".to_vec())
        );
        assert_eq!(
            request(&ep, None, "GET", "/5", None, timeout).expect("req 5"),
            (200, b"fifth".to_vec())
        );
        server.join().expect("server join");
        assert_eq!(accepts.load(Ordering::Relaxed), 3);
    }
}
