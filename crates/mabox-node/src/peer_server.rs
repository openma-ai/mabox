//! Authenticated read-only intra-cluster Peer CAS HTTP/HTTPS server for `mabox-node`.
//!
//! Serves locally cached immutable CAS blobs (with HTTP `Range` support for
//! chunked lazy UFFD page-fault restores) and checkpoint manifests to sibling
//! worker nodes in the same pool:
//! - `GET /v1/peer/blobs/{digest}` (full `200 OK` or partial `206 Partial Content`)
//! - `GET /v1/peer/manifests/{sandbox_id}/{checkpoint_id}` (`200 OK` JSON)
//! - `GET /healthz` (`200 OK`)
//!
//! The server strictly reads from this node's local `NVMe` storage and never
//! triggers upstream remote fetches, preventing cascading fetch amplification.
//! Bounded concurrency (`429 Too Many Requests` when saturated) and optional
//! global outbound bandwidth pacing ensure peer transfers never starve live
//! sandboxes on the serving host.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::constant_time_eq;
use mabox_storage::{Digest, LayerStore, StorageError};

/// Default maximum concurrent peer artifact transfers per worker node.
pub const DEFAULT_PEER_MAX_CONCURRENCY: usize = 16;
const DEFAULT_PEER_IO_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_HEADERS: usize = 64;

/// Configuration for the node-local read-only Peer CAS HTTP/HTTPS server.
#[derive(Clone)]
pub struct PeerServerConfig {
    /// Socket address to bind (e.g. `"0.0.0.0:9201"` or `"127.0.0.1:0"`).
    pub listen_addr: String,
    /// Shared intra-cluster Bearer token checked with constant-time equality.
    pub auth_token: Option<String>,
    /// Optional rustls TLS/mTLS server configuration.
    pub tls_server_config: Option<Arc<rustls::ServerConfig>>,
    /// Set `true` ONLY when `tls_server_config` enforces verified mTLS client
    /// certificates so TLS alone counts as authentication without a Bearer token.
    pub tls_client_auth_required: bool,
    /// Explicitly allow unauthenticated requests (intended only for local dev/tests).
    pub allow_insecure_no_auth: bool,
    /// Maximum concurrent in-flight blob/manifest transfers before returning `429`.
    pub max_concurrent_transfers: usize,
    /// Optional global outbound bandwidth ceiling across all peer transfers (bytes/sec).
    pub max_bandwidth_bytes_per_sec: Option<u64>,
    /// Read/write socket timeout per peer request.
    pub io_timeout: Duration,
}

impl Default for PeerServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:9201".to_owned(),
            auth_token: None,
            tls_server_config: None,
            tls_client_auth_required: false,
            allow_insecure_no_auth: false,
            max_concurrent_transfers: DEFAULT_PEER_MAX_CONCURRENCY,
            max_bandwidth_bytes_per_sec: None,
            io_timeout: DEFAULT_PEER_IO_TIMEOUT,
        }
    }
}

/// Snapshot of [`PeerServerMetrics`] counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerServerMetricsSnapshot {
    pub requests_total: u64,
    pub blobs_served: u64,
    pub ranges_served: u64,
    pub manifests_served: u64,
    pub bytes_sent: u64,
    pub auth_rejected: u64,
    pub throttled_429: u64,
    pub active_transfers: usize,
}

/// Lock-free runtime counters for the Peer CAS server.
#[derive(Debug, Default)]
pub struct PeerServerMetrics {
    requests_total: AtomicU64,
    blobs_served: AtomicU64,
    ranges_served: AtomicU64,
    manifests_served: AtomicU64,
    bytes_sent: AtomicU64,
    auth_rejected: AtomicU64,
    throttled_429: AtomicU64,
    active_transfers: AtomicUsize,
}

impl PeerServerMetrics {
    /// Captures a consistent snapshot of all peer server counters.
    #[must_use]
    pub fn snapshot(&self) -> PeerServerMetricsSnapshot {
        PeerServerMetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            blobs_served: self.blobs_served.load(Ordering::Relaxed),
            ranges_served: self.ranges_served.load(Ordering::Relaxed),
            manifests_served: self.manifests_served.load(Ordering::Relaxed),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            auth_rejected: self.auth_rejected.load(Ordering::Relaxed),
            throttled_429: self.throttled_429.load(Ordering::Relaxed),
            active_transfers: self.active_transfers.load(Ordering::Relaxed),
        }
    }
}

/// Running handle to a background Peer CAS server.
pub struct PeerArtifactServerHandle {
    addr: SocketAddr,
    scheme: &'static str,
    metrics: Arc<PeerServerMetrics>,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl PeerArtifactServerHandle {
    /// Bound local socket address of this peer server.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base URL (`http(s)://ip:port`) pointing to this peer server.
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("{}://{}", self.scheme, self.addr)
    }

    /// Returns a handle to the server's live metrics counters.
    #[must_use]
    pub fn metrics(&self) -> Arc<PeerServerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Gracefully stops accepting new peer connections and waits for the listener thread.
    pub fn shutdown(&mut self) {
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            let wake_addr = if self.addr.ip().is_unspecified() {
                SocketAddr::from(([127, 0, 0, 1], self.addr.port()))
            } else {
                self.addr
            };
            let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200));
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PeerArtifactServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct SharedPeerServerState {
    storage: Arc<LayerStore>,
    auth_token: Option<String>,
    tls_server_config: Option<Arc<rustls::ServerConfig>>,
    tls_client_auth_required: bool,
    allow_insecure_no_auth: bool,
    max_concurrent_transfers: usize,
    io_timeout: Duration,
    bandwidth_limiter: Option<BandwidthLimiter>,
    metrics: Arc<PeerServerMetrics>,
}

struct BandwidthLimiter {
    bytes_per_sec: f64,
    burst_bytes: f64,
    state: Mutex<(f64, Instant)>,
}

impl BandwidthLimiter {
    fn new(bytes_per_sec: u64) -> Self {
        #[allow(clippy::cast_precision_loss)]
        let rate = bytes_per_sec.max(1) as f64;
        // Allow up to 100 ms burst (minimum 64 KiB) so small chunks flow smoothly.
        let burst = (rate * 0.1).max(65_536.0);
        Self {
            bytes_per_sec: rate,
            burst_bytes: burst,
            state: Mutex::new((burst, Instant::now())),
        }
    }

    fn acquire(&self, bytes: usize) {
        #[allow(clippy::cast_precision_loss)]
        let needed = bytes as f64;
        let sleep_dur = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            let elapsed = now.saturating_duration_since(guard.1).as_secs_f64();
            let refilled = (guard.0 + elapsed * self.bytes_per_sec).min(self.burst_bytes);
            let remaining = refilled - needed;
            guard.0 = remaining;
            guard.1 = now;
            if remaining < 0.0 {
                Duration::from_secs_f64((-remaining) / self.bytes_per_sec)
            } else {
                Duration::ZERO
            }
        };
        if !sleep_dur.is_zero() {
            thread::sleep(sleep_dur);
        }
    }
}

struct TransferPermit {
    metrics: Arc<PeerServerMetrics>,
}

impl TransferPermit {
    fn try_acquire(metrics: &Arc<PeerServerMetrics>, limit: usize) -> Option<Self> {
        let mut current = metrics.active_transfers.load(Ordering::Acquire);
        loop {
            if current >= limit {
                metrics.throttled_429.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match metrics.active_transfers.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        metrics: Arc::clone(metrics),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for TransferPermit {
    fn drop(&mut self) {
        self.metrics.active_transfers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Starts the background read-only Peer CAS HTTP/HTTPS server serving `storage`.
///
/// Fails closed if neither `auth_token` nor `tls_server_config` is configured
/// unless `allow_insecure_no_auth` is explicitly `true`.
///
/// # Errors
///
/// Returns an [`io::Error`] if auth configuration is invalid or the TCP socket
/// cannot be bound.
pub fn start_peer_artifact_server(
    storage: Arc<LayerStore>,
    config: PeerServerConfig,
) -> io::Result<PeerArtifactServerHandle> {
    let auth_token = config
        .auth_token
        .map(|raw| raw.trim().to_owned())
        .filter(|s| !s.is_empty());
    let has_mtls = config.tls_server_config.is_some() && config.tls_client_auth_required;
    if auth_token.is_none() && !has_mtls && !config.allow_insecure_no_auth {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "peer artifact server requires auth_token or mTLS (tls_client_auth_required) unless allow_insecure_no_auth is set",
        ));
    }
    let listener = TcpListener::bind(&config.listen_addr)?;
    let addr = listener.local_addr()?;
    let scheme = if config.tls_server_config.is_some() {
        "https"
    } else {
        "http"
    };
    let metrics = Arc::new(PeerServerMetrics::default());
    let shutdown = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(SharedPeerServerState {
        storage,
        auth_token,
        tls_server_config: config.tls_server_config,
        tls_client_auth_required: config.tls_client_auth_required,
        allow_insecure_no_auth: config.allow_insecure_no_auth,
        max_concurrent_transfers: config.max_concurrent_transfers.max(1),
        io_timeout: config.io_timeout.max(Duration::from_millis(100)),
        bandwidth_limiter: config
            .max_bandwidth_bytes_per_sec
            .filter(|&bps| bps > 0)
            .map(BandwidthLimiter::new),
        metrics: Arc::clone(&metrics),
    });

    let accept_shutdown = Arc::clone(&shutdown);
    let join = thread::Builder::new()
        .name("mabox-peer-cas".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if accept_shutdown.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                let state = Arc::clone(&shared);
                let _ = thread::Builder::new()
                    .name("mabox-peer-conn".to_owned())
                    .spawn(move || {
                        let _ = handle_connection(stream, &state);
                    });
            }
        })?;

    Ok(PeerArtifactServerHandle {
        addr,
        scheme,
        metrics,
        shutdown,
        join: Some(join),
    })
}

fn handle_connection(stream: TcpStream, state: &SharedPeerServerState) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(state.io_timeout));
    let _ = stream.set_write_timeout(Some(state.io_timeout));

    if let Some(tls_cfg) = &state.tls_server_config {
        let conn = rustls::ServerConnection::new(Arc::clone(tls_cfg))
            .map_err(|err| io::Error::other(format!("peer TLS server init failed: {err}")))?;
        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
        handle_http_request(&mut tls_stream, state, true)
    } else {
        let mut plain = stream;
        handle_http_request(&mut plain, state, false)
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    range: Option<String>,
}

fn read_http_request<S: Read>(stream: &mut S) -> io::Result<Option<ParsedHttpRequest>> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let mut total_bytes = 0_usize;

    let n = read_bounded_line(&mut reader, &mut request_line, MAX_REQUEST_HEADER_BYTES)?;
    if n == 0 {
        return Ok(None);
    }
    total_bytes += n;

    let mut parts = request_line
        .trim_end_matches(['\r', '\n'])
        .split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_owned();
    let raw_target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"))?;
    let path = raw_target
        .split_once('?')
        .map_or(raw_target, |(path_only, _)| path_only)
        .to_owned();

    let mut authorization = None;
    let mut range = None;
    for _ in 0..MAX_REQUEST_HEADERS {
        let mut line = String::new();
        let remaining = MAX_REQUEST_HEADER_BYTES.saturating_sub(total_bytes);
        let read = read_bounded_line(&mut reader, &mut line, remaining)?;
        if read == 0 {
            break;
        }
        total_bytes += read;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(value.trim().to_owned());
            } else if name.eq_ignore_ascii_case("range") {
                range = Some(value.trim().to_owned());
            }
        }
    }

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        authorization,
        range,
    }))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len() + take > max_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP request header too large",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let take = available.len();
        if buf.len() + take > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request header too large",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(take);
    }
    let len = buf.len();
    let text = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header"))?;
    out.push_str(&text);
    Ok(len)
}

fn handle_http_request<S: Read + Write>(
    stream: &mut S,
    state: &SharedPeerServerState,
    is_tls: bool,
) -> io::Result<()> {
    let Some(req) = read_http_request(stream)? else {
        return Ok(());
    };
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

    if req.path == "/healthz" {
        if req.method != "GET" {
            return write_simple_response(stream, 405, "Method Not Allowed", "method not allowed");
        }
        return write_json_response(stream, 200, "OK", br#"{"status":"ok"}"#);
    }

    if req.method != "GET" {
        return write_simple_response(
            stream,
            405,
            "Method Not Allowed",
            "peer CAS endpoint is strictly read-only",
        );
    }

    if !is_authorized(&req, state, is_tls) {
        state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
        return write_simple_response(stream, 401, "Unauthorized", "unauthorized");
    }

    if let Some(raw_digest) = req.path.strip_prefix("/v1/peer/blobs/") {
        return handle_blob_request(stream, state, raw_digest, req.range.as_deref());
    }

    if let Some(rest) = req.path.strip_prefix("/v1/peer/manifests/") {
        return handle_manifest_request(stream, state, rest);
    }

    write_simple_response(stream, 404, "Not Found", "not found")
}

fn is_authorized(req: &ParsedHttpRequest, state: &SharedPeerServerState, is_tls: bool) -> bool {
    if let Some(expected) = &state.auth_token {
        let Some(header) = req.authorization.as_deref() else {
            return false;
        };
        let Some(provided) = header.strip_prefix("Bearer ") else {
            return false;
        };
        return constant_time_eq(provided.as_bytes(), expected.as_bytes());
    }
    if state.tls_server_config.is_some() && state.tls_client_auth_required {
        return is_tls;
    }
    state.allow_insecure_no_auth
}

fn handle_blob_request<S: Write>(
    stream: &mut S,
    state: &SharedPeerServerState,
    raw_digest: &str,
    range_header: Option<&str>,
) -> io::Result<()> {
    let Ok(digest) = Digest::parse(raw_digest) else {
        return write_simple_response(stream, 400, "Bad Request", "invalid blob digest");
    };

    let Some(_permit) = TransferPermit::try_acquire(&state.metrics, state.max_concurrent_transfers)
    else {
        return write_throttled_response(stream);
    };

    let Some(path) = state.storage.local_object_path(&digest) else {
        return write_simple_response(stream, 404, "Not Found", "blob not present on peer");
    };

    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return write_simple_response(stream, 404, "Not Found", "blob not present on peer");
        }
        Err(err) => return Err(err),
    };
    let file_len = file.metadata()?.len();

    if let Some(raw_range) = range_header {
        let Some((start, end_inclusive)) = parse_byte_range(raw_range, file_len) else {
            return write_range_not_satisfiable(stream, file_len);
        };
        let length = end_inclusive - start + 1;
        file.seek(SeekFrom::Start(start))?;
        let header = format!(
            "HTTP/1.1 206 Partial Content\r\n\
             Content-Type: application/octet-stream\r\n\
             Accept-Ranges: bytes\r\n\
             Content-Range: bytes {start}-{end_inclusive}/{file_len}\r\n\
             Content-Length: {length}\r\n\
             Connection: close\r\n\r\n"
        );
        stream.write_all(header.as_bytes())?;
        let sent = stream_file_bytes(&mut file, stream, length, state.bandwidth_limiter.as_ref())?;
        stream.flush()?;
        state.metrics.ranges_served.fetch_add(1, Ordering::Relaxed);
        state.metrics.bytes_sent.fetch_add(sent, Ordering::Relaxed);
        return Ok(());
    }

    let header = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Accept-Ranges: bytes\r\n\
         Content-Length: {file_len}\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(header.as_bytes())?;
    let sent = stream_file_bytes(
        &mut file,
        stream,
        file_len,
        state.bandwidth_limiter.as_ref(),
    )?;
    stream.flush()?;
    state.metrics.blobs_served.fetch_add(1, Ordering::Relaxed);
    state.metrics.bytes_sent.fetch_add(sent, Ordering::Relaxed);
    Ok(())
}

fn handle_manifest_request<S: Write>(
    stream: &mut S,
    state: &SharedPeerServerState,
    rest: &str,
) -> io::Result<()> {
    let Some((sandbox_id, checkpoint_id)) = rest.split_once('/') else {
        return write_simple_response(stream, 400, "Bad Request", "invalid manifest path");
    };
    if !is_safe_path_component(sandbox_id) || !is_safe_path_component(checkpoint_id) {
        return write_simple_response(stream, 400, "Bad Request", "invalid manifest component");
    }

    let Some(_permit) = TransferPermit::try_acquire(&state.metrics, state.max_concurrent_transfers)
    else {
        return write_throttled_response(stream);
    };

    match state
        .storage
        .load_local_manifest_bytes(sandbox_id, checkpoint_id)
    {
        Ok(Some(bytes)) => {
            if let Some(limiter) = &state.bandwidth_limiter {
                limiter.acquire(bytes.len());
            }
            write_json_response(stream, 200, "OK", &bytes)?;
            state
                .metrics
                .manifests_served
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .bytes_sent
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            Ok(())
        }
        Ok(None) => write_simple_response(stream, 404, "Not Found", "manifest not present on peer"),
        Err(StorageError::InvalidPathComponent(_)) => {
            write_simple_response(stream, 400, "Bad Request", "invalid manifest identifier")
        }
        Err(_) => write_simple_response(
            stream,
            500,
            "Internal Server Error",
            "failed to read local manifest",
        ),
    }
}

fn is_safe_path_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_byte_range(raw: &str, file_len: u64) -> Option<(u64, u64)> {
    if file_len == 0 {
        return None;
    }
    let spec = raw.trim().strip_prefix("bytes=")?;
    // Reject multi-range requests (comma-separated).
    if spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    if start_str.is_empty() {
        return None;
    }
    let start: u64 = start_str.parse().ok()?;
    if start >= file_len {
        return None;
    }
    let end_inclusive = if end_str.is_empty() {
        file_len - 1
    } else {
        let parsed: u64 = end_str.parse().ok()?;
        if parsed < start {
            return None;
        }
        parsed.min(file_len - 1)
    };
    Some((start, end_inclusive))
}

fn stream_file_bytes<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    limiter: Option<&BandwidthLimiter>,
) -> io::Result<u64> {
    let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut total_sent = 0_u64;
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = reader.read(&mut buf[..to_read])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "local CAS blob truncated during peer streaming",
            ));
        }
        if let Some(limiter) = limiter {
            limiter.acquire(read);
        }
        writer.write_all(&buf[..read])?;
        remaining -= read as u64;
        total_sent += read as u64;
    }
    Ok(total_sent)
}

fn write_simple_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    message: &str,
) -> io::Result<()> {
    let body = format!("{message}\n");
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    writer.write_all(body.as_bytes())?;
    writer.flush()
}

fn write_throttled_response<W: Write>(writer: &mut W) -> io::Result<()> {
    let body = b"peer concurrency limit reached\n";
    let header = format!(
        "HTTP/1.1 429 Too Many Requests\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Retry-After: 1\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

fn write_range_not_satisfiable<W: Write>(writer: &mut W, file_len: u64) -> io::Result<()> {
    let body = b"range not satisfiable\n";
    let header = format!(
        "HTTP/1.1 416 Range Not Satisfiable\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Range: bytes */{file_len}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

fn write_json_response<W: Write>(
    writer: &mut W,
    status: u16,
    reason: &str,
    body: &[u8],
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use mabox_storage::{
        ArtifactBackend, BlobRef, BlobUpload, CheckpointManifest, Digest, FilesystemObjectStore,
        LayerStore, LayerStoreConfig, ObjectArtifactBackend, PeerClientConfig, PeerFallbackBackend,
        PeerHintDirectory, StorageError,
    };

    use super::{PeerServerConfig, start_peer_artifact_server};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let id = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("mabox-peer-{prefix}-{nanos}-{id}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn send_raw_http(addr: std::net::SocketAddr, raw_req: &str) -> (u16, String, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).expect("connect peer server");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set timeout");
        stream.write_all(raw_req.as_bytes()).expect("write request");
        stream.flush().expect("flush");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).expect("read response");
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let headers = String::from_utf8_lossy(&buf[..split]).to_string();
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("HTTP status code");
        (status, headers, buf[split + 4..].to_vec())
    }

    #[derive(Debug)]
    struct CountingRemoteBackend {
        inner: ObjectArtifactBackend<FilesystemObjectStore>,
        blob_fetches: AtomicU64,
        range_fetches: AtomicU64,
        manifest_fetches: AtomicU64,
        puts: AtomicU64,
        fetch_delay: Duration,
    }

    impl CountingRemoteBackend {
        fn new(root: PathBuf, fetch_delay: Duration) -> Self {
            Self {
                inner: ObjectArtifactBackend::new(FilesystemObjectStore::new(root)),
                blob_fetches: AtomicU64::new(0),
                range_fetches: AtomicU64::new(0),
                manifest_fetches: AtomicU64::new(0),
                puts: AtomicU64::new(0),
                fetch_delay,
            }
        }
    }

    impl ArtifactBackend for CountingRemoteBackend {
        fn publish_blob(&self, digest: &Digest, source: &Path) -> Result<BlobRef, StorageError> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            self.inner.publish_blob(digest, source)
        }

        fn fetch_blob(&self, digest: &Digest, destination: &Path) -> Result<BlobRef, StorageError> {
            self.blob_fetches.fetch_add(1, Ordering::Relaxed);
            if !self.fetch_delay.is_zero() {
                thread::sleep(self.fetch_delay);
            }
            self.inner.fetch_blob(digest, destination)
        }

        fn supports_range_fetch(&self) -> bool {
            self.inner.supports_range_fetch()
        }

        fn fetch_blob_range(
            &self,
            digest: &Digest,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, StorageError> {
            self.range_fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch_blob_range(digest, offset, length)
        }

        fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            self.inner.publish_manifest(manifest)
        }

        fn publish_checkpoint(
            &self,
            manifest: &CheckpointManifest,
            blobs: &[BlobUpload],
        ) -> Result<(), StorageError> {
            self.puts.fetch_add(1, Ordering::Relaxed);
            self.inner.publish_checkpoint(manifest, blobs)
        }

        fn fetch_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<CheckpointManifest, StorageError> {
            self.manifest_fetches.fetch_add(1, Ordering::Relaxed);
            self.inner.fetch_manifest(sandbox_id, checkpoint_id)
        }

        fn remove_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<(), StorageError> {
            self.inner.remove_manifest(sandbox_id, checkpoint_id)
        }

        fn remove_blob(&self, digest: &Digest) -> Result<(), StorageError> {
            self.inner.remove_blob(digest)
        }

        fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
            self.inner.list_blobs()
        }

        fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
            self.inner.list_manifests()
        }
    }

    fn spawn_mock_corrupt_peer(corrupt_body: Vec<u8>, status_line: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock peer");
        let addr = listener.local_addr().expect("mock addr");
        thread::spawn(move || {
            for incoming in listener.incoming().take(12) {
                let Ok(mut stream) = incoming else {
                    break;
                };
                let mut req_buf = [0_u8; 2048];
                let read_len = stream.read(&mut req_buf).unwrap_or(0);
                let req_text = String::from_utf8_lossy(&req_buf[..read_len]);
                let body = if status_line.starts_with("206") {
                    let range_len = req_text
                        .lines()
                        .find_map(|line| {
                            let (hdr_name, hdr_val) = line.split_once(':')?;
                            if !hdr_name.eq_ignore_ascii_case("range") {
                                return None;
                            }
                            let spec = hdr_val.trim().strip_prefix("bytes=")?;
                            let (start_str, end_str) = spec.split_once('-')?;
                            let start: usize = start_str.parse().ok()?;
                            let end: usize = end_str.parse().ok()?;
                            end.checked_sub(start)?.checked_add(1)
                        })
                        .unwrap_or(corrupt_body.len());
                    vec![0xfe_u8; range_len]
                } else {
                    corrupt_body.clone()
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn peer_server_rejects_missing_auth_config_and_enforces_token_and_path_safety() {
        let dir = temp_dir("auth");
        let store = Arc::new(LayerStore::new(dir.join("node-a")));

        // Fail closed when neither auth_token nor mTLS is set.
        let err = start_peer_artifact_server(
            Arc::clone(&store),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                ..PeerServerConfig::default()
            },
        )
        .err()
        .expect("must fail closed without auth");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let mut server = start_peer_artifact_server(
            Arc::clone(&store),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("cluster-secret-token".to_owned()),
                max_concurrent_transfers: 4,
                ..PeerServerConfig::default()
            },
        )
        .expect("start authenticated peer server");
        let addr = server.addr();

        let blob_src = dir.join("blob.bin");
        fs::write(&blob_src, b"hello peer cas").expect("write blob");
        let blob = store.put_file_local_only(&blob_src).expect("ingest");

        // Unauthenticated -> 401
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 401);

        // Wrong token -> 401
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 401);

        // Write method rejected -> 405
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "PUT /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 405);

        // Path traversal on blob and manifest rejected -> 400
        let (status, _, _) = send_raw_http(
            addr,
            "GET /v1/peer/blobs/../../etc/passwd HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 400);
        let (status, _, _) = send_raw_http(
            addr,
            "GET /v1/peer/manifests/../secret/cp-1 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(status, 400);

        // Valid authenticated GET + Range
        let (status, headers, body) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nRange: bytes=6-9\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 206);
        assert!(headers.contains("Content-Range: bytes 6-9/14"));
        assert_eq!(body, b"peer");

        // Out-of-bounds Range -> 416
        let (status, _, _) = send_raw_http(
            addr,
            &format!(
                "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cluster-secret-token\r\nRange: bytes=99-120\r\nConnection: close\r\n\r\n",
                blob.digest.as_str()
            ),
        );
        assert_eq!(status, 416);

        let snap = server.metrics().snapshot();
        assert_eq!(snap.auth_rejected, 2);
        assert_eq!(snap.ranges_served, 1);
        assert_eq!(snap.bytes_sent, 4);

        server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_server_enforces_concurrency_cap_under_load() {
        let dir = temp_dir("load");
        let store = Arc::new(LayerStore::new(dir.join("node-a")));
        // 512 KiB blob paced at 1 MiB/s (~500 ms per transfer) with cap=2 guarantees overlap.
        let payload = vec![0x5a_u8; 512 * 1024];
        let blob_src = dir.join("big.bin");
        fs::write(&blob_src, &payload).expect("write big blob");
        let blob = store.put_file_local_only(&blob_src).expect("ingest");

        let mut server = start_peer_artifact_server(
            Arc::clone(&store),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("load-token".to_owned()),
                max_concurrent_transfers: 2,
                max_bandwidth_bytes_per_sec: Some(1024 * 1024),
                ..PeerServerConfig::default()
            },
        )
        .expect("start server");
        let addr = server.addr();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let digest = blob.digest.as_str().to_owned();
            handles.push(thread::spawn(move || {
                send_raw_http(
                    addr,
                    &format!(
                        "GET /v1/peer/blobs/{digest} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer load-token\r\nConnection: close\r\n\r\n"
                    ),
                )
            }));
        }

        let mut ok_count = 0_usize;
        let mut throttled_count = 0_usize;
        for handle in handles {
            let (status, _, body) = handle.join().expect("client thread");
            match status {
                200 => {
                    assert_eq!(body.len(), payload.len());
                    ok_count += 1;
                }
                429 => throttled_count += 1,
                other => panic!("unexpected peer status under load: {other}"),
            }
        }
        assert!(ok_count >= 2, "at least 2 active transfers should succeed");
        assert!(
            throttled_count >= 1,
            "excess concurrent requests should receive 429 Too Many Requests"
        );
        assert!(server.metrics().snapshot().throttled_429 >= 1);

        server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn oss_free_two_node_peer_launch_fork_and_uffd_range_lazy_restore() {
        let dir = temp_dir("oss-free-2node");
        // Node A: pure local storage with chunked lazy memory enabled, ZERO remote store.
        let store_a = Arc::new(
            LayerStore::new(dir.join("node-a"))
                .with_chunked_lazy_memory(true)
                .with_remote_prefetch_chunks(2)
                .with_remote_eager_prefetch_mib(0),
        );
        assert!(!store_a.has_remote());

        let mut server_a = start_peer_artifact_server(
            Arc::clone(&store_a),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("peer-cluster-key".to_owned()),
                max_concurrent_transfers: 8,
                ..PeerServerConfig::default()
            },
        )
        .expect("start node A peer server");

        // 1. Node A builds a template rootfs blob & commits a LocalOnly checkpoint (with memory chunks).
        let template_src = dir.join("template.ext4");
        let template_bytes = b"oss-free-template-rootfs-payload-v1".repeat(256);
        fs::write(&template_src, &template_bytes).expect("write template");
        let template_blob = store_a
            .put_file_local_only(&template_src)
            .expect("ingest template");

        let rootfs_a = dir.join("sb-a.ext4");
        fs::write(&rootfs_a, b"checkpoint-rootfs-state-from-node-a").expect("write rootfs");
        let vmstate_a = dir.join("sb-a.vmstate");
        fs::write(&vmstate_a, b"firecracker-vmstate-v1").expect("write vmstate");
        let mem_a = dir.join("sb-a.mem");
        // 512 KiB guest memory with distinct page patterns across chunks.
        let mut mem_bytes = vec![0_u8; 512 * 1024];
        for (page_idx, page) in mem_bytes.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
            let tag = u8::try_from((page_idx * 17 + 3) & 0xff).unwrap_or(0);
            page.fill(tag);
            page[0..4].copy_from_slice(&u32::try_from(page_idx).unwrap_or(0).to_le_bytes());
        }
        fs::write(&mem_a, &mem_bytes).expect("write mem");

        let cp_commit = store_a
            .commit_checkpoint_local_only_with_compat(
                "sb-origin",
                "cp-local-1",
                &template_blob.digest,
                &rootfs_a,
                &vmstate_a,
                &mem_a,
                None,
            )
            .expect("commit local-only checkpoint on node A");
        assert!(
            cp_commit.manifest.memory_chunk_index.is_some(),
            "local-only commit with chunked_lazy_memory should build chunk index locally for peer UFFD"
        );

        // 2. Node B: OSS-free PeerFallbackBackend (remote = None) pointing to Node A via peer_hints.
        let hints_b = PeerHintDirectory::default();
        hints_b.register_blob_peers(&template_blob.digest, &[server_a.base_url()]);
        hints_b.register_checkpoint_peers("sb-origin", "cp-local-1", &[server_a.base_url()]);
        let peer_backend_b = Arc::new(PeerFallbackBackend::new(
            None,
            hints_b,
            PeerClientConfig {
                auth_token: Some("peer-cluster-key".to_owned()),
                ..PeerClientConfig::default()
            },
        ));
        let store_b = LayerStore::with_backend(
            dir.join("node-b"),
            LayerStoreConfig::default(),
            peer_backend_b.clone() as Arc<dyn ArtifactBackend>,
        )
        .with_chunked_lazy_memory(true)
        .with_remote_prefetch_chunks(1)
        .with_remote_eager_prefetch_mib(0);
        // Peer-only backend must still report `has_remote() == false` (zero remote writes).
        assert!(!store_b.has_remote());

        // 2a. Launch from template blob built on Node A over peer HTTP.
        let launched_layer = store_b
            .create_writable_layer("sb-b-launch", &template_blob.digest)
            .expect("launch from peer template blob");
        assert_eq!(
            fs::read(&launched_layer.path).expect("read launched"),
            template_bytes
        );

        // 2b. Fork + lazy-restore Node A's LocalOnly checkpoint on Node B via UFFD Range fetches!
        let prepared = store_b
            .prepare_checkpoint_for_lazy_uffd("sb-b-fork", "sb-origin", "cp-local-1")
            .expect("fork/restore checkpoint over peer");
        assert_eq!(
            fs::read(&prepared.writable_rootfs).expect("read forked rootfs"),
            b"checkpoint-rootfs-state-from-node-a"
        );
        assert_eq!(
            fs::read(&prepared.snapshot_path).expect("read forked vmstate"),
            b"firecracker-vmstate-v1"
        );

        let lazy_mem = store_b
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy memory on node B");
        // Read pages at start, middle, and tail — verified bit-exact against Node A's memory!
        for page_idx in [0_usize, 37, 95, 127] {
            let offset = (page_idx * 4096) as u64;
            let mut page = vec![0_u8; 4096];
            lazy_mem
                .read_at(offset, &mut page)
                .expect("read UFFD lazy page over peer Range");
            assert_eq!(
                &page[..],
                &mem_bytes[page_idx * 4096..(page_idx + 1) * 4096],
                "page {page_idx} must match Node A memory bit-for-bit"
            );
        }
        assert!(lazy_mem.lazy_stats().remote_range_fetches >= 1);

        let stats_b = peer_backend_b.stats();
        assert!(stats_b.peer_manifest_hits >= 1);
        assert!(stats_b.peer_blob_hits >= 3);
        assert!(stats_b.peer_range_hits >= 1);
        assert_eq!(stats_b.remote_fallback_hits, 0);

        let srv_stats = server_a.metrics().snapshot();
        assert!(srv_stats.manifests_served >= 1);
        assert!(srv_stats.blobs_served >= 3);
        assert!(srv_stats.ranges_served >= 1);

        server_a.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn peer_sha256_corrupt_throttled_and_dead_peers_fail_over_cleanly() {
        let dir = temp_dir("failover");
        let store_good = Arc::new(
            LayerStore::new(dir.join("good-peer"))
                .with_chunked_lazy_memory(true)
                .with_remote_eager_prefetch_mib(0),
        );
        let mut good_server = start_peer_artifact_server(
            Arc::clone(&store_good),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("tok".to_owned()),
                ..PeerServerConfig::default()
            },
        )
        .expect("good server");

        let base_file = dir.join("base.ext4");
        fs::write(&base_file, b"valid-base-rootfs-bytes").expect("base");
        let base_blob = store_good
            .put_file_local_only(&base_file)
            .expect("put base");

        let rootfs = dir.join("r.ext4");
        fs::write(&rootfs, b"valid-rootfs-bytes").expect("rootfs");
        let vmstate = dir.join("v.vmstate");
        fs::write(&vmstate, b"valid-vmstate").expect("vmstate");
        let mem = dir.join("m.mem");
        let mem_bytes = vec![0xab_u8; 256 * 1024];
        fs::write(&mem, &mem_bytes).expect("mem");
        let commit = store_good
            .commit_checkpoint_local_only_with_compat(
                "sb-f",
                "cp-f",
                &base_blob.digest,
                &rootfs,
                &vmstate,
                &mem,
                None,
            )
            .expect("commit");
        let manifest = commit.manifest;

        let extra_file = dir.join("extra.ext4");
        fs::write(&extra_file, b"standalone-sha256-verified-blob").expect("extra");
        let extra_blob = store_good
            .put_file_local_only(&extra_file)
            .expect("put extra");

        // Dead port (bound and immediately dropped)
        let dead_addr = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind dead");
            format!("http://{}", l.local_addr().expect("dead addr"))
        };
        let throttled_peer = spawn_mock_corrupt_peer(b"busy".to_vec(), "429 Too Many Requests");
        let corrupt_peer = spawn_mock_corrupt_peer(vec![0xff_u8; 4096], "200 OK");
        let corrupt_range_peer = spawn_mock_corrupt_peer(vec![0xfe_u8; 64], "206 Partial Content");

        // Register bad peers BEFORE the healthy peer for checkpoint manifest & standalone blob.
        let hints = PeerHintDirectory::default();
        hints.register_checkpoint_peers(
            "sb-f",
            "cp-f",
            &[
                dead_addr.clone(),
                throttled_peer.clone(),
                corrupt_peer.clone(),
                good_server.base_url(),
            ],
        );
        hints.register_blob_peers(
            &extra_blob.digest,
            &[
                dead_addr,
                throttled_peer,
                corrupt_peer,
                good_server.base_url(),
            ],
        );

        let backend = Arc::new(PeerFallbackBackend::new(
            None,
            hints.clone(),
            PeerClientConfig {
                auth_token: Some("tok".to_owned()),
                connect_timeout: Duration::from_secs(2),
                read_timeout: Duration::from_secs(3),
                ..PeerClientConfig::default()
            },
        ));
        let store_consumer = LayerStore::with_backend(
            dir.join("consumer"),
            LayerStoreConfig::default(),
            backend.clone() as Arc<dyn ArtifactBackend>,
        )
        .with_chunked_lazy_memory(true)
        .with_remote_prefetch_chunks(1)
        .with_remote_eager_prefetch_mib(0);

        // Standalone full-blob SHA-256 verification failover past dead + 429 + corrupt peers.
        let extra_layer = store_consumer
            .create_writable_layer("sb-extra", &extra_blob.digest)
            .expect("full blob must fail over past corrupt peer");
        assert_eq!(
            fs::read(&extra_layer.path).expect("extra read"),
            b"standalone-sha256-verified-blob"
        );

        // Manifest + checkpoint restore failover past dead + 429 + corrupt peers onto good_server.
        let prepared = store_consumer
            .prepare_checkpoint_for_lazy_uffd("sb-f-child", "sb-f", "cp-f")
            .expect("fail over to healthy peer");
        assert_eq!(
            fs::read(&prepared.writable_rootfs).expect("rootfs"),
            b"valid-rootfs-bytes"
        );

        // Now force corrupt range peer FIRST for the chunked memory blob and verify
        // LazyChunkedMemory's per-chunk SHA-256 verification catches corruption and fails over!
        let chunked_digest = &manifest
            .memory_chunk_index
            .as_ref()
            .expect("chunk index")
            .chunked_blob
            .digest;
        hints.register_blob_peers(
            chunked_digest,
            &[corrupt_range_peer, good_server.base_url()],
        );
        let lazy = store_consumer
            .open_memory_snapshot_view(&prepared.manifest)
            .expect("open lazy");
        let mut page = vec![0_u8; 4096];
        lazy.read_at(0, &mut page)
            .expect("corrupt chunk range must fail over to healthy peer");
        assert_eq!(page, vec![0xab_u8; 4096]);

        let stats = backend.stats();
        assert!(stats.peer_error_failovers >= 2);
        assert!(stats.peer_throttle_failovers >= 2);
        assert!(stats.peer_corrupt_failovers >= 3);
        assert!(stats.peer_blob_hits >= 3);
        assert!(stats.peer_range_hits >= 1);

        good_server.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oss_backed_multi_node_fanout_and_single_flight_coalescing_reduce_remote_gets() {
        let dir = temp_dir("oss-fanout");
        let remote = Arc::new(CountingRemoteBackend::new(
            dir.join("remote-oss"),
            Duration::from_millis(60),
        ));

        // Publish a shared artifact into the remote OSS backend.
        let src_blob = dir.join("shared.ext4");
        let payload = vec![0x42_u8; 128 * 1024];
        fs::write(&src_blob, &payload).expect("write shared");
        let digest = mabox_storage::compute_file_sha256(&src_blob).expect("sha256");
        remote.publish_blob(&digest, &src_blob).expect("put remote");

        // 1. Single-flight coalescing on Node A: 6 concurrent cold restores of the SAME
        // digest must trigger only 1 remote GET (the other 5 coalesce onto the leader).
        let backend_a = Arc::new(PeerFallbackBackend::new(
            Some(remote.clone() as Arc<dyn ArtifactBackend>),
            PeerHintDirectory::default(),
            PeerClientConfig::default(),
        ));
        let store_a = Arc::new(LayerStore::with_backend(
            dir.join("node-a"),
            LayerStoreConfig::default(),
            backend_a.clone() as Arc<dyn ArtifactBackend>,
        ));

        let mut threads = Vec::new();
        for idx in 0..6 {
            let b = Arc::clone(&backend_a);
            let d = digest.clone();
            let dst = dir.join(format!("coalesce-{idx}.bin"));
            threads.push(thread::spawn(move || {
                b.fetch_blob(&d, &dst).expect("coalesced fetch");
                assert_eq!(fs::read(&dst).expect("read"), vec![0x42_u8; 128 * 1024]);
            }));
        }
        for handle in threads {
            handle.join().expect("join coalesce");
        }
        assert_eq!(
            remote.blob_fetches.load(Ordering::Relaxed),
            1,
            "6 concurrent cold fetches on Node A must coalesce into 1 remote GET"
        );
        assert_eq!(backend_a.stats().coalesced_blob_waits, 5);

        // Warm Node A's local CAS & start Node A's Peer CAS server.
        let _ = store_a
            .create_writable_layer("sb-a-warm", &digest)
            .expect("warm node A");
        let remote_gets_after_a = remote.blob_fetches.load(Ordering::Relaxed);

        let mut server_a = start_peer_artifact_server(
            Arc::clone(&store_a),
            PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                auth_token: Some("oss-peer-tok".to_owned()),
                ..PeerServerConfig::default()
            },
        )
        .expect("server A");

        // 2. Nodes B and C restore the same artifact with peer_hints = [Node A]:
        // ZERO additional remote OSS GETs!
        for node_name in ["node-b", "node-c"] {
            let hints = PeerHintDirectory::default();
            hints.register_blob_peers(&digest, &[server_a.base_url()]);
            let peer_backend = Arc::new(PeerFallbackBackend::new(
                Some(remote.clone() as Arc<dyn ArtifactBackend>),
                hints,
                PeerClientConfig {
                    auth_token: Some("oss-peer-tok".to_owned()),
                    ..PeerClientConfig::default()
                },
            ));
            let store = LayerStore::with_backend(
                dir.join(node_name),
                LayerStoreConfig::default(),
                peer_backend.clone() as Arc<dyn ArtifactBackend>,
            );
            let cloned = store
                .create_writable_layer(&format!("sb-{node_name}"), &digest)
                .expect("peer restore");
            assert_eq!(fs::read(&cloned.path).expect("read"), payload);
            assert_eq!(peer_backend.stats().peer_blob_hits, 1);
            assert_eq!(peer_backend.stats().remote_fallback_hits, 0);
        }

        assert_eq!(
            remote.blob_fetches.load(Ordering::Relaxed),
            remote_gets_after_a,
            "Nodes B and C must fan out from Node A with zero additional remote GETs"
        );

        server_a.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
