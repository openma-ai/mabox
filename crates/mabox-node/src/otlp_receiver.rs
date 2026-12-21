//! Zero-dependency host-side OTLP/HTTP JSON receiver (`:4318`) and background
//! [`OtlpDiskSpool`] flush + [`ObjectStore`] shipping worker.
//!
//! Architecture:
//! - Tenant sandboxes emit standard OTLP/HTTP JSON (`POST /v1/{traces,metrics,logs}`)
//!   with zero cloud credentials (`OTEL_EXPORTER_OTLP_ENDPOINT`,
//!   `OTEL_EXPORTER_OTLP_PROTOCOL=http/json`, `OTEL_EXPORTER_OTLP_COMPRESSION=none`,
//!   and optional per-sandbox `OTEL_EXPORTER_OTLP_HEADERS=x-mabox-otlp-token=...`).
//! - The host receiver validates the request, enforces a strict payload limit,
//!   authenticates the per-sandbox token (failing closed with `401` when
//!   required), strips any forged `mabox.tenant_id` / `mabox.sandbox_id` labels,
//!   stamps authoritative host-verified identity, and appends directly to the
//!   local rolling [`OtlpDiskSpool`] (`200 OK {"partialSuccess":{}}`).
//! - The background telemetry worker periodically flushes lock-free
//!   [`NodeMetrics`] snapshots into the same spool, seals active segments by
//!   size or age, and ships sealed homogeneous `.otlp.jsonl` segments straight
//!   to OSS via [`ObjectStore::put_raw_if_absent`] (zero extra host daemons).

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use mabox_storage::ObjectStore;
use mabox_storage::otlp_proto::decode_otlp_protobuf_to_stamped_json_line;
use mabox_storage::telemetry_spool::{
    OtlpDiskSpool, OtlpShipReport, OtlpSignal, OtlpVerifiedIdentity, decompress_gzip_bounded,
    decompress_zstd_bounded, stamp_otlp_json_resource_attributes,
};

use crate::metrics::NodeMetrics;

/// Default hard cap on a single OTLP/HTTP request body (`2 MiB`).
pub const DEFAULT_OTLP_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Default periodic flush interval for node/storage OTLP snapshots (`15 s`).
pub const DEFAULT_OTLP_FLUSH_INTERVAL: Duration = Duration::from_secs(15);
/// Standard OTLP/HTTP header carrying host-provisioned sandbox telemetry token.
pub const MABOX_OTLP_TOKEN_HEADER: &str = "x-mabox-otlp-token";

/// Lock-free operational counters for the host `:4318` OTLP/HTTP receiver and
/// background OSS shipper.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OtlpReceiverStatsSnapshot {
    pub requests_accepted_total: u64,
    pub requests_rejected_total: u64,
    pub bytes_ingested_total: u64,
    pub segments_shipped_total: u64,
    pub bytes_shipped_total: u64,
    pub ship_errors_total: u64,
}

static OTLP_RX_ACCEPTED: AtomicU64 = AtomicU64::new(0);
static OTLP_RX_REJECTED: AtomicU64 = AtomicU64::new(0);
static OTLP_RX_BYTES: AtomicU64 = AtomicU64::new(0);
static OTLP_SHIP_SEGMENTS: AtomicU64 = AtomicU64::new(0);
static OTLP_SHIP_BYTES: AtomicU64 = AtomicU64::new(0);
static OTLP_SHIP_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Returns a lock-free snapshot of host OTLP receiver & shipper counters.
#[must_use]
pub fn otlp_receiver_stats_snapshot() -> OtlpReceiverStatsSnapshot {
    OtlpReceiverStatsSnapshot {
        requests_accepted_total: OTLP_RX_ACCEPTED.load(Ordering::Relaxed),
        requests_rejected_total: OTLP_RX_REJECTED.load(Ordering::Relaxed),
        bytes_ingested_total: OTLP_RX_BYTES.load(Ordering::Relaxed),
        segments_shipped_total: OTLP_SHIP_SEGMENTS.load(Ordering::Relaxed),
        bytes_shipped_total: OTLP_SHIP_BYTES.load(Ordering::Relaxed),
        ship_errors_total: OTLP_SHIP_ERRORS.load(Ordering::Relaxed),
    }
}

/// Builds standard zero-code OpenTelemetry environment variables for a sandbox
/// targeting the host `:4318` OTLP/HTTP receiver.
///
/// Every standard `OTel` SDK (Python, Node.js, Go, Java, Rust) honors these
/// variables out of the box without application code changes.
#[must_use]
pub fn build_sandbox_otlp_env(
    endpoint: &str,
    service_name: &str,
    sandbox_token: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "OTEL_EXPORTER_OTLP_ENDPOINT".to_owned(),
        endpoint.trim_end_matches('/').to_owned(),
    );
    env.insert(
        "OTEL_EXPORTER_OTLP_PROTOCOL".to_owned(),
        "http/protobuf".to_owned(),
    );
    env.insert("OTEL_SERVICE_NAME".to_owned(), service_name.to_owned());
    if let Some(token) = sandbox_token.filter(|t| !t.is_empty()) {
        env.insert(
            "OTEL_EXPORTER_OTLP_HEADERS".to_owned(),
            format!("{MABOX_OTLP_TOKEN_HEADER}={token}"),
        );
    }
    env
}

/// Thread-safe registry mapping per-sandbox OTLP bearer tokens to verified
/// `(tenant_id, sandbox_id, node_id)` identities.
#[derive(Clone, Debug)]
pub struct OtlpIngestAuthRegistry {
    require_token: bool,
    default_node_id: String,
    tokens: Arc<RwLock<HashMap<String, OtlpVerifiedIdentity>>>,
}

impl OtlpIngestAuthRegistry {
    /// Creates a new registry.
    ///
    /// When `require_token` is `true` (recommended for multi-tenant hosts),
    /// requests without a valid registered token are rejected fail-closed with
    /// `401 Unauthorized`.
    #[must_use]
    pub fn new(default_node_id: impl Into<String>, require_token: bool) -> Self {
        Self {
            require_token,
            default_node_id: default_node_id.into(),
            tokens: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Registers a host-issued token for `(tenant_id, sandbox_id)`.
    pub fn register_sandbox_token(
        &self,
        token: impl Into<String>,
        tenant_id: impl Into<String>,
        sandbox_id: impl Into<String>,
    ) {
        let mut guard = self
            .tokens
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            token.into(),
            OtlpVerifiedIdentity {
                tenant_id: Some(tenant_id.into()),
                sandbox_id: Some(sandbox_id.into()),
                node_id: Some(self.default_node_id.clone()),
            },
        );
    }

    /// Revokes a previously issued sandbox token (called on sandbox destroy).
    pub fn revoke_token(&self, token: &str) {
        let mut guard = self
            .tokens
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(token);
    }

    fn resolve(&self, presented_token: Option<&str>) -> Option<OtlpVerifiedIdentity> {
        if let Some(tok) = presented_token.filter(|t| !t.is_empty()) {
            let guard = self
                .tokens
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(id) = guard.get(tok) {
                return Some(id.clone());
            }
            if self.require_token {
                return None;
            }
        } else if self.require_token {
            return None;
        }
        Some(OtlpVerifiedIdentity {
            tenant_id: None,
            sandbox_id: None,
            node_id: Some(self.default_node_id.clone()),
        })
    }
}

/// Handle to a running host OTLP/HTTP JSON receiver (`:4318`).
pub struct OtlpHttpReceiverHandle {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl OtlpHttpReceiverHandle {
    /// Returns the bound listening address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting connections and joins the listener thread so the port is
    /// released immediately (critical for `SIGUSR2` zero-downtime handover).
    pub fn shutdown(&mut self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            let wake_addr = if self.local_addr.ip().is_unspecified() {
                SocketAddr::from(([127, 0, 0, 1], self.local_addr.port()))
            } else {
                self.local_addr
            };
            let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200));
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for OtlpHttpReceiverHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

const OTLP_BIND_MAX_ATTEMPTS: usize = 8;

/// Binds the OTLP HTTP listener, tolerating brief kernel `fork()` -> `execve()`
/// `O_CLOEXEC` fd-inheritance windows (when sibling worker threads spawn
/// `runsc`/`crun`/`nft` subprocesses) and `SIGUSR2` zero-downtime handover
/// races, while still failing fast with `AddrInUse` on genuinely occupied ports.
fn bind_otlp_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    for attempt in 1..=OTLP_BIND_MAX_ATTEMPTS {
        match TcpListener::bind(addr) {
            Ok(listener) => return Ok(listener),
            Err(err)
                if err.kind() == io::ErrorKind::AddrInUse && attempt < OTLP_BIND_MAX_ATTEMPTS =>
            {
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!("OTLP_BIND_MAX_ATTEMPTS >= 1 always returns inside loop")
}

/// Starts a lightweight zero-dependency OTLP/HTTP JSON receiver accepting
/// `POST /v1/{traces,metrics,logs}` and writing verified lines into `spool`.
///
/// # Errors
///
/// Returns an I/O error if binding `addr` fails.
pub fn start_otlp_http_receiver(
    addr: SocketAddr,
    spool: OtlpDiskSpool,
    auth: OtlpIngestAuthRegistry,
    max_body_bytes: usize,
) -> io::Result<OtlpHttpReceiverHandle> {
    let listener = bind_otlp_listener(addr)?;
    let local_addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let max_body = max_body_bytes.max(1024);

    let join = thread::Builder::new()
        .name("mabox-otlp-rx".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let _ = handle_otlp_connection(stream, &spool, &auth, max_body);
            }
        })?;

    Ok(OtlpHttpReceiverHandle {
        local_addr,
        stop,
        join: Some(join),
    })
}

#[allow(clippy::too_many_lines)]
fn handle_otlp_connection(
    mut stream: TcpStream,
    spool: &OtlpDiskSpool,
    auth: &OtlpIngestAuthRegistry,
    max_body_bytes: usize,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut content_type = String::new();
    let mut content_encoding = String::new();
    let mut presented_token: Option<String> = None;

    loop {
        let mut header_line = String::new();
        let n = reader.read_line(&mut header_line)?;
        if n == 0 || header_line == "\r\n" || header_line == "\n" {
            break;
        }
        if let Some((name, val)) = header_line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = val.trim();
            match key.as_str() {
                "content-length" => {
                    content_length = value.parse::<usize>().ok();
                }
                "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                    chunked = true;
                }
                "content-type" => {
                    content_type = value.to_ascii_lowercase();
                }
                "content-encoding" => {
                    content_encoding = value.to_ascii_lowercase();
                }
                "x-mabox-otlp-token" => {
                    presented_token = Some(value.to_owned());
                }
                "authorization" => {
                    if presented_token.is_none()
                        && let Some(bearer) = value
                            .strip_prefix("Bearer ")
                            .or_else(|| value.strip_prefix("bearer "))
                    {
                        presented_token = Some(bearer.trim().to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    if method == "GET" && path == "/healthz" {
        return write_http_json(&mut stream, "200 OK", r#"{"status":"ok"}"#);
    }

    if method != "POST" {
        OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
        return write_http_json(
            &mut stream,
            "405 Method Not Allowed",
            r#"{"error":"method not allowed"}"#,
        );
    }

    let Some(signal) = OtlpSignal::from_http_path(path) else {
        OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
        return write_http_json(
            &mut stream,
            "404 Not Found",
            r#"{"error":"unknown signal"}"#,
        );
    };

    let Some(identity) = auth.resolve(presented_token.as_deref()) else {
        OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
        return write_http_json(
            &mut stream,
            "401 Unauthorized",
            r#"{"error":"invalid or missing OTLP token"}"#,
        );
    };

    let is_protobuf = content_type.contains("protobuf");
    let is_json = content_type.is_empty() || content_type.contains("json");
    if !is_protobuf && !is_json {
        OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
        return write_http_json(
            &mut stream,
            "415 Unsupported Media Type",
            r#"{"error":"expected application/x-protobuf or application/json OTLP payload"}"#,
        );
    }

    let raw_body = match read_http_body(&mut reader, content_length, chunked, max_body_bytes) {
        Ok(bytes) => bytes,
        Err(BodyReadError::TooLarge) => {
            OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
            return write_http_json(
                &mut stream,
                "413 Payload Too Large",
                r#"{"error":"OTLP payload exceeds limit"}"#,
            );
        }
        Err(BodyReadError::Invalid) => {
            OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
            return write_http_json(
                &mut stream,
                "400 Bad Request",
                r#"{"error":"malformed HTTP body"}"#,
            );
        }
    };

    let decoded_body = if content_encoding.is_empty() || content_encoding == "identity" {
        raw_body
    } else if content_encoding == "gzip" {
        let Ok(bytes) = decompress_gzip_bounded(&raw_body, max_body_bytes) else {
            OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
            return write_http_json(
                &mut stream,
                "400 Bad Request",
                r#"{"error":"invalid gzip OTLP body"}"#,
            );
        };
        bytes
    } else if content_encoding == "zstd" {
        let Ok(bytes) = decompress_zstd_bounded(&raw_body, max_body_bytes) else {
            OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
            return write_http_json(
                &mut stream,
                "400 Bad Request",
                r#"{"error":"invalid zstd OTLP body"}"#,
            );
        };
        bytes
    } else {
        OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
        return write_http_json(
            &mut stream,
            "415 Unsupported Media Type",
            r#"{"error":"unsupported Content-Encoding; use identity, gzip, or zstd"}"#,
        );
    };

    let stamped_result = if is_protobuf {
        decode_otlp_protobuf_to_stamped_json_line(signal, &decoded_body, &identity)
    } else {
        stamp_otlp_json_resource_attributes(signal, &decoded_body, &identity)
    };
    let Ok(stamped) = stamped_result else {
        OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
        return write_http_json(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"invalid OTLP payload"}"#,
        );
    };

    if spool.append_json_line(signal, &stamped).is_err() {
        OTLP_RX_REJECTED.fetch_add(1, Ordering::Relaxed);
        return write_http_json(
            &mut stream,
            "503 Service Unavailable",
            r#"{"error":"telemetry spool write failed"}"#,
        );
    }

    OTLP_RX_ACCEPTED.fetch_add(1, Ordering::Relaxed);
    OTLP_RX_BYTES.fetch_add(u64::try_from(stamped.len()).unwrap_or(0), Ordering::Relaxed);
    if is_protobuf {
        write_http_protobuf_ok(&mut stream)
    } else {
        write_http_json(&mut stream, "200 OK", r#"{"partialSuccess":{}}"#)
    }
}

enum BodyReadError {
    TooLarge,
    Invalid,
}

fn read_http_body<R: BufRead>(
    reader: &mut R,
    content_length: Option<usize>,
    chunked: bool,
    max_body_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if chunked {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = reader
                .read_line(&mut size_line)
                .map_err(|_| BodyReadError::Invalid)?;
            if n == 0 {
                return Err(BodyReadError::Invalid);
            }
            let hex = size_line.split(';').next().unwrap_or("").trim();
            let chunk_size = usize::from_str_radix(hex, 16).map_err(|_| BodyReadError::Invalid)?;
            if chunk_size == 0 {
                // Consume trailing CRLF after terminal 0-length chunk.
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer);
                break;
            }
            if out.len().saturating_add(chunk_size) > max_body_bytes {
                return Err(BodyReadError::TooLarge);
            }
            let start = out.len();
            out.resize(start + chunk_size, 0);
            reader
                .read_exact(&mut out[start..])
                .map_err(|_| BodyReadError::Invalid)?;
            let mut crlf = [0_u8; 2];
            reader
                .read_exact(&mut crlf)
                .map_err(|_| BodyReadError::Invalid)?;
        }
        return Ok(out);
    }

    let len = content_length.ok_or(BodyReadError::Invalid)?;
    if len > max_body_bytes {
        return Err(BodyReadError::TooLarge);
    }
    let mut buf = vec![0_u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|_| BodyReadError::Invalid)?;
    Ok(buf)
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn write_http_protobuf_ok(stream: &mut TcpStream) -> io::Result<()> {
    // Standard OTLP/HTTP protobuf success response: empty Export*ServiceResponse message.
    stream.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )?;
    stream.flush()
}

/// Handle to the background node telemetry flush + OSS shipper worker.
pub struct OtlpTelemetryWorkerHandle {
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl OtlpTelemetryWorkerHandle {
    /// Signals the background worker to perform a final flush/seal/ship pass
    /// and waits for clean termination.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for OtlpTelemetryWorkerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a background thread that periodically:
/// 1. Flushes lock-free [`NodeMetrics`] + storage/GC/OverlayBD snapshots into `spool`;
/// 2. Seals any active segment across `metrics/`, `traces/`, `logs/` whose age
///    exceeds `spool.config().max_segment_age`;
/// 3. Ships sealed immutable segments via `remote_store` (`ObjectStore::put_raw_if_absent`)
///    when an object store is configured.
///
/// On shutdown, executes one final flush + `seal_all_active` + ship pass.
///
/// # Errors
///
/// Returns an I/O error if the background thread cannot be spawned.
pub fn start_otlp_telemetry_worker(
    spool: OtlpDiskSpool,
    metrics: Arc<NodeMetrics>,
    node_id: String,
    pool: String,
    flush_interval: Duration,
    remote_store: Option<Arc<dyn ObjectStore>>,
    remote_prefix: String,
) -> io::Result<OtlpTelemetryWorkerHandle> {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let effective_interval = flush_interval.max(Duration::from_millis(200));

    let join = thread::Builder::new()
        .name("mabox-otlp-shipper".to_owned())
        .spawn(move || {
            let mut next_tick = Instant::now();
            while !stop_flag.load(Ordering::SeqCst) {
                if Instant::now() >= next_tick {
                    run_telemetry_cycle(
                        &spool,
                        &metrics,
                        &node_id,
                        &pool,
                        remote_store.as_deref(),
                        &remote_prefix,
                        false,
                    );
                    next_tick = Instant::now() + effective_interval;
                }
                thread::sleep(Duration::from_millis(100));
            }
            // Final graceful flush + seal all + ship on exit.
            run_telemetry_cycle(
                &spool,
                &metrics,
                &node_id,
                &pool,
                remote_store.as_deref(),
                &remote_prefix,
                true,
            );
        })?;

    Ok(OtlpTelemetryWorkerHandle {
        stop,
        join: Some(join),
    })
}

fn run_telemetry_cycle(
    spool: &OtlpDiskSpool,
    metrics: &NodeMetrics,
    node_id: &str,
    pool: &str,
    remote_store: Option<&dyn ObjectStore>,
    remote_prefix: &str,
    seal_all_now: bool,
) {
    let _ = metrics.flush_to_otlp_spool(spool, node_id, pool);
    if seal_all_now {
        let _ = spool.seal_all_active();
    } else {
        let _ = spool.seal_aged_active(spool.config().max_segment_age);
    }
    if let Some(store) = remote_store {
        match spool.ship_sealed_to_store(store, remote_prefix) {
            Ok(OtlpShipReport {
                segments_shipped,
                bytes_shipped,
                ..
            }) => {
                if segments_shipped > 0 {
                    OTLP_SHIP_SEGMENTS.fetch_add(
                        u64::try_from(segments_shipped).unwrap_or(0),
                        Ordering::Relaxed,
                    );
                    OTLP_SHIP_BYTES.fetch_add(bytes_shipped, Ordering::Relaxed);
                }
            }
            Err(_) => {
                OTLP_SHIP_ERRORS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read as _;
    use std::path::PathBuf;

    use mabox_storage::FilesystemObjectStore;
    use mabox_storage::telemetry_spool::OtlpDiskSpoolConfig;

    use super::*;

    fn post_http(addr: SocketAddr, path: &str, token: Option<&str>, body: &str) -> String {
        let mut stream = TcpStream::connect(addr).expect("connect otlp rx");
        let auth_hdr = token.map_or_default(|t| format!("{MABOX_OTLP_TOKEN_HEADER}: {t}\r\n"));
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).expect("write req");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read resp");
        resp
    }

    #[test]
    fn host_4318_otlp_receiver_enforces_auth_stamps_tenant_and_ships_to_oss() {
        let base = std::env::temp_dir().join(format!("mabox-otlp-rx-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let spool_dir = base.join("spool");
        let oss_dir = base.join("oss");

        let mut cfg = OtlpDiskSpoolConfig::new(&spool_dir, "mabox-node", "worker-1");
        cfg.max_segment_age = Duration::from_millis(50);
        let spool = OtlpDiskSpool::open(cfg).expect("open spool");

        let auth = OtlpIngestAuthRegistry::new("worker-1", true);
        auth.register_sandbox_token("tok-sb-99", "tenant-acme", "sb-99");

        let env = build_sandbox_otlp_env("http://127.0.0.1:4318", "agent-app", Some("tok-sb-99"));
        assert_eq!(
            env.get("OTEL_EXPORTER_OTLP_PROTOCOL").map(String::as_str),
            Some("http/protobuf")
        );
        assert_eq!(
            env.get("OTEL_EXPORTER_OTLP_HEADERS").map(String::as_str),
            Some("x-mabox-otlp-token=tok-sb-99")
        );

        let mut rx = start_otlp_http_receiver(
            "127.0.0.1:0".parse().expect("addr"),
            spool.clone(),
            auth,
            DEFAULT_OTLP_MAX_BODY_BYTES,
        )
        .expect("start receiver");

        // 1. Unauthenticated request MUST fail closed (401).
        let trace_body = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"mabox.tenant_id","value":{"stringValue":"SPOOFED"}}]},"scopeSpans":[]}]}"#;
        let unauth_resp = post_http(rx.local_addr(), "/v1/traces", None, trace_body);
        assert!(unauth_resp.starts_with("HTTP/1.1 401 Unauthorized"));

        // 2. Authenticated trace + log requests succeed (200 OK {"partialSuccess":{}}).
        let ok_trace = post_http(rx.local_addr(), "/v1/traces", Some("tok-sb-99"), trace_body);
        assert!(ok_trace.starts_with("HTTP/1.1 200 OK"));
        assert!(ok_trace.contains(r#"{"partialSuccess":{}}"#));

        let log_body = r#"{"resourceLogs":[{"resource":{"attributes":[]},"scopeLogs":[]}]}"#;
        let ok_log = post_http(rx.local_addr(), "/v1/logs", Some("tok-sb-99"), log_body);
        assert!(ok_log.starts_with("HTTP/1.1 200 OK"));

        // 3. Background shipper flushes NodeMetrics + seals all signals + ships via native ObjectStore.
        let metrics = Arc::new(NodeMetrics::new());
        metrics.inc_poll();
        let store: Arc<dyn ObjectStore> = Arc::new(FilesystemObjectStore::new_local_fast(&oss_dir));
        let mut worker = start_otlp_telemetry_worker(
            spool.clone(),
            Arc::clone(&metrics),
            "worker-1".to_owned(),
            "us-east".to_owned(),
            Duration::from_millis(200),
            Some(Arc::clone(&store)),
            "telemetry/otlp".to_owned(),
        )
        .expect("start telemetry worker");

        thread::sleep(Duration::from_millis(250));
        worker.shutdown();
        rx.shutdown();

        let metric_keys = store
            .list("telemetry/otlp/metrics/mabox-node/worker-1/")
            .expect("list shipped metrics");
        let trace_keys = store
            .list("telemetry/otlp/traces/mabox-node/worker-1/")
            .expect("list shipped traces");
        let log_keys = store
            .list("telemetry/otlp/logs/mabox-node/worker-1/")
            .expect("list shipped logs");
        assert!(!metric_keys.is_empty(), "metrics must ship to OSS");
        assert_eq!(trace_keys.len(), 1, "traces must ship to OSS");
        assert_eq!(log_keys.len(), 1, "logs must ship to OSS");

        // Verify spoofed tenant was overwritten by host-verified identity.
        let trace_file = base.join("fetched_trace.jsonl");
        store
            .get(&trace_keys[0], &trace_file)
            .expect("fetch shipped trace");
        let trace_text = fs::read_to_string(&trace_file).expect("read trace");
        assert!(trace_text.contains("\"tenant-acme\""));
        assert!(trace_text.contains("\"sb-99\""));
        assert!(!trace_text.contains("\"SPOOFED\""));

        // Local spool should be completely drained after durable OSS upload.
        assert_eq!(
            spool.list_sealed_segments().expect("local sealed empty"),
            Vec::<PathBuf>::new()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn host_4318_otlp_receiver_handles_chunked_rejects_oversize_and_rebinds_cleanly() {
        let base = std::env::temp_dir().join(format!("mabox-otlp-rx-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let spool = OtlpDiskSpool::open(OtlpDiskSpoolConfig::new(
            base.join("spool"),
            "mabox-node",
            "worker-edge",
        ))
        .expect("open spool");
        let auth = OtlpIngestAuthRegistry::new("worker-edge", false);

        let mut rx = start_otlp_http_receiver(
            "127.0.0.1:0".parse().expect("addr"),
            spool.clone(),
            auth.clone(),
            2048,
        )
        .expect("start rx");
        let bound = rx.local_addr();

        // 1. Chunked transfer encoding accepted.
        let body = r#"{"resourceMetrics":[{"resource":{"attributes":[]},"scopeMetrics":[]}]}"#;
        let mut s1 = TcpStream::connect(bound).expect("connect chunked");
        let chunked_req = format!(
            "POST /v1/metrics HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        s1.write_all(chunked_req.as_bytes()).expect("write chunked");
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).expect("read chunked");
        assert!(resp1.starts_with("HTTP/1.1 200 OK"));

        // 2. Oversize payload rejected fail-closed with 413.
        let huge = format!(r#"{{"resourceLogs":[{{"pad":"{}"}}]}}"#, "a".repeat(3000));
        let resp2 = post_http(bound, "/v1/logs", None, &huge);
        assert!(resp2.starts_with("HTTP/1.1 413 Payload Too Large"));

        // 3. Unsupported Content-Type rejected with 415.
        let mut s3 = TcpStream::connect(bound).expect("connect ct");
        s3.write_all(b"POST /v1/traces HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .expect("write ct");
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).expect("read ct");
        assert!(resp3.starts_with("HTTP/1.1 415 Unsupported Media Type"));

        // 4. Empty valid OTLP protobuf accepted with 200 OK application/x-protobuf.
        let mut s4 = TcpStream::connect(bound).expect("connect proto");
        s4.write_all(b"POST /v1/traces HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .expect("write proto");
        let mut resp4 = String::new();
        s4.read_to_string(&mut resp4).expect("read proto");
        assert!(resp4.starts_with("HTTP/1.1 200 OK"));
        assert!(resp4.contains("Content-Type: application/x-protobuf"));

        // 5. Drop client connections cleanly and verify shutdown releases port
        //    immediately for SIGUSR2 handover rebind.
        drop(s1);
        drop(s3);
        drop(s4);
        rx.shutdown();
        let mut rx2 = start_otlp_http_receiver(bound, spool, auth, 2048).expect("immediate rebind");
        rx2.shutdown();

        let stats = otlp_receiver_stats_snapshot();
        assert!(stats.requests_accepted_total >= 1);
        assert!(stats.requests_rejected_total >= 2);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bind_otlp_listener_retries_transient_addr_in_use_and_fails_on_persistent_conflict() {
        let holder = TcpListener::bind("127.0.0.1:0").expect("bind holder");
        let addr = holder.local_addr().expect("holder local_addr");

        // While the port stays genuinely occupied, bind_otlp_listener must fail closed.
        let persistent_err =
            bind_otlp_listener(addr).expect_err("occupied port must return AddrInUse");
        assert_eq!(persistent_err.kind(), io::ErrorKind::AddrInUse);

        // When a transient holder (e.g., concurrent fork/exec O_CLOEXEC or SIGUSR2
        // handover) releases the port within the retry window, bind must succeed.
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(45));
            drop(holder);
        });
        let rebound =
            bind_otlp_listener(addr).expect("bind_otlp_listener must recover after transient drop");
        assert_eq!(rebound.local_addr().expect("rebound addr"), addr);
        releaser.join().expect("join releaser");
    }
}
