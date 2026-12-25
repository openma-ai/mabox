//! Zero-lock pool-local Edge Ingress Proxy (`mabox-edge-proxy`) supporting
//! wildcard subdomain isolation, HMAC-SHA256 preview tokens with strict
//! host-only cookie scoping, coalesced transparent Auto-Resume on paused
//! sandboxes, and universal HTTP/1.1 + WebSocket + KasmVNC/noVNC + PTY +
//! `CONNECT` TCP forwarding over [`crate::ingress_tunnel::EdgeTunnelRegistry`].

use std::collections::HashSet;
use std::env;
use std::fmt::Write as _;
use std::future::Future;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use mabox_core::cache::ShardedAdmissionCache;
use openssl::memcmp;
use papaya::HashMap as ConcurrentHashMap;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::ProxyError;
use crate::ingress_tunnel::{EdgeTunnelRegistry, MuxStream};
use crate::preview_token::{DEFAULT_POOL_ID, PreviewTokenError, verify_preview_token};
use crate::service_router::{
    ServiceRouteInfo, ServiceRouter, TenantKeepAlivePool, TenantPoolKey, select_revision_by_weight,
};

const MAX_INGRESS_HEADER_BYTES: usize = 64 * 1024;
const MAX_INGRESS_HEADERS: usize = 128;
const DEFAULT_ROUTE_CACHE_TTL: Duration = Duration::from_secs(2);
const DEFAULT_ROUTE_CACHE_CAPACITY: usize = 16_384;
const DEFAULT_ROUTE_CACHE_SHARDS: usize = 16;
const DEFAULT_AUTO_RESUME_TIMEOUT: Duration = Duration::from_secs(30);
const AUTO_RESUME_POLL_INTERVAL: Duration = Duration::from_millis(25);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const CLIENT_KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CLIENT_KEEPALIVE_REQUESTS: usize = 1024;
const MAX_HTTP_CHUNK_BYTES: usize = 64 * 1024 * 1024;
const MAX_HTTP_TRAILER_BYTES: usize = 16 * 1024;
const CONTROL_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_POOL_MAX_IDLE: usize = 16;
const CONTROL_POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const CONTROL_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const CONTROL_MAX_HEADER_BYTES: usize = 64 * 1024;
const PREVIEW_COOKIE_NAME: &str = "mabox_preview";
const PREVIEW_QUERY_PARAM: &str = "mabox_token";

/// Routing metadata returned by the control plane (`GET /v1/ingress/route/{sandbox}`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxRouteInfo {
    pub tenant: String,
    pub sandbox: String,
    #[serde(default = "default_pool")]
    pub pool: String,
    #[serde(default)]
    pub desired: Option<String>,
    pub observed: String,
    pub assigned_node: Option<String>,
    pub revision: u64,
    pub runtime_generation: u64,
    pub fence_token: u64,
    #[serde(default)]
    pub connection_parking: mabox_core::ConnectionParkingConfig,
}

impl SandboxRouteInfo {
    /// Returns `true` when the sandbox is actively transitioning into `Paused`
    /// (either reported explicitly as `"pausing"` or with `observed == "running"`
    /// while `desired == "paused"` during snapshot/upload).
    #[must_use]
    pub fn is_pausing(&self) -> bool {
        self.observed.eq_ignore_ascii_case("pausing")
            || (self.observed.eq_ignore_ascii_case("running")
                && self
                    .desired
                    .as_deref()
                    .is_some_and(|desired| desired.eq_ignore_ascii_case("paused")))
    }

    /// Returns `true` when the sandbox is in-flight `Creating` (e.g. cross-node
    /// `Restore`, hot migration, or multi-Edge concurrent Auto-Resume).
    #[must_use]
    pub fn is_starting_or_restoring(&self) -> bool {
        self.observed.eq_ignore_ascii_case("creating")
            && self
                .desired
                .as_deref()
                .is_none_or(|desired| desired.eq_ignore_ascii_case("running"))
    }

    /// Returns `true` when the sandbox is steadily running on an assigned worker
    /// and safe to receive live ingress streams.
    #[must_use]
    pub fn is_accepting_ingress(&self) -> bool {
        self.observed.eq_ignore_ascii_case("running")
            && self.assigned_node.is_some()
            && !self.is_pausing()
    }

    /// Returns `true` when the sandbox can accept `/_mabox/agent/*` (`port 0`)
    /// data-plane streams — either steadily `Running` or zero-compute `Dormant`.
    #[must_use]
    pub fn is_accepting_agent_ingress(&self) -> bool {
        (self.observed.eq_ignore_ascii_case("running")
            || self.observed.eq_ignore_ascii_case("dormant"))
            && self.assigned_node.is_some()
            && !self.is_pausing()
    }
}

fn default_pool() -> String {
    DEFAULT_POOL_ID.to_owned()
}

/// Heartbeat payload sent by `mabox-edge-proxy` to `POST /v1/edge/heartbeat`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EdgeHeartbeatReport {
    pub edge_id: String,
    pub pool: String,
    pub tunnel_addr: String,
    pub public_addr: String,
    pub connected_workers: u64,
    pub now_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_token: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub release_id: String,
    #[serde(default)]
    pub draining: bool,
}

/// Optional self-registration configuration enabling elastic `2 -> N -> 2` Edge
/// auto-discovery without static `MABOX_EDGE_TUNNEL_ADDRS` configuration.
#[derive(Clone, Debug)]
pub struct EdgeRegistrationConfig {
    pub edge_id: String,
    pub advertise_tunnel_addr: String,
    pub advertise_public_addr: String,
    pub heartbeat_interval: Duration,
}

/// Pluggable control-plane route lookup and transparent auto-resume backend.
pub trait EdgeRouteResolver: Send + Sync {
    /// Looks up live routing metadata for `sandbox_id`.
    fn lookup_route<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>;

    /// Requests the control plane to restore/resume a `Paused` sandbox.
    fn trigger_resume<'a>(
        &'a self,
        route: &'a SandboxRouteInfo,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Registers or refreshes this edge instance in the control-plane edge registry.
    fn register_edge<'a>(
        &'a self,
        _report: &'a EdgeHeartbeatReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Gracefully removes this edge instance from the control-plane edge registry.
    fn deregister_edge<'a>(
        &'a self,
        _edge_id: &'a str,
        _registration_token: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Looks up a Serverless Service route snapshot by public `Host` header
    /// (`GET /v1/ingress/service-route?host=<host>`, ADR-014 §3.2).
    fn lookup_service_route<'a>(
        &'a self,
        _host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ServiceRouteInfo>, String>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }

    /// Reports this Edge's target-state demand (`inflight`, `queued`) for one
    /// Service revision (`POST /v1/services/{service_id}/scale-demand`, ADR-014 §3.3).
    fn report_service_scale_demand<'a>(
        &'a self,
        _tenant: &'a str,
        _service_id: &'a str,
        _edge_id: &'a str,
        _revision_id: &'a str,
        _inflight: u32,
        _queued: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u32>, String>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }

    /// Signals live wake activity for `sandbox_id` so pending autopause races
    /// are immediately cancelled when a parked connection wakes (Issue #95).
    fn signal_wake_activity<'a>(
        &'a self,
        _sandbox_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Client-side TLS / mTLS options for `mabox-edge-proxy` talking to an HTTPS
/// `mabox-control-server` (`MABOX_TLS_CA_FILE`, `MABOX_TLS_CLIENT_CERT_FILE`,
/// `MABOX_TLS_CLIENT_KEY_FILE`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EdgeControlTlsOptions {
    pub ca_file: Option<PathBuf>,
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
}

impl EdgeControlTlsOptions {
    /// Loads optional control-plane TLS/mTLS paths from `MABOX_TLS_*` env vars.
    ///
    /// # Errors
    ///
    /// Returns an error if only one of `MABOX_TLS_CLIENT_CERT_FILE` or
    /// `MABOX_TLS_CLIENT_KEY_FILE` is set.
    pub fn from_env() -> Result<Self, String> {
        let env_path = |name: &str| {
            env::var(name)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let opts = Self {
            ca_file: env_path("MABOX_TLS_CA_FILE"),
            client_cert_file: env_path("MABOX_TLS_CLIENT_CERT_FILE"),
            client_key_file: env_path("MABOX_TLS_CLIENT_KEY_FILE"),
        };
        opts.validate()?;
        Ok(opts)
    }

    /// Validates that client certificate and key files are provided as a pair.
    ///
    /// # Errors
    ///
    /// Returns an error if only one of `client_cert_file` or `client_key_file` is set.
    pub fn validate(&self) -> Result<(), String> {
        if self.client_cert_file.is_some() ^ self.client_key_file.is_some() {
            return Err(
                "both MABOX_TLS_CLIENT_CERT_FILE and MABOX_TLS_CLIENT_KEY_FILE must be set together"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|err| {
        format!(
            "failed to read PEM certificate file {}: {err}",
            path.display()
        )
    })?;
    let mut certs = Vec::new();
    for item in iter {
        certs.push(item.map_err(|err| {
            format!("invalid PEM certificate entry in {}: {err}", path.display())
        })?);
    }
    if certs.is_empty() {
        return Err(format!(
            "PEM certificate file {} contains no certificates",
            path.display()
        ));
    }
    Ok(certs)
}

fn build_control_tls_config(opts: &EdgeControlTlsOptions) -> Result<Arc<ClientConfig>, String> {
    opts.validate()?;
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = &opts.ca_file {
        for cert in load_pem_certs(ca_path)? {
            roots.add(cert).map_err(|err| {
                format!(
                    "failed to add CA certificate from {}: {err}",
                    ca_path.display()
                )
            })?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let builder = ClientConfig::builder().with_root_certificates(roots);
    let mut cfg = match (&opts.client_cert_file, &opts.client_key_file) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_pem_certs(cert_path)?;
            let key = PrivateKeyDer::from_pem_file(key_path).map_err(|err| {
                format!(
                    "failed to load client private key {}: {err}",
                    key_path.display()
                )
            })?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| format!("invalid mTLS client certificate/key: {err}"))?
        }
        _ => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

enum ControlTransport {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl ControlTransport {
    fn is_idle_alive(&self) -> bool {
        let (tcp, is_tls) = match self {
            Self::Plain(stream) => (stream, false),
            Self::Tls(stream) => (stream.get_ref().0, true),
        };
        let mut probe = [0_u8; 1];
        let mut fut = std::pin::pin!(tcp.peek(&mut probe));
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Pending => true,
            Poll::Ready(Ok(n)) if n > 0 && is_tls => true,
            Poll::Ready(_) => false,
        }
    }
}

impl AsyncRead for ControlTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ControlTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

struct PooledControlConn {
    reader: BufReader<ControlTransport>,
    last_used: Instant,
}

impl std::fmt::Debug for PooledControlConn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PooledControlConn")
            .field("idle_ms", &self.last_used.elapsed().as_millis())
            .finish_non_exhaustive()
    }
}

/// HTTP/HTTPS route resolver talking directly to `mabox-control-server`.
#[derive(Clone, Debug)]
pub struct HttpControlRouteResolver {
    use_tls: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
    api_token: Option<String>,
    tls_config: Option<Arc<ClientConfig>>,
    pool: Arc<std::sync::Mutex<Vec<PooledControlConn>>>,
}

impl HttpControlRouteResolver {
    /// Parses a control-plane endpoint URL (`http://...` or `https://...`)
    /// using default public roots and no client certificate.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when the URL scheme or authority is invalid.
    pub fn parse(endpoint: &str, api_token: Option<String>) -> Result<Self, String> {
        Self::parse_with_tls(endpoint, api_token, &EdgeControlTlsOptions::default())
    }

    /// Parses a control-plane endpoint URL (`http://...` or `https://...`)
    /// with optional custom CA and mTLS client certificate configuration.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error when the URL scheme, authority, or TLS PEM
    /// files are invalid.
    pub fn parse_with_tls(
        endpoint: &str,
        api_token: Option<String>,
        tls_opts: &EdgeControlTlsOptions,
    ) -> Result<Self, String> {
        let trimmed = endpoint.trim().trim_end_matches('/');
        let (use_tls, rest) = if let Some(s) = trimmed.strip_prefix("https://") {
            (true, s)
        } else if let Some(s) = trimmed.strip_prefix("http://") {
            (false, s)
        } else {
            return Err(format!(
                "control endpoint must start with http:// or https://: {endpoint:?}"
            ));
        };
        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
            None => (rest, String::new()),
        };
        let default_port = if use_tls { 443 } else { 80 };
        let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let close = after_bracket
                .find(']')
                .ok_or_else(|| format!("unclosed IPv6 host in {endpoint:?}"))?;
            let host = after_bracket[..close].to_owned();
            let port = after_bracket[close + 1..]
                .strip_prefix(':')
                .map(|p| p.parse::<u16>().map_err(|e| format!("invalid port: {e}")))
                .transpose()?
                .unwrap_or(default_port);
            (host, port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .map_err(|e| format!("invalid port in {endpoint:?}: {e}"))?;
            (h.to_owned(), port)
        } else {
            (authority.to_owned(), default_port)
        };
        if host.is_empty() {
            return Err(format!("empty host in {endpoint:?}"));
        }
        let bracketed_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if port == default_port {
            bracketed_host
        } else {
            format!("{bracketed_host}:{port}")
        };
        let tls_config = if use_tls {
            Some(build_control_tls_config(tls_opts)?)
        } else {
            None
        };
        Ok(Self {
            use_tls,
            host,
            port,
            host_header,
            base_path,
            api_token,
            tls_config,
            pool: Arc::new(std::sync::Mutex::new(Vec::new())),
        })
    }

    fn take_pooled_conn(&self) -> Option<BufReader<ControlTransport>> {
        let mut guard = self.pool.lock().ok()?;
        let now = Instant::now();
        while let Some(conn) = guard.pop() {
            if now.duration_since(conn.last_used) >= CONTROL_POOL_IDLE_TTL {
                continue;
            }
            if !conn.reader.buffer().is_empty() || !conn.reader.get_ref().is_idle_alive() {
                continue;
            }
            return Some(conn.reader);
        }
        None
    }

    fn return_pooled_conn(&self, reader: BufReader<ControlTransport>) {
        if !reader.buffer().is_empty() {
            return;
        }
        let Ok(mut guard) = self.pool.lock() else {
            return;
        };
        let now = Instant::now();
        guard.retain(|conn| now.duration_since(conn.last_used) < CONTROL_POOL_IDLE_TTL);
        if guard.len() >= CONTROL_POOL_MAX_IDLE {
            guard.remove(0);
        }
        guard.push(PooledControlConn {
            reader,
            last_used: now,
        });
    }

    async fn dial_control_transport(&self) -> Result<BufReader<ControlTransport>, String> {
        let addr = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let tcp = timeout(CONTROL_HTTP_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("connect control plane {addr} timed out"))?
            .map_err(|err| format!("connect control plane {addr}: {err}"))?;
        let _ = tcp.set_nodelay(true);

        if self.use_tls {
            let tls_cfg = self
                .tls_config
                .clone()
                .ok_or_else(|| "missing cached TLS config for HTTPS control endpoint".to_owned())?;
            let connector = TlsConnector::from(tls_cfg);
            let sni = ServerName::try_from(self.host.clone())
                .map_err(|err| format!("invalid SNI {}: {err}", self.host))?;
            let tls = timeout(CONTROL_HTTP_TIMEOUT, connector.connect(sni, tcp))
                .await
                .map_err(|_| "TLS handshake with control plane timed out".to_owned())?
                .map_err(|err| format!("TLS handshake with control plane: {err}"))?;
            Ok(BufReader::new(ControlTransport::Tls(Box::new(tls))))
        } else {
            Ok(BufReader::new(ControlTransport::Plain(tcp)))
        }
    }

    async fn http_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), String> {
        let full_path = format!("{}{}", self.base_path, path);
        let payload = body.unwrap_or(&[]);
        let mut req = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nAccept: application/json\r\n",
            self.host_header
        );
        if let Some(tok) = self.api_token.as_deref().filter(|v| !v.is_empty()) {
            let _ = write!(req, "Authorization: Bearer {tok}\r\n");
        }
        if body.is_some() {
            let _ = write!(
                req,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            );
        }
        req.push_str("\r\n");

        if let Some(mut pooled) = self.take_pooled_conn() {
            match execute_http_exchange_keepalive(&mut pooled, method, req.as_bytes(), payload)
                .await
            {
                Ok((status, resp_body, reusable)) => {
                    if reusable {
                        self.return_pooled_conn(pooled);
                    }
                    return Ok((status, resp_body));
                }
                Err(ControlExchangeError::StaleBeforeResponse(_)) => {
                    // Idle keep-alive socket closed before processing request;
                    // transparently redial a fresh connection once.
                }
                Err(ControlExchangeError::Fatal(err)) => return Err(err),
            }
        }

        let mut fresh = self.dial_control_transport().await?;
        match execute_http_exchange_keepalive(&mut fresh, method, req.as_bytes(), payload).await {
            Ok((status, resp_body, reusable)) => {
                if reusable {
                    self.return_pooled_conn(fresh);
                }
                Ok((status, resp_body))
            }
            Err(
                ControlExchangeError::StaleBeforeResponse(err) | ControlExchangeError::Fatal(err),
            ) => Err(err),
        }
    }
}

enum ControlExchangeError {
    StaleBeforeResponse(String),
    Fatal(String),
}

fn is_stale_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
    )
}

fn header_contains_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

struct ControlResponseHeaders {
    status: u16,
    is_chunked: bool,
    content_length: Option<usize>,
    keep_alive_allows: bool,
}

fn apply_control_response_header(
    trimmed: &str,
    is_chunked: &mut bool,
    content_length: &mut Option<usize>,
    connection_close: &mut bool,
    connection_keep_alive: &mut bool,
) -> Result<(), ControlExchangeError> {
    let Some((name, value)) = trimmed.split_once(':') else {
        return Ok(());
    };
    let trimmed_name = name.trim();
    if trimmed_name.eq_ignore_ascii_case("transfer-encoding") {
        *is_chunked = parse_transfer_encoding_chunked(value)
            .map_err(|err| ControlExchangeError::Fatal(err.to_owned()))?;
    } else if trimmed_name.eq_ignore_ascii_case("content-length") {
        let parsed = value.trim().parse::<usize>().map_err(|err| {
            ControlExchangeError::Fatal(format!("invalid Content-Length from control plane: {err}"))
        })?;
        if let Some(prev) = *content_length
            && prev != parsed
        {
            return Err(ControlExchangeError::Fatal(
                "conflicting Content-Length headers from control plane".to_owned(),
            ));
        }
        *content_length = Some(parsed);
    } else if trimmed_name.eq_ignore_ascii_case("connection") {
        if header_contains_token(value, "close") {
            *connection_close = true;
        }
        if header_contains_token(value, "keep-alive") {
            *connection_keep_alive = true;
        }
    }
    Ok(())
}

async fn read_control_response_headers<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
) -> Result<ControlResponseHeaders, ControlExchangeError> {
    let mut header_bytes = 0usize;
    let mut status_line = String::new();
    let status_read = timeout(CONTROL_HTTP_TIMEOUT, reader.read_line(&mut status_line)).await;
    let n = match status_read {
        Ok(Ok(n)) => n,
        Ok(Err(err)) => {
            let msg = format!("read from control plane: {err}");
            return Err(if is_stale_io_error(&err) {
                ControlExchangeError::StaleBeforeResponse(msg)
            } else {
                ControlExchangeError::Fatal(msg)
            });
        }
        Err(_) => {
            return Err(ControlExchangeError::Fatal(
                "read from control plane timed out".to_owned(),
            ));
        }
    };
    if n == 0 {
        return Err(ControlExchangeError::StaleBeforeResponse(
            "empty HTTP status line from control plane".to_owned(),
        ));
    }
    header_bytes += n;
    let mut parts = status_line.split_whitespace();
    let http_version = parts.next().unwrap_or("");
    let status = parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            ControlExchangeError::Fatal("missing status code from control plane".to_owned())
        })?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    loop {
        let mut line = String::new();
        let read = timeout(CONTROL_HTTP_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| {
                ControlExchangeError::Fatal("read from control plane timed out".to_owned())
            })?
            .map_err(|err| {
                ControlExchangeError::Fatal(format!("read from control plane: {err}"))
            })?;
        if read == 0 {
            return Err(ControlExchangeError::Fatal(
                "malformed HTTP response from control plane".to_owned(),
            ));
        }
        header_bytes += read;
        if header_bytes > CONTROL_MAX_HEADER_BYTES {
            return Err(ControlExchangeError::Fatal(format!(
                "control plane headers exceeded {CONTROL_MAX_HEADER_BYTES} bytes"
            )));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        apply_control_response_header(
            trimmed,
            &mut is_chunked,
            &mut content_length,
            &mut connection_close,
            &mut connection_keep_alive,
        )?;
    }

    let keep_alive_allows = if connection_close {
        false
    } else if http_version.eq_ignore_ascii_case("HTTP/1.1") {
        true
    } else {
        connection_keep_alive
    };

    Ok(ControlResponseHeaders {
        status,
        is_chunked,
        content_length,
        keep_alive_allows,
    })
}

async fn execute_http_exchange_keepalive<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    method: &str,
    head: &[u8],
    payload: &[u8],
) -> Result<(u16, Vec<u8>, bool), ControlExchangeError> {
    let write_res = timeout(CONTROL_HTTP_TIMEOUT, async {
        let stream = reader.get_mut();
        stream.write_all(head).await?;
        if !payload.is_empty() {
            stream.write_all(payload).await?;
        }
        stream.flush().await
    })
    .await;
    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let msg = format!("write to control plane: {err}");
            return Err(if is_stale_io_error(&err) {
                ControlExchangeError::StaleBeforeResponse(msg)
            } else {
                ControlExchangeError::Fatal(msg)
            });
        }
        Err(_) => {
            return Err(ControlExchangeError::Fatal(
                "write to control plane timed out".to_owned(),
            ));
        }
    }

    let hdrs = read_control_response_headers(reader).await?;

    if method.eq_ignore_ascii_case("HEAD") || matches!(hdrs.status, 204 | 304) {
        let reusable = hdrs.keep_alive_allows && reader.buffer().is_empty();
        return Ok((hdrs.status, Vec::new(), reusable));
    }

    if hdrs.is_chunked {
        let (body, trailer_complete) =
            read_chunked_body_async(reader, CONTROL_MAX_RESPONSE_BYTES).await?;
        let reusable = hdrs.keep_alive_allows && trailer_complete && reader.buffer().is_empty();
        return Ok((hdrs.status, body, reusable));
    }

    if let Some(len) = hdrs.content_length {
        if len > CONTROL_MAX_RESPONSE_BYTES {
            return Err(ControlExchangeError::Fatal(format!(
                "control plane response exceeded {CONTROL_MAX_RESPONSE_BYTES} bytes"
            )));
        }
        let mut body = vec![0_u8; len];
        timeout(CONTROL_HTTP_TIMEOUT, reader.read_exact(&mut body))
            .await
            .map_err(|_| {
                ControlExchangeError::Fatal("read from control plane timed out".to_owned())
            })?
            .map_err(|err| {
                ControlExchangeError::Fatal(format!("read from control plane: {err}"))
            })?;
        let reusable = hdrs.keep_alive_allows && reader.buffer().is_empty();
        return Ok((hdrs.status, body, reusable));
    }

    let mut body = Vec::new();
    let mut limited = reader.take((CONTROL_MAX_RESPONSE_BYTES + 1) as u64);
    let read_res = timeout(CONTROL_HTTP_TIMEOUT, limited.read_to_end(&mut body)).await;
    match read_res {
        Ok(Ok(_)) => {}
        Ok(Err(err)) if !body.is_empty() => {
            let _ = err;
        }
        Ok(Err(err)) => {
            return Err(ControlExchangeError::Fatal(format!(
                "read from control plane: {err}"
            )));
        }
        Err(_) => {
            return Err(ControlExchangeError::Fatal(
                "read from control plane timed out".to_owned(),
            ));
        }
    }
    if body.len() > CONTROL_MAX_RESPONSE_BYTES {
        return Err(ControlExchangeError::Fatal(format!(
            "control plane response exceeded {CONTROL_MAX_RESPONSE_BYTES} bytes"
        )));
    }
    Ok((hdrs.status, body, false))
}

async fn read_chunked_body_async<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), ControlExchangeError> {
    let mut out = Vec::new();
    let mut trailer_complete = false;
    loop {
        let mut size_line = String::new();
        let read = timeout(CONTROL_HTTP_TIMEOUT, reader.read_line(&mut size_line))
            .await
            .map_err(|_| {
                ControlExchangeError::Fatal("read from control plane timed out".to_owned())
            })?
            .map_err(|err| {
                ControlExchangeError::Fatal(format!("read from control plane: {err}"))
            })?;
        if read == 0 {
            return Err(ControlExchangeError::Fatal(
                "truncated chunked response from control plane".to_owned(),
            ));
        }
        let hex_part = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|err| {
            ControlExchangeError::Fatal(format!("invalid chunk size {hex_part:?}: {err}"))
        })?;
        if chunk_len == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let mut trailer = String::new();
                let n = timeout(CONTROL_HTTP_TIMEOUT, reader.read_line(&mut trailer))
                    .await
                    .map_err(|_| {
                        ControlExchangeError::Fatal("read from control plane timed out".to_owned())
                    })?
                    .map_err(|err| {
                        ControlExchangeError::Fatal(format!("read from control plane: {err}"))
                    })?;
                if n == 0 {
                    break;
                }
                trailer_bytes += n;
                if trailer_bytes > CONTROL_MAX_HEADER_BYTES {
                    return Err(ControlExchangeError::Fatal(format!(
                        "chunked trailers exceeded {CONTROL_MAX_HEADER_BYTES} bytes"
                    )));
                }
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    trailer_complete = true;
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(ControlExchangeError::Fatal(format!(
                "chunked response exceeded {max_bytes} bytes"
            )));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        timeout(CONTROL_HTTP_TIMEOUT, reader.read_exact(&mut out[start..]))
            .await
            .map_err(|_| {
                ControlExchangeError::Fatal("read from control plane timed out".to_owned())
            })?
            .map_err(|err| {
                ControlExchangeError::Fatal(format!("read from control plane: {err}"))
            })?;
        let mut crlf = [0_u8; 2];
        timeout(CONTROL_HTTP_TIMEOUT, reader.read_exact(&mut crlf))
            .await
            .map_err(|_| {
                ControlExchangeError::Fatal("read from control plane timed out".to_owned())
            })?
            .map_err(|err| {
                ControlExchangeError::Fatal(format!("read from control plane: {err}"))
            })?;
        if crlf != *b"\r\n" {
            return Err(ControlExchangeError::Fatal(
                "missing chunk trailing CRLF from control plane".to_owned(),
            ));
        }
    }
    Ok((out, trailer_complete))
}

/// Strictly parses an HTTP `Transfer-Encoding` header value per RFC 9112 §6.3,
/// returning `Ok(true)` only when every comma-separated token is valid and the
/// sole supported coding is exact `"chunked"`.
///
/// # Errors
///
/// Returns an error string for unsupported or malformed transfer codings (such
/// as `"notchunked"`, `"chunked, gzip"`, or empty values).
pub fn parse_transfer_encoding_chunked(raw: &str) -> Result<bool, &'static str> {
    let tokens: Vec<&str> = raw.split(',').map(str::trim).collect();
    if tokens.is_empty() || tokens.iter().any(|t| t.is_empty()) {
        return Err("empty Transfer-Encoding token");
    }
    if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("chunked") {
        Ok(true)
    } else {
        Err("unsupported Transfer-Encoding value")
    }
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body with strict framing,
/// overflow-safe bounds checks, mandatory chunk-trailing `\r\n`, and mandatory
/// terminal `0\r\n` terminator.
///
/// # Errors
///
/// Returns an error string on malformed hex length, integer overflow, missing
/// chunk `\r\n` delimiter, or truncated stream missing the `0\r\n` terminator.
pub fn decode_http_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len().min(64 * 1024));
    let mut pos = 0_usize;
    let mut saw_zero_chunk = false;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked response from control plane".to_owned());
        };
        let size_str = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|err| format!("invalid chunk size UTF-8: {err}"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|err| format!("invalid chunk size {size_str:?}: {err}"))?;
        pos = pos
            .checked_add(rel_end)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| "chunked response cursor overflow".to_owned())?;
        if size == 0 {
            saw_zero_chunk = true;
            // Require at least the final `\r\n` ending trailers (or empty trailer section).
            if raw[pos..].windows(2).any(|w| w == b"\r\n") {
                break;
            }
            return Err("truncated chunked response missing final CRLF".to_owned());
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| "chunk size arithmetic overflow".to_owned())?;
        if raw.len().saturating_sub(pos) < needed {
            return Err("truncated chunked response body from control plane".to_owned());
        }
        let end_data = pos + size;
        if &raw[end_data..end_data + 2] != b"\r\n" {
            return Err("missing CRLF after chunk payload".to_owned());
        }
        out.extend_from_slice(&raw[pos..end_data]);
        pos = end_data + 2;
    }
    if !saw_zero_chunk {
        return Err("truncated chunked response missing terminal zero chunk".to_owned());
    }
    Ok(out)
}

impl EdgeRouteResolver for HttpControlRouteResolver {
    fn lookup_route<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>> {
        Box::pin(async move {
            if !is_valid_sandbox_id(sandbox_id) {
                return Err(format!("invalid sandbox_id {sandbox_id:?}"));
            }
            let path = format!("/v1/ingress/route/{sandbox_id}");
            let (status, body) = self.http_request("GET", &path, None).await?;
            if status == 404 {
                return Ok(None);
            }
            if status != 200 {
                return Err(format!(
                    "GET {path} returned HTTP {status}: {}",
                    String::from_utf8_lossy(&body).trim()
                ));
            }
            let route: SandboxRouteInfo =
                serde_json::from_slice(&body).map_err(|err| format!("decode route JSON: {err}"))?;
            Ok(Some(route))
        })
    }

    fn trigger_resume<'a>(
        &'a self,
        route: &'a SandboxRouteInfo,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            // A sandbox still assigned to its worker node must use in-place `resume`
            // (preserving its existing node-side record); an unassigned/evicted sandbox
            // restores from object storage onto an auto-selected node in its pool.
            if route.assigned_node.is_some() {
                let resume_cmd = serde_json::json!({
                    "op": "resume",
                    "tenant": route.tenant,
                    "sandbox": route.sandbox,
                    "expected_revision": route.revision,
                    "idempotency_key": format!("edge-auto-resume-{}-r{}", route.sandbox, route.revision),
                });
                let body = serde_json::to_vec(&resume_cmd).map_err(|err| err.to_string())?;
                let (status, resp) = self
                    .http_request("POST", "/v1/command", Some(&body))
                    .await?;
                if matches!(status, 200 | 202 | 409) {
                    return Ok(());
                }
                if status != 400 {
                    return Err(format!(
                        "POST /v1/command resume returned HTTP {status}: {}",
                        String::from_utf8_lossy(&resp).trim()
                    ));
                }
            }

            let restore_cmd = serde_json::json!({
                "op": "restore",
                "tenant": route.tenant,
                "sandbox": route.sandbox,
                "node_id": "auto",
                "expected_revision": route.revision,
                "idempotency_key": format!("edge-auto-restore-{}-r{}", route.sandbox, route.revision),
            });
            let body = serde_json::to_vec(&restore_cmd).map_err(|err| err.to_string())?;
            let (status, resp) = self
                .http_request("POST", "/v1/command", Some(&body))
                .await?;
            if matches!(status, 200 | 202) {
                return Ok(());
            }
            let resp_text = String::from_utf8_lossy(&resp);
            if status == 409
                && !resp_text
                    .to_ascii_lowercase()
                    .contains("no schedulable node")
            {
                return Ok(());
            }
            Err(format!(
                "POST /v1/command restore returned HTTP {status}: {}",
                resp_text.trim()
            ))
        })
    }

    fn register_edge<'a>(
        &'a self,
        report: &'a EdgeHeartbeatReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::to_vec(report).map_err(|err| err.to_string())?;
            let (status, resp) = self
                .http_request("POST", "/v1/edge/heartbeat", Some(&body))
                .await?;
            if status == 200 {
                return Ok(());
            }
            Err(format!(
                "POST /v1/edge/heartbeat returned HTTP {status}: {}",
                String::from_utf8_lossy(&resp).trim()
            ))
        })
    }

    fn deregister_edge<'a>(
        &'a self,
        edge_id: &'a str,
        registration_token: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let body = serde_json::json!({
                "edge_id": edge_id,
                "registration_token": registration_token,
            });
            let encoded = serde_json::to_vec(&body).map_err(|err| err.to_string())?;
            let path = format!("/v1/edge/{edge_id}");
            let (status, resp) = self.http_request("DELETE", &path, Some(&encoded)).await?;
            if matches!(status, 200 | 204 | 404) {
                return Ok(());
            }
            Err(format!(
                "DELETE {path} returned HTTP {status}: {}",
                String::from_utf8_lossy(&resp).trim()
            ))
        })
    }

    fn lookup_service_route<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ServiceRouteInfo>, String>> + Send + 'a>> {
        Box::pin(async move {
            let clean_host = host
                .trim()
                .split_once(':')
                .map_or(host.trim(), |(h, _)| h)
                .to_ascii_lowercase();
            if !is_valid_service_host(&clean_host) {
                return Ok(None);
            }
            let path = format!("/v1/ingress/service-route?host={clean_host}");
            let (status, body) = self.http_request("GET", &path, None).await?;
            if status == 404 {
                return Ok(None);
            }
            if status != 200 {
                return Err(format!(
                    "GET {path} returned HTTP {status}: {}",
                    String::from_utf8_lossy(&body).trim()
                ));
            }
            let route: ServiceRouteInfo = serde_json::from_slice(&body)
                .map_err(|err| format!("decode service route JSON: {err}"))?;
            Ok(Some(route))
        })
    }

    fn report_service_scale_demand<'a>(
        &'a self,
        tenant: &'a str,
        service_id: &'a str,
        edge_id: &'a str,
        revision_id: &'a str,
        inflight: u32,
        queued: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u32>, String>> + Send + 'a>> {
        Box::pin(async move {
            let path = format!("/v1/services/{service_id}/scale-demand");
            let payload = serde_json::json!({
                "tenant": tenant,
                "edge_id": edge_id,
                "revision_id": revision_id,
                "inflight": inflight,
                "queued": queued,
                "observed_unix_ms": unix_now_ms(),
            });
            let body = serde_json::to_vec(&payload).map_err(|err| err.to_string())?;
            let (status, resp) = self.http_request("POST", &path, Some(&body)).await?;
            if status != 200 {
                return Err(format!(
                    "POST {path} returned HTTP {status}: {}",
                    String::from_utf8_lossy(&resp).trim()
                ));
            }
            let parsed: serde_json::Value = serde_json::from_slice(&resp)
                .map_err(|err| format!("decode scale-demand JSON: {err}"))?;
            let desired = parsed
                .get("stabilized_desired_replicas")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            Ok(desired)
        })
    }

    fn signal_wake_activity<'a>(
        &'a self,
        sandbox_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if !is_valid_sandbox_id(sandbox_id) {
                return Err(format!("invalid sandbox_id {sandbox_id:?}"));
            }
            let path = format!("/v1/ingress/route/{sandbox_id}/activity");
            let (status, resp) = self.http_request("POST", &path, Some(b"{}")).await?;
            if matches!(status, 200 | 204 | 404) {
                return Ok(());
            }
            Err(format!(
                "POST {path} returned HTTP {status}: {}",
                String::from_utf8_lossy(&resp).trim()
            ))
        })
    }
}

/// Configuration for [`EdgeProxyHandle`].
#[derive(Clone, Debug)]
pub struct EdgeProxyConfig {
    /// Pool served by this edge proxy instance (e.g. `"default"`, `"gcp-us-central1"`).
    pub pool: String,
    /// Wildcard base domain for subdomain routing (e.g. `"preview.mabox.dev"`).
    pub preview_domain: String,
    /// Optional HMAC-SHA256 secret required for preview URLs, scoped cookies,
    /// and `scope == "agent"` edge data-plane tokens.
    /// When `None`, preview requests are forwarded without preview token verification.
    pub preview_signing_secret: Option<String>,
    /// Optional control-plane API bearer token (`MABOX_CONTROL_API_TOKEN`) accepted
    /// on `/_mabox/agent/*` data-plane routes alongside `scope == "agent"` HMAC tokens.
    pub control_api_token: Option<String>,
    /// Optional shared registration token required from outbound worker tunnels.
    pub node_registration_token: Option<String>,
    /// Optional control-plane node registration token (`MABOX_NODE_REGISTRATION_TOKEN`)
    /// sent to `/v1/edge/heartbeat` and `DELETE /v1/edge/{id}` when distinct from
    /// `node_registration_token` (`MABOX_EDGE_TUNNEL_SECRET`). Falls back to
    /// `node_registration_token` when `None`.
    pub control_registration_token: Option<String>,
    /// Ports explicitly exempted from preview token auth (e.g. intentionally public web previews).
    pub public_ports: HashSet<u16>,
    /// Ports blocked from external ingress forwarding (security guardrail).
    pub blocked_ports: HashSet<u16>,
    /// Rewrite upstream `Host` header to `127.0.0.1:<guest_port>` so Vite/Next.js/Django accept requests.
    pub rewrite_host_header: bool,
    /// Emit `Secure` attribute on `mabox_preview` scoped cookies.
    pub secure_cookies: bool,
    /// Automatically trigger coalesced control-plane restore when traffic hits a `Paused` sandbox.
    pub auto_resume: bool,
    /// Maximum time to wait for a coalesced Auto-Resume to become `Running`.
    pub auto_resume_timeout: Duration,
    /// Route cache TTL before re-checking control plane.
    pub route_cache_ttl: Duration,
    /// Maximum number of sandbox route entries retained in the W-TinyLFU route cache.
    pub route_cache_capacity: usize,
    /// Optional dedicated internal/admin bind address for unauthenticated
    /// Prometheus metrics scraping (`MABOX_EDGE_METRICS_ADDR`, e.g.
    /// `127.0.0.1:9091`). Disabled (`None`) by default; public listener
    /// `/metrics` and `/_mabox/metrics` always fail closed behind
    /// `control_api_token`.
    pub metrics_bind: Option<SocketAddr>,
    /// Optional dynamic service discovery self-registration settings.
    pub registration: Option<EdgeRegistrationConfig>,
}

impl Default for EdgeProxyConfig {
    fn default() -> Self {
        Self {
            pool: DEFAULT_POOL_ID.to_owned(),
            preview_domain: "preview.mabox.local".to_owned(),
            preview_signing_secret: None,
            control_api_token: None,
            node_registration_token: None,
            control_registration_token: None,
            public_ports: HashSet::new(),
            blocked_ports: HashSet::new(),
            rewrite_host_header: true,
            secure_cookies: false,
            auto_resume: true,
            auto_resume_timeout: DEFAULT_AUTO_RESUME_TIMEOUT,
            route_cache_ttl: DEFAULT_ROUTE_CACHE_TTL,
            route_cache_capacity: DEFAULT_ROUTE_CACHE_CAPACITY,
            metrics_bind: None,
            registration: None,
        }
    }
}

/// Lock-free telemetry counters for [`EdgeProxyHandle`].
#[derive(Default)]
pub struct EdgeProxyStats {
    pub requests_total: AtomicU64,
    pub websocket_upgrades: AtomicU64,
    pub connect_tunnels: AtomicU64,
    pub auth_rejections: AtomicU64,
    pub auto_resume_triggers: AtomicU64,
    pub auto_resume_coalesced: AtomicU64,
    pub reroute_retries: AtomicU64,
    pub agent_exec_total: AtomicU64,
    pub agent_fs_total: AtomicU64,
    pub agent_pty_total: AtomicU64,
    pub agent_stdio_total: AtomicU64,
    /// Total `codex-exec-server` JSON-RPC 2.0 WebSocket sessions served at the edge.
    pub agent_codex_exec_server_total: AtomicU64,
    /// Total pure FS/search RPCs routed directly to `DormantLocal` at 0 vCPU / 0 RAM.
    pub dormant_fs_pushdown_total: AtomicU64,
    /// Total coalesced auto-wake triggers initiated from `Dormant -> Running`.
    pub dormant_wake_triggers: AtomicU64,
    /// Total concurrent requests coalesced behind an in-flight `Dormant -> Running` wake.
    pub dormant_wake_coalesced: AtomicU64,
    /// Live gauge of client sockets currently parked inside `mabox-edge-proxy`.
    pub parked_connections: AtomicU64,
    /// Total connections that transitioned into the `Parked` state.
    pub connections_parked_total: AtomicU64,
    /// Total wakeups triggered by client payloads arriving on parked sockets.
    pub parked_wakes_total: AtomicU64,
    /// Total RFC 6455 WebSocket `Ping -> Pong` replies served natively while parked.
    pub parked_ping_pongs_total: AtomicU64,
    /// Total parked sockets closed cleanly (Close/Terminate/FIN/drain) without waking backend.
    pub parked_clean_closes_total: AtomicU64,
    /// Total parked sockets rejected fail-closed due to oversized wake payload without waking backend.
    pub parked_oversized_rejections_total: AtomicU64,
}

/// Snapshot of [`EdgeProxyStats`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct EdgeProxyStatsSnapshot {
    pub requests_total: u64,
    pub websocket_upgrades: u64,
    pub connect_tunnels: u64,
    pub auth_rejections: u64,
    pub auto_resume_triggers: u64,
    pub auto_resume_coalesced: u64,
    pub reroute_retries: u64,
    pub agent_exec_total: u64,
    pub agent_fs_total: u64,
    pub agent_pty_total: u64,
    pub agent_stdio_total: u64,
    pub agent_codex_exec_server_total: u64,
    pub dormant_fs_pushdown_total: u64,
    pub dormant_wake_triggers: u64,
    pub dormant_wake_coalesced: u64,
    pub parked_connections: u64,
    pub connections_parked_total: u64,
    pub parked_wakes_total: u64,
    pub parked_ping_pongs_total: u64,
    pub parked_clean_closes_total: u64,
    pub parked_oversized_rejections_total: u64,
}

impl EdgeProxyStats {
    #[must_use]
    pub fn snapshot(&self) -> EdgeProxyStatsSnapshot {
        EdgeProxyStatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            websocket_upgrades: self.websocket_upgrades.load(Ordering::Relaxed),
            connect_tunnels: self.connect_tunnels.load(Ordering::Relaxed),
            auth_rejections: self.auth_rejections.load(Ordering::Relaxed),
            auto_resume_triggers: self.auto_resume_triggers.load(Ordering::Relaxed),
            auto_resume_coalesced: self.auto_resume_coalesced.load(Ordering::Relaxed),
            reroute_retries: self.reroute_retries.load(Ordering::Relaxed),
            agent_exec_total: self.agent_exec_total.load(Ordering::Relaxed),
            agent_fs_total: self.agent_fs_total.load(Ordering::Relaxed),
            agent_pty_total: self.agent_pty_total.load(Ordering::Relaxed),
            agent_stdio_total: self.agent_stdio_total.load(Ordering::Relaxed),
            agent_codex_exec_server_total: self
                .agent_codex_exec_server_total
                .load(Ordering::Relaxed),
            dormant_fs_pushdown_total: self.dormant_fs_pushdown_total.load(Ordering::Relaxed),
            dormant_wake_triggers: self.dormant_wake_triggers.load(Ordering::Relaxed),
            dormant_wake_coalesced: self.dormant_wake_coalesced.load(Ordering::Relaxed),
            parked_connections: self.parked_connections.load(Ordering::Acquire),
            connections_parked_total: self.connections_parked_total.load(Ordering::Relaxed),
            parked_wakes_total: self.parked_wakes_total.load(Ordering::Relaxed),
            parked_ping_pongs_total: self.parked_ping_pongs_total.load(Ordering::Relaxed),
            parked_clean_closes_total: self.parked_clean_closes_total.load(Ordering::Relaxed),
            parked_oversized_rejections_total: self
                .parked_oversized_rejections_total
                .load(Ordering::Relaxed),
        }
    }

    /// Renders all edge proxy counters and worker gauges in Prometheus `0.0.4` text format.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self, pool: &str, connected_workers: usize) -> String {
        let snap = self.snapshot();
        let escaped_pool = pool
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP mabox_edge_requests_total Total public ingress HTTP requests received by mabox-edge-proxy."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_requests_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_requests_total{{pool=\"{escaped_pool}\"}} {}",
            snap.requests_total
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_websocket_upgrades_total Total WebSocket upgrades proxied through mabox-edge-proxy."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_websocket_upgrades_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_websocket_upgrades_total{{pool=\"{escaped_pool}\"}} {}",
            snap.websocket_upgrades
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_connect_tunnels_total Total HTTP CONNECT tunnels proxied through mabox-edge-proxy."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_connect_tunnels_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_connect_tunnels_total{{pool=\"{escaped_pool}\"}} {}",
            snap.connect_tunnels
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_auth_rejections_total Total preview/agent requests rejected due to authentication failures."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_auth_rejections_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_auth_rejections_total{{pool=\"{escaped_pool}\"}} {}",
            snap.auth_rejections
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_auto_resume_triggers_total Total transparent auto-resume wakeups triggered for paused sandboxes."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_auto_resume_triggers_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_auto_resume_triggers_total{{pool=\"{escaped_pool}\"}} {}",
            snap.auto_resume_triggers
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_auto_resume_coalesced_total Total concurrent ingress requests coalesced behind an in-flight auto-resume."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_auto_resume_coalesced_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_auto_resume_coalesced_total{{pool=\"{escaped_pool}\"}} {}",
            snap.auto_resume_coalesced
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_reroute_retries_total Total tunnel route cache misses or reroute retries."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_reroute_retries_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_reroute_retries_total{{pool=\"{escaped_pool}\"}} {}",
            snap.reroute_retries
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_agent_exec_total Total direct edge data-plane exec RPCs."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_agent_exec_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_agent_exec_total{{pool=\"{escaped_pool}\"}} {}",
            snap.agent_exec_total
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_agent_fs_total Total direct edge data-plane filesystem RPCs."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_agent_fs_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_agent_fs_total{{pool=\"{escaped_pool}\"}} {}",
            snap.agent_fs_total
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_agent_pty_total Total direct edge data-plane interactive PTY sessions."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_agent_pty_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_agent_pty_total{{pool=\"{escaped_pool}\"}} {}",
            snap.agent_pty_total
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_agent_stdio_total Total direct edge data-plane 3-pipe stdio sessions."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_agent_stdio_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_agent_stdio_total{{pool=\"{escaped_pool}\"}} {}",
            snap.agent_stdio_total
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_agent_codex_exec_server_total Total native codex-exec-server JSON-RPC WebSocket sessions."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_edge_agent_codex_exec_server_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_edge_agent_codex_exec_server_total{{pool=\"{escaped_pool}\"}} {}",
            snap.agent_codex_exec_server_total
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_dormant_fs_pushdown_total Total pure FS/search RPCs served in Dormant at 0 compute."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_dormant_fs_pushdown_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_dormant_fs_pushdown_total{{pool=\"{escaped_pool}\"}} {}",
            snap.dormant_fs_pushdown_total
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_dormant_wake_triggers_total Total coalesced auto-wake transitions triggered from Dormant."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_dormant_wake_triggers_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_dormant_wake_triggers_total{{pool=\"{escaped_pool}\"}} {}",
            snap.dormant_wake_triggers
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_dormant_wake_coalesced_total Total concurrent requests coalesced behind an in-flight Dormant wake."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_edge_dormant_wake_coalesced_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_edge_dormant_wake_coalesced_total{{pool=\"{escaped_pool}\"}} {}",
            snap.dormant_wake_coalesced
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_connected_workers Current number of connected worker reverse tunnels in this pool."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_connected_workers gauge");
        let _ = writeln!(
            out,
            "mabox_edge_connected_workers{{pool=\"{escaped_pool}\"}} {connected_workers}"
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_parked_connections Current number of client sockets parked in mabox-edge-proxy."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_parked_connections gauge");
        let _ = writeln!(
            out,
            "mabox_edge_parked_connections{{pool=\"{escaped_pool}\"}} {}",
            snap.parked_connections
        );
        let _ = writeln!(
            out,
            "# HELP mabox_edge_parked_wakes_total Total wakeups triggered from parked connections."
        );
        let _ = writeln!(out, "# TYPE mabox_edge_parked_wakes_total counter");
        let _ = writeln!(
            out,
            "mabox_edge_parked_wakes_total{{pool=\"{escaped_pool}\"}} {}",
            snap.parked_wakes_total
        );
        let (rss_bytes, open_fds) = sample_edge_process_survival_metrics();
        let _ = writeln!(
            out,
            "# HELP process_resident_memory_bytes Resident memory size in bytes."
        );
        let _ = writeln!(out, "# TYPE process_resident_memory_bytes gauge");
        let _ = writeln!(out, "process_resident_memory_bytes {rss_bytes}");
        let _ = writeln!(
            out,
            "# HELP process_open_fds Number of open file descriptors."
        );
        let _ = writeln!(out, "# TYPE process_open_fds gauge");
        let _ = writeln!(out, "process_open_fds {open_fds}");
        out
    }

    /// Encodes current edge-proxy survival and operational metrics as a
    /// standard OTLP/HTTP JSON `ExportMetricsServiceRequest` payload.
    #[must_use]
    pub fn otlp_metrics_json_payload(
        &self,
        service_name: &str,
        host_name: &str,
        pool: &str,
        connected_workers: usize,
    ) -> String {
        let snap = self.snapshot();
        let (rss_bytes, open_fds) = sample_edge_process_survival_metrics();
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0_u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let now_ns_str = now_ns.to_string();

        let gauge = |name: &str, unit: &str, value: u64, with_pool: bool| {
            let attrs = if with_pool {
                vec![serde_json::json!({ "key": "pool", "value": { "stringValue": pool } })]
            } else {
                Vec::new()
            };
            serde_json::json!({
                "name": name,
                "unit": unit,
                "gauge": {
                    "dataPoints": [{
                        "timeUnixNano": &now_ns_str,
                        "asInt": value.to_string(),
                        "attributes": attrs,
                    }]
                }
            })
        };
        let counter = |name: &str, unit: &str, value: u64| {
            serde_json::json!({
                "name": name,
                "unit": unit,
                "sum": {
                    "aggregationTemporality": 2,
                    "isMonotonic": true,
                    "dataPoints": [{
                        "timeUnixNano": &now_ns_str,
                        "asInt": value.to_string(),
                        "attributes": [{ "key": "pool", "value": { "stringValue": pool } }],
                    }]
                }
            })
        };

        let metrics = vec![
            gauge("process_resident_memory_bytes", "By", rss_bytes, false),
            gauge("process_open_fds", "1", open_fds, false),
            gauge(
                "mabox_edge_connected_workers",
                "1",
                u64::try_from(connected_workers).unwrap_or(u64::MAX),
                true,
            ),
            gauge(
                "mabox_edge_parked_connections",
                "1",
                snap.parked_connections,
                true,
            ),
            counter("mabox_edge_requests_total", "1", snap.requests_total),
            counter(
                "mabox_edge_auth_rejections_total",
                "1",
                snap.auth_rejections,
            ),
            counter("mabox_edge_agent_exec_total", "1", snap.agent_exec_total),
            counter("mabox_edge_agent_fs_total", "1", snap.agent_fs_total),
            counter("mabox_edge_agent_pty_total", "1", snap.agent_pty_total),
        ];

        serde_json::json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": service_name } },
                        { "key": "host.name", "value": { "stringValue": host_name } }
                    ]
                },
                "scopeMetrics": [{
                    "scope": { "name": "mabox-edge-proxy", "version": env!("CARGO_PKG_VERSION") },
                    "metrics": metrics
                }]
            }]
        })
        .to_string()
    }
}

fn sample_edge_process_survival_metrics() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let rss = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|raw| mabox_core::parse_proc_status_vm_rss_bytes(&raw))
            .unwrap_or(0);
        let fds = std::fs::read_dir("/proc/self/fd")
            .ok()
            .map_or(0, |entries| {
                u64::try_from(entries.count()).unwrap_or(u64::MAX)
            });
        (rss, fds)
    }
    #[cfg(target_os = "macos")]
    {
        let fds = std::fs::read_dir("/dev/fd").ok().map_or(0, |entries| {
            u64::try_from(entries.count()).unwrap_or(u64::MAX)
        });
        (0, fds)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (0, 0)
    }
}

/// Configuration for periodic OTLP/HTTP JSON metrics export from `mabox-edge-proxy`
/// (`OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT`).
#[derive(Clone, Debug)]
pub struct EdgeOtlpMetricsConfig {
    /// Target OTLP/HTTP metrics URL (e.g. `http://127.0.0.1:4318/v1/metrics`).
    pub metrics_endpoint: String,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// `host.name` resource attribute.
    pub host_name: String,
    /// Optional extra HTTP headers parsed from `OTEL_EXPORTER_OTLP_HEADERS`.
    pub headers: Vec<(String, String)>,
    /// Export interval (`OTEL_METRIC_EXPORT_INTERVAL` ms, default `15s`).
    pub export_interval: Duration,
}

impl EdgeOtlpMetricsConfig {
    /// Parses optional OTLP metrics export configuration from standard OpenTelemetry
    /// environment variables.
    #[must_use]
    pub fn from_env(default_service_name: &str) -> Option<Self> {
        let metrics_endpoint = std::env::var("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .or_else(|| {
                std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                    .ok()
                    .map(|v| v.trim().trim_end_matches('/').to_owned())
                    .filter(|v| !v.is_empty())
                    .map(|base| {
                        if base.ends_with("/v1/metrics") {
                            base
                        } else {
                            format!("{base}/v1/metrics")
                        }
                    })
            })?;
        let service_name = std::env::var("OTEL_SERVICE_NAME")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default_service_name.to_owned());
        let host_name = std::env::var("HOSTNAME")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "localhost".to_owned());
        let headers = std::env::var("OTEL_EXPORTER_OTLP_HEADERS")
            .ok()
            .map_or_default(|raw| {
                raw.split(',')
                    .filter_map(|pair| {
                        let (k, v) = pair.split_once('=')?;
                        let k = k.trim();
                        let v = v.trim();
                        if k.is_empty() {
                            None
                        } else {
                            Some((k.to_owned(), v.to_owned()))
                        }
                    })
                    .collect::<Vec<_>>()
            });
        let export_interval = std::env::var("OTEL_METRIC_EXPORT_INTERVAL")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|ms| *ms >= 1000)
            .map_or(Duration::from_secs(15), Duration::from_millis);
        Some(Self {
            metrics_endpoint,
            service_name,
            host_name,
            headers,
            export_interval,
        })
    }
}

/// Handle to a running background OTLP/HTTP JSON metrics exporter for `mabox-edge-proxy`.
pub struct EdgeOtlpMetricsExporterHandle {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl EdgeOtlpMetricsExporterHandle {
    /// Signals the exporter thread to flush one final snapshot and stop.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for EdgeOtlpMetricsExporterHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ParsedEdgeOtlpUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

impl ParsedEdgeOtlpUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (https, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r, 443_u16)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r, 80_u16)
        } else {
            return Err(format!("unsupported OTLP endpoint scheme: {trimmed}"));
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
            None => (rest, "/v1/metrics".to_owned()),
        };
        let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in OTLP endpoint: {trimmed}"))?;
            (h.to_owned(), port)
        } else {
            (authority.to_owned(), default_port)
        };
        if host.is_empty() {
            return Err(format!("missing host in OTLP endpoint: {trimmed}"));
        }
        Ok(Self {
            https,
            host,
            port,
            path,
        })
    }
}

fn post_edge_otlp_json(
    url: &ParsedEdgeOtlpUrl,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    use std::net::ToSocketAddrs as _;

    let timeout = Duration::from_secs(3);
    let addr_str = format!("{}:{}", url.host, url.port);
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr_str}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {addr_str}"))?;

    let stream = std::net::TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut req = String::with_capacity(256 + body.len());
    let _ = write!(
        req,
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        url.path,
        url.host,
        url.port,
        body.len()
    );
    for (k, v) in headers {
        if !k.contains('\r') && !k.contains('\n') && !v.contains('\r') && !v.contains('\n') {
            let _ = write!(req, "{k}: {v}\r\n");
        }
    }
    req.push_str("\r\n");

    let mut resp_buf = [0_u8; 256];
    let n = if url.https {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_name = rustls_pki_types::ServerName::try_from(url.host.clone())
            .map_err(|_| format!("invalid TLS server name {}", url.host))?;
        let conn = rustls::ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("TLS init: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, stream);
        tls.write_all(req.as_bytes())
            .and_then(|()| tls.write_all(body))
            .and_then(|()| tls.flush())
            .map_err(|e| format!("TLS write: {e}"))?;
        tls.read(&mut resp_buf).unwrap_or(0)
    } else {
        let mut tcp = stream;
        tcp.write_all(req.as_bytes())
            .and_then(|()| tcp.write_all(body))
            .and_then(|()| tcp.flush())
            .map_err(|e| format!("TCP write: {e}"))?;
        tcp.read(&mut resp_buf).unwrap_or(0)
    };
    let status = String::from_utf8_lossy(&resp_buf[..n]);
    if status.contains(" 200") || status.contains(" 202") || status.contains(" 204") {
        Ok(())
    } else {
        Err(format!(
            "unexpected OTLP HTTP response: {}",
            status.lines().next().unwrap_or("<empty>")
        ))
    }
}

#[derive(Clone)]
pub(crate) struct CachedRoute {
    info: SandboxRouteInfo,
    cached_at: Instant,
}

struct ResumingEntry {
    done: AtomicBool,
    notify: Notify,
}

impl ResumingEntry {
    fn new() -> Self {
        Self {
            done: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }
}

/// Maximum backoff interval for coalesced Serverless Service cold-start polling (Issue #145).
const MAX_SERVICE_WAKE_POLL_INTERVAL_MS: u64 = 500;

struct ServiceWakeEntry {
    phase: std::sync::Mutex<mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchPhase>,
    queued_waiters: std::sync::atomic::AtomicU32,
    notify: Notify,
}

impl ServiceWakeEntry {
    fn new() -> Self {
        Self {
            phase: std::sync::Mutex::new(
                mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchPhase::Pending,
            ),
            queued_waiters: std::sync::atomic::AtomicU32::new(1),
            notify: Notify::new(),
        }
    }
}

struct ServiceWakeLeaderGuard<'a> {
    map: &'a ConcurrentHashMap<(String, String, String), Arc<ServiceWakeEntry>>,
    key: (String, String, String),
    entry: Arc<ServiceWakeEntry>,
}

impl ServiceWakeLeaderGuard<'_> {
    fn mark_ready(&self) {
        let mut phase = self
            .entry
            .phase
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (next, _) = mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchFsm::transition(
            *phase,
            mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchEvent::SetReady,
        );
        *phase = next;
    }
}

impl Drop for ServiceWakeLeaderGuard<'_> {
    fn drop(&mut self) {
        let effect = {
            let mut phase = self
                .entry
                .phase
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let (next, eff) = mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchFsm::transition(
                *phase,
                mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchEvent::DropLeader,
            );
            *phase = next;
            eff
        };
        if matches!(
            effect,
            Some(
                mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchEffect::RemoveAndPublishReady
                    | mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchEffect::RemoveAndPublishFailed
            )
        ) {
            let _ = self
                .map
                .pin()
                .compute(self.key.clone(), |current| match current {
                    Some((_, existing)) if Arc::ptr_eq(existing, &self.entry) => {
                        papaya::Operation::Remove
                    }
                    _ => papaya::Operation::Abort(()),
                });
            self.entry.notify.notify_waiters();
        }
    }
}

pub(crate) struct EdgeProxyState {
    pub(crate) config: EdgeProxyConfig,
    pub(crate) tunnels: Arc<EdgeTunnelRegistry>,
    pub(crate) resolver: Arc<dyn EdgeRouteResolver>,
    pub(crate) route_cache: ShardedAdmissionCache<String, CachedRoute>,
    pub(crate) service_router: Arc<ServiceRouter>,
    pub(crate) preview_pool: TenantKeepAlivePool<MuxStream>,
    service_roll_cursor: AtomicU64,
    resuming: ConcurrentHashMap<String, Arc<ResumingEntry>>,
    service_wakes: ConcurrentHashMap<(String, String, String), Arc<ServiceWakeEntry>>,
    pub(crate) stats: EdgeProxyStats,
    release_id: String,
    ephemeral_resume_secret: String,
    /// Authoritative packed lock-free graceful-drain barrier
    /// (`mabox_core::fsm::tunnel::DrainBarrierFsm`).
    drain_barrier: AtomicU64,
    drain_notify: Notify,
    drain_tx: watch::Sender<bool>,
}

impl EdgeProxyState {
    fn drain_snapshot(&self) -> mabox_core::fsm::tunnel::DrainBarrierState {
        mabox_core::fsm::tunnel::DrainBarrierState::from_packed(
            self.drain_barrier.load(Ordering::Acquire),
        )
    }

    pub(crate) fn is_draining(&self) -> bool {
        self.drain_snapshot().draining
    }

    pub(crate) fn subscribe_drain(&self) -> watch::Receiver<bool> {
        self.drain_tx.subscribe()
    }

    pub(crate) fn invalidate_sandbox_route(&self, sandbox_id: &str) {
        self.route_cache.remove(sandbox_id);
    }

    /// Single-flight coalesced cold-start / saturation wake poll per
    /// `(tenant, service_id, revision_id)` backed by `InFlightFetchFsm` and
    /// jittered exponential backoff (Issue #145).
    ///
    /// Concurrent callers share ONE `report_service_scale_demand` + ONE
    /// `lookup_service_route` round-trip per backoff interval while reporting
    /// the real coalesced `queued` waiter count.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn coalesce_service_wake_poll(
        &self,
        tenant: &str,
        service_id: &str,
        revision_id: &str,
        host: &str,
        edge_id: &str,
        attempt: u32,
        deadline: Instant,
    ) -> Option<(crate::service_router::ServiceRevisionTarget, u32)> {
        let key = (
            tenant.to_owned(),
            service_id.to_owned(),
            revision_id.to_owned(),
        );
        let candidate = Arc::new(ServiceWakeEntry::new());
        let (is_leader, slot) = {
            let guard = self.service_wakes.pin();
            match guard.try_insert(key.clone(), Arc::clone(&candidate)) {
                Ok(_) => (true, candidate),
                Err(occupied) => {
                    occupied
                        .current
                        .queued_waiters
                        .fetch_add(1, Ordering::Relaxed);
                    (false, Arc::clone(occupied.current))
                }
            }
        };

        if !is_leader {
            let notified = slot.notify.notified();
            let already_settled = {
                let phase = slot
                    .phase
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *phase != mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchPhase::Pending
            };
            if !already_settled {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    let _ = tokio::time::timeout(remaining, notified).await;
                }
            }
            return self
                .service_router
                .get_cached_route(host)
                .and_then(|cached| {
                    cached
                        .revision(revision_id)
                        .map(|rev| (rev.clone(), cached.active_edge_count()))
                });
        }

        let leader_guard = ServiceWakeLeaderGuard {
            map: &self.service_wakes,
            key,
            entry: Arc::clone(&slot),
        };
        self.stats
            .auto_resume_triggers
            .fetch_add(1, Ordering::Relaxed);
        let coalesced_queued = slot.queued_waiters.load(Ordering::Acquire).max(1);
        let _ = self
            .resolver
            .report_service_scale_demand(
                tenant,
                service_id,
                edge_id,
                revision_id,
                0,
                coalesced_queued,
            )
            .await;

        let base_ms = u64::try_from(AUTO_RESUME_POLL_INTERVAL.as_millis())
            .unwrap_or(25)
            .max(1);
        let seed = self.service_roll_cursor.fetch_add(1, Ordering::Relaxed);
        let backoff_ms = mabox_core::fsm::autoscaler::compute_jittered_backoff_ms(
            base_ms,
            MAX_SERVICE_WAKE_POLL_INTERVAL_MS,
            attempt,
            seed,
        );
        let remaining = deadline.saturating_duration_since(Instant::now());
        let sleep_dur = Duration::from_millis(backoff_ms).min(remaining);
        if !sleep_dur.is_zero() {
            tokio::time::sleep(sleep_dur).await;
        }

        self.service_router.invalidate_host(host);
        let refreshed_rev =
            if let Ok(Some(refreshed)) = self.resolver.lookup_service_route(host).await {
                let active_edges = refreshed.active_edge_count();
                self.service_router.put_route(refreshed.clone());
                refreshed
                    .revision(revision_id)
                    .map(|rev| (rev.clone(), active_edges))
            } else {
                None
            };
        if refreshed_rev.is_some() {
            leader_guard.mark_ready();
        }
        drop(leader_guard);
        refreshed_rev
    }

    pub(crate) fn effective_resume_signing_secret(&self) -> &str {
        self.config
            .preview_signing_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.config
                    .control_api_token
                    .as_deref()
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(self.ephemeral_resume_secret.as_str())
    }

    fn step_drain_barrier(
        &self,
        event: mabox_core::fsm::tunnel::DrainBarrierEvent,
    ) -> mabox_core::fsm::tunnel::DrainBarrierState {
        let mut raw = self.drain_barrier.load(Ordering::Acquire);
        loop {
            let current = mabox_core::fsm::tunnel::DrainBarrierState::from_packed(raw);
            let (next, effect) =
                mabox_core::fsm::tunnel::DrainBarrierFsm::transition(current, event);
            match self.drain_barrier.compare_exchange_weak(
                raw,
                next.to_packed(),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if !current.draining && next.draining {
                        let _ = self.drain_tx.send(true);
                    }
                    if effect == Some(mabox_core::fsm::tunnel::DrainBarrierEffect::NotifyActiveZero)
                    {
                        self.drain_notify.notify_waiters();
                    }
                    return next;
                }
                Err(observed) => raw = observed,
            }
        }
    }
}

fn generate_ephemeral_resume_secret() -> String {
    let mut raw = [0_u8; 32];
    let _ = openssl::rand::rand_bytes(&mut raw);
    let mut out = String::with_capacity(64);
    for b in raw {
        let _ = write!(out, "{b:02x}");
    }
    out
}

struct ActiveStreamGuard {
    state: Arc<EdgeProxyState>,
}

impl ActiveStreamGuard {
    fn enter(state: &Arc<EdgeProxyState>) -> Self {
        let _ = state.step_drain_barrier(mabox_core::fsm::tunnel::DrainBarrierEvent::Enter);
        Self {
            state: Arc::clone(state),
        }
    }
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        let _ = self
            .state
            .step_drain_barrier(mabox_core::fsm::tunnel::DrainBarrierEvent::Leave);
    }
}

/// Summary returned by [`EdgeProxyHandle::graceful_shutdown`] (ADR-012).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EdgeDrainReport {
    pub deregistered: bool,
    pub remaining_streams: u64,
    pub elapsed_ms: u64,
}

/// Parsed ingress target extracted from wildcard subdomain `Host` or explicit headers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedIngressTarget {
    pub sandbox_id: String,
    pub guest_port: u16,
    pub pool_hint: Option<String>,
}

/// Parses `<port>-<sandbox>.<pool>.<preview_domain>`, `<port>-<sandbox>.<preview_domain>`,
/// `<port>--<sandbox>.<preview_domain>`, or `X-Mabox-Sandbox` + `X-Mabox-Port` headers.
#[must_use]
pub fn parse_ingress_target(
    host_header: Option<&str>,
    preview_domain: &str,
    header_sandbox: Option<&str>,
    header_port: Option<&str>,
    header_pool: Option<&str>,
) -> Option<ParsedIngressTarget> {
    if let Some(raw_host) = host_header {
        let host_no_port = raw_host
            .trim()
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let domain = preview_domain
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        let suffix = format!(".{domain}");
        if !domain.is_empty()
            && let Some(prefix) = host_no_port.strip_suffix(&suffix)
        {
            let mut labels = prefix.split('.');
            let first = labels.next().unwrap_or("");
            let pool_hint = labels.next().filter(|s| !s.is_empty()).map(str::to_owned);
            // Reject deeper unexpected nesting (> 2 labels before preview_domain).
            if labels.next().is_none()
                && let Some((port, sandbox_id)) = parse_port_sandbox_label(first)
            {
                return Some(ParsedIngressTarget {
                    sandbox_id,
                    guest_port: port,
                    pool_hint,
                });
            }
        }
    }

    let sandbox = header_sandbox
        .map(str::trim)
        .filter(|s| is_valid_sandbox_id(s))?;
    let port = header_port
        .map(str::trim)
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p > 0)?;
    Some(ParsedIngressTarget {
        sandbox_id: sandbox.to_owned(),
        guest_port: port,
        pool_hint: header_pool
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    })
}

pub(crate) fn is_valid_sandbox_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && !raw.contains("..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_service_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'&' | b'?' | b'#' | b'/' | b'\\' | b'%')
        })
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && memcmp::eq(a.as_bytes(), b.as_bytes())
}

fn parse_port_sandbox_label(label: &str) -> Option<(u16, String)> {
    // Always split on the first `-`, then strip an optional second `-` (`3000--sb`
    // and `3000-my--app` both decode cleanly without mistaking `--` inside a sandbox ID).
    let (port_str, after_dash) = label.split_once('-')?;
    let port = port_str.parse::<u16>().ok()?;
    let sandbox_raw = after_dash.strip_prefix('-').unwrap_or(after_dash);
    if port == 0 || !is_valid_sandbox_id(sandbox_raw) {
        return None;
    }
    Some((port, sandbox_raw.to_owned()))
}

/// Running handle for an async edge ingress proxy listening on public HTTP/WS/VNC
/// and worker reverse-tunnel sockets.
pub struct EdgeProxyHandle {
    public_addr: SocketAddr,
    tunnel_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    state: Arc<EdgeProxyState>,
    public_stop_tx: watch::Sender<bool>,
    hb_stop_tx: watch::Sender<bool>,
    hb_task: AsyncMutex<Option<tokio::task::JoinHandle<()>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl EdgeProxyHandle {
    /// Spawns the edge proxy listeners on the current Tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] when either listener fails to bind.
    #[allow(clippy::too_many_lines)]
    pub async fn bind(
        public_bind: SocketAddr,
        tunnel_bind: SocketAddr,
        config: EdgeProxyConfig,
        resolver: Arc<dyn EdgeRouteResolver>,
    ) -> Result<Self, ProxyError> {
        let public_listener = TcpListener::bind(public_bind).await?;
        let tunnel_listener = TcpListener::bind(tunnel_bind).await?;
        let metrics_listener = match config.metrics_bind {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let public_addr = public_listener.local_addr()?;
        let tunnel_addr = tunnel_listener.local_addr()?;
        let metrics_addr = match metrics_listener.as_ref() {
            Some(listener) => Some(listener.local_addr()?),
            None => None,
        };
        let release_id = std::env::var("MABOX_RELEASE_ID")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());

        let route_cache_capacity = config.route_cache_capacity.max(1);
        let route_cache_ttl = config.route_cache_ttl;
        let (drain_tx, _drain_rx) = watch::channel(false);
        let state = Arc::new(EdgeProxyState {
            config,
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver,
            route_cache: ShardedAdmissionCache::new(
                route_cache_capacity,
                DEFAULT_ROUTE_CACHE_SHARDS,
            ),
            service_router: Arc::new(ServiceRouter::new(route_cache_ttl, route_cache_capacity)),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id,
            ephemeral_resume_secret: generate_ephemeral_resume_secret(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx,
        });
        let (public_stop_tx, mut public_shutdown) = watch::channel(false);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // Instant worker-to-Edge FRAME_REPLICA_DRAINING invalidation loop (ADR-014 §3.3).
        let drain_state = Arc::clone(&state);
        let mut drain_shutdown = shutdown_rx.clone();
        let mut replica_drains = state.tunnels.subscribe_replica_drains();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = drain_shutdown.changed() => break,
                    event = replica_drains.recv() => {
                        if let Ok(sandbox_id) = event {
                            let _ = drain_state.service_router.mark_replica_draining(&sandbox_id);
                            let _ = drain_state.preview_pool.mark_draining(&sandbox_id);
                        }
                    }
                }
            }
        });

        let tunnel_state = Arc::clone(&state);
        let mut tunnel_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tunnel_shutdown.changed() => break,
                    accepted = tunnel_listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let st = Arc::clone(&tunnel_state);
                        tokio::spawn(async move {
                            let _ = st.tunnels.accept_worker_stream(
                                stream,
                                st.config.node_registration_token.as_deref(),
                                Some(st.config.pool.as_str()),
                            ).await;
                        });
                    }
                }
            }
        });

        let public_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = public_shutdown.changed() => break,
                    accepted = public_listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let st = Arc::clone(&public_state);
                        tokio::spawn(async move {
                            handle_public_connection(stream, peer_addr, st).await;
                        });
                    }
                }
            }
        });

        if let Some(metrics_listener) = metrics_listener {
            let metrics_state = Arc::clone(&state);
            let mut metrics_shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = metrics_shutdown.changed() => break,
                        accepted = metrics_listener.accept() => {
                            let Ok((stream, _)) = accepted else {
                                continue;
                            };
                            let _ = stream.set_nodelay(true);
                            let st = Arc::clone(&metrics_state);
                            tokio::spawn(async move {
                                handle_internal_metrics_connection(stream, st).await;
                            });
                        }
                    }
                }
            });
        }

        let (hb_stop_tx, mut hb_stop_rx) = watch::channel(false);
        let hb_handle = if let Some(reg) = state.config.registration.clone() {
            let hb_state = Arc::clone(&state);
            let mut hb_shutdown = shutdown_rx;
            let control_reg_token = hb_state
                .config
                .control_registration_token
                .clone()
                .or_else(|| hb_state.config.node_registration_token.clone());
            let initial_report = EdgeHeartbeatReport {
                edge_id: reg.edge_id.clone(),
                pool: hb_state.config.pool.clone(),
                tunnel_addr: reg.advertise_tunnel_addr.clone(),
                public_addr: reg.advertise_public_addr.clone(),
                connected_workers: 0,
                now_unix_ms: unix_now_ms(),
                registration_token: control_reg_token.clone(),
                release_id: hb_state.release_id.clone(),
                draining: false,
            };
            if let Err(err) = hb_state.resolver.register_edge(&initial_report).await {
                eprintln!("mabox-edge-proxy initial register_edge failed: {err}");
            }
            Some(tokio::spawn(async move {
                let interval = reg.heartbeat_interval.max(Duration::from_millis(200));
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = hb_stop_rx.changed() => break,
                        _ = hb_shutdown.changed() => {
                            if !hb_state.drain_snapshot().draining
                                && let Err(err) = hb_state
                                    .resolver
                                    .deregister_edge(&reg.edge_id, control_reg_token.as_deref())
                                    .await
                            {
                                eprintln!("mabox-edge-proxy deregister_edge failed: {err}");
                            }
                            break;
                        }
                        _ = ticker.tick() => {
                            if hb_state.drain_snapshot().draining {
                                break;
                            }
                            let report = EdgeHeartbeatReport {
                                edge_id: reg.edge_id.clone(),
                                pool: hb_state.config.pool.clone(),
                                tunnel_addr: reg.advertise_tunnel_addr.clone(),
                                public_addr: reg.advertise_public_addr.clone(),
                                connected_workers: u64::try_from(hb_state.tunnels.connected_nodes().len())
                                    .unwrap_or(u64::MAX),
                                now_unix_ms: unix_now_ms(),
                                registration_token: control_reg_token.clone(),
                                release_id: hb_state.release_id.clone(),
                                draining: false,
                            };
                            if let Err(err) = hb_state.resolver.register_edge(&report).await {
                                eprintln!("mabox-edge-proxy register_edge heartbeat failed: {err}");
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        Ok(Self {
            public_addr,
            tunnel_addr,
            metrics_addr,
            state,
            public_stop_tx,
            hb_stop_tx,
            hb_task: AsyncMutex::new(hb_handle),
            shutdown_tx,
        })
    }

    /// Public HTTP/WebSocket/VNC/PTY/CONNECT listener address.
    #[must_use]
    pub const fn public_addr(&self) -> SocketAddr {
        self.public_addr
    }

    /// Worker outbound reverse-tunnel listener address.
    #[must_use]
    pub const fn tunnel_addr(&self) -> SocketAddr {
        self.tunnel_addr
    }

    /// Dedicated internal/admin Prometheus metrics listener address, if configured.
    #[must_use]
    pub const fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    /// Returns the lock-free worker reverse-tunnel registry.
    #[must_use]
    pub fn tunnel_registry(&self) -> Arc<EdgeTunnelRegistry> {
        Arc::clone(&self.state.tunnels)
    }

    /// Returns the Serverless Service router, cache, and tenant Keep-Alive pool.
    #[must_use]
    pub fn service_router(&self) -> Arc<ServiceRouter> {
        Arc::clone(&self.state.service_router)
    }

    /// Returns the tenant-scoped upstream Keep-Alive pool for direct sandbox preview ingress.
    #[must_use]
    pub fn preview_keep_alive_pool(&self) -> &TenantKeepAlivePool<MuxStream> {
        &self.state.preview_pool
    }

    /// Returns a lock-free snapshot of proxy metrics.
    #[must_use]
    pub fn stats(&self) -> EdgeProxyStatsSnapshot {
        self.state.stats.snapshot()
    }

    /// Returns whether this edge proxy replica is currently draining.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.state.drain_snapshot().draining
    }

    /// Returns the live count of non-probe public streams currently being served.
    #[must_use]
    pub fn active_streams(&self) -> u64 {
        self.state.drain_snapshot().active
    }

    /// Starts a non-blocking background OTLP/HTTP JSON `/v1/metrics` exporter
    /// emitting `process_resident_memory_bytes`, `process_open_fds`, and
    /// `mabox_edge_*` gauges/counters.
    ///
    /// # Errors
    ///
    /// Returns an error if `config.metrics_endpoint` is not a valid HTTP(S) URL.
    pub fn start_otlp_metrics_exporter(
        &self,
        config: EdgeOtlpMetricsConfig,
    ) -> Result<EdgeOtlpMetricsExporterHandle, String> {
        let parsed = ParsedEdgeOtlpUrl::parse(&config.metrics_endpoint)?;
        let state = Arc::clone(&self.state);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let interval = config.export_interval.max(Duration::from_millis(50));

        let join = std::thread::Builder::new()
            .name("mabox-edge-otlp-metrics".to_owned())
            .spawn(move || {
                let mut next_tick = Instant::now();
                while !stop_flag.load(Ordering::SeqCst) {
                    if Instant::now() >= next_tick {
                        let workers = state.tunnels.connected_nodes().len();
                        let payload = state.stats.otlp_metrics_json_payload(
                            &config.service_name,
                            &config.host_name,
                            &state.config.pool,
                            workers,
                        );
                        let _ = post_edge_otlp_json(&parsed, &config.headers, payload.as_bytes());
                        next_tick = Instant::now() + interval;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                let workers = state.tunnels.connected_nodes().len();
                let payload = state.stats.otlp_metrics_json_payload(
                    &config.service_name,
                    &config.host_name,
                    &state.config.pool,
                    workers,
                );
                let _ = post_edge_otlp_json(&parsed, &config.headers, payload.as_bytes());
            })
            .map_err(|err| format!("spawn edge OTLP metrics exporter: {err}"))?;

        Ok(EdgeOtlpMetricsExporterHandle {
            stop,
            join: Some(join),
        })
    }

    /// Starts the background OTLP/HTTP JSON metrics exporter when
    /// `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` or `OTEL_EXPORTER_OTLP_ENDPOINT`
    /// is configured in the environment.
    #[must_use]
    pub fn start_otlp_metrics_exporter_from_env(
        &self,
        default_service_name: &str,
    ) -> Option<EdgeOtlpMetricsExporterHandle> {
        let cfg = EdgeOtlpMetricsConfig::from_env(default_service_name)?;
        match self.start_otlp_metrics_exporter(cfg) {
            Ok(handle) => Some(handle),
            Err(err) => {
                tracing::warn!(error = %err, "disabling edge OTLP metrics export");
                None
            }
        }
    }

    /// Returns the live count of client sockets currently parked in proxy memory.
    #[must_use]
    pub fn parked_connections(&self) -> u64 {
        self.state.stats.parked_connections.load(Ordering::Acquire)
    }

    /// Transitions `/readyz` immediately to `503 Service Unavailable` while
    /// keeping `/healthz` healthy and existing streams/tunnels alive (ADR-012).
    pub fn begin_drain(&self) {
        let _ = self
            .state
            .step_drain_barrier(mabox_core::fsm::tunnel::DrainBarrierEvent::BeginDrain);
    }

    /// Executes the ADR-012 two-phase zero-drop edge drain:
    /// 1. Flips `/readyz` to `503` and immediately deregisters from control plane
    ///    so workers stop routing new sessions here while keeping existing tunnels alive.
    /// 2. Waits `lb_drain_delay` for load-balancer endpoint removal.
    /// 3. Stops accepting new public connections and waits up to `stream_drain_timeout`
    ///    for active HTTP/WS/PTY/noVNC/agent streams to finish cleanly.
    /// 4. Stops reverse-tunnel listener and background heartbeat tasks.
    pub async fn graceful_shutdown(
        &self,
        lb_drain_delay: Duration,
        stream_drain_timeout: Duration,
    ) -> EdgeDrainReport {
        let started = Instant::now();
        self.begin_drain();

        // Stop and await the heartbeat task BEFORE calling `DELETE /v1/edge/{id}`
        // so an in-flight heartbeat can never resurrect this draining edge.
        let _ = self.hb_stop_tx.send(true);
        if let Some(hb_task) = self.hb_task.lock().await.take() {
            let _ = hb_task.await;
        }

        let deregistered = if let Some(reg) = self.state.config.registration.as_ref() {
            let token = self
                .state
                .config
                .control_registration_token
                .as_deref()
                .or(self.state.config.node_registration_token.as_deref());
            self.state
                .resolver
                .deregister_edge(&reg.edge_id, token)
                .await
                .is_ok()
        } else {
            false
        };

        if !lb_drain_delay.is_zero() {
            tokio::time::sleep(lb_drain_delay).await;
        }

        // Stop accepting new public connections while preserving live worker
        // reverse tunnels until all active client streams finish.
        let _ = self.public_stop_tx.send(true);

        if !stream_drain_timeout.is_zero() {
            let deadline = tokio::time::Instant::now() + stream_drain_timeout;
            while !self.state.drain_snapshot().is_drained() {
                let notified = self.state.drain_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.state.drain_snapshot().is_drained() {
                    break;
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    break;
                }
            }
        }

        let remaining_streams = self.state.drain_snapshot().active;
        let _ = self.shutdown_tx.send(true);
        EdgeDrainReport {
            deregistered,
            remaining_streams,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Stops both accept loops immediately.
    pub fn shutdown(&self) {
        self.begin_drain();
        let _ = self.public_stop_tx.send(true);
        let _ = self.shutdown_tx.send(true);
    }

    /// Stops both accept loops and explicitly awaits control-plane deregistration
    /// so scale-in removes this edge immediately instead of waiting for heartbeat TTL.
    pub async fn shutdown_and_deregister(&self) {
        self.begin_drain();
        let _ = self.hb_stop_tx.send(true);
        if let Some(hb_task) = self.hb_task.lock().await.take() {
            let _ = hb_task.await;
        }
        self.shutdown();
        if let Some(reg) = &self.state.config.registration {
            let token = self
                .state
                .config
                .control_registration_token
                .as_deref()
                .or(self.state.config.node_registration_token.as_deref());
            let _ = self
                .state
                .resolver
                .deregister_edge(&reg.edge_id, token)
                .await;
        }
    }
}

impl Drop for EdgeProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn extract_bearer_from_headers(headers: &[httparse::Header<'_>]) -> Option<String> {
    for hdr in headers {
        if hdr.name.eq_ignore_ascii_case("authorization") {
            let val = String::from_utf8_lossy(hdr.value);
            let trimmed = val.trim();
            if let Some(bearer) = trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
            {
                let token = bearer.trim();
                if !token.is_empty() {
                    return Some(token.to_owned());
                }
            }
        }
    }
    None
}

async fn handle_internal_metrics_connection(mut client: TcpStream, state: Arc<EdgeProxyState>) {
    let Ok(Some(InitialPublicConnection::Http(head_bytes, _))) =
        read_initial_protocol_or_http_head(&mut client).await
    else {
        return;
    };
    let mut headers_storage = [httparse::EMPTY_HEADER; MAX_INGRESS_HEADERS];
    let mut req = httparse::Request::new(&mut headers_storage);
    let Ok(httparse::Status::Complete(_)) = req.parse(&head_bytes) else {
        let _ =
            send_simple_response(&mut client, 400, "Bad Request", "malformed HTTP request").await;
        return;
    };
    let method = req.method.unwrap_or("GET");
    let path = req.path.unwrap_or("/");
    if method == "GET" && matches!(path, "/metrics" | "/_mabox/metrics") {
        let workers = state.tunnels.connected_nodes().len();
        let body = state.stats.render_prometheus(&state.config.pool, workers);
        let _ = send_prometheus_response_with_connection(&mut client, &body, false).await;
    } else {
        let _ = send_json_response(&mut client, 404, "Not Found", r#"{"error":"not found"}"#).await;
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_public_connection(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<EdgeProxyState>,
) {
    let mut current = match read_initial_protocol_or_http_head(&mut client).await {
        Ok(Some(InitialPublicConnection::Http(head, leftover))) => (head, leftover),
        Ok(Some(InitialPublicConnection::Postgres(prefix))) => {
            let _stream_guard = ActiveStreamGuard::enter(&state);
            handle_direct_postgres_connection(client, &prefix, state).await;
            return;
        }
        Ok(None) | Err(()) => return,
    };

    let mut drain_rx = state.subscribe_drain();
    for req_idx in 0..MAX_CLIENT_KEEPALIVE_REQUESTS {
        let (head_bytes, leftover) = current;
        state.stats.requests_total.fetch_add(1, Ordering::Relaxed);

        let mut headers_storage = [httparse::EMPTY_HEADER; MAX_INGRESS_HEADERS];
        let mut req = httparse::Request::new(&mut headers_storage);
        let Ok(httparse::Status::Complete(_)) = req.parse(&head_bytes) else {
            let _ = send_simple_response(&mut client, 400, "Bad Request", "malformed HTTP request")
                .await;
            return;
        };

        let method = req.method.unwrap_or("GET");
        let path = req.path.unwrap_or("/");
        let http_version = req.version.unwrap_or(1);
        let req_wants_keep_alive = client_wants_keep_alive(http_version, req.headers)
            && !state.is_draining()
            && req_idx + 1 < MAX_CLIENT_KEEPALIVE_REQUESTS;

        if method == "GET" && matches!(path, "/healthz" | "/readyz" | "/version") {
            let workers = state.tunnels.connected_nodes().len();
            let barrier = state.drain_snapshot();
            let draining = barrier.draining;
            let active_streams = barrier.active;
            let pool_json = serde_json::to_string(&state.config.pool)
                .unwrap_or_else(|_| "\"default\"".to_owned());
            let release_json = serde_json::to_string(&state.release_id)
                .unwrap_or_else(|_| "\"unknown\"".to_owned());
            if path == "/readyz" && draining {
                let body = format!(
                    "{{\"status\":\"draining\",\"ready\":false,\"draining\":true,\"pool\":{pool_json},\"release_id\":{release_json},\"connected_workers\":{workers},\"active_streams\":{active_streams}}}"
                );
                let _ = send_json_response(&mut client, 503, "Service Unavailable", &body).await;
                return;
            }
            let body = format!(
                "{{\"status\":\"ok\",\"ready\":{},\"draining\":{draining},\"pool\":{pool_json},\"release_id\":{release_json},\"connected_workers\":{workers},\"active_streams\":{active_streams}}}",
                !draining
            );
            let keep = req_wants_keep_alive && !draining;
            if send_json_response_with_connection(&mut client, 200, "OK", &body, keep)
                .await
                .is_err()
                || !keep
            {
                return;
            }
            let Some(next) = await_next_keepalive_head(&mut client, leftover, &mut drain_rx).await
            else {
                return;
            };
            current = next;
            continue;
        }

        if method == "GET" && matches!(path, "/metrics" | "/_mabox/metrics") {
            let expected_api = state
                .config
                .control_api_token
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty());
            let presented_bearer = extract_bearer_from_headers(req.headers);
            let bearer_matches = matches!(
                (expected_api, presented_bearer.as_deref()),
                (Some(expected), Some(presented)) if constant_time_str_eq(presented, expected)
            );
            if !mabox_core::fsm::service::evaluate_edge_public_metrics_access(
                expected_api.is_some(),
                bearer_matches,
            ) {
                state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
                let _ = send_json_response(
                    &mut client,
                    401,
                    "Unauthorized",
                    r#"{"error":"unauthorized: metrics endpoint requires bearer token or dedicated internal metrics listener"}"#,
                )
                .await;
                return;
            }
            let workers = state.tunnels.connected_nodes().len();
            let body = state.stats.render_prometheus(&state.config.pool, workers);
            let keep = req_wants_keep_alive;
            if send_prometheus_response_with_connection(&mut client, &body, keep)
                .await
                .is_err()
                || !keep
            {
                return;
            }
            let Some(next) = await_next_keepalive_head(&mut client, leftover, &mut drain_rx).await
            else {
                return;
            };
            current = next;
            continue;
        }

        let stream_guard = ActiveStreamGuard::enter(&state);

        let mut host_header: Option<String> = None;
        let mut header_sandbox: Option<String> = None;
        let mut header_port: Option<String> = None;
        let mut header_pool: Option<String> = None;
        let mut token_header: Option<String> = None;
        let mut agent_token_header: Option<String> = None;
        let mut auth_bearer: Option<String> = None;
        let mut cookie_header: Option<String> = None;
        let mut forwarded_proto: Option<String> = None;
        let mut content_length: Option<usize> = None;
        let mut has_content_length = false;
        let mut has_transfer_encoding = false;
        let mut invalid_framing = false;
        let mut is_chunked = false;
        let mut is_websocket_upgrade = false;
        let mut ws_key: Option<String> = None;
        let mut ws_protocols: Option<String> = None;
        let mut range_header: Option<String> = None;

        for hdr in req.headers.iter() {
            let val = String::from_utf8_lossy(hdr.value).trim().to_owned();
            if hdr.name.eq_ignore_ascii_case("host") {
                host_header = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("x-mabox-sandbox") {
                header_sandbox = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("x-mabox-port") {
                header_port = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("x-mabox-pool") {
                header_pool = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("x-mabox-preview-token") {
                token_header = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("x-mabox-agent-token") {
                agent_token_header = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("authorization") {
                if let Some(bearer) = val
                    .strip_prefix("Bearer ")
                    .or_else(|| val.strip_prefix("bearer "))
                {
                    auth_bearer = Some(bearer.trim().to_owned());
                }
            } else if hdr.name.eq_ignore_ascii_case("cookie") {
                match &mut cookie_header {
                    Some(existing) => {
                        existing.push_str("; ");
                        existing.push_str(&val);
                    }
                    None => cookie_header = Some(val),
                }
            } else if hdr.name.eq_ignore_ascii_case("x-forwarded-proto") {
                forwarded_proto = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("content-length") {
                if let Ok(parsed) = val.parse::<usize>() {
                    if has_content_length && content_length != Some(parsed) {
                        invalid_framing = true;
                    } else {
                        has_content_length = true;
                        content_length = Some(parsed);
                    }
                } else {
                    invalid_framing = true;
                }
            } else if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
                if has_transfer_encoding {
                    invalid_framing = true;
                }
                has_transfer_encoding = true;
                match parse_transfer_encoding_chunked(&val) {
                    Ok(true) => is_chunked = true,
                    Ok(false) | Err(_) => invalid_framing = true,
                }
            } else if hdr.name.eq_ignore_ascii_case("upgrade")
                && val.eq_ignore_ascii_case("websocket")
            {
                is_websocket_upgrade = true;
            } else if hdr.name.eq_ignore_ascii_case("sec-websocket-key") {
                ws_key = Some(val);
            } else if hdr.name.eq_ignore_ascii_case("sec-websocket-protocol") {
                match &mut ws_protocols {
                    Some(existing) => {
                        existing.push_str(", ");
                        existing.push_str(&val);
                    }
                    None => ws_protocols = Some(val),
                }
            } else if hdr.name.eq_ignore_ascii_case("range") {
                range_header = Some(val);
            }
        }

        // Reject conflicting duplicate Content-Length or simultaneous Content-Length +
        // Transfer-Encoding (CL.TE / TE.CL HTTP request smuggling).
        if invalid_framing || (has_content_length && has_transfer_encoding) {
            let _ = send_simple_response(
                &mut client,
                400,
                "Bad Request",
                "invalid or conflicting Content-Length / Transfer-Encoding headers",
            )
            .await;
            return;
        }

        // Zero-DB Edge Data-Plane guest-agent endpoints (strictly isolated from browser preview auth).
        if path.starts_with("/_mabox/agent/") {
            crate::edge_agent::handle_agent_request(
                client,
                method,
                path,
                crate::edge_agent::AgentRequestHeaders {
                    auth_bearer,
                    agent_token_header,
                    content_length,
                    is_chunked,
                    is_websocket_upgrade,
                    ws_key,
                    ws_protocols,
                    range: range_header,
                },
                leftover,
                state,
            )
            .await;
            return;
        }

        let is_connect = method.eq_ignore_ascii_case("CONNECT");
        let (target, effective_path, path_proxy_prefix) = if is_connect {
            (
                parse_connect_authority(path, header_pool.as_deref()),
                path.to_owned(),
                None,
            )
        } else if let Some(host_target) = parse_ingress_target(
            host_header.as_deref(),
            &state.config.preview_domain,
            header_sandbox.as_deref(),
            header_port.as_deref(),
            header_pool.as_deref(),
        ) {
            (Some(host_target), path.to_owned(), None)
        } else if let Some((path_target, stripped_path)) =
            parse_path_proxy_target(path, header_pool.as_deref())
        {
            let prefix = format!(
                "/_mabox/proxy/{}/{}",
                path_target.sandbox_id, path_target.guest_port
            );
            (Some(path_target), stripped_path, Some(prefix))
        } else {
            (None, path.to_owned(), None)
        };
        let Some(target) = target else {
            if !is_connect && let Some(raw_host) = host_header.as_deref() {
                match handle_service_http_request(
                    &mut client,
                    &state,
                    ServiceHttpRequestContext {
                        method,
                        path,
                        host: raw_host,
                        headers: req.headers,
                        leftover: &leftover,
                        auth_bearer: auth_bearer.as_deref(),
                        token_header: token_header.as_deref(),
                        cookie_header: cookie_header.as_deref(),
                        forwarded_proto: forwarded_proto.as_deref(),
                        peer_addr,
                        content_length,
                        is_chunked,
                        is_websocket_upgrade,
                        client_keep_alive: req_wants_keep_alive,
                    },
                )
                .await
                {
                    ServiceHandleOutcome::NotMatched => {}
                    ServiceHandleOutcome::HandledClose => return,
                    ServiceHandleOutcome::HandledKeepAlive(next_leftover) => {
                        drop(stream_guard);
                        let Some(next) =
                            await_next_keepalive_head(&mut client, next_leftover, &mut drain_rx)
                                .await
                        else {
                            return;
                        };
                        current = next;
                        continue;
                    }
                }
            }
            let _ = send_simple_response(
                &mut client,
                404,
                "Not Found",
                "missing or unrecognized sandbox ingress host (<port>-<sandbox>.<pool>.<domain>), service domain, or /_mabox/proxy/<sandbox>/<port>/...",
            )
            .await;
            return;
        };

        if state.config.blocked_ports.contains(&target.guest_port) {
            let _ =
                send_simple_response(&mut client, 403, "Forbidden", "target port is blocked").await;
            return;
        }
        if let Some(pool_hint) = target.pool_hint.as_deref()
            && pool_hint != state.config.pool
        {
            let _ = send_simple_response(
                &mut client,
                421,
                "Misdirected Request",
                "sandbox pool does not match this edge proxy pool",
            )
            .await;
            return;
        }

        // Strict HMAC-SHA256 preview auth + browser query-to-host-only-cookie upgrade.
        let (query_token, cleaned_path) = if is_connect {
            (None, effective_path)
        } else {
            extract_and_strip_query_token(&effective_path)
        };
        let mut verified_tenant: Option<String> = None;
        if let Some(secret) = state.config.preview_signing_secret.as_deref()
            && !secret.is_empty()
            && !state.config.public_ports.contains(&target.guest_port)
        {
            let cookie_token = cookie_header
                .as_deref()
                .and_then(|raw| extract_cookie(raw, PREVIEW_COOKIE_NAME));
            let candidate = query_token
                .as_deref()
                .or(token_header.as_deref())
                .or(auth_bearer.as_deref())
                .or(cookie_token.as_deref());

            let Some(token) = candidate else {
                state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
                let _ = send_simple_response(
                    &mut client,
                    401,
                    "Unauthorized",
                    "missing mabox preview token",
                )
                .await;
                return;
            };

            let now_s = unix_now_s();
            match verify_preview_token(
                secret,
                token,
                &target.sandbox_id,
                target.guest_port,
                Some(state.config.pool.as_str()),
                now_s,
            ) {
                Ok(claims) => {
                    verified_tenant = Some(claims.tenant);
                }
                Err(err) => {
                    state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
                    let msg = match err {
                        PreviewTokenError::Expired => "preview token expired",
                        _ => "invalid or mismatched preview token",
                    };
                    let _ = send_simple_response(&mut client, 403, "Forbidden", msg).await;
                    return;
                }
            }

            // Browser navigation carrying ?mabox_token=... upgrades to a strictly
            // host-scoped HttpOnly cookie (NO Domain= attribute!) and strips the
            // secret from the address bar and Referer headers.
            if query_token.is_some()
                && !is_connect
                && !is_websocket_upgrade
                && matches!(method, "GET" | "HEAD")
            {
                let secure = state.config.secure_cookies
                    || forwarded_proto
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case("https"));
                let (redirect_location, cookie_path) = match path_proxy_prefix.as_deref() {
                    Some(prefix) => (format!("{prefix}{cleaned_path}"), prefix),
                    None => (cleaned_path.clone(), "/"),
                };
                let _ = send_cookie_redirect(
                    &mut client,
                    &redirect_location,
                    cookie_path,
                    token,
                    secure,
                )
                .await;
                return;
            }
        }

        if is_connect || is_websocket_upgrade {
            let (mut mux_stream, resolved_route) = match open_sandbox_stream_with_route_info(
                &state,
                &target,
                verified_tenant.as_deref(),
            )
            .await
            {
                Ok(opened) => opened,
                Err((status, reason, msg)) => {
                    let _ = send_simple_response(&mut client, status, reason, &msg).await;
                    return;
                }
            };

            if is_connect {
                state.stats.connect_tunnels.fetch_add(1, Ordering::Relaxed);
                let ok =
                    b"HTTP/1.1 200 Connection Established\r\nX-Robots-Tag: noindex, nofollow\r\n\r\n";
                if client.write_all(ok).await.is_err() || client.flush().await.is_err() {
                    return;
                }
                if resolved_route.connection_parking.mode
                    == mabox_core::ConnectionParkingMode::Postgres
                {
                    let Ok((startup, pg_leftover)) = crate::parking::read_pg_client_startup(
                        &mut client,
                        &leftover,
                        HEADER_READ_TIMEOUT,
                    )
                    .await
                    else {
                        return;
                    };
                    let attached = crate::parking::AttachedUpstream {
                        stream: mux_stream,
                        sandbox_id: resolved_route.sandbox.clone(),
                        _lease: None,
                    };
                    let route_target = crate::parking::ParkingRouteTarget::Sandbox {
                        tenant: resolved_route.tenant.clone(),
                        target,
                    };
                    crate::parking::serve_parked_postgres(
                        &mut client,
                        attached,
                        route_target,
                        &state,
                        &resolved_route.connection_parking,
                        startup,
                        &pg_leftover,
                    )
                    .await;
                    return;
                }
                if !leftover.is_empty() && mux_stream.write_all(&leftover).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut mux_stream).await;
                return;
            }

            state
                .stats
                .websocket_upgrades
                .fetch_add(1, Ordering::Relaxed);
            let rewritten_head = build_upstream_request_head(
                method,
                &cleaned_path,
                http_version,
                req.headers,
                &target,
                &state.config,
                host_header.as_deref(),
                forwarded_proto.as_deref(),
                peer_addr,
                true,
            );
            if resolved_route.connection_parking.mode
                == mabox_core::ConnectionParkingMode::WebsocketHibernation
            {
                let attached = crate::parking::AttachedUpstream {
                    stream: mux_stream,
                    sandbox_id: resolved_route.sandbox.clone(),
                    _lease: None,
                };
                let route_target = crate::parking::ParkingRouteTarget::Sandbox {
                    tenant: resolved_route.tenant.clone(),
                    target,
                };
                crate::parking::serve_hibernating_websocket(
                    &mut client,
                    attached,
                    route_target,
                    &state,
                    &resolved_route.connection_parking,
                    &rewritten_head,
                    &leftover,
                )
                .await;
                return;
            }
            if mux_stream.write_all(&rewritten_head).await.is_err() {
                let _ =
                    send_simple_response(&mut client, 502, "Bad Gateway", "upstream write failed")
                        .await;
                return;
            }
            if !leftover.is_empty() && mux_stream.write_all(&leftover).await.is_err() {
                let _ = send_simple_response(
                    &mut client,
                    502,
                    "Bad Gateway",
                    "upstream body write failed",
                )
                .await;
                return;
            }
            let _ = mux_stream.flush().await;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut mux_stream).await;
            return;
        }

        // Standard non-WebSocket HTTP/1.1 direct sandbox preview exchange with
        // tenant-scoped upstream Keep-Alive pool + stale-connection retry.
        let rewritten_head = build_upstream_request_head_with_connection(
            method,
            &cleaned_path,
            1,
            req.headers,
            &target,
            &state.config,
            host_header.as_deref(),
            forwarded_proto.as_deref(),
            peer_addr,
            false,
            true,
        );
        let req_body_fully_buffered =
            !is_chunked && content_length.is_none_or(|cl| cl <= leftover.len());
        let (req_body_prefix, pipelined_after_body) =
            split_buffered_request_body(&leftover, content_length, is_chunked);

        let mut exchange_outcome: Option<HttpExchangeOutcome> = None;
        for attempt in 0..2 {
            let allow_pool = attempt == 0;
            let (mut mux_stream, resolved_route, reused) =
                match open_sandbox_stream_with_route_info_pooled(
                    &state,
                    &target,
                    verified_tenant.as_deref(),
                    allow_pool,
                )
                .await
                {
                    Ok(opened) => opened,
                    Err((status, reason, msg)) => {
                        let _ = send_simple_response(&mut client, status, reason, &msg).await;
                        return;
                    }
                };
            let can_retry_stale = reused && attempt == 0 && req_body_fully_buffered;

            if write_request_prefix(&mut mux_stream, &rewritten_head, req_body_prefix)
                .await
                .is_err()
            {
                if can_retry_stale {
                    continue;
                }
                let _ =
                    send_simple_response(&mut client, 502, "Bad Gateway", "upstream write failed")
                        .await;
                return;
            }

            let req_body = if is_chunked {
                RequestBodySpec::Chunked(&leftover)
            } else if let Some(total) = content_length {
                RequestBodySpec::ContentLength {
                    total,
                    buffered: req_body_prefix.len(),
                    pipelined_after_body,
                }
            } else {
                RequestBodySpec::Empty {
                    pipelined_after_body,
                }
            };
            let outcome = proxy_http_exchange_keepalive(
                &mut client,
                &mut mux_stream,
                HttpExchangeSpec {
                    method,
                    req_body,
                    client_keep_alive: req_wants_keep_alive,
                    try_upstream_keep_alive: true,
                    allow_stale_retry: can_retry_stale,
                },
            )
            .await;

            if !outcome.got_first_response_byte && can_retry_stale {
                continue;
            }
            if outcome.upstream_reusable
                && let Some(node_id) = resolved_route.assigned_node.as_deref()
            {
                let pool_key = TenantPoolKey::new(
                    resolved_route.tenant.clone(),
                    format!("{node_id}:{}", target.guest_port),
                    resolved_route.sandbox.clone(),
                );
                state.preview_pool.checkin(pool_key, mux_stream);
            }
            exchange_outcome = Some(outcome);
            break;
        }

        let Some(outcome) = exchange_outcome else {
            return;
        };
        if !outcome.client_reusable {
            return;
        }
        drop(stream_guard);
        let Some(next) =
            await_next_keepalive_head(&mut client, outcome.client_leftover, &mut drain_rx).await
        else {
            return;
        };
        current = next;
    }
}

enum ServiceHandleOutcome {
    NotMatched,
    HandledClose,
    HandledKeepAlive(Vec<u8>),
}

struct ServiceHttpRequestContext<'a> {
    method: &'a str,
    path: &'a str,
    host: &'a str,
    headers: &'a [httparse::Header<'a>],
    leftover: &'a [u8],
    auth_bearer: Option<&'a str>,
    token_header: Option<&'a str>,
    cookie_header: Option<&'a str>,
    forwarded_proto: Option<&'a str>,
    peer_addr: SocketAddr,
    content_length: Option<usize>,
    is_chunked: bool,
    is_websocket_upgrade: bool,
    client_keep_alive: bool,
}

#[allow(clippy::too_many_lines)]
async fn handle_service_http_request(
    client: &mut TcpStream,
    state: &Arc<EdgeProxyState>,
    ctx: ServiceHttpRequestContext<'_>,
) -> ServiceHandleOutcome {
    let route = if let Some(cached) = state.service_router.get_cached_route(ctx.host) {
        cached
    } else {
        match state.resolver.lookup_service_route(ctx.host).await {
            Ok(Some(fetched)) => {
                state.service_router.put_route(fetched.clone());
                Arc::new(fetched)
            }
            Ok(None) => return ServiceHandleOutcome::NotMatched,
            Err(err) => {
                let _ = send_simple_response(
                    client,
                    502,
                    "Bad Gateway",
                    &format!("service route lookup failed: {err}"),
                )
                .await;
                return ServiceHandleOutcome::HandledClose;
            }
        }
    };

    if route.pool != state.config.pool {
        let _ = send_simple_response(
            client,
            421,
            "Misdirected Request",
            "service pool does not match this edge proxy pool",
        )
        .await;
        return ServiceHandleOutcome::HandledClose;
    }

    if let Err((status, reason, msg)) = verify_service_request_auth(state, &route, &ctx) {
        state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
        let _ = send_simple_response(client, status, reason, msg).await;
        return ServiceHandleOutcome::HandledClose;
    }

    let roll =
        u8::try_from(state.service_roll_cursor.fetch_add(1, Ordering::Relaxed) % 100).unwrap_or(0);
    let Some(revision_id) = select_revision_by_weight(&route.traffic, roll) else {
        let _ = send_simple_response(
            client,
            503,
            "Service Unavailable",
            "service has no active traffic targets",
        )
        .await;
        return ServiceHandleOutcome::HandledClose;
    };
    let Some(mut revision) = route.revision(revision_id).cloned() else {
        let _ = send_simple_response(
            client,
            503,
            "Service Unavailable",
            "selected service revision metadata is unavailable",
        )
        .await;
        return ServiceHandleOutcome::HandledClose;
    };

    if let Err(reason) = crate::service_router::validate_shared_tenancy_cache_salt(
        route.tenancy_mode,
        route.tenant_cache_salt.as_deref(),
    ) {
        let _ = send_simple_response(client, 403, "Forbidden", reason).await;
        return ServiceHandleOutcome::HandledClose;
    }

    let affinity_key = extract_affinity_key(ctx.headers);
    let mut head = build_service_upstream_request_head(&route, &revision, &ctx);
    apply_tenant_cache_salt_to_head(&mut head, route.tenant_cache_salt.as_deref());

    if ctx.is_websocket_upgrade {
        let Ok((mut mux_stream, chosen_replica, lease, _)) =
            acquire_service_stream_with_cold_start(
                client,
                state,
                &route,
                revision_id,
                &mut revision,
                ctx.host,
                false,
                affinity_key,
            )
            .await
        else {
            return ServiceHandleOutcome::HandledClose;
        };
        if revision.connection_parking.mode
            == mabox_core::ConnectionParkingMode::WebsocketHibernation
        {
            state
                .stats
                .websocket_upgrades
                .fetch_add(1, Ordering::Relaxed);
            let parking_cfg = revision.connection_parking.clone();
            let attached = crate::parking::AttachedUpstream {
                stream: mux_stream,
                sandbox_id: chosen_replica.sandbox_id.clone(),
                _lease: Some(lease),
            };
            let route_target = crate::parking::ParkingRouteTarget::Service {
                tenant: route.tenant.clone(),
                service_id: route.service_id.clone(),
                revision_id: revision.revision_id.clone(),
                host: ctx.host.to_owned(),
                revision,
                last_sandbox_id: chosen_replica.sandbox_id,
                active_edge_count: route.active_edge_count(),
            };
            crate::parking::serve_hibernating_websocket(
                client,
                attached,
                route_target,
                state,
                &parking_cfg,
                &head,
                ctx.leftover,
            )
            .await;
            return ServiceHandleOutcome::HandledClose;
        }
        if mux_stream.write_all(&head).await.is_err()
            || (!ctx.leftover.is_empty() && mux_stream.write_all(ctx.leftover).await.is_err())
        {
            let _ =
                send_simple_response(client, 502, "Bad Gateway", "service upstream write failed")
                    .await;
            return ServiceHandleOutcome::HandledClose;
        }
        let _ = mux_stream.flush().await;
        state
            .stats
            .websocket_upgrades
            .fetch_add(1, Ordering::Relaxed);
        let _ = tokio::io::copy_bidirectional(client, &mut mux_stream).await;
        return ServiceHandleOutcome::HandledClose;
    }

    let req_body_fully_buffered =
        !ctx.is_chunked && ctx.content_length.is_none_or(|cl| cl <= ctx.leftover.len());
    let (req_body_prefix, pipelined_after_body) =
        split_buffered_request_body(ctx.leftover, ctx.content_length, ctx.is_chunked);

    for attempt in 0..2 {
        let allow_pool = attempt == 0;
        let Ok((mut mux_stream, chosen_replica, _lease, reused)) =
            acquire_service_stream_with_cold_start(
                client,
                state,
                &route,
                revision_id,
                &mut revision,
                ctx.host,
                allow_pool,
                affinity_key,
            )
            .await
        else {
            return ServiceHandleOutcome::HandledClose;
        };
        let can_retry_stale = reused && attempt == 0 && req_body_fully_buffered;

        if write_request_prefix(&mut mux_stream, &head, req_body_prefix)
            .await
            .is_err()
        {
            if can_retry_stale {
                continue;
            }
            let _ =
                send_simple_response(client, 502, "Bad Gateway", "service upstream write failed")
                    .await;
            return ServiceHandleOutcome::HandledClose;
        }

        let req_body = if ctx.is_chunked {
            RequestBodySpec::Chunked(ctx.leftover)
        } else if let Some(total) = ctx.content_length {
            RequestBodySpec::ContentLength {
                total,
                buffered: req_body_prefix.len(),
                pipelined_after_body,
            }
        } else {
            RequestBodySpec::Empty {
                pipelined_after_body,
            }
        };
        let outcome = proxy_http_exchange_keepalive(
            client,
            &mut mux_stream,
            HttpExchangeSpec {
                method: ctx.method,
                req_body,
                client_keep_alive: ctx.client_keep_alive,
                try_upstream_keep_alive: true,
                allow_stale_retry: can_retry_stale,
            },
        )
        .await;

        if !outcome.got_first_response_byte && can_retry_stale {
            continue;
        }
        if outcome.upstream_reusable {
            let pool_key = TenantPoolKey::new(
                route.tenant.clone(),
                revision.revision_id.clone(),
                chosen_replica.sandbox_id.clone(),
            );
            state
                .service_router
                .keep_alive_pool()
                .checkin(pool_key, mux_stream);
        }
        return if outcome.client_reusable {
            ServiceHandleOutcome::HandledKeepAlive(outcome.client_leftover)
        } else {
            ServiceHandleOutcome::HandledClose
        };
    }

    ServiceHandleOutcome::HandledClose
}

fn extract_affinity_key<'a>(headers: &[httparse::Header<'a>]) -> Option<&'a str> {
    headers.iter().find_map(|hdr| {
        if hdr
            .name
            .eq_ignore_ascii_case(crate::service_router::AFFINITY_KEY_HEADER)
        {
            std::str::from_utf8(hdr.value)
                .ok()
                .map(str::trim)
                .filter(|v| !v.is_empty())
        } else {
            None
        }
    })
}

fn apply_tenant_cache_salt_to_head(head: &mut Vec<u8>, tenant_cache_salt: Option<&str>) {
    let salt_prefix = crate::service_router::TENANT_CACHE_SALT_HEADER;
    if let Ok(text) = std::str::from_utf8(head) {
        let mut rebuilt = String::new();
        let body = text.strip_suffix("\r\n\r\n").unwrap_or(text);
        for line in body.split("\r\n") {
            match line.split_once(':') {
                Some((name, _)) if name.trim().eq_ignore_ascii_case(salt_prefix) => {}
                _ => {
                    rebuilt.push_str(line);
                    rebuilt.push_str("\r\n");
                }
            }
        }
        if let Some(salt) = tenant_cache_salt.map(str::trim).filter(|s| !s.is_empty()) {
            rebuilt.push_str(salt_prefix);
            rebuilt.push_str(": ");
            rebuilt.push_str(salt);
            rebuilt.push_str("\r\n");
        }
        rebuilt.push_str("\r\n");
        *head = rebuilt.into_bytes();
    }
}

fn build_service_upstream_request_head(
    route: &ServiceRouteInfo,
    revision: &crate::service_router::ServiceRevisionTarget,
    ctx: &ServiceHttpRequestContext<'_>,
) -> Vec<u8> {
    let mut head = Vec::with_capacity(512);
    let _ = write!(head, "{} {} HTTP/1.1\r\n", ctx.method, ctx.path);
    let mut has_host = false;
    for hdr in ctx.headers {
        if hdr.name.eq_ignore_ascii_case("x-mabox-preview-token") {
            continue;
        }
        if !ctx.is_websocket_upgrade
            && (hdr.name.eq_ignore_ascii_case("connection")
                || hdr.name.eq_ignore_ascii_case("keep-alive")
                || hdr.name.eq_ignore_ascii_case("proxy-connection"))
        {
            continue;
        }
        if hdr.name.eq_ignore_ascii_case("cookie") {
            let raw = String::from_utf8_lossy(hdr.value);
            if let Some(stripped) = strip_cookie(&raw, PREVIEW_COOKIE_NAME) {
                head.extend_from_slice(b"Cookie: ");
                head.extend_from_slice(stripped.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
            continue;
        }
        if hdr.name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        head.extend_from_slice(hdr.name.as_bytes());
        head.extend_from_slice(b": ");
        head.extend_from_slice(hdr.value);
        head.extend_from_slice(b"\r\n");
    }
    if !has_host {
        let _ = write!(head, "Host: {}\r\n", ctx.host);
    }
    if !ctx.is_websocket_upgrade {
        head.extend_from_slice(b"Connection: keep-alive\r\n");
    }
    let _ = write!(head, "X-Forwarded-For: {}\r\n", ctx.peer_addr.ip());
    if let Some(proto) = ctx.forwarded_proto {
        let _ = write!(head, "X-Forwarded-Proto: {proto}\r\n");
    }
    let _ = write!(head, "X-Mabox-Service: {}\r\n", route.service_id);
    let _ = write!(head, "X-Mabox-Revision: {}\r\n", revision.revision_id);
    head.extend_from_slice(b"\r\n");
    head
}

#[allow(clippy::too_many_arguments)]
async fn acquire_service_stream_with_cold_start(
    client: &mut TcpStream,
    state: &Arc<EdgeProxyState>,
    route: &ServiceRouteInfo,
    revision_id: &str,
    revision: &mut crate::service_router::ServiceRevisionTarget,
    host: &str,
    allow_pool: bool,
    affinity_key: Option<&str>,
) -> Result<
    (
        MuxStream,
        crate::service_router::ServiceReplicaTarget,
        crate::service_router::ReplicaLeaseGuard,
        bool,
    ),
    (),
> {
    let edge_id = state
        .config
        .registration
        .as_ref()
        .map_or("edge-local", |r| r.edge_id.as_str());
    let cold_start_budget =
        Duration::from_millis(revision.cold_start_timeout_ms.clamp(250, 15_000));
    let deadline = Instant::now() + cold_start_budget;
    let mut active_edge_count = route.active_edge_count();
    let mut attempt: u32 = 0;

    loop {
        let max_attempts = revision.replicas.len().max(1);
        match state
            .service_router
            .open_service_stream_with_retry_affinity(
                &state.tunnels,
                &route.tenant,
                revision,
                active_edge_count,
                max_attempts,
                allow_pool,
                affinity_key,
            )
            .await
        {
            Ok(opened) => return Ok(opened),
            Err(err) => {
                if Instant::now() >= deadline {
                    let _ = send_simple_response(
                        client,
                        503,
                        "Service Unavailable",
                        &format!("service replica unavailable: {err}"),
                    )
                    .await;
                    return Err(());
                }
                if let Some((updated_rev, updated_edges)) = state
                    .coalesce_service_wake_poll(
                        &route.tenant,
                        &route.service_id,
                        revision_id,
                        host,
                        edge_id,
                        attempt,
                        deadline,
                    )
                    .await
                {
                    *revision = updated_rev;
                    active_edge_count = updated_edges;
                }
                attempt = attempt.saturating_add(1);
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn verify_service_request_auth(
    state: &EdgeProxyState,
    route: &ServiceRouteInfo,
    ctx: &ServiceHttpRequestContext<'_>,
) -> Result<(), (u16, &'static str, &'static str)> {
    match mabox_core::fsm::service::parse_service_auth_mode(&route.auth_mode) {
        Some(mabox_core::fsm::service::PureServiceAuthMode::Public) => Ok(()),
        Some(mabox_core::fsm::service::PureServiceAuthMode::BearerToken) => {
            let expected_api = state
                .config
                .control_api_token
                .as_deref()
                .filter(|v| !v.is_empty());
            let signing_secret = state
                .config
                .preview_signing_secret
                .as_deref()
                .filter(|v| !v.is_empty());
            if expected_api.is_none() && signing_secret.is_none() {
                return Err((
                    401,
                    "Unauthorized",
                    "service bearer_token auth requires control_api_token or preview_signing_secret",
                ));
            }
            let Some(bearer) = ctx.auth_bearer.map(str::trim).filter(|t| !t.is_empty()) else {
                return Err((
                    401,
                    "Unauthorized",
                    "missing bearer token for protected service",
                ));
            };
            if let Some(expected) = expected_api
                && constant_time_str_eq(bearer, expected)
            {
                return Ok(());
            }
            if let Some(secret) = signing_secret
                && let Ok(claims) = verify_preview_token(
                    secret,
                    bearer,
                    &route.service_id,
                    0,
                    Some(state.config.pool.as_str()),
                    unix_now_s(),
                )
            {
                if !mabox_core::fsm::service::service_claim_tenant_matches(
                    &claims.tenant,
                    &route.tenant,
                ) {
                    return Err((
                        403,
                        "Forbidden",
                        "service token tenant does not match service tenant",
                    ));
                }
                return Ok(());
            }
            Err((
                403,
                "Forbidden",
                "invalid bearer token for protected service",
            ))
        }
        Some(mabox_core::fsm::service::PureServiceAuthMode::HmacPreview) => {
            let Some(secret) = state
                .config
                .preview_signing_secret
                .as_deref()
                .filter(|v| !v.is_empty())
            else {
                return Err((
                    401,
                    "Unauthorized",
                    "service hmac_preview auth requires preview_signing_secret",
                ));
            };
            let cookie_token = ctx
                .cookie_header
                .and_then(|raw| extract_cookie(raw, PREVIEW_COOKIE_NAME));
            let candidate = ctx
                .token_header
                .or(ctx.auth_bearer)
                .or(cookie_token.as_deref())
                .map(str::trim)
                .filter(|t| !t.is_empty());
            let Some(token) = candidate else {
                return Err((
                    401,
                    "Unauthorized",
                    "missing preview token for protected service",
                ));
            };
            match verify_preview_token(
                secret,
                token,
                &route.service_id,
                0,
                Some(state.config.pool.as_str()),
                unix_now_s(),
            ) {
                Ok(claims) => {
                    if !mabox_core::fsm::service::service_claim_tenant_matches(
                        &claims.tenant,
                        &route.tenant,
                    ) {
                        return Err((
                            403,
                            "Forbidden",
                            "preview token tenant does not match service tenant",
                        ));
                    }
                    Ok(())
                }
                Err(PreviewTokenError::Expired) => Err((403, "Forbidden", "preview token expired")),
                Err(_) => Err((403, "Forbidden", "invalid or mismatched preview token")),
            }
        }
        None => Err((403, "Forbidden", "unsupported service auth_mode")),
    }
}

enum RequestBodySpec<'a> {
    Empty {
        pipelined_after_body: &'a [u8],
    },
    ContentLength {
        total: usize,
        buffered: usize,
        pipelined_after_body: &'a [u8],
    },
    Chunked(&'a [u8]),
}

struct HttpExchangeSpec<'a> {
    method: &'a str,
    req_body: RequestBodySpec<'a>,
    client_keep_alive: bool,
    try_upstream_keep_alive: bool,
    allow_stale_retry: bool,
}

struct HttpExchangeOutcome {
    upstream_reusable: bool,
    client_reusable: bool,
    client_leftover: Vec<u8>,
    got_first_response_byte: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpstreamBodyFraming {
    Empty,
    ContentLength(usize),
    Chunked,
    CloseDelimited,
}

fn connection_header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

fn client_wants_keep_alive(version: u8, headers: &[httparse::Header<'_>]) -> bool {
    let mut saw_keep_alive = false;
    for hdr in headers {
        if hdr.name.eq_ignore_ascii_case("connection") {
            let val = String::from_utf8_lossy(hdr.value);
            if connection_header_has_token(&val, "close") {
                return false;
            }
            if connection_header_has_token(&val, "keep-alive") {
                saw_keep_alive = true;
            }
        }
    }
    version >= 1 || saw_keep_alive
}

fn split_buffered_request_body(
    leftover: &[u8],
    content_length: Option<usize>,
    is_chunked: bool,
) -> (&[u8], &[u8]) {
    if is_chunked {
        (&[], &[])
    } else if let Some(cl) = content_length {
        let take = leftover.len().min(cl);
        (&leftover[..take], &leftover[take..])
    } else {
        (&[], leftover)
    }
}

async fn write_request_prefix(
    mux_stream: &mut MuxStream,
    head: &[u8],
    body_prefix: &[u8],
) -> std::io::Result<()> {
    mux_stream.write_all(head).await?;
    if !body_prefix.is_empty() {
        mux_stream.write_all(body_prefix).await?;
    }
    mux_stream.flush().await
}

fn parse_response_head_framing(method: &str, raw_head: &[u8]) -> (bool, UpstreamBodyFraming) {
    let mut full = Vec::with_capacity(raw_head.len() + 4);
    full.extend_from_slice(raw_head);
    full.extend_from_slice(b"\r\n\r\n");

    let mut headers_storage = [httparse::EMPTY_HEADER; MAX_INGRESS_HEADERS];
    let mut resp = httparse::Response::new(&mut headers_storage);
    let Ok(httparse::Status::Complete(_)) = resp.parse(&full) else {
        return (false, UpstreamBodyFraming::CloseDelimited);
    };
    let status = resp.code.unwrap_or(0);
    if (100..200).contains(&status) {
        return (false, UpstreamBodyFraming::CloseDelimited);
    }

    let mut resp_close = false;
    let mut content_length: Option<usize> = None;
    let mut has_content_length = false;
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;

    for hdr in resp.headers.iter() {
        let val = String::from_utf8_lossy(hdr.value);
        if hdr.name.eq_ignore_ascii_case("connection") && connection_header_has_token(&val, "close")
        {
            resp_close = true;
        } else if hdr.name.eq_ignore_ascii_case("content-length") {
            let Ok(parsed) = val.trim().parse::<usize>() else {
                return (false, UpstreamBodyFraming::CloseDelimited);
            };
            if has_content_length && content_length != Some(parsed) {
                return (false, UpstreamBodyFraming::CloseDelimited);
            }
            has_content_length = true;
            content_length = Some(parsed);
        } else if hdr.name.eq_ignore_ascii_case("transfer-encoding") {
            if has_transfer_encoding {
                return (false, UpstreamBodyFraming::CloseDelimited);
            }
            has_transfer_encoding = true;
            match parse_transfer_encoding_chunked(val.trim()) {
                Ok(true) => is_chunked = true,
                Ok(false) | Err(_) => return (false, UpstreamBodyFraming::CloseDelimited),
            }
        }
    }

    if has_content_length && has_transfer_encoding {
        return (false, UpstreamBodyFraming::CloseDelimited);
    }

    let framing = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        UpstreamBodyFraming::Empty
    } else if is_chunked {
        UpstreamBodyFraming::Chunked
    } else if let Some(cl) = content_length {
        UpstreamBodyFraming::ContentLength(cl)
    } else {
        UpstreamBodyFraming::CloseDelimited
    };

    let upstream_keep_alive = resp.version == Some(1)
        && !resp_close
        && !matches!(framing, UpstreamBodyFraming::CloseDelimited);
    (upstream_keep_alive, framing)
}

async fn read_crlf_line_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_line_len: usize,
) -> Result<usize, ()> {
    let mut tmp = vec![0_u8; 4096];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            return Ok(pos);
        }
        if buf.len() > max_line_len {
            return Err(());
        }
        let n = reader.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn forward_exact_chunked_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    initial: &[u8],
    writer: &mut W,
) -> Result<Vec<u8>, ()> {
    let mut buf = BytesMut::from(initial);
    let mut tmp = vec![0_u8; 8192];
    loop {
        let line_end = read_crlf_line_into(reader, &mut buf, 4096).await?;
        let line_str = std::str::from_utf8(&buf[..line_end]).map_err(|_| ())?;
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| ())?;
        if chunk_len > MAX_HTTP_CHUNK_BYTES {
            return Err(());
        }
        let size_line = buf.split_to(line_end + 2);
        writer.write_all(&size_line).await.map_err(|_| ())?;

        if chunk_len == 0 {
            let mut trailer_bytes = 0_usize;
            loop {
                let t_end = read_crlf_line_into(reader, &mut buf, MAX_HTTP_TRAILER_BYTES).await?;
                trailer_bytes = trailer_bytes.saturating_add(t_end + 2);
                if trailer_bytes > MAX_HTTP_TRAILER_BYTES {
                    return Err(());
                }
                let line = buf.split_to(t_end + 2);
                writer.write_all(&line).await.map_err(|_| ())?;
                if t_end == 0 {
                    writer.flush().await.map_err(|_| ())?;
                    return Ok(buf.to_vec());
                }
            }
        }

        let mut remaining = chunk_len;
        while remaining > 0 {
            if !buf.is_empty() {
                let take = buf.len().min(remaining);
                let slice = buf.split_to(take);
                writer.write_all(&slice).await.map_err(|_| ())?;
                remaining -= take;
                continue;
            }
            let n = reader.read(&mut tmp).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            let take = n.min(remaining);
            writer.write_all(&tmp[..take]).await.map_err(|_| ())?;
            remaining -= take;
            if n > take {
                buf.extend_from_slice(&tmp[take..n]);
            }
        }

        while buf.len() < 2 {
            let n = reader.read(&mut tmp).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[..2] != b"\r\n" {
            return Err(());
        }
        let crlf = buf.split_to(2);
        writer.write_all(&crlf).await.map_err(|_| ())?;
    }
}

async fn forward_exact_bytes<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: usize,
) -> Result<(), ()> {
    let mut tmp = vec![0_u8; 8192];
    while remaining > 0 {
        let want = tmp.len().min(remaining);
        let n = reader.read(&mut tmp[..want]).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        writer.write_all(&tmp[..n]).await.map_err(|_| ())?;
        remaining -= n;
    }
    Ok(())
}

/// Proxies one HTTP/1.1 request/response exchange with exact RFC 9112 framing
/// on both sides so healthy connections can be safely reused without leaking
/// pipelined bytes or crossing tenant boundaries.
#[allow(clippy::too_many_lines)]
async fn proxy_http_exchange_keepalive(
    client: &mut TcpStream,
    mux_stream: &mut MuxStream,
    spec: HttpExchangeSpec<'_>,
) -> HttpExchangeOutcome {
    let (mut client_read, mut client_write) = client.split();
    let (mut mux_read, mut mux_write) = tokio::io::split(mux_stream);
    let (early_stop_tx, mut early_stop_rx) = watch::channel(false);

    let req_pump = async {
        match spec.req_body {
            RequestBodySpec::Chunked(chunked_initial) => {
                let chunk_res = tokio::select! {
                    biased;
                    _ = early_stop_rx.changed() => Err(()),
                    res = forward_exact_chunked_body(&mut client_read, chunked_initial, &mut mux_write) => res,
                };
                if let Ok(leftover) = chunk_res {
                    if !spec.try_upstream_keep_alive {
                        let _ = mux_write.shutdown().await;
                    }
                    (true, leftover)
                } else {
                    let _ = mux_write.shutdown().await;
                    (false, Vec::new())
                }
            }
            RequestBodySpec::ContentLength {
                total,
                buffered,
                pipelined_after_body,
            } => {
                let remaining = total.saturating_sub(buffered);
                if remaining == 0 {
                    if !spec.try_upstream_keep_alive {
                        let _ = mux_write.shutdown().await;
                    }
                    (true, pipelined_after_body.to_vec())
                } else {
                    let copy_res = tokio::select! {
                        biased;
                        _ = early_stop_rx.changed() => Err(()),
                        res = forward_exact_bytes(&mut client_read, &mut mux_write, remaining) => res,
                    };
                    if copy_res.is_ok() && mux_write.flush().await.is_ok() {
                        if !spec.try_upstream_keep_alive {
                            let _ = mux_write.shutdown().await;
                        }
                        (true, Vec::new())
                    } else {
                        let _ = mux_write.shutdown().await;
                        (false, Vec::new())
                    }
                }
            }
            RequestBodySpec::Empty {
                pipelined_after_body,
            } => {
                if !spec.try_upstream_keep_alive {
                    let _ = mux_write.shutdown().await;
                }
                (true, pipelined_after_body.to_vec())
            }
        }
    };

    let resp_pump = async {
        let mut head_buf = Vec::with_capacity(2048);
        let mut tmp = vec![0_u8; 4096];
        let header_end = loop {
            match mux_read.read(&mut tmp).await {
                Ok(0) | Err(_) => {
                    let _ = early_stop_tx.send(true);
                    if head_buf.is_empty() && spec.allow_stale_retry {
                        return (false, false, false);
                    }
                    if !head_buf.is_empty() {
                        let _ = client_write.write_all(&head_buf).await;
                    }
                    let _ = client_write.shutdown().await;
                    return (!head_buf.is_empty(), false, false);
                }
                Ok(n) => {
                    head_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    if head_buf.len() > MAX_INGRESS_HEADER_BYTES {
                        let _ = early_stop_tx.send(true);
                        let _ = client_write.write_all(&head_buf).await;
                        let _ = tokio::io::copy(&mut mux_read, &mut client_write).await;
                        let _ = client_write.shutdown().await;
                        return (true, false, false);
                    }
                }
            }
        };

        let (upstream_keep_alive, framing) =
            parse_response_head_framing(spec.method, &head_buf[..header_end]);
        let client_keep =
            spec.client_keep_alive && !matches!(framing, UpstreamBodyFraming::CloseDelimited);
        let rewritten_resp_head =
            rewrite_response_head_for_connection(&head_buf[..header_end], client_keep);
        if client_write.write_all(&rewritten_resp_head).await.is_err() {
            let _ = early_stop_tx.send(true);
            return (true, false, false);
        }

        let resp_leftover = &head_buf[header_end + 4..];
        let (body_ok, clean_upstream) = match framing {
            UpstreamBodyFraming::Empty => {
                let ok = resp_leftover.is_empty();
                (ok, ok)
            }
            UpstreamBodyFraming::ContentLength(cl) => {
                if resp_leftover.len() > cl {
                    let _ = client_write.write_all(&resp_leftover[..cl]).await;
                    (false, false)
                } else if !resp_leftover.is_empty()
                    && client_write.write_all(resp_leftover).await.is_err()
                {
                    (false, false)
                } else {
                    let remaining = cl - resp_leftover.len();
                    let ok = forward_exact_bytes(&mut mux_read, &mut client_write, remaining)
                        .await
                        .is_ok();
                    (ok, ok)
                }
            }
            UpstreamBodyFraming::Chunked => {
                match forward_exact_chunked_body(&mut mux_read, resp_leftover, &mut client_write)
                    .await
                {
                    Ok(extra) => (true, extra.is_empty()),
                    Err(()) => (false, false),
                }
            }
            UpstreamBodyFraming::CloseDelimited => {
                if !resp_leftover.is_empty() && client_write.write_all(resp_leftover).await.is_err()
                {
                    (false, false)
                } else {
                    let _ = tokio::io::copy(&mut mux_read, &mut client_write).await;
                    (false, false)
                }
            }
        };

        let flush_ok = client_write.flush().await.is_ok();
        let resp_client_reusable = client_keep && body_ok && flush_ok;
        let resp_upstream_reusable =
            spec.try_upstream_keep_alive && upstream_keep_alive && body_ok && clean_upstream;
        if !resp_client_reusable {
            let _ = early_stop_tx.send(true);
            let _ = client_write.shutdown().await;
        }
        (true, resp_upstream_reusable, resp_client_reusable)
    };

    let ((req_ok, client_leftover), (got_first_byte, resp_upstream_ok, resp_client_ok)) =
        tokio::join!(req_pump, resp_pump);

    HttpExchangeOutcome {
        upstream_reusable: req_ok && resp_upstream_ok,
        client_reusable: req_ok && resp_client_ok,
        client_leftover,
        got_first_response_byte: got_first_byte,
    }
}

fn rewrite_response_head_for_connection(raw_head: &[u8], keep_alive: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_head.len() + 32);
    let head_str = String::from_utf8_lossy(raw_head);
    let mut lines = head_str.split("\r\n");
    if let Some(status_line) = lines.next() {
        out.extend_from_slice(status_line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    for line in lines {
        if let Some((name, _)) = line.split_once(':')
            && (name.trim().eq_ignore_ascii_case("connection")
                || name.trim().eq_ignore_ascii_case("keep-alive"))
        {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if keep_alive {
        out.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    } else {
        out.extend_from_slice(b"Connection: close\r\n\r\n");
    }
    out
}

#[cfg(test)]
fn rewrite_response_head_connection_close(raw_head: &[u8]) -> Vec<u8> {
    rewrite_response_head_for_connection(raw_head, false)
}

#[cfg(test)]
pub(crate) async fn open_agent_stream_with_reroute(
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
) -> Result<MuxStream, (u16, &'static str, String)> {
    open_agent_stream_with_intent(
        state,
        sandbox_id,
        expected_tenant,
        mabox_core::fsm::tunnel::DormantRequestIntent::PureFsPushdown,
    )
    .await
    .map(|(stream, _)| stream)
}

/// Opens a fenced `port 0` guest-agent or zero-compute `DormantLocal` stream
/// using intent-aware routing (`DormantEdgeRoutingFsm` / `evaluate_dormant_edge_route`):
///
/// - `PureFsPushdown` stays in `Dormant` at `0` vCPU / `0` RAM whenever an assigned
///   node serves `DormantLocal`.
/// - `LiveComputeRequired` coalesces concurrent callers into a single
///   `Dormant -> Running` wake (`coalesce_auto_wake`) before opening the live stream.
/// - Returns `(stream, served_dormant)`.
pub(crate) async fn open_agent_stream_with_intent(
    state: &EdgeProxyState,
    sandbox_id: &str,
    expected_tenant: Option<&str>,
    mut intent: mabox_core::fsm::tunnel::DormantRequestIntent,
) -> Result<(MuxStream, bool), (u16, &'static str, String)> {
    for attempt in 0..2 {
        let force_refresh = attempt > 0;
        let route =
            resolve_active_route_with_intent(state, sandbox_id, force_refresh, intent).await?;
        if let Some(claim_tenant) = expected_tenant
            && !claim_tenant.is_empty()
            && !route.tenant.is_empty()
            && claim_tenant != route.tenant
        {
            state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
            return Err((
                403,
                "Forbidden",
                "agent token tenant does not match sandbox tenant".to_owned(),
            ));
        }
        if route.pool != state.config.pool {
            return Err((
                421,
                "Misdirected Request",
                format!(
                    "sandbox {} belongs to pool {}, not {}",
                    route.sandbox, route.pool, state.config.pool
                ),
            ));
        }
        let Some(node_id) = route.assigned_node.as_deref() else {
            return Err((
                503,
                "Service Unavailable",
                format!("sandbox {} has no assigned worker yet", route.sandbox),
            ));
        };
        let served_dormant = route.observed.eq_ignore_ascii_case("dormant");
        match state
            .tunnels
            .open_agent_stream_with_fence(node_id, &route.sandbox, Some(route.fence_token))
            .await
        {
            Ok(stream) => {
                if served_dormant {
                    state
                        .stats
                        .dormant_fs_pushdown_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                return Ok((stream, served_dormant));
            }
            Err(err) if attempt == 0 => {
                let err_str = err.to_string();
                state.route_cache.remove(sandbox_id);
                state.stats.reroute_retries.fetch_add(1, Ordering::Relaxed);
                // If DormantFsHandler rejected pre-first-byte because a wake is in
                // progress or live compute is required, escalate intent so attempt 1
                // joins the coalesced wake cleanly.
                if (err_str.contains("WAKING:") || err_str.contains("WAKE_REQUIRED:"))
                    && state.config.auto_resume
                {
                    intent = mabox_core::fsm::tunnel::DormantRequestIntent::LiveComputeRequired;
                }
            }
            Err(err) => {
                return Err((502, "Bad Gateway", err.to_string()));
            }
        }
    }
    Err((
        502,
        "Bad Gateway",
        "unable to reach sandbox guest agent".to_owned(),
    ))
}

pub(crate) async fn open_sandbox_stream_with_reroute(
    state: &EdgeProxyState,
    target: &ParsedIngressTarget,
    expected_tenant: Option<&str>,
) -> Result<MuxStream, (u16, &'static str, String)> {
    open_sandbox_stream_with_route_info(state, target, expected_tenant)
        .await
        .map(|(stream, _)| stream)
}

async fn open_sandbox_stream_with_route_info(
    state: &EdgeProxyState,
    target: &ParsedIngressTarget,
    expected_tenant: Option<&str>,
) -> Result<(MuxStream, SandboxRouteInfo), (u16, &'static str, String)> {
    open_sandbox_stream_with_route_info_pooled(state, target, expected_tenant, false)
        .await
        .map(|(stream, route, _)| (stream, route))
}

async fn open_sandbox_stream_with_route_info_pooled(
    state: &EdgeProxyState,
    target: &ParsedIngressTarget,
    expected_tenant: Option<&str>,
    allow_pool: bool,
) -> Result<(MuxStream, SandboxRouteInfo, bool), (u16, &'static str, String)> {
    for attempt in 0..2 {
        let force_refresh = attempt > 0;
        let route = resolve_active_route(state, &target.sandbox_id, force_refresh).await?;
        if let Some(claim_tenant) = expected_tenant
            && !claim_tenant.is_empty()
            && !route.tenant.is_empty()
            && claim_tenant != route.tenant
        {
            state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
            return Err((
                403,
                "Forbidden",
                "preview token tenant does not match sandbox tenant".to_owned(),
            ));
        }
        if route.pool != state.config.pool {
            return Err((
                421,
                "Misdirected Request",
                format!(
                    "sandbox {} belongs to pool {}, not {}",
                    route.sandbox, route.pool, state.config.pool
                ),
            ));
        }
        let Some(node_id) = route.assigned_node.as_deref() else {
            return Err((
                503,
                "Service Unavailable",
                format!("sandbox {} has no assigned worker yet", route.sandbox),
            ));
        };
        if allow_pool && attempt == 0 {
            let pool_key = TenantPoolKey::new(
                route.tenant.clone(),
                format!("{node_id}:{}", target.guest_port),
                route.sandbox.clone(),
            );
            if let Some(reused) = state.preview_pool.checkout(&pool_key) {
                return Ok((reused, route, true));
            }
        }
        match state
            .tunnels
            .open_sandbox_stream(node_id, &route.sandbox, target.guest_port)
            .await
        {
            Ok(stream) => return Ok((stream, route, false)),
            Err(err) if attempt == 0 => {
                // Route may be stale right after a Wave 7 hot migration; evict cache and retry once.
                state.route_cache.remove(&target.sandbox_id);
                state.stats.reroute_retries.fetch_add(1, Ordering::Relaxed);
                let _ = err;
            }
            Err(err) => {
                return Err((502, "Bad Gateway", err.to_string()));
            }
        }
    }
    Err((502, "Bad Gateway", "unable to reach sandbox".to_owned()))
}

async fn resolve_active_route(
    state: &EdgeProxyState,
    sandbox_id: &str,
    force_refresh: bool,
) -> Result<SandboxRouteInfo, (u16, &'static str, String)> {
    resolve_active_route_with_intent(
        state,
        sandbox_id,
        force_refresh,
        mabox_core::fsm::tunnel::DormantRequestIntent::LiveComputeRequired,
    )
    .await
}

async fn resolve_active_route_with_intent(
    state: &EdgeProxyState,
    sandbox_id: &str,
    force_refresh: bool,
    intent: mabox_core::fsm::tunnel::DormantRequestIntent,
) -> Result<SandboxRouteInfo, (u16, &'static str, String)> {
    use mabox_core::fsm::tunnel::{DormantRouteDecision, evaluate_dormant_edge_route};

    let route_accepts = |info: &SandboxRouteInfo| {
        matches!(
            evaluate_dormant_edge_route(
                &info.observed,
                info.desired.as_deref(),
                info.assigned_node.is_some(),
                intent,
                state.config.auto_resume,
            ),
            DormantRouteDecision::ServeDormantPushdown | DormantRouteDecision::ServeLiveGuest
        )
    };
    let now = Instant::now();
    if !force_refresh
        && let Some(cached) = state.route_cache.get_cloned(sandbox_id)
        && now.duration_since(cached.cached_at) <= state.config.route_cache_ttl
        && route_accepts(&cached.info)
    {
        return Ok(cached.info);
    }

    let route = state
        .resolver
        .lookup_route(sandbox_id)
        .await
        .map_err(|err| {
            (
                502,
                "Bad Gateway",
                format!("control-plane route error: {err}"),
            )
        })?
        .ok_or_else(|| {
            (
                404,
                "Not Found",
                format!("sandbox {sandbox_id} was not found"),
            )
        })?;

    match evaluate_dormant_edge_route(
        &route.observed,
        route.desired.as_deref(),
        route.assigned_node.is_some(),
        intent,
        state.config.auto_resume,
    ) {
        DormantRouteDecision::ServeDormantPushdown | DormantRouteDecision::ServeLiveGuest => {
            state.route_cache.insert(
                sandbox_id.to_owned(),
                CachedRoute {
                    info: route.clone(),
                    cached_at: Instant::now(),
                },
            );
            Ok(route)
        }
        DormantRouteDecision::TriggerOrCoalesceWake => {
            // Evict any expired/stale cached entry before coalescing wake/resume.
            state.route_cache.remove(sandbox_id);
            coalesce_auto_resume(state, route).await
        }
        DormantRouteDecision::RejectUnavailable => {
            state.route_cache.remove(sandbox_id);
            Err((
                503,
                "Service Unavailable",
                format!(
                    "sandbox {} is in {} state and not accepting ingress",
                    route.sandbox, route.observed
                ),
            ))
        }
    }
}

fn cache_active_route(state: &EdgeProxyState, sandbox_id: &str, route: &SandboxRouteInfo) {
    state.route_cache.insert(
        sandbox_id.to_owned(),
        CachedRoute {
            info: route.clone(),
            cached_at: Instant::now(),
        },
    );
}

fn is_terminal_route_state(observed: &str) -> bool {
    observed.eq_ignore_ascii_case("failed")
        || observed.eq_ignore_ascii_case("stopped")
        || observed.eq_ignore_ascii_case("stopping")
}

async fn wait_for_pause_settlement(
    state: &EdgeProxyState,
    sandbox_id: &str,
    mut current: SandboxRouteInfo,
    deadline: Instant,
) -> Result<SandboxRouteInfo, (u16, &'static str, String)> {
    while current.is_pausing() {
        if Instant::now() >= deadline {
            return Err((
                504,
                "Gateway Timeout",
                format!("timed out waiting for sandbox {sandbox_id} to finish pausing"),
            ));
        }
        tokio::time::sleep(AUTO_RESUME_POLL_INTERVAL).await;
        if let Ok(Some(fresh)) = state.resolver.lookup_route(sandbox_id).await {
            if fresh.is_accepting_ingress() {
                cache_active_route(state, sandbox_id, &fresh);
                return Ok(fresh);
            }
            if is_terminal_route_state(&fresh.observed) {
                return Err((
                    503,
                    "Service Unavailable",
                    format!(
                        "sandbox {sandbox_id} entered {} state while pausing",
                        fresh.observed
                    ),
                ));
            }
            current = fresh;
        }
    }
    Ok(current)
}

async fn wait_for_resume_ready(
    state: &EdgeProxyState,
    sandbox_id: &str,
    deadline: Instant,
) -> Result<SandboxRouteInfo, (u16, &'static str, String)> {
    loop {
        if let Ok(Some(fresh)) = state.resolver.lookup_route(sandbox_id).await {
            if fresh.is_accepting_ingress() {
                cache_active_route(state, sandbox_id, &fresh);
                return Ok(fresh);
            }
            if is_terminal_route_state(&fresh.observed) {
                return Err((
                    503,
                    "Service Unavailable",
                    format!(
                        "sandbox {sandbox_id} entered {} state during auto-resume",
                        fresh.observed
                    ),
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err((
                504,
                "Gateway Timeout",
                format!("timed out waiting for sandbox {sandbox_id} to resume"),
            ));
        }
        tokio::time::sleep(AUTO_RESUME_POLL_INTERVAL).await;
    }
}

async fn drive_auto_resume_leader(
    state: &EdgeProxyState,
    sandbox_id: &str,
    initial_route: SandboxRouteInfo,
) -> Result<SandboxRouteInfo, (u16, &'static str, String)> {
    let deadline = Instant::now() + state.config.auto_resume_timeout;
    let current = wait_for_pause_settlement(state, sandbox_id, initial_route, deadline).await?;
    if current.is_accepting_ingress() {
        cache_active_route(state, sandbox_id, &current);
        return Ok(current);
    }
    if current.is_starting_or_restoring() {
        return wait_for_resume_ready(state, sandbox_id, deadline).await;
    }
    let is_paused = current.observed.eq_ignore_ascii_case("paused");
    let is_dormant = current.observed.eq_ignore_ascii_case("dormant");
    if !is_paused && !is_dormant {
        return Err((
            503,
            "Service Unavailable",
            format!(
                "sandbox {sandbox_id} entered {} state before auto-resume",
                current.observed
            ),
        ));
    }

    // A `Dormant` sandbox retains `desired == "running"` from initial lazy creation,
    // so always issue `trigger_resume` (which wakes `Dormant -> Running`) rather
    // than treating `desired == "running"` as already waking.
    let already_resuming = is_paused
        && current
            .desired
            .as_deref()
            .is_some_and(|desired| desired.eq_ignore_ascii_case("running"));
    if !already_resuming {
        state
            .resolver
            .trigger_resume(&current)
            .await
            .map_err(|err| (502, "Bad Gateway", format!("auto-resume failed: {err}")))?;
    }

    wait_for_resume_ready(state, sandbox_id, deadline).await
}

struct ResumeLeaderGuard<'a> {
    state: &'a EdgeProxyState,
    sandbox_id: String,
    entry: Arc<ResumingEntry>,
    fsm: mabox_core::fsm::checkpoint::InFlightFetchPhase,
}

impl ResumeLeaderGuard<'_> {
    fn mark_ready(&mut self) {
        let (next, _) = mabox_core::fsm::checkpoint::InFlightFetchFsm::transition(
            self.fsm,
            mabox_core::fsm::checkpoint::InFlightFetchEvent::SetReady,
        );
        self.fsm = next;
    }
}

impl Drop for ResumeLeaderGuard<'_> {
    fn drop(&mut self) {
        let (next, effect) = mabox_core::fsm::checkpoint::InFlightFetchFsm::transition(
            self.fsm,
            mabox_core::fsm::checkpoint::InFlightFetchEvent::DropLeader,
        );
        self.fsm = next;
        if effect.is_some() {
            self.state.resuming.pin().remove(&self.sandbox_id);
            self.entry.done.store(true, Ordering::Release);
            self.entry.notify.notify_waiters();
        }
    }
}

async fn coalesce_auto_resume(
    state: &EdgeProxyState,
    initial_route: SandboxRouteInfo,
) -> Result<SandboxRouteInfo, (u16, &'static str, String)> {
    let sandbox_id = initial_route.sandbox.clone();
    let from_dormant = initial_route.observed.eq_ignore_ascii_case("dormant");
    let new_entry = Arc::new(ResumingEntry::new());
    let winner_or_waiter = {
        let guard = state.resuming.pin();
        match guard.try_insert(sandbox_id.clone(), Arc::clone(&new_entry)) {
            Ok(_) => Ok(new_entry),
            Err(occupied) => Err(Arc::clone(occupied.current)),
        }
    };

    match winner_or_waiter {
        Ok(entry) => {
            let mut leader_guard = ResumeLeaderGuard {
                state,
                sandbox_id: sandbox_id.clone(),
                entry,
                fsm: mabox_core::fsm::checkpoint::InFlightFetchPhase::Pending,
            };
            state
                .stats
                .auto_resume_triggers
                .fetch_add(1, Ordering::Relaxed);
            if from_dormant {
                state
                    .stats
                    .dormant_wake_triggers
                    .fetch_add(1, Ordering::Relaxed);
            }
            let res = drive_auto_resume_leader(state, &sandbox_id, initial_route).await;
            if res.is_ok() {
                leader_guard.mark_ready();
            }
            res
        }
        Err(existing) => {
            state
                .stats
                .auto_resume_coalesced
                .fetch_add(1, Ordering::Relaxed);
            if from_dormant {
                state
                    .stats
                    .dormant_wake_coalesced
                    .fetch_add(1, Ordering::Relaxed);
            }
            let notified = existing.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !existing.done.load(Ordering::Acquire) {
                let _ = timeout(state.config.auto_resume_timeout, notified).await;
            }
            if let Some(cached) = state.route_cache.get_cloned(&sandbox_id)
                && Instant::now().duration_since(cached.cached_at) <= state.config.route_cache_ttl
                && cached.info.is_accepting_ingress()
            {
                return Ok(cached.info);
            }
            let fresh = state
                .resolver
                .lookup_route(&sandbox_id)
                .await
                .map_err(|err| (502, "Bad Gateway", format!("route refresh failed: {err}")))?
                .ok_or_else(|| (404, "Not Found", format!("sandbox {sandbox_id} not found")))?;
            if fresh.is_accepting_ingress() {
                Ok(fresh)
            } else {
                Err((
                    503,
                    "Service Unavailable",
                    format!("sandbox {sandbox_id} failed to resume"),
                ))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_upstream_request_head(
    method: &str,
    path: &str,
    version: u8,
    headers: &[httparse::Header<'_>],
    target: &ParsedIngressTarget,
    config: &EdgeProxyConfig,
    original_host: Option<&str>,
    forwarded_proto: Option<&str>,
    peer_addr: SocketAddr,
    is_websocket_upgrade: bool,
) -> Vec<u8> {
    build_upstream_request_head_with_connection(
        method,
        path,
        version,
        headers,
        target,
        config,
        original_host,
        forwarded_proto,
        peer_addr,
        is_websocket_upgrade,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_upstream_request_head_with_connection(
    method: &str,
    path: &str,
    version: u8,
    headers: &[httparse::Header<'_>],
    target: &ParsedIngressTarget,
    config: &EdgeProxyConfig,
    original_host: Option<&str>,
    forwarded_proto: Option<&str>,
    peer_addr: SocketAddr,
    is_websocket_upgrade: bool,
    upstream_keep_alive: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    let _ = write!(out, "{method} {path} HTTP/1.{version}\r\n");
    if config.rewrite_host_header {
        let _ = write!(out, "Host: 127.0.0.1:{}\r\n", target.guest_port);
    } else if let Some(host) = original_host {
        let _ = write!(out, "Host: {host}\r\n");
    }

    for hdr in headers {
        if hdr.name.eq_ignore_ascii_case("host")
            || hdr.name.eq_ignore_ascii_case("x-mabox-preview-token")
            || hdr.name.eq_ignore_ascii_case("x-mabox-sandbox")
            || hdr.name.eq_ignore_ascii_case("x-mabox-port")
            || hdr.name.eq_ignore_ascii_case("x-mabox-pool")
            || (!is_websocket_upgrade
                && (hdr.name.eq_ignore_ascii_case("connection")
                    || hdr.name.eq_ignore_ascii_case("keep-alive")
                    || hdr.name.eq_ignore_ascii_case("proxy-connection")))
        {
            continue;
        }
        if hdr.name.eq_ignore_ascii_case("cookie") {
            let raw = String::from_utf8_lossy(hdr.value);
            if let Some(stripped) = strip_cookie(&raw, PREVIEW_COOKIE_NAME) {
                out.extend_from_slice(b"Cookie: ");
                out.extend_from_slice(stripped.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            continue;
        }
        out.extend_from_slice(hdr.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(hdr.value);
        out.extend_from_slice(b"\r\n");
    }

    if !is_websocket_upgrade {
        if upstream_keep_alive {
            out.extend_from_slice(b"Connection: keep-alive\r\n");
        } else {
            out.extend_from_slice(b"Connection: close\r\n");
        }
    }
    if let Some(host) = original_host {
        let _ = write!(out, "X-Forwarded-Host: {host}\r\n");
    }
    let proto = forwarded_proto.unwrap_or(if config.secure_cookies {
        "https"
    } else {
        "http"
    });
    let _ = write!(out, "X-Forwarded-Proto: {proto}\r\n");
    let _ = write!(out, "X-Forwarded-For: {}\r\n", peer_addr.ip());
    let _ = write!(out, "X-Mabox-Sandbox: {}\r\n", target.sandbox_id);
    let _ = write!(out, "X-Mabox-Pool: {}\r\n", config.pool);
    out.extend_from_slice(b"\r\n");
    out
}

fn parse_path_proxy_target(
    path: &str,
    header_pool: Option<&str>,
) -> Option<(ParsedIngressTarget, String)> {
    let rest = path.strip_prefix("/_mabox/proxy/")?;
    let (sandbox, after_sb) = rest.split_once('/')?;
    if !is_valid_sandbox_id(sandbox) {
        return None;
    }
    let (port_str, remainder) = match after_sb.split_once('/') {
        Some((p, tail)) => (p, format!("/{tail}")),
        None => match after_sb.split_once('?') {
            Some((p, query)) => (p, format!("/?{query}")),
            None => (after_sb, "/".to_owned()),
        },
    };
    let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
    Some((
        ParsedIngressTarget {
            sandbox_id: sandbox.to_owned(),
            guest_port: port,
            pool_hint: header_pool.map(str::to_owned),
        },
        remainder,
    ))
}

fn parse_connect_authority(
    authority: &str,
    header_pool: Option<&str>,
) -> Option<ParsedIngressTarget> {
    let (host, port_str) = authority.trim().rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    if !is_valid_sandbox_id(host) || port == 0 {
        return None;
    }
    Some(ParsedIngressTarget {
        sandbox_id: host.to_owned(),
        guest_port: port,
        pool_hint: header_pool.map(str::to_owned),
    })
}

fn extract_and_strip_query_token(path: &str) -> (Option<String>, String) {
    let Some((base, query)) = path.split_once('?') else {
        return (None, path.to_owned());
    };
    let mut found = None;
    let mut kept = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some(val) = pair.strip_prefix(&format!("{PREVIEW_QUERY_PARAM}=")) {
            if !val.is_empty() {
                found = Some(val.to_owned());
            }
        } else {
            kept.push(pair);
        }
    }
    if kept.is_empty() {
        (found, base.to_owned())
    } else {
        (found, format!("{base}?{}", kept.join("&")))
    }
}

fn extract_cookie(raw_cookie: &str, name: &str) -> Option<String> {
    for part in raw_cookie.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k.trim() == name
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn strip_cookie(raw_cookie: &str, name: &str) -> Option<String> {
    let kept: Vec<&str> = raw_cookie
        .split(';')
        .map(str::trim)
        .filter(|part| {
            !part.is_empty() && part.split_once('=').is_none_or(|(k, _)| k.trim() != name)
        })
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

enum InitialPublicConnection {
    Http(Vec<u8>, Vec<u8>),
    Postgres(Vec<u8>),
}

async fn read_initial_protocol_or_http_head(
    stream: &mut TcpStream,
) -> Result<Option<InitialPublicConnection>, ()> {
    let mut buf = BytesMut::with_capacity(2048);
    let mut chunk = [0_u8; 2048];
    loop {
        let n = match timeout(HEADER_READ_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(n)) => n,
            _ => return Err(()),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() >= 8 && crate::parking::is_postgres_preamble(&buf[..8]) {
            return Ok(Some(InitialPublicConnection::Postgres(buf.to_vec())));
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok(Some(InitialPublicConnection::Http(head, leftover)));
        }
        if buf.len() > MAX_INGRESS_HEADER_BYTES {
            return Err(());
        }
    }
}

async fn await_next_keepalive_head(
    stream: &mut TcpStream,
    initial: Vec<u8>,
    drain_rx: &mut watch::Receiver<bool>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if *drain_rx.borrow() {
        return None;
    }
    let mut buf = BytesMut::from(initial.as_slice());
    let mut chunk = vec![0_u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Some((head, leftover));
        }
        if buf.len() > MAX_INGRESS_HEADER_BYTES {
            return None;
        }
        let read_wait = if buf.is_empty() {
            CLIENT_KEEPALIVE_IDLE_TIMEOUT
        } else {
            HEADER_READ_TIMEOUT
        };
        let n = tokio::select! {
            biased;
            _ = drain_rx.changed() => return None,
            res = timeout(read_wait, stream.read(&mut chunk)) => match res {
                Ok(Ok(n)) if n > 0 => n,
                _ => return None,
            }
        };
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_direct_postgres_connection(
    mut client: TcpStream,
    prefix: &[u8],
    state: Arc<EdgeProxyState>,
) {
    let Ok((startup, leftover)) =
        crate::parking::read_pg_client_startup(&mut client, prefix, HEADER_READ_TIMEOUT).await
    else {
        return;
    };
    let Some((target_name, clean_startup)) = startup.extract_route_target() else {
        let _ = client
            .write_all(&crate::parking::encode_pg_error_response(
                "08004",
                "missing PostgreSQL route target (set user=<user>@<host> or options='endpoint=<sandbox>')",
            ))
            .await;
        return;
    };

    // 1. Try ADR-014 Service route first when target_name looks like a domain.
    if target_name.contains('.') {
        let route = if let Some(cached) = state.service_router.get_cached_route(&target_name) {
            Some(cached)
        } else {
            match state.resolver.lookup_service_route(&target_name).await {
                Ok(Some(fetched)) => {
                    state.service_router.put_route(fetched.clone());
                    Some(Arc::new(fetched))
                }
                _ => None,
            }
        };
        if let Some(svc_route) = route {
            if svc_route.pool != state.config.pool {
                let _ = client
                    .write_all(&crate::parking::encode_pg_error_response(
                        "08004",
                        "service pool does not match this edge proxy pool",
                    ))
                    .await;
                return;
            }
            if !matches!(
                mabox_core::fsm::service::parse_service_auth_mode(&svc_route.auth_mode),
                Some(mabox_core::fsm::service::PureServiceAuthMode::Public)
            ) {
                state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
                let _ = client
                    .write_all(&crate::parking::encode_pg_error_response(
                        "28P01",
                        "direct PostgreSQL ingress requires public service auth_mode or HTTP CONNECT auth",
                    ))
                    .await;
                return;
            }
            let roll =
                u8::try_from(state.service_roll_cursor.fetch_add(1, Ordering::Relaxed) % 100)
                    .unwrap_or(0);
            let Some(revision_id) = select_revision_by_weight(&svc_route.traffic, roll) else {
                let _ = client
                    .write_all(&crate::parking::encode_pg_error_response(
                        "57P03",
                        "service has no active traffic targets",
                    ))
                    .await;
                return;
            };
            let Some(mut revision) = svc_route.revision(revision_id).cloned() else {
                return;
            };
            if revision.connection_parking.mode != mabox_core::ConnectionParkingMode::Postgres {
                let _ = client
                    .write_all(&crate::parking::encode_pg_error_response(
                        "0A000",
                        "PostgreSQL connection parking is not enabled on this service revision",
                    ))
                    .await;
                return;
            }
            let edge_id = state
                .config
                .registration
                .as_ref()
                .map_or("edge-local", |r| r.edge_id.as_str());
            let cold_start_budget =
                Duration::from_millis(revision.cold_start_timeout_ms.clamp(250, 15_000));
            let deadline = Instant::now() + cold_start_budget;
            let mut active_edge_count = svc_route.active_edge_count();
            let mut attempt: u32 = 0;
            let (mux_stream, chosen, lease) = loop {
                let max_attempts = revision.replicas.len().max(1);
                match state
                    .service_router
                    .open_service_stream_with_retry(
                        &state.tunnels,
                        &svc_route.tenant,
                        &revision,
                        active_edge_count,
                        max_attempts,
                    )
                    .await
                {
                    Ok(opened) => break opened,
                    Err(err) => {
                        if Instant::now() >= deadline {
                            let _ = client
                                .write_all(&crate::parking::encode_pg_error_response(
                                    "57P03",
                                    &format!("database replica unavailable: {err}"),
                                ))
                                .await;
                            return;
                        }
                        if let Some((updated_rev, updated_edges)) = state
                            .coalesce_service_wake_poll(
                                &svc_route.tenant,
                                &svc_route.service_id,
                                revision_id,
                                &target_name,
                                edge_id,
                                attempt,
                                deadline,
                            )
                            .await
                        {
                            revision = updated_rev;
                            active_edge_count = updated_edges;
                        }
                        attempt = attempt.saturating_add(1);
                    }
                }
            };
            let parking_cfg = revision.connection_parking.clone();
            let attached = crate::parking::AttachedUpstream {
                stream: mux_stream,
                sandbox_id: chosen.sandbox_id.clone(),
                _lease: Some(lease),
            };
            let route_target = crate::parking::ParkingRouteTarget::Service {
                tenant: svc_route.tenant.clone(),
                service_id: svc_route.service_id.clone(),
                revision_id: revision.revision_id.clone(),
                host: target_name,
                revision,
                last_sandbox_id: chosen.sandbox_id,
                active_edge_count,
            };
            crate::parking::serve_parked_postgres(
                &mut client,
                attached,
                route_target,
                &state,
                &parking_cfg,
                clean_startup,
                &leftover,
            )
            .await;
            return;
        }
    }

    // 2. Direct sandbox PostgreSQL route (default port 5432, fail-closed if auth required
    //    or if connection_parking.mode != Postgres).
    if !is_valid_sandbox_id(&target_name) {
        let _ = client
            .write_all(&crate::parking::encode_pg_error_response(
                "08004",
                "invalid PostgreSQL sandbox target",
            ))
            .await;
        return;
    }
    let pg_port = 5432_u16;
    if state.config.blocked_ports.contains(&pg_port) {
        let _ = client
            .write_all(&crate::parking::encode_pg_error_response(
                "08004",
                "target PostgreSQL port is blocked",
            ))
            .await;
        return;
    }
    if state
        .config
        .preview_signing_secret
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        && !state.config.public_ports.contains(&pg_port)
    {
        state.stats.auth_rejections.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(&crate::parking::encode_pg_error_response(
                "28P01",
                "direct PostgreSQL ingress requires port 5432 in public_ports or HTTP CONNECT auth",
            ))
            .await;
        return;
    }
    let target = ParsedIngressTarget {
        sandbox_id: target_name,
        guest_port: pg_port,
        pool_hint: None,
    };
    let (mux_stream, resolved_route) =
        match open_sandbox_stream_with_route_info(&state, &target, None).await {
            Ok(opened) => opened,
            Err((_, _, msg)) => {
                let _ = client
                    .write_all(&crate::parking::encode_pg_error_response("57P03", &msg))
                    .await;
                return;
            }
        };
    if resolved_route.connection_parking.mode != mabox_core::ConnectionParkingMode::Postgres {
        let _ = client
            .write_all(&crate::parking::encode_pg_error_response(
                "0A000",
                "PostgreSQL connection parking is not enabled on this sandbox",
            ))
            .await;
        return;
    }
    let attached = crate::parking::AttachedUpstream {
        stream: mux_stream,
        sandbox_id: resolved_route.sandbox.clone(),
        _lease: None,
    };
    let route_target = crate::parking::ParkingRouteTarget::Sandbox {
        tenant: resolved_route.tenant.clone(),
        target,
    };
    crate::parking::serve_parked_postgres(
        &mut client,
        attached,
        route_target,
        &state,
        &resolved_route.connection_parking,
        clean_startup,
        &leftover,
    )
    .await;
}

pub(crate) async fn send_simple_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nX-Robots-Tag: noindex, nofollow\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

pub(crate) async fn send_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    send_json_response_with_connection(stream, status, reason, body, false).await
}

async fn send_json_response_with_connection(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

async fn send_prometheus_response_with_connection(
    stream: &mut TcpStream,
    body: &str,
    keep_alive: bool,
) -> std::io::Result<()> {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn sanitize_redirect_location(raw: &str) -> String {
    if raw
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b.is_ascii_control())
    {
        return "/".to_owned();
    }
    if !raw.starts_with('/') {
        return "/".to_owned();
    }
    if raw.len() >= 2 && matches!(raw.as_bytes()[1], b'/' | b'\\') {
        return "/".to_owned();
    }
    raw.to_owned()
}

async fn send_cookie_redirect(
    stream: &mut TcpStream,
    location: &str,
    cookie_path: &str,
    token: &str,
    secure: bool,
) -> std::io::Result<()> {
    let safe_location = sanitize_redirect_location(location);
    let secure_attr = if secure { "; Secure" } else { "" };
    // Deliberately omit `Domain=` so the browser enforces strict host-only
    // Same-Origin Policy on `<port>-<sandbox>.<pool>.<domain>`.
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: {safe_location}\r\nSet-Cookie: {PREVIEW_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path={cookie_path}{secure_attr}\r\nCache-Control: no-store\r\nX-Robots-Tag: noindex, nofollow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

pub(crate) fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subdomain_and_header_parser_supports_pool_and_double_dash_forms() {
        assert_eq!(
            parse_ingress_target(
                Some("6080-sb-alpha.gcp-us-central1.preview.mabox.dev:443"),
                "preview.mabox.dev",
                None,
                None,
                None,
            ),
            Some(ParsedIngressTarget {
                sandbox_id: "sb-alpha".to_owned(),
                guest_port: 6080,
                pool_hint: Some("gcp-us-central1".to_owned()),
            })
        );
        assert_eq!(
            parse_ingress_target(
                Some("3000--sb-beta.preview.mabox.dev"),
                "preview.mabox.dev",
                None,
                None,
                None,
            ),
            Some(ParsedIngressTarget {
                sandbox_id: "sb-beta".to_owned(),
                guest_port: 3000,
                pool_hint: None,
            })
        );
        assert_eq!(
            parse_ingress_target(
                Some("localhost:8443"),
                "preview.mabox.dev",
                Some("sb-local"),
                Some("8080"),
                Some("default"),
            ),
            Some(ParsedIngressTarget {
                sandbox_id: "sb-local".to_owned(),
                guest_port: 8080,
                pool_hint: Some("default".to_owned()),
            })
        );
        assert_eq!(
            parse_ingress_target(
                Some("0-sb-bad.preview.mabox.dev"),
                "preview.mabox.dev",
                None,
                None,
                None,
            ),
            None
        );
    }

    #[test]
    fn query_token_and_preview_cookie_stripping_preserve_user_params() {
        let (tok, clean) =
            extract_and_strip_query_token("/vnc.html?autoconnect=1&mabox_token=v1.abc.def&scale=1");
        assert_eq!(tok.as_deref(), Some("v1.abc.def"));
        assert_eq!(clean, "/vnc.html?autoconnect=1&scale=1");

        let stripped = strip_cookie(
            "session=xyz; mabox_preview=v1.a.b; theme=dark",
            PREVIEW_COOKIE_NAME,
        );
        assert_eq!(stripped.as_deref(), Some("session=xyz; theme=dark"));
        assert_eq!(
            strip_cookie("mabox_preview=v1.a.b", PREVIEW_COOKIE_NAME),
            None
        );
    }

    #[tokio::test]
    async fn trigger_resume_prefers_in_place_resume_when_assigned_and_restore_when_unassigned() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server = tokio::spawn(async move {
            let mut ops = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut raw_bytes = Vec::new();
                let mut chunk = [0_u8; 4096];
                let body = loop {
                    let n = sock.read(&mut chunk).await.expect("read");
                    assert!(n > 0, "unexpected EOF reading request");
                    raw_bytes.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&raw_bytes[..pos]);
                        let content_len = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let body_start = pos + 4;
                        if raw_bytes.len().saturating_sub(body_start) >= content_len {
                            break String::from_utf8_lossy(
                                &raw_bytes[body_start..body_start + content_len],
                            )
                            .into_owned();
                        }
                    }
                };
                let json: serde_json::Value = serde_json::from_str(&body).expect("cmd json");
                ops.push(json["op"].as_str().unwrap_or("").to_owned());
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await
                .expect("write");
            }
            ops
        });

        let resolver = HttpControlRouteResolver::parse(&format!("http://{addr}"), None)
            .expect("parse resolver");
        let assigned = SandboxRouteInfo {
            tenant: "t1".to_owned(),
            sandbox: "sb-1".to_owned(),
            pool: "gcp-us".to_owned(),
            desired: Some("paused".to_owned()),
            observed: "paused".to_owned(),
            assigned_node: Some("gcp-us-kvm-1".to_owned()),
            revision: 6,
            runtime_generation: 1,
            fence_token: 1,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
        };
        resolver
            .trigger_resume(&assigned)
            .await
            .expect("resume assigned");

        let unassigned = SandboxRouteInfo {
            assigned_node: None,
            ..assigned
        };
        resolver
            .trigger_resume(&unassigned)
            .await
            .expect("restore unassigned");

        let seen_ops = server.await.expect("server join");
        assert_eq!(seen_ops, vec!["resume".to_owned(), "restore".to_owned()]);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn coalesce_auto_resume_waits_for_pausing_settlement_and_triggers_once() {
        struct PausingThenResumingResolver {
            current: std::sync::Mutex<SandboxRouteInfo>,
            lookups: AtomicU64,
            resume_calls: AtomicU64,
            resume_seen_revision: AtomicU64,
        }

        impl EdgeRouteResolver for PausingThenResumingResolver {
            fn lookup_route<'a>(
                &'a self,
                _sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                Box::pin(async move {
                    let count = self.lookups.fetch_add(1, Ordering::AcqRel);
                    let mut guard = self.current.lock().expect("lock route");
                    // Simulate snapshot upload finishing on the 4th lookup:
                    // `observed=running, desired=paused (rev 4, worker-1)`
                    // -> `observed=paused, desired=paused (rev 5, unassigned)`.
                    if count == 3 && guard.is_pausing() {
                        guard.observed = "paused".to_owned();
                        guard.desired = Some("paused".to_owned());
                        guard.assigned_node = None;
                        guard.revision = 5;
                    }
                    Ok(Some(guard.clone()))
                })
            }

            fn trigger_resume<'a>(
                &'a self,
                route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async move {
                    self.resume_calls.fetch_add(1, Ordering::AcqRel);
                    self.resume_seen_revision
                        .store(route.revision, Ordering::Release);
                    assert_eq!(route.observed, "paused");
                    assert_eq!(route.assigned_node, None);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let mut guard = self.current.lock().expect("lock route");
                    guard.observed = "running".to_owned();
                    guard.desired = Some("running".to_owned());
                    guard.assigned_node = Some("worker-2".to_owned());
                    guard.revision = 6;
                    Ok(())
                })
            }
        }

        let resolver = Arc::new(PausingThenResumingResolver {
            current: std::sync::Mutex::new(SandboxRouteInfo {
                tenant: "t1".to_owned(),
                sandbox: "sb-race".to_owned(),
                pool: "gcp-us".to_owned(),
                desired: Some("paused".to_owned()),
                observed: "running".to_owned(),
                assigned_node: Some("worker-1".to_owned()),
                revision: 4,
                runtime_generation: 1,
                fence_token: 1,
                connection_parking: mabox_core::ConnectionParkingConfig::default(),
            }),
            lookups: AtomicU64::new(0),
            resume_calls: AtomicU64::new(0),
            resume_seen_revision: AtomicU64::new(0),
        });

        let (drain_tx, _drain_rx) = watch::channel(false);
        let state = Arc::new(EdgeProxyState {
            config: EdgeProxyConfig {
                pool: "gcp-us".to_owned(),
                auto_resume: true,
                auto_resume_timeout: Duration::from_secs(5),
                ..EdgeProxyConfig::default()
            },
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver: resolver.clone(),
            route_cache: ShardedAdmissionCache::new(64, 4),
            service_router: Arc::new(ServiceRouter::default()),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id: String::new(),
            ephemeral_resume_secret: "test-ephemeral-secret".to_owned(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx,
        });

        // Fire 6 concurrent callers while the sandbox is mid-pause.
        let mut handles = Vec::new();
        for _ in 0..6 {
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                resolve_active_route(&st, "sb-race", false).await
            }));
        }
        for handle in handles {
            let route = handle
                .await
                .expect("join")
                .expect("pausing sandbox must settle and auto-resume cleanly");
            assert_eq!(route.observed, "running");
            assert_eq!(route.desired.as_deref(), Some("running"));
            assert_eq!(route.assigned_node.as_deref(), Some("worker-2"));
            assert_eq!(route.revision, 6);
        }
        assert_eq!(
            resolver.resume_calls.load(Ordering::Acquire),
            1,
            "concurrent callers hitting a pausing sandbox must coalesce into one resume"
        );
        assert_eq!(
            resolver.resume_seen_revision.load(Ordering::Acquire),
            5,
            "trigger_resume must receive the fresh post-pause revision and node assignment"
        );
    }

    #[test]
    fn keep_alive_rewriting_chunked_decode_and_host_label_hardening() {
        // 1) Non-WebSocket request strips Connection/Keep-Alive and injects Connection: close.
        let hdrs = [
            httparse::Header {
                name: "Connection",
                value: b"keep-alive",
            },
            httparse::Header {
                name: "Keep-Alive",
                value: b"timeout=60",
            },
            httparse::Header {
                name: "X-Custom",
                value: b"ok",
            },
        ];
        let target = ParsedIngressTarget {
            sandbox_id: "sb-1".to_owned(),
            guest_port: 3000,
            pool_hint: None,
        };
        let head = build_upstream_request_head(
            "GET",
            "/app",
            1,
            &hdrs,
            &target,
            &EdgeProxyConfig::default(),
            Some("3000-sb-1.sandbox.example.com"),
            Some("https"),
            "127.0.0.1:4321".parse().expect("addr"),
            false,
        );
        let head_str = String::from_utf8(head).expect("utf8");
        assert!(!head_str.to_ascii_lowercase().contains("keep-alive"));
        assert!(head_str.contains("Connection: close\r\n"));
        assert!(head_str.contains("X-Custom: ok\r\n"));

        // 2) Upstream response head rewrites Connection: keep-alive -> Connection: close.
        let resp_head = b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 2\r\n\r\n";
        let rewritten = String::from_utf8(rewrite_response_head_connection_close(resp_head))
            .expect("utf8 resp");
        assert!(!rewritten.to_ascii_lowercase().contains("keep-alive"));
        assert!(rewritten.contains("Connection: close\r\n"));
        assert!(rewritten.contains("Content-Length: 2\r\n"));

        // 3) Chunked HTTP response decoding supports multi-chunk + chunk extensions.
        let chunked = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(
            decode_http_chunked_body(chunked).expect("decode"),
            b"hello world"
        );

        // 4) Host label parsing handles double-hyphen sandbox IDs and rejects traversal IDs.
        assert_eq!(
            parse_port_sandbox_label("3000-my--app"),
            Some((3000, "my--app".to_owned()))
        );
        assert!(!is_valid_sandbox_id("../etc/passwd"));
        assert!(!is_valid_sandbox_id("sb/nested"));
        assert!(is_valid_sandbox_id("my--app_1"));
    }

    #[tokio::test]
    async fn edge_graceful_shutdown_flips_readyz_503_deregisters_and_drains_active_stream() {
        use std::sync::atomic::AtomicUsize;

        struct MockResolver {
            registered: AtomicUsize,
            deregistered: AtomicUsize,
        }

        impl EdgeRouteResolver for MockResolver {
            fn lookup_route<'a>(
                &'a self,
                _sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                Box::pin(async { Ok(None) })
            }

            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }

            fn register_edge<'a>(
                &'a self,
                _report: &'a EdgeHeartbeatReport,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                self.registered.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Ok(()) })
            }

            fn deregister_edge<'a>(
                &'a self,
                _edge_id: &'a str,
                _registration_token: Option<&'a str>,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                self.deregistered.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Ok(()) })
            }
        }

        async fn http_get_status(addr: SocketAddr, path: &str) -> (u16, String) {
            let mut stream = TcpStream::connect(addr).await.expect("connect");
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.expect("write");
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.expect("read");
            let raw = String::from_utf8_lossy(&buf).into_owned();
            let status = raw
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            (status, raw)
        }

        let resolver = Arc::new(MockResolver {
            registered: AtomicUsize::new(0),
            deregistered: AtomicUsize::new(0),
        });
        let config = EdgeProxyConfig {
            registration: Some(EdgeRegistrationConfig {
                edge_id: "edge-drain-test".to_owned(),
                advertise_tunnel_addr: "127.0.0.1:9443".to_owned(),
                advertise_public_addr: "http://127.0.0.1:8443".to_owned(),
                heartbeat_interval: Duration::from_secs(60),
            }),
            ..EdgeProxyConfig::default()
        };
        let handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            config,
            Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
        )
        .await
        .expect("bind");

        let (h_status, _) = http_get_status(handle.public_addr(), "/healthz").await;
        let (r_status, _) = http_get_status(handle.public_addr(), "/readyz").await;
        assert_eq!(h_status, 200);
        assert_eq!(r_status, 200);
        assert_eq!(resolver.registered.load(Ordering::Relaxed), 1);

        // Begin drain: /readyz flips to 503 while /healthz stays 200.
        handle.begin_drain();
        let (h_drain, _) = http_get_status(handle.public_addr(), "/healthz").await;
        let (r_drain, r_body) = http_get_status(handle.public_addr(), "/readyz").await;
        assert_eq!(h_drain, 200);
        assert_eq!(r_drain, 503);
        assert!(r_body.contains("\"draining\":true"));

        // Hold an active stream guard briefly and ensure graceful_shutdown waits for it to finish.
        let held = ActiveStreamGuard::enter(&handle.state);
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            drop(held);
        });
        let report = handle
            .graceful_shutdown(Duration::from_millis(10), Duration::from_secs(2))
            .await;
        releaser.await.expect("releaser");
        assert!(report.deregistered);
        assert_eq!(report.remaining_streams, 0);
        assert!(resolver.deregistered.load(Ordering::Relaxed) >= 1);
    }

    struct DummyResolver;
    impl EdgeRouteResolver for DummyResolver {
        fn lookup_route<'a>(
            &'a self,
            _sandbox_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(None) })
        }

        fn trigger_resume<'a>(
            &'a self,
            _route: &'a SandboxRouteInfo,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn edge_proxy_metrics_endpoint_renders_prometheus_format() {
        // 1. Public listener with NO control_api_token MUST fail closed (401 Unauthorized).
        let unconfigured_handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("addr"),
            "127.0.0.1:0".parse().expect("addr"),
            EdgeProxyConfig {
                pool: "us-east-1".to_owned(),
                ..EdgeProxyConfig::default()
            },
            Arc::new(DummyResolver),
        )
        .await
        .expect("bind edge proxy");
        assert!(unconfigured_handle.metrics_addr().is_none());

        for path in ["/metrics", "/_mabox/metrics"] {
            let mut stream = TcpStream::connect(unconfigured_handle.public_addr())
                .await
                .expect("connect");
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            stream.write_all(req.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8(resp).expect("utf8");
            assert!(
                text.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "unauthenticated public {path} without token must return 401, got: {text}"
            );
        }

        // 2. Public listener WITH control_api_token rejects missing/wrong bearer (401)
        //    and serves Prometheus format (200) on valid Bearer; dedicated internal
        //    metrics_bind serves Prometheus format (200) without bearer auth.
        let cfg = EdgeProxyConfig {
            pool: "us-east-1".to_owned(),
            control_api_token: Some("edge-metrics-secret".to_owned()),
            metrics_bind: Some("127.0.0.1:0".parse().expect("addr")),
            ..EdgeProxyConfig::default()
        };
        let handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("addr"),
            "127.0.0.1:0".parse().expect("addr"),
            cfg,
            Arc::new(DummyResolver),
        )
        .await
        .expect("bind edge proxy");
        let internal_metrics_addr = handle.metrics_addr().expect("internal metrics addr");

        for path in ["/metrics", "/_mabox/metrics"] {
            // Public without Authorization -> 401
            let mut unauth_stream = TcpStream::connect(handle.public_addr())
                .await
                .expect("connect");
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            unauth_stream
                .write_all(req.as_bytes())
                .await
                .expect("write");
            let mut resp = Vec::new();
            unauth_stream.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8(resp).expect("utf8");
            assert!(
                text.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "unauthenticated public {path} must return 401, got: {text}"
            );

            // Public with wrong Bearer -> 401
            let mut wrong_stream = TcpStream::connect(handle.public_addr())
                .await
                .expect("connect");
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n"
            );
            wrong_stream.write_all(req.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            wrong_stream.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8(resp).expect("utf8");
            assert!(
                text.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                "wrong bearer on public {path} must return 401, got: {text}"
            );

            // Public with valid Bearer -> 200 OK Prometheus format
            let mut authed_stream = TcpStream::connect(handle.public_addr())
                .await
                .expect("connect");
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer edge-metrics-secret\r\nConnection: close\r\n\r\n"
            );
            authed_stream
                .write_all(req.as_bytes())
                .await
                .expect("write");
            let mut resp = Vec::new();
            authed_stream.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8(resp).expect("utf8");
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(text.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
            assert!(text.contains("mabox_edge_requests_total{pool=\"us-east-1\"}"));
            assert!(text.contains("mabox_edge_connected_workers{pool=\"us-east-1\"} 0"));

            // Dedicated internal metrics listener -> 200 OK without auth
            let mut internal_stream = TcpStream::connect(internal_metrics_addr)
                .await
                .expect("connect internal");
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            internal_stream
                .write_all(req.as_bytes())
                .await
                .expect("write");
            let mut resp = Vec::new();
            internal_stream.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8(resp).expect("utf8");
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
            assert!(text.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
            assert!(text.contains("mabox_edge_connected_workers{pool=\"us-east-1\"} 0"));
        }

        // Dedicated internal metrics listener rejects non-metrics paths with 404.
        let mut not_found_stream = TcpStream::connect(internal_metrics_addr)
            .await
            .expect("connect internal");
        not_found_stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut resp = Vec::new();
        not_found_stream.read_to_end(&mut resp).await.expect("read");
        let text = String::from_utf8(resp).expect("utf8");
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
    }

    #[test]
    fn edge_control_tls_options_validate_pair_and_load_private_ca_mtls() {
        let missing_key = EdgeControlTlsOptions {
            ca_file: None,
            client_cert_file: Some(PathBuf::from("/tmp/client.crt")),
            client_key_file: None,
        };
        assert!(missing_key.validate().is_err());

        // Generate ephemeral self-signed PEM cert + key using openssl (already a dep of mabox-proxy).
        let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)
            .expect("ec group");
        let ec_key = openssl::ec::EcKey::generate(&group).expect("ec key");
        let pkey = openssl::pkey::PKey::from_ec_key(ec_key).expect("pkey");
        let mut name = openssl::x509::X509NameBuilder::new().expect("name builder");
        name.append_entry_by_text("CN", "mabox-edge-test")
            .expect("cn");
        let name = name.build();
        let mut builder = openssl::x509::X509::builder().expect("x509 builder");
        builder.set_version(2).expect("v3");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder.set_pubkey(&pkey).expect("pubkey");
        let not_before = openssl::asn1::Asn1Time::days_from_now(0).expect("nb");
        let not_after = openssl::asn1::Asn1Time::days_from_now(1).expect("na");
        builder.set_not_before(&not_before).expect("set nb");
        builder.set_not_after(&not_after).expect("set na");
        builder
            .sign(&pkey, openssl::hash::MessageDigest::sha256())
            .expect("sign");
        let cert_pem = builder.build().to_pem().expect("cert pem");
        let key_pem = pkey.private_key_to_pem_pkcs8().expect("key pem");

        let dir = std::env::temp_dir().join(format!("mabox-edge-tls-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ca_path = dir.join("ca.crt");
        let cert_path = dir.join("client.crt");
        let key_path = dir.join("client.key");
        std::fs::write(&ca_path, &cert_pem).expect("write ca");
        std::fs::write(&cert_path, &cert_pem).expect("write cert");
        std::fs::write(&key_path, &key_pem).expect("write key");

        let opts = EdgeControlTlsOptions {
            ca_file: Some(ca_path),
            client_cert_file: Some(cert_path),
            client_key_file: Some(key_path),
        };
        let resolver = HttpControlRouteResolver::parse_with_tls(
            "https://127.0.0.1:8443",
            Some("tok".to_owned()),
            &opts,
        )
        .expect("resolver with private CA + mTLS");
        assert!(resolver.use_tls);
        assert!(resolver.tls_config.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn route_cache_is_bounded_and_preserves_hot_sandboxes_under_scan_traffic() {
        struct CountingResolver {
            lookups: AtomicU64,
        }

        impl EdgeRouteResolver for CountingResolver {
            fn lookup_route<'a>(
                &'a self,
                sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                let id = sandbox_id.to_owned();
                Box::pin(async move {
                    self.lookups.fetch_add(1, Ordering::AcqRel);
                    Ok(Some(SandboxRouteInfo {
                        tenant: "t1".to_owned(),
                        sandbox: id,
                        pool: "default".to_owned(),
                        desired: Some("running".to_owned()),
                        observed: "running".to_owned(),
                        assigned_node: Some("worker-1".to_owned()),
                        revision: 1,
                        runtime_generation: 1,
                        fence_token: 1,
                        connection_parking: mabox_core::ConnectionParkingConfig::default(),
                    }))
                })
            }

            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
        }

        let resolver = Arc::new(CountingResolver {
            lookups: AtomicU64::new(0),
        });
        let (drain_tx, _drain_rx) = watch::channel(false);
        let state = Arc::new(EdgeProxyState {
            config: EdgeProxyConfig {
                route_cache_ttl: Duration::from_secs(30),
                route_cache_capacity: 64,
                ..EdgeProxyConfig::default()
            },
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver: resolver.clone(),
            route_cache: ShardedAdmissionCache::new(64, 4),
            service_router: Arc::new(ServiceRouter::default()),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id: String::new(),
            ephemeral_resume_secret: "test-ephemeral-secret".to_owned(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx,
        });

        // Seed 4 hot sandboxes + padding entries so hot keys leave the admission
        // window and enter Probation, then hit them repeatedly to promote to Protected.
        for idx in 0..4 {
            let id = format!("sb-hot-{idx}");
            let route = resolve_active_route(&state, &id, false)
                .await
                .expect("seed hot");
            assert_eq!(route.sandbox, id);
        }
        for idx in 0..16 {
            let id = format!("sb-pad-{idx}");
            let _ = resolve_active_route(&state, &id, false)
                .await
                .expect("seed pad");
        }
        for _ in 0..6 {
            for idx in 0..4 {
                let id = format!("sb-hot-{idx}");
                let route = resolve_active_route(&state, &id, false)
                    .await
                    .expect("resolve hot");
                assert_eq!(route.sandbox, id);
            }
        }
        assert_eq!(resolver.lookups.load(Ordering::Acquire), 20);

        // Flood with 200 one-shot ephemeral sandbox lookups (scan traffic).
        for idx in 0..200 {
            let id = format!("sb-scan-{idx}");
            let _ = resolve_active_route(&state, &id, false)
                .await
                .expect("resolve scan");
        }
        assert!(state.route_cache.len() <= 64);

        // Hot sandboxes must remain cached without triggering extra control-plane lookups.
        let before = resolver.lookups.load(Ordering::Acquire);
        for idx in 0..4 {
            let id = format!("sb-hot-{idx}");
            let route = resolve_active_route(&state, &id, false)
                .await
                .expect("resolve hot after scan");
            assert_eq!(route.sandbox, id);
        }
        assert_eq!(resolver.lookups.load(Ordering::Acquire), before);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    async fn edge_proxy_routes_service_domain_with_scale_from_zero_and_busy_failover() {
        use crate::ingress_tunnel::{
            SandboxIngressTarget, WorkerIngressRegistry, serve_worker_tunnel_connection,
        };
        use crate::service_router::{
            ServiceReplicaTarget, ServiceRevisionTarget, ServiceTrafficTarget,
        };

        // Start a real HTTP/1.1 backend for Replica 2 and an occupied backend for Replica 1.
        let rep1_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind r1");
        let rep1_addr = rep1_listener.local_addr().expect("r1 addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = rep1_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 64];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                });
            }
        });

        let rep2_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind r2");
        let rep2_addr = rep2_listener.local_addr().expect("r2 addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = rep2_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let body = "hello-from-service-replica-2";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        struct ScaleFromZeroServiceResolver {
            scaled: AtomicBool,
            demand_calls: AtomicU64,
        }
        impl EdgeRouteResolver for ScaleFromZeroServiceResolver {
            fn lookup_route<'a>(
                &'a self,
                _sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                Box::pin(async { Ok(None) })
            }
            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
            fn lookup_service_route<'a>(
                &'a self,
                host: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<ServiceRouteInfo>, String>> + Send + 'a>>
            {
                let scaled = self.scaled.load(Ordering::Acquire);
                let matches = host.eq_ignore_ascii_case("api.acme.apps.mabox.dev");
                Box::pin(async move {
                    if !matches {
                        return Ok(None);
                    }
                    let replicas = if scaled {
                        vec![
                            ServiceReplicaTarget {
                                sandbox_id: "sb-svc-1".to_owned(),
                                node_id: Some("worker-svc-1".to_owned()),
                                isolation_class: "user_kernel".to_owned(),
                                health_state: "ready".to_owned(),
                                last_active_unix_ms: 1_000,
                            },
                            ServiceReplicaTarget {
                                sandbox_id: "sb-svc-2".to_owned(),
                                node_id: Some("worker-svc-1".to_owned()),
                                isolation_class: "user_kernel".to_owned(),
                                health_state: "ready".to_owned(),
                                last_active_unix_ms: 1_000,
                            },
                        ]
                    } else {
                        Vec::new()
                    };
                    Ok(Some(ServiceRouteInfo {
                        tenant: "acme".to_owned(),
                        service_id: "api".to_owned(),
                        pool: DEFAULT_POOL_ID.to_owned(),
                        host: "api.acme.apps.mabox.dev".to_owned(),
                        route_version: if scaled { 2 } else { 1 },
                        auth_mode: "public".to_owned(),
                        traffic: vec![ServiceTrafficTarget {
                            revision_id: "rev-1".to_owned(),
                            weight: 100,
                        }],
                        revisions: vec![ServiceRevisionTarget {
                            revision_id: "rev-1".to_owned(),
                            port: 8080,
                            target_concurrency: 1,
                            hard_concurrency: 1,
                            min_replicas: 0,
                            max_replicas: 4,
                            cold_start_timeout_ms: 3_000,
                            request_timeout_ms: 5_000,
                            connection_parking: mabox_core::ConnectionParkingConfig::default(),
                            replicas,
                        }],
                        tenancy_mode: crate::service_router::ServiceTenancyMode::Dedicated,
                        tenant_cache_salt: None,
                        active_edge_count: 1,
                    }))
                })
            }
            fn report_service_scale_demand<'a>(
                &'a self,
                _tenant: &'a str,
                _service_id: &'a str,
                _edge_id: &'a str,
                _revision_id: &'a str,
                _inflight: u32,
                _queued: u32,
            ) -> Pin<Box<dyn Future<Output = Result<Option<u32>, String>> + Send + 'a>>
            {
                self.demand_calls.fetch_add(1, Ordering::AcqRel);
                self.scaled.store(true, Ordering::Release);
                Box::pin(async { Ok(Some(2)) })
            }
        }

        let resolver = Arc::new(ScaleFromZeroServiceResolver {
            scaled: AtomicBool::new(false),
            demand_calls: AtomicU64::new(0),
        });
        let config = EdgeProxyConfig {
            preview_domain: "preview.mabox.dev".to_owned(),
            ..EdgeProxyConfig::default()
        };
        let handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            config,
            Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
        )
        .await
        .expect("bind edge");

        let worker_reg = Arc::new(WorkerIngressRegistry::new());
        worker_reg.register(
            "sb-svc-1".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: rep1_addr },
        );
        worker_reg.register(
            "sb-svc-2".to_owned(),
            SandboxIngressTarget::FixedTcp { addr: rep2_addr },
        );
        let tunnel_sock = TcpStream::connect(handle.tunnel_addr())
            .await
            .expect("connect tunnel");
        let (stop_tx, stop_rx) = watch::channel(false);
        let worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                tunnel_sock,
                "worker-svc-1",
                DEFAULT_POOL_ID,
                "",
                worker_reg,
                stop_rx,
            )
            .await;
        });
        for _ in 0..40 {
            if handle.tunnel_registry().get("worker-svc-1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Pre-occupy Replica 1's single concurrency slot (hard_concurrency = 1).
        let _occupied = handle
            .tunnel_registry()
            .open_sandbox_stream_with_limit("worker-svc-1", "sb-svc-1", 8080, Some(1))
            .await
            .expect("occupy r1");

        // Send a real HTTP/1.1 request to api.acme.apps.mabox.dev while at 0 replicas:
        // Edge triggers 0->2 scale-demand, wakes, skips BUSY Replica 1, and serves Replica 2!
        let mut client = TcpStream::connect(handle.public_addr())
            .await
            .expect("connect public");
        client
            .write_all(
                b"GET /hello HTTP/1.1\r\nHost: api.acme.apps.mabox.dev\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write req");
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.expect("read resp");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.contains("200 OK"),
            "unexpected response: {resp_str}"
        );
        assert!(
            resp_str.contains("hello-from-service-replica-2"),
            "expected failover to replica 2: {resp_str}"
        );
        assert!(resolver.demand_calls.load(Ordering::Acquire) >= 1);

        let _ = stop_tx.send(true);
        worker_task.abort();
        handle.shutdown();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn service_auth_mode_enforces_bearer_hmac_and_fail_closed_unknown_modes() {
        use crate::preview_token::{PreviewTokenClaims, sign_preview_token};

        let make_state = |api_token: Option<&str>, secret: Option<&str>| EdgeProxyState {
            config: EdgeProxyConfig {
                pool: DEFAULT_POOL_ID.to_owned(),
                control_api_token: api_token.map(str::to_owned),
                preview_signing_secret: secret.map(str::to_owned),
                ..EdgeProxyConfig::default()
            },
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver: Arc::new(DummyResolver),
            route_cache: ShardedAdmissionCache::new(16, 2),
            service_router: Arc::new(ServiceRouter::default()),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id: String::new(),
            ephemeral_resume_secret: "test-ephemeral-secret".to_owned(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx: watch::channel(false).0,
        };
        let make_route = |auth_mode: &str| ServiceRouteInfo {
            tenant: "acme".to_owned(),
            service_id: "svc-api".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            host: "svc.acme.apps.mabox.dev".to_owned(),
            route_version: 1,
            auth_mode: auth_mode.to_owned(),
            traffic: Vec::new(),
            revisions: Vec::new(),
            tenancy_mode: crate::service_router::ServiceTenancyMode::Dedicated,
            tenant_cache_salt: None,
            active_edge_count: 1,
        };
        let peer: SocketAddr = "127.0.0.1:12345".parse().expect("peer");
        let make_ctx = |auth_bearer: Option<&'static str>, token_header: Option<&'static str>| {
            ServiceHttpRequestContext {
                method: "GET",
                path: "/",
                host: "svc.acme.apps.mabox.dev",
                headers: &[],
                leftover: &[],
                auth_bearer,
                token_header,
                cookie_header: None,
                forwarded_proto: None,
                peer_addr: peer,
                content_length: None,
                is_chunked: false,
                is_websocket_upgrade: false,
                client_keep_alive: false,
            }
        };

        // 1. Unknown auth_mode fails closed with 403.
        let st_none = make_state(None, None);
        let unknown_err = verify_service_request_auth(
            &st_none,
            &make_route("custom_mtls"),
            &make_ctx(None, None),
        )
        .expect_err("unknown auth_mode must fail closed");
        assert_eq!(unknown_err.0, 403);

        // 2. hmac_preview fails closed when preview_signing_secret is unset.
        let hmac_unset_err = verify_service_request_auth(
            &st_none,
            &make_route("hmac_preview"),
            &make_ctx(None, Some("anything")),
        )
        .expect_err("hmac_preview without signing secret must fail closed");
        assert_eq!(hmac_unset_err.0, 401);

        // 3. bearer_token rejects arbitrary tokens and accepts only matching configured secret.
        let st_auth = make_state(Some("api-secret-123"), Some("hmac-secret-456"));
        assert_eq!(
            verify_service_request_auth(
                &st_auth,
                &make_route("bearer_token"),
                &make_ctx(Some("arbitrary-wrong-token"), None),
            )
            .expect_err("arbitrary bearer must fail")
            .0,
            403
        );
        assert!(
            verify_service_request_auth(
                &st_auth,
                &make_route("bearer_token"),
                &make_ctx(Some("api-secret-123"), None),
            )
            .is_ok()
        );

        // 4. hmac_preview verifies real HMAC signature and tenant binding.
        let exp = unix_now_s() + 300;
        let valid_tok = sign_preview_token(
            "hmac-secret-456",
            &PreviewTokenClaims::preview("acme", "svc-api", 0, DEFAULT_POOL_ID, exp),
        )
        .expect("sign valid");
        let wrong_tenant_tok = sign_preview_token(
            "hmac-secret-456",
            &PreviewTokenClaims::preview("evil-tenant", "svc-api", 0, DEFAULT_POOL_ID, exp),
        )
        .expect("sign cross-tenant");
        let valid_ctx = ServiceHttpRequestContext {
            token_header: Some(valid_tok.as_str()),
            ..make_ctx(None, None)
        };
        assert!(
            verify_service_request_auth(&st_auth, &make_route("hmac_preview"), &valid_ctx).is_ok()
        );
        let cross_ctx = ServiceHttpRequestContext {
            token_header: Some(wrong_tenant_tok.as_str()),
            ..make_ctx(None, None)
        };
        assert_eq!(
            verify_service_request_auth(&st_auth, &make_route("hmac_preview"), &cross_ctx)
                .expect_err("cross-tenant hmac_preview must fail")
                .0,
            403
        );
        assert_eq!(
            verify_service_request_auth(
                &st_auth,
                &make_route("hmac_preview"),
                &make_ctx(None, Some("not-a-valid-token")),
            )
            .expect_err("forged hmac_preview must fail")
            .0,
            403
        );
    }

    #[test]
    fn connect_authority_service_host_and_redirect_sanitization() {
        // Path traversal / injection rejected in CONNECT authority and service Host.
        assert!(parse_connect_authority("../admin:8080", None).is_none());
        assert!(parse_connect_authority("sb/nested:8080", None).is_none());
        assert!(parse_connect_authority("sb%2F1:8080", None).is_none());
        assert!(parse_connect_authority("sb-valid_1:8080", None).is_some());

        assert!(is_valid_service_host("api.acme.apps.mabox.dev"));
        assert!(!is_valid_service_host("evil.com&tenant=other"));
        assert!(!is_valid_service_host("evil.com?x=1"));
        assert!(!is_valid_service_host("evil.com#frag"));
        assert!(!is_valid_service_host("evil.com HTTP/1.1\r\n"));

        // Protocol-relative & CRLF redirect locations collapse safely to "/".
        assert_eq!(sanitize_redirect_location("/"), "/");
        assert_eq!(sanitize_redirect_location("/app?tab=1"), "/app?tab=1");
        assert_eq!(sanitize_redirect_location("//evil.com/phish"), "/");
        assert_eq!(sanitize_redirect_location("/\\evil.com"), "/");
        assert_eq!(sanitize_redirect_location("https://evil.com"), "/");
        assert_eq!(sanitize_redirect_location("/ok\r\nX-Evil: 1"), "/");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn coalesce_auto_resume_leader_cancellation_releases_waiters_and_map() {
        struct SlowResumeResolver {
            started: Arc<Notify>,
        }
        impl EdgeRouteResolver for SlowResumeResolver {
            fn lookup_route<'a>(
                &'a self,
                sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                let id = sandbox_id.to_owned();
                Box::pin(async move {
                    Ok(Some(SandboxRouteInfo {
                        tenant: "acme".to_owned(),
                        sandbox: id,
                        pool: DEFAULT_POOL_ID.to_owned(),
                        desired: Some("paused".to_owned()),
                        observed: "paused".to_owned(),
                        assigned_node: Some("worker-1".to_owned()),
                        revision: 1,
                        runtime_generation: 1,
                        fence_token: 1,
                        connection_parking: mabox_core::ConnectionParkingConfig::default(),
                    }))
                })
            }

            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                let started = Arc::clone(&self.started);
                Box::pin(async move {
                    started.notify_waiters();
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok(())
                })
            }
        }

        let started = Arc::new(Notify::new());
        let (drain_tx, _drain_rx) = watch::channel(false);
        let state = Arc::new(EdgeProxyState {
            config: EdgeProxyConfig {
                auto_resume_timeout: Duration::from_secs(5),
                ..EdgeProxyConfig::default()
            },
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver: Arc::new(SlowResumeResolver {
                started: Arc::clone(&started),
            }),
            route_cache: ShardedAdmissionCache::new(16, 2),
            service_router: Arc::new(ServiceRouter::default()),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id: String::new(),
            ephemeral_resume_secret: "test-ephemeral-secret".to_owned(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx,
        });

        let route = SandboxRouteInfo {
            tenant: "acme".to_owned(),
            sandbox: "sb-cancel-leader".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            desired: Some("paused".to_owned()),
            observed: "paused".to_owned(),
            assigned_node: Some("worker-1".to_owned()),
            revision: 1,
            runtime_generation: 1,
            fence_token: 1,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
        };

        let st_leader = Arc::clone(&state);
        let r_leader = route.clone();
        let leader = tokio::spawn(async move {
            let _ = coalesce_auto_resume(&st_leader, r_leader).await;
        });
        started.notified().await;

        let st_follower = Arc::clone(&state);
        let follower = tokio::spawn(async move { coalesce_auto_resume(&st_follower, route).await });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Abort the leader mid-resume -> Drop guard must wake follower and clean state.resuming!
        leader.abort();
        let _ = leader.await;

        let follower_res = timeout(Duration::from_secs(1), follower)
            .await
            .expect("follower must wake promptly when leader is cancelled")
            .expect("follower join");
        assert!(follower_res.is_err());
        assert!(
            state.resuming.pin().get("sb-cancel-leader").is_none(),
            "cancelled leader must remove its resuming entry"
        );
    }

    #[tokio::test]
    async fn edge_proxy_rejects_smuggling_headers_and_handles_keepalive_content_length_without_eof()
    {
        let handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            EdgeProxyConfig::default(),
            Arc::new(DummyResolver),
        )
        .await
        .expect("bind");

        for bad_req in [
            "POST / HTTP/1.1\r\nHost: 3000-sb-1.preview.mabox.local\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            "POST / HTTP/1.1\r\nHost: 3000-sb-1.preview.mabox.local\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ] {
            let mut client = TcpStream::connect(handle.public_addr())
                .await
                .expect("connect");
            client.write_all(bad_req.as_bytes()).await.expect("write");
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.expect("read");
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "smuggling/conflicting framing must return 400, got: {text}"
            );
        }

        handle.shutdown();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn open_agent_stream_allows_dormant_enforces_tenant_and_passes_fence_token() {
        use crate::ingress_tunnel::{
            DormantAgentConnector, SandboxIngressTarget, WorkerIngressRegistry,
            serve_worker_tunnel_connection,
        };

        struct DormantResolver;
        impl EdgeRouteResolver for DormantResolver {
            fn lookup_route<'a>(
                &'a self,
                sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                let id = sandbox_id.to_owned();
                Box::pin(async move {
                    Ok(Some(SandboxRouteInfo {
                        tenant: "tenant-alpha".to_owned(),
                        sandbox: id,
                        pool: DEFAULT_POOL_ID.to_owned(),
                        desired: Some("dormant".to_owned()),
                        observed: "dormant".to_owned(),
                        assigned_node: Some("worker-dorm".to_owned()),
                        revision: 3,
                        runtime_generation: 1,
                        fence_token: 42,
                        connection_parking: mabox_core::ConnectionParkingConfig::default(),
                    }))
                })
            }

            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
        }

        let (drain_tx, _drain_rx) = watch::channel(false);
        let state = Arc::new(EdgeProxyState {
            config: EdgeProxyConfig::default(),
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver: Arc::new(DormantResolver),
            route_cache: ShardedAdmissionCache::new(16, 2),
            service_router: Arc::new(ServiceRouter::default()),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id: String::new(),
            ephemeral_resume_secret: "test-ephemeral-secret".to_owned(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx,
        });

        let seen_fence = Arc::new(AtomicU64::new(0));
        let seen_clone = Arc::clone(&seen_fence);
        let connector: DormantAgentConnector = Arc::new(move |_sb, ft| {
            seen_clone.store(ft, Ordering::Release);
            let (a, _b) = tokio::io::duplex(1024);
            Ok(a)
        });
        let worker_reg = Arc::new(WorkerIngressRegistry::new());
        worker_reg.set_dormant_agent_connector(connector);
        worker_reg.register(
            "sb-dorm-edge".to_owned(),
            SandboxIngressTarget::DormantLocal { fence_token: 42 },
        );

        let (edge_io, worker_io) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop_rx) = watch::channel(false);
        let t_clone = Arc::clone(&state.tunnels);
        let edge_task = tokio::spawn(async move {
            let _ = t_clone
                .accept_worker_stream(edge_io, None, Some(DEFAULT_POOL_ID))
                .await;
        });
        let worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                worker_io,
                "worker-dorm",
                DEFAULT_POOL_ID,
                "",
                worker_reg,
                stop_rx,
            )
            .await;
        });

        for _ in 0..50 {
            if state.tunnels.get("worker-dorm").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Cross-tenant agent token MUST be rejected with 403.
        let cross_err = open_agent_stream_with_reroute(&state, "sb-dorm-edge", Some("tenant-beta"))
            .await
            .expect_err("cross-tenant agent stream must be rejected");
        assert_eq!(cross_err.0, 403);

        // Matching tenant opens stream against DormantLocal with fence_token=42!
        let _stream = open_agent_stream_with_reroute(&state, "sb-dorm-edge", Some("tenant-alpha"))
            .await
            .expect("dormant agent stream with matching tenant and fence must succeed");
        assert_eq!(seen_fence.load(Ordering::Acquire), 42);

        let _ = stop_tx.send(true);
        edge_task.abort();
        worker_task.abort();
    }

    #[tokio::test]
    async fn graceful_shutdown_uses_control_registration_token_and_stops_heartbeat_first() {
        use std::sync::Mutex as StdMutex;

        struct TokenCaptureResolver {
            deregister_tokens: StdMutex<Vec<Option<String>>>,
        }
        impl EdgeRouteResolver for TokenCaptureResolver {
            fn lookup_route<'a>(
                &'a self,
                _sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                Box::pin(async { Ok(None) })
            }
            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
            fn register_edge<'a>(
                &'a self,
                _report: &'a EdgeHeartbeatReport,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
            fn deregister_edge<'a>(
                &'a self,
                _edge_id: &'a str,
                registration_token: Option<&'a str>,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                self.deregister_tokens
                    .lock()
                    .expect("lock")
                    .push(registration_token.map(str::to_owned));
                Box::pin(async { Ok(()) })
            }
        }

        let resolver = Arc::new(TokenCaptureResolver {
            deregister_tokens: StdMutex::new(Vec::new()),
        });
        let config = EdgeProxyConfig {
            node_registration_token: Some("worker-node-tok".to_owned()),
            control_registration_token: Some("control-edge-tok".to_owned()),
            registration: Some(EdgeRegistrationConfig {
                edge_id: "edge-tok-test".to_owned(),
                advertise_tunnel_addr: "127.0.0.1:9443".to_owned(),
                advertise_public_addr: "http://127.0.0.1:8443".to_owned(),
                heartbeat_interval: Duration::from_secs(60),
            }),
            ..EdgeProxyConfig::default()
        };
        let handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            config,
            Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
        )
        .await
        .expect("bind");

        let report = handle
            .graceful_shutdown(Duration::ZERO, Duration::from_millis(50))
            .await;
        assert!(report.deregistered);
        let tokens = resolver.deregister_tokens.lock().expect("lock");
        assert_eq!(tokens.as_slice(), &[Some("control-edge-tok".to_owned())]);
    }

    #[test]
    fn decode_http_chunked_body_rejects_overflow_corrupt_crlf_and_truncation() {
        // Bug #1a: usize::MAX chunk size must NOT overflow `size + 2`.
        assert!(decode_http_chunked_body(b"ffffffffffffffff\r\n").is_err());
        // Bug #1b: corrupt non-CRLF chunk terminator must be rejected.
        assert!(decode_http_chunked_body(b"4\r\nabcdZZ0\r\n\r\n").is_err());
        // Bug #1c: missing terminal 0\r\n\r\n chunk must be rejected, not silently truncated.
        assert!(decode_http_chunked_body(b"4\r\nabcd\r\n").is_err());
        // Valid chunked body still decodes cleanly.
        assert_eq!(
            decode_http_chunked_body(b"4\r\nabcd\r\n0\r\n\r\n").expect("valid"),
            b"abcd"
        );
    }

    #[tokio::test]
    async fn control_route_resolver_reuses_keepalive_handles_chunked_and_recovers_on_idle_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicU64::new(0));
        let accepts_bg = Arc::clone(&accepts);

        let route_json = r#"{"tenant":"t1","sandbox":"sb-1","pool":"default","desired":"running","observed":"running","assigned_node":"worker-1","revision":7,"runtime_generation":1,"fence_token":1}"#;
        let chunked_body = format!(
            "{:x}\r\n{route_json}\r\n0\r\nX-Trailer: ok\r\n\r\n",
            route_json.len()
        );
        let server = tokio::spawn(async move {
            // Connection 1: serves 2 keep-alive requests (Content-Length + chunked w/ trailer),
            // then closes the socket silently to exercise idle-close recovery.
            let (sock1, _) = listener.accept().await.expect("accept 1");
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut r1 = BufReader::new(sock1);
            for idx in 0..2 {
                let mut line = String::new();
                assert!(r1.read_line(&mut line).await.expect("req line") > 0);
                loop {
                    let mut hdr = String::new();
                    assert!(r1.read_line(&mut hdr).await.expect("hdr") > 0);
                    if hdr.trim().is_empty() {
                        break;
                    }
                }
                let resp = if idx == 0 {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{route_json}",
                        route_json.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{chunked_body}"
                    )
                };
                r1.get_mut()
                    .write_all(resp.as_bytes())
                    .await
                    .expect("write");
                r1.get_mut().flush().await.expect("flush");
            }
            drop(r1);

            // Connection 2: transparent redial after server closed idle connection 1.
            let (sock2, _) = listener.accept().await.expect("accept 2");
            accepts_bg.fetch_add(1, Ordering::Relaxed);
            let mut r2 = BufReader::new(sock2);
            let mut line = String::new();
            assert!(r2.read_line(&mut line).await.expect("req line 2") > 0);
            loop {
                let mut hdr = String::new();
                assert!(r2.read_line(&mut hdr).await.expect("hdr 2") > 0);
                if hdr.trim().is_empty() {
                    break;
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{route_json}",
                route_json.len()
            );
            r2.get_mut()
                .write_all(resp.as_bytes())
                .await
                .expect("write 2");
            r2.get_mut().flush().await.expect("flush 2");
        });

        let resolver = HttpControlRouteResolver::parse(&format!("http://{addr}"), None)
            .expect("parse resolver");
        let r1 = resolver
            .lookup_route("sb-1")
            .await
            .expect("lookup 1")
            .expect("route 1");
        assert_eq!(r1.revision, 7);
        let r2 = resolver
            .lookup_route("sb-1")
            .await
            .expect("lookup 2")
            .expect("route 2");
        assert_eq!(r2.revision, 7);
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            1,
            "first two lookups (Content-Length + chunked w/ trailer) must share 1 TCP socket"
        );

        tokio::time::sleep(Duration::from_millis(15)).await;
        let r3 = resolver
            .lookup_route("sb-1")
            .await
            .expect("lookup 3 after idle close")
            .expect("route 3");
        assert_eq!(r3.revision, 7);
        server.await.expect("server join");
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
    }

    async fn read_one_http_response(reader: &mut BufReader<&mut TcpStream>) -> (String, Vec<u8>) {
        let mut head = String::new();
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.expect("read resp line");
            assert!(n > 0, "unexpected EOF while reading response head");
            head.push_str(&line);
            if line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_length = v.trim().parse::<usize>().ok();
                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }
        if is_chunked {
            let mut body = Vec::new();
            loop {
                let mut sz_line = String::new();
                reader.read_line(&mut sz_line).await.expect("chunk size");
                let sz = usize::from_str_radix(sz_line.split(';').next().unwrap_or("").trim(), 16)
                    .expect("hex chunk size");
                if sz == 0 {
                    let mut tr = String::new();
                    loop {
                        tr.clear();
                        reader.read_line(&mut tr).await.expect("trailer");
                        if tr == "\r\n" {
                            break;
                        }
                    }
                    break;
                }
                let mut chunk = vec![0_u8; sz + 2];
                reader.read_exact(&mut chunk).await.expect("chunk data");
                assert_eq!(&chunk[sz..], b"\r\n");
                body.extend_from_slice(&chunk[..sz]);
            }
            (head, body)
        } else {
            let len = content_length.unwrap_or(0);
            let mut body = vec![0_u8; len];
            if len > 0 {
                reader.read_exact(&mut body).await.expect("fixed body");
            }
            (head, body)
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn service_and_preview_keepalive_pool_reuse_stale_retry_and_tenant_isolation() {
        use crate::ingress_tunnel::{
            SandboxIngressTarget, WorkerIngressRegistry, serve_worker_tunnel_connection,
        };
        use crate::service_router::{
            ServiceReplicaTarget, ServiceRevisionTarget, ServiceTrafficTarget,
        };

        async fn spawn_keepalive_guest(
            tag: &'static str,
            close_after_first: bool,
        ) -> (u16, Arc<AtomicU64>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("guest bind");
            let port = listener.local_addr().expect("guest addr").port();
            let accepts = Arc::new(AtomicU64::new(0));
            let accepts_bg = Arc::clone(&accepts);
            tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        break;
                    };
                    let conn_idx = accepts_bg.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(sock);
                        let mut served = 0_u64;
                        loop {
                            let mut req_line = String::new();
                            match reader.read_line(&mut req_line).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                            let mut cl = 0_usize;
                            let mut chunked = false;
                            let mut want_close = false;
                            loop {
                                let mut h = String::new();
                                match reader.read_line(&mut h).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => {}
                                }
                                if h == "\r\n" {
                                    break;
                                }
                                if let Some((k, v)) = h.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        cl = v.trim().parse().unwrap_or(0);
                                    } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                                        && v.to_ascii_lowercase().contains("chunked")
                                    {
                                        chunked = true;
                                    } else if k.trim().eq_ignore_ascii_case("connection")
                                        && v.to_ascii_lowercase().contains("close")
                                    {
                                        want_close = true;
                                    }
                                }
                            }
                            let mut req_body = Vec::new();
                            if chunked {
                                loop {
                                    let mut sz_line = String::new();
                                    if reader.read_line(&mut sz_line).await.unwrap_or(0) == 0 {
                                        return;
                                    }
                                    let sz = usize::from_str_radix(
                                        sz_line.split(';').next().unwrap_or("").trim(),
                                        16,
                                    )
                                    .unwrap_or(0);
                                    if sz == 0 {
                                        let mut tr = String::new();
                                        loop {
                                            tr.clear();
                                            if reader.read_line(&mut tr).await.unwrap_or(0) == 0
                                                || tr == "\r\n"
                                            {
                                                break;
                                            }
                                        }
                                        break;
                                    }
                                    let mut c = vec![0_u8; sz + 2];
                                    if reader.read_exact(&mut c).await.is_err() {
                                        return;
                                    }
                                    req_body.extend_from_slice(&c[..sz]);
                                }
                            } else if cl > 0 {
                                req_body.resize(cl, 0);
                                if reader.read_exact(&mut req_body).await.is_err() {
                                    return;
                                }
                            }

                            served += 1;
                            let body_text = format!(
                                "{tag}:{path}:{served}:{}",
                                String::from_utf8_lossy(&req_body)
                            );
                            let resp = if path == "/chunked" {
                                format!(
                                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n{body_text}\r\n0\r\n\r\n",
                                    body_text.len()
                                )
                            } else {
                                format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body_text}",
                                    body_text.len()
                                )
                            };
                            if reader.get_mut().write_all(resp.as_bytes()).await.is_err()
                                || reader.get_mut().flush().await.is_err()
                            {
                                break;
                            }
                            if want_close || (close_after_first && conn_idx == 0) {
                                // Simulate idle server closing pooled keep-alive socket!
                                break;
                            }
                        }
                    });
                }
            });
            (port, accepts)
        }

        struct KeepAliveResolver {
            port_a: u16,
            port_b: u16,
        }
        impl EdgeRouteResolver for KeepAliveResolver {
            fn lookup_route<'a>(
                &'a self,
                sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                let sb = sandbox_id.to_owned();
                Box::pin(async move {
                    Ok(Some(SandboxRouteInfo {
                        tenant: "tenant-preview".to_owned(),
                        sandbox: sb,
                        pool: DEFAULT_POOL_ID.to_owned(),
                        desired: Some("running".to_owned()),
                        observed: "running".to_owned(),
                        assigned_node: Some("worker-ka".to_owned()),
                        revision: 1,
                        runtime_generation: 1,
                        fence_token: 1,
                        connection_parking: mabox_core::ConnectionParkingConfig::default(),
                    }))
                })
            }

            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }

            fn lookup_service_route<'a>(
                &'a self,
                host: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<ServiceRouteInfo>, String>> + Send + 'a>>
            {
                let h = host.to_owned();
                let (port_a, port_b) = (self.port_a, self.port_b);
                Box::pin(async move {
                    let (tenant, svc_id, rev_id, sb_id, port) = match h.as_str() {
                        "alpha.apps.mabox.dev" => {
                            ("tenant-a", "svc-a", "rev-a1", "sb-svc-a", port_a)
                        }
                        "beta.apps.mabox.dev" => {
                            ("tenant-b", "svc-b", "rev-b1", "sb-svc-b", port_b)
                        }
                        _ => return Ok(None),
                    };
                    Ok(Some(ServiceRouteInfo {
                        tenant: tenant.to_owned(),
                        service_id: svc_id.to_owned(),
                        pool: DEFAULT_POOL_ID.to_owned(),
                        host: h,
                        route_version: 1,
                        auth_mode: "public".to_owned(),
                        traffic: vec![ServiceTrafficTarget {
                            revision_id: rev_id.to_owned(),
                            weight: 100,
                        }],
                        revisions: vec![ServiceRevisionTarget {
                            revision_id: rev_id.to_owned(),
                            port,
                            target_concurrency: 16,
                            hard_concurrency: 64,
                            min_replicas: 1,
                            max_replicas: 4,
                            cold_start_timeout_ms: 2_000,
                            request_timeout_ms: 5_000,
                            connection_parking: mabox_core::ConnectionParkingConfig::default(),
                            replicas: vec![ServiceReplicaTarget {
                                sandbox_id: sb_id.to_owned(),
                                node_id: Some("worker-ka".to_owned()),
                                isolation_class: "user_kernel".to_owned(),
                                health_state: "ready".to_owned(),
                                last_active_unix_ms: 1_000,
                            }],
                        }],
                        tenancy_mode: crate::service_router::ServiceTenancyMode::Dedicated,
                        tenant_cache_salt: None,
                        active_edge_count: 1,
                    }))
                })
            }
        }

        let (port_a, accepts_a) = spawn_keepalive_guest("svc-alpha", false).await;
        let (port_b, accepts_b) = spawn_keepalive_guest("svc-beta", false).await;
        let (port_stale, accepts_stale) = spawn_keepalive_guest("preview-stale", true).await;

        let handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            EdgeProxyConfig {
                preview_domain: "preview.mabox.local".to_owned(),
                ..EdgeProxyConfig::default()
            },
            Arc::new(KeepAliveResolver { port_a, port_b }),
        )
        .await
        .expect("bind");

        let worker_reg = Arc::new(WorkerIngressRegistry::new());
        worker_reg.register(
            "sb-svc-a".to_owned(),
            SandboxIngressTarget::FixedTcp {
                addr: SocketAddr::from(([127, 0, 0, 1], port_a)),
            },
        );
        worker_reg.register(
            "sb-svc-b".to_owned(),
            SandboxIngressTarget::FixedTcp {
                addr: SocketAddr::from(([127, 0, 0, 1], port_b)),
            },
        );
        worker_reg.register(
            "sb-preview-stale".to_owned(),
            SandboxIngressTarget::FixedTcp {
                addr: SocketAddr::from(([127, 0, 0, 1], port_stale)),
            },
        );

        let (_worker_stop_tx, worker_stop_rx) = watch::channel(false);
        let tun_sock = TcpStream::connect(handle.tunnel_addr())
            .await
            .expect("worker connect");
        let _worker_task = tokio::spawn(async move {
            let _ = serve_worker_tunnel_connection(
                tun_sock,
                "worker-ka",
                DEFAULT_POOL_ID,
                "",
                Arc::clone(&worker_reg),
                worker_stop_rx,
            )
            .await;
        });
        for _ in 0..50 {
            if handle.tunnel_registry().get("worker-ka").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let session = handle
            .tunnel_registry()
            .get("worker-ka")
            .expect("worker session");

        // 1. 16 consecutive HTTP/1.1 requests over ONE persistent client TCP socket ->
        //    must reuse 1 upstream MuxStream (15 pool hits, 1 guest accept!).
        let mut client = TcpStream::connect(handle.public_addr())
            .await
            .expect("client connect");
        {
            let mut reader = BufReader::new(&mut client);
            for i in 0..16_u32 {
                let req = format!("GET /item/{i} HTTP/1.1\r\nHost: alpha.apps.mabox.dev\r\n\r\n");
                reader
                    .get_mut()
                    .write_all(req.as_bytes())
                    .await
                    .expect("write req");
                reader.get_mut().flush().await.expect("flush req");
                let (head, body) = read_one_http_response(&mut reader).await;
                assert!(head.starts_with("HTTP/1.1 200 OK"), "bad head: {head}");
                assert!(
                    head.to_ascii_lowercase().contains("connection: keep-alive"),
                    "expected keep-alive response header, got: {head}"
                );
                assert_eq!(
                    String::from_utf8_lossy(&body),
                    format!("svc-alpha:/item/{i}:{}:", i + 1)
                );
            }
            assert_eq!(accepts_a.load(Ordering::Relaxed), 1);
            assert_eq!(session.streams_opened_total(), 1);
            assert_eq!(handle.service_router().keep_alive_pool().hits(), 15);
            assert_eq!(handle.service_router().keep_alive_pool().checkins(), 16);

            // 2. Chunked request + chunked response + cross-tenant switch on the SAME client TCP socket.
            let chunked_req = "POST /chunked HTTP/1.1\r\nHost: alpha.apps.mabox.dev\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
            let beta_req = "GET /tenant-b HTTP/1.1\r\nHost: beta.apps.mabox.dev\r\n\r\n";
            // Send BOTH pipelined in one write_all to verify exact framing boundary!
            let mut pipelined = Vec::new();
            pipelined.extend_from_slice(chunked_req.as_bytes());
            pipelined.extend_from_slice(beta_req.as_bytes());
            reader
                .get_mut()
                .write_all(&pipelined)
                .await
                .expect("write pipelined");
            reader.get_mut().flush().await.expect("flush pipelined");

            let (head_ch, body_ch) = read_one_http_response(&mut reader).await;
            assert!(
                head_ch
                    .to_ascii_lowercase()
                    .contains("connection: keep-alive")
            );
            assert_eq!(
                String::from_utf8_lossy(&body_ch),
                "svc-alpha:/chunked:17:hello"
            );

            let (head_b, body_b) = read_one_http_response(&mut reader).await;
            assert!(
                head_b
                    .to_ascii_lowercase()
                    .contains("connection: keep-alive")
            );
            assert_eq!(String::from_utf8_lossy(&body_b), "svc-beta:/tenant-b:1:");
            assert_eq!(
                accepts_a.load(Ordering::Relaxed),
                1,
                "alpha still reused 1 socket"
            );
            assert_eq!(
                accepts_b.load(Ordering::Relaxed),
                1,
                "beta isolated on its own socket"
            );

            // 3. Direct preview stale-pool recovery: guest closes after response #1 ->
            //    request #2 transparently retries on a fresh stream with 0 client error!
            let prev_req1 = format!(
                "GET /p1 HTTP/1.1\r\nHost: {port_stale}-sb-preview-stale.preview.mabox.local\r\n\r\n"
            );
            reader
                .get_mut()
                .write_all(prev_req1.as_bytes())
                .await
                .expect("prev 1");
            reader.get_mut().flush().await.expect("flush prev 1");
            let (_, body_p1) = read_one_http_response(&mut reader).await;
            assert_eq!(String::from_utf8_lossy(&body_p1), "preview-stale:/p1:1:");

            // Wait briefly so guest's post-response #1 TCP close propagates through MuxStream.
            tokio::time::sleep(Duration::from_millis(25)).await;

            let prev_req2 = format!(
                "GET /p2 HTTP/1.1\r\nHost: {port_stale}-sb-preview-stale.preview.mabox.local\r\n\r\n"
            );
            reader
                .get_mut()
                .write_all(prev_req2.as_bytes())
                .await
                .expect("prev 2");
            reader.get_mut().flush().await.expect("flush prev 2");
            let (_, body_p2) = read_one_http_response(&mut reader).await;
            assert_eq!(String::from_utf8_lossy(&body_p2), "preview-stale:/p2:1:");
            assert_eq!(accepts_stale.load(Ordering::Relaxed), 2);
        }

        // 4. Idle persistent client TCP socket MUST NOT block graceful_shutdown!
        let drain_report = handle
            .graceful_shutdown(Duration::from_millis(50), Duration::from_secs(2))
            .await;
        assert_eq!(drain_report.remaining_streams, 0);
        assert!(
            drain_report.elapsed_ms < 500,
            "idle keep-alive client must close immediately on drain, took {}ms",
            drain_report.elapsed_ms
        );
        drop(client);
    }

    #[tokio::test]
    async fn issue_224_edge_proxy_survival_metrics_exposed_in_prometheus_and_otlp_export() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener as StdTcpListener;

        let stats = EdgeProxyStats::default();
        let prom = stats.render_prometheus("pool-soak", 3);
        assert!(prom.contains("process_resident_memory_bytes "));
        assert!(prom.contains("process_open_fds "));

        let cfg = EdgeProxyConfig {
            pool: "pool-soak".to_owned(),
            ..EdgeProxyConfig::default()
        };
        let resolver: Arc<dyn EdgeRouteResolver> = Arc::new(DummyResolver);
        let handle = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().expect("pub"),
            "127.0.0.1:0".parse().expect("tun"),
            cfg,
            resolver,
        )
        .await
        .expect("bind edge proxy");

        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind mock otlp");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let srv = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut chunk = [0_u8; 4096];
                while let Ok(n) = stream.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&raw[..hdr_end]);
                        let content_len = headers
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = tx.send(String::from_utf8_lossy(&raw).into_owned());
            }
        });

        let otlp_cfg = EdgeOtlpMetricsConfig {
            metrics_endpoint: format!("http://{addr}/v1/metrics"),
            service_name: "mabox-edge-proxy".to_owned(),
            host_name: "edge-1".to_owned(),
            headers: Vec::new(),
            export_interval: Duration::from_millis(50),
        };
        let mut exporter = handle
            .start_otlp_metrics_exporter(otlp_cfg)
            .expect("start edge otlp exporter");
        let req = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("receive edge OTLP /v1/metrics request");
        exporter.shutdown();
        let _ = srv.join();
        handle.shutdown();

        assert!(req.starts_with("POST /v1/metrics HTTP/1.1"));
        assert!(req.contains("process_resident_memory_bytes"));
        assert!(req.contains("process_open_fds"));
        assert!(req.contains("mabox-edge-proxy"));
        assert!(req.contains("pool-soak"));
    }

    #[test]
    fn service_request_head_extracts_affinity_key_strips_spoofed_salt_and_injects_authoritative_salt()
     {
        let auth_salt =
            crate::service_router::derive_tenant_cache_salt(b"edge-secret", "acme", "svc-llm")
                .expect("salt");
        let headers = [
            httparse::Header {
                name: "Host",
                value: b"llm.acme.apps.mabox.dev",
            },
            httparse::Header {
                name: "x-mabox-affinity-key",
                value: b"  conv-prefix-99  ",
            },
            httparse::Header {
                name: "X-Mabox-Tenant-Cache-Salt",
                value: b"attacker-spoofed-salt-value",
            },
        ];
        assert_eq!(extract_affinity_key(&headers), Some("conv-prefix-99"));
        let blank_headers = [httparse::Header {
            name: "X-Mabox-Affinity-Key",
            value: b"   ",
        }];
        assert_eq!(extract_affinity_key(&blank_headers), None);
        assert_eq!(extract_affinity_key(&[]), None);

        let route = ServiceRouteInfo {
            tenant: "acme".to_owned(),
            service_id: "svc-llm".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            host: "llm.acme.apps.mabox.dev".to_owned(),
            route_version: 1,
            auth_mode: "public".to_owned(),
            traffic: Vec::new(),
            revisions: Vec::new(),
            tenancy_mode: crate::service_router::ServiceTenancyMode::Shared,
            tenant_cache_salt: Some(auth_salt.clone()),
            active_edge_count: 1,
        };
        let revision = crate::service_router::ServiceRevisionTarget {
            revision_id: "rev-1".to_owned(),
            port: 8000,
            target_concurrency: 4,
            hard_concurrency: 8,
            min_replicas: 1,
            max_replicas: 2,
            cold_start_timeout_ms: 1_000,
            request_timeout_ms: 5_000,
            connection_parking: mabox_core::ConnectionParkingConfig::default(),
            replicas: Vec::new(),
        };
        let peer: SocketAddr = "127.0.0.1:44321".parse().expect("peer");
        let ctx = ServiceHttpRequestContext {
            method: "POST",
            path: "/v1/chat/completions",
            host: "llm.acme.apps.mabox.dev",
            headers: &headers,
            leftover: &[],
            auth_bearer: None,
            token_header: None,
            cookie_header: None,
            peer_addr: peer,
            forwarded_proto: Some("https"),
            is_websocket_upgrade: false,
            client_keep_alive: true,
            content_length: Some(0),
            is_chunked: false,
        };
        let mut raw_head = build_service_upstream_request_head(&route, &revision, &ctx);
        apply_tenant_cache_salt_to_head(&mut raw_head, route.tenant_cache_salt.as_deref());
        let head = String::from_utf8(raw_head).expect("utf8 head");
        assert!(
            !head.contains("attacker-spoofed-salt-value"),
            "client-supplied X-Mabox-Tenant-Cache-Salt must be stripped"
        );
        assert!(
            head.contains(&format!("X-Mabox-Tenant-Cache-Salt: {auth_salt}\r\n")),
            "authoritative gateway salt must be injected"
        );
        assert!(head.contains("x-mabox-affinity-key:   conv-prefix-99  \r\n"));
        assert!(head.ends_with("\r\n\r\n"));

        // Also verify empty/None salt strips spoofed header without injecting a blank one.
        let mut no_salt_head = build_service_upstream_request_head(&route, &revision, &ctx);
        apply_tenant_cache_salt_to_head(&mut no_salt_head, Some("   "));
        let no_salt_text = String::from_utf8(no_salt_head).expect("utf8");
        assert!(!no_salt_text.contains("X-Mabox-Tenant-Cache-Salt"));
        assert!(no_salt_text.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn shared_tenancy_service_without_cache_salt_fails_closed_with_403() {
        let state = Arc::new(EdgeProxyState {
            config: EdgeProxyConfig::default(),
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver: Arc::new(DummyResolver),
            route_cache: ShardedAdmissionCache::new(16, 2),
            service_router: Arc::new(ServiceRouter::default()),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id: String::new(),
            ephemeral_resume_secret: "test-ephemeral-secret".to_owned(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx: watch::channel(false).0,
        });
        let route = ServiceRouteInfo {
            tenant: "acme".to_owned(),
            service_id: "svc-shared-llm".to_owned(),
            pool: DEFAULT_POOL_ID.to_owned(),
            host: "shared.acme.apps.mabox.dev".to_owned(),
            route_version: 1,
            auth_mode: "public".to_owned(),
            traffic: vec![crate::service_router::ServiceTrafficTarget {
                revision_id: "rev-1".to_owned(),
                weight: 100,
            }],
            revisions: vec![crate::service_router::ServiceRevisionTarget {
                revision_id: "rev-1".to_owned(),
                port: 8000,
                target_concurrency: 4,
                hard_concurrency: 8,
                min_replicas: 1,
                max_replicas: 2,
                cold_start_timeout_ms: 500,
                request_timeout_ms: 1_000,
                connection_parking: mabox_core::ConnectionParkingConfig::default(),
                replicas: Vec::new(),
            }],
            tenancy_mode: crate::service_router::ServiceTenancyMode::Shared,
            tenant_cache_salt: None,
            active_edge_count: 1,
        };
        state.service_router.put_route(route);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client_fut = tokio::net::TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (client_res, accept_res) = tokio::join!(client_fut, accept_fut);
        let mut peer_reader = client_res.expect("connect");
        let (mut server_side, peer_addr) = accept_res.expect("accept");

        let ctx = ServiceHttpRequestContext {
            method: "POST",
            path: "/v1/chat/completions",
            host: "shared.acme.apps.mabox.dev",
            headers: &[],
            leftover: &[],
            auth_bearer: None,
            token_header: None,
            cookie_header: None,
            peer_addr,
            forwarded_proto: Some("https"),
            is_websocket_upgrade: false,
            client_keep_alive: false,
            content_length: Some(0),
            is_chunked: false,
        };
        let outcome = handle_service_http_request(&mut server_side, &state, ctx).await;
        assert!(matches!(outcome, ServiceHandleOutcome::HandledClose));
        drop(server_side);

        let mut resp = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut peer_reader, &mut resp)
            .await
            .expect("read response");
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 403 Forbidden"),
            "missing Shared cache_salt must fail closed with 403, got: {text}"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn coalesce_service_wake_poll_deduplicates_concurrent_callers_issue_145() {
        struct CountingWakeResolver {
            demand_calls: Arc<AtomicU64>,
            lookup_calls: Arc<AtomicU64>,
            max_queued_seen: Arc<std::sync::atomic::AtomicU32>,
        }
        impl EdgeRouteResolver for CountingWakeResolver {
            fn lookup_route<'a>(
                &'a self,
                _sandbox_id: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
            {
                Box::pin(async { Ok(None) })
            }
            fn trigger_resume<'a>(
                &'a self,
                _route: &'a SandboxRouteInfo,
            ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
            fn lookup_service_route<'a>(
                &'a self,
                host: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<Option<ServiceRouteInfo>, String>> + Send + 'a>>
            {
                let lookups = Arc::clone(&self.lookup_calls);
                let host = host.to_owned();
                Box::pin(async move {
                    lookups.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(ServiceRouteInfo {
                        tenant: "acme".to_owned(),
                        service_id: "svc-cold".to_owned(),
                        pool: DEFAULT_POOL_ID.to_owned(),
                        host,
                        route_version: 2,
                        auth_mode: "public".to_owned(),
                        traffic: vec![crate::service_router::ServiceTrafficTarget {
                            revision_id: "rev-1".to_owned(),
                            weight: 100,
                        }],
                        revisions: vec![crate::service_router::ServiceRevisionTarget {
                            revision_id: "rev-1".to_owned(),
                            port: 8080,
                            target_concurrency: 10,
                            hard_concurrency: 20,
                            min_replicas: 0,
                            max_replicas: 4,
                            cold_start_timeout_ms: 2_000,
                            request_timeout_ms: 5_000,
                            connection_parking: mabox_core::ConnectionParkingConfig::default(),
                            replicas: vec![crate::service_router::ServiceReplicaTarget {
                                sandbox_id: "sb-warm-1".to_owned(),
                                node_id: Some("n-1".to_owned()),
                                isolation_class: "micro_vm".to_owned(),
                                health_state: "ready".to_owned(),
                                last_active_unix_ms: 2_000,
                            }],
                        }],
                        tenancy_mode: crate::service_router::ServiceTenancyMode::Dedicated,
                        tenant_cache_salt: None,
                        active_edge_count: 3,
                    }))
                })
            }
            fn report_service_scale_demand<'a>(
                &'a self,
                _tenant: &'a str,
                _service_id: &'a str,
                _edge_id: &'a str,
                _revision_id: &'a str,
                _inflight: u32,
                queued: u32,
            ) -> Pin<Box<dyn Future<Output = Result<Option<u32>, String>> + Send + 'a>>
            {
                let calls = Arc::clone(&self.demand_calls);
                let max_q = Arc::clone(&self.max_queued_seen);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    max_q.fetch_max(queued, Ordering::SeqCst);
                    Ok(Some(1))
                })
            }
        }

        let demand_calls = Arc::new(AtomicU64::new(0));
        let lookup_calls = Arc::new(AtomicU64::new(0));
        let max_queued_seen = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let resolver: Arc<dyn EdgeRouteResolver> = Arc::new(CountingWakeResolver {
            demand_calls: Arc::clone(&demand_calls),
            lookup_calls: Arc::clone(&lookup_calls),
            max_queued_seen: Arc::clone(&max_queued_seen),
        });
        let (drain_tx, _drain_rx) = watch::channel(false);
        let state = Arc::new(EdgeProxyState {
            config: EdgeProxyConfig::default(),
            tunnels: Arc::new(EdgeTunnelRegistry::new()),
            resolver,
            route_cache: ShardedAdmissionCache::new(64, 4),
            service_router: Arc::new(ServiceRouter::default()),
            preview_pool: TenantKeepAlivePool::default(),
            service_roll_cursor: AtomicU64::new(0),
            resuming: ConcurrentHashMap::new(),
            service_wakes: ConcurrentHashMap::new(),
            stats: EdgeProxyStats::default(),
            release_id: "test".to_owned(),
            ephemeral_resume_secret: "secret".to_owned(),
            drain_barrier: AtomicU64::new(
                mabox_core::fsm::tunnel::DrainBarrierState::new().to_packed(),
            ),
            drain_notify: Notify::new(),
            drain_tx,
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut handles = Vec::new();
        for _ in 0..10 {
            let st = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                st.coalesce_service_wake_poll(
                    "acme",
                    "svc-cold",
                    "rev-1",
                    "cold.acme.apps.mabox.dev",
                    "edge-1",
                    0,
                    deadline,
                )
                .await
            }));
        }
        let mut results = Vec::new();
        for h in handles {
            results.push(h.await.expect("join"));
        }
        assert_eq!(
            demand_calls.load(Ordering::SeqCst),
            1,
            "10 concurrent cold callers must coalesce into ONE scale-demand RPC"
        );
        assert_eq!(
            lookup_calls.load(Ordering::SeqCst),
            1,
            "10 concurrent cold callers must coalesce into ONE route lookup"
        );
        for res in results {
            let (rev, edges) = res.expect("all coalesced callers must observe refreshed route");
            assert_eq!(rev.replicas.len(), 1);
            assert_eq!(edges, 3, "real active_edge_count=3 must propagate");
        }
        assert_eq!(state.service_wakes.pin().len(), 0);

        // Direct ServiceWakeLeaderGuard checks: mark_ready transitions phase to Ready,
        // and dropping a stale guard whose map slot was replaced does NOT delete the newer entry.
        let key = (
            "acme".to_owned(),
            "svc-guard".to_owned(),
            "rev-1".to_owned(),
        );
        let old_entry = Arc::new(ServiceWakeEntry::new());
        let new_entry = Arc::new(ServiceWakeEntry::new());
        state
            .service_wakes
            .pin()
            .insert(key.clone(), Arc::clone(&old_entry));
        let guard = ServiceWakeLeaderGuard {
            map: &state.service_wakes,
            key: key.clone(),
            entry: Arc::clone(&old_entry),
        };
        guard.mark_ready();
        assert_eq!(
            *old_entry.phase.lock().expect("phase"),
            mabox_core::fsm::checkpoint::peer_fetch::InFlightFetchPhase::ReadyPendingDrop
        );
        // Swap map slot to new_entry before dropping old guard; new_entry must remain untouched.
        state
            .service_wakes
            .pin()
            .insert(key.clone(), Arc::clone(&new_entry));
        drop(guard);
        let current = state
            .service_wakes
            .pin()
            .get(&key)
            .cloned()
            .expect("newer entry must survive stale guard drop");
        assert!(Arc::ptr_eq(&current, &new_entry));
    }
}
