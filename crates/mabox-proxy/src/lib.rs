//! Zero-lock `vsock`/TCP egress allowlist, TLS MITM placeholder secret
//! injection proxy, TCP-to-Firecracker-`vsock` ingress forwarder, multiplexed
//! worker reverse tunnels, and pool-local edge ingress proxy.

pub mod cutover_hold;
pub mod edge_agent;
pub mod edge_proxy;
pub mod ingress_tunnel;
pub mod parking;
pub mod preview_token;
pub mod private_mesh;
pub mod service_router;
pub mod transparent;
pub mod upstream;

pub use cutover_hold::{
    CutoverHoldRegistry, CutoverResolution, DEFAULT_CUTOVER_HOLD_MS,
    DEFAULT_MAX_PARKED_WAITERS_PER_SANDBOX, HoldOutcome,
};
pub use transparent::{
    DnsQuestion, SharedTransparentConfig, SharedTransparentEgressServer, TlsSniParseResult,
    TransparentEgressAddrs, TransparentTcpProtocol, build_dns_response,
    classify_transparent_tcp_preface, parse_dns_query, parse_tls_client_hello_sni,
};
pub use upstream::{
    ALLOWED_PRIVATE_UPSTREAMS_ENV, ParsedUpstreamEndpoint, UpstreamProxyConfig,
    UpstreamProxyScheme, classify_ip_host_kind, classify_target_host_pre_upstream,
    evaluate_private_upstream_access, is_link_local_or_metadata_ip, parse_nonstandard_ipv4,
};

pub use mabox_core::{ConnectionParkingConfig, ConnectionParkingMode};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509NameBuilder};
use papaya::HashMap as ConcurrentHashMap;
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::runtime::Builder as TokioRuntimeBuilder;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Default Firecracker `vsock` port used for the `mabox-guest-agent` RPC server.
pub const GUEST_AGENT_VSOCK_PORT: u32 = 1024;

/// Default Firecracker `vsock` port used for multiplexed guest ingress connections.
pub const MULTIPLEXED_INGRESS_VSOCK_PORT: u32 = 1026;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
#[cfg(unix)]
const MAX_VSOCK_HANDSHAKE_LINE_BYTES: usize = 256;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const FENCE_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const FENCED_REJECT_READ_TIMEOUT: Duration = Duration::from_millis(500);
const CERT_BACKDATE_SECS: i64 = 3600;
const CA_VALIDITY_SECS: i64 = 365 * 24 * 3600;
const LEAF_VALIDITY_SECS: i64 = 7 * 24 * 3600;
const LEAF_CACHE_MAX_AGE: Duration = Duration::from_hours(144);
const LEAF_CACHE_MAX_ENTRIES: usize = 4096;

/// Errors produced by proxy configuration, certificate generation, runtime startup, or I/O.
#[derive(Debug)]
pub enum ProxyError {
    Io(io::Error),
    Tls(String),
    Certificate(String),
    InvalidHost(String),
    InvalidRequest(String),
    Runtime(String),
    Handshake(String),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "proxy I/O error: {error}"),
            Self::Tls(message) => write!(formatter, "proxy TLS error: {message}"),
            Self::Certificate(message) => write!(formatter, "proxy certificate error: {message}"),
            Self::InvalidHost(message) => write!(formatter, "invalid target host: {message}"),
            Self::InvalidRequest(message) => write!(formatter, "invalid HTTP request: {message}"),
            Self::Runtime(message) => write!(formatter, "proxy runtime error: {message}"),
            Self::Handshake(message) => write!(formatter, "vsock handshake error: {message}"),
        }
    }
}

impl std::error::Error for ProxyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ProxyError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

trait CertResultExt<T> {
    fn cert_err(self) -> Result<T, ProxyError>;
}

impl<T, E: fmt::Display> CertResultExt<T> for Result<T, E> {
    fn cert_err(self) -> Result<T, ProxyError> {
        self.map_err(|err| ProxyError::Certificate(err.to_string()))
    }
}

/// Binding between a guest-visible secret placeholder and its real value for specific hosts.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProxySecretBinding {
    pub env_name: String,
    pub placeholder: String,
    pub allowed_hosts: Vec<String>,
    pub secret_value: String,
}

impl ProxySecretBinding {
    /// Returns `true` when `host` matches at least one pattern in `allowed_hosts`.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|pattern| is_host_matched(host, pattern))
    }
}

impl fmt::Debug for ProxySecretBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxySecretBinding")
            .field("env_name", &self.env_name)
            .field("placeholder", &self.placeholder)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("secret_value", &"[REDACTED]")
            .finish()
    }
}

/// Egress allowlist, SSRF defense, TLS MITM, and secret injection policy.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EgressProxyPolicy {
    pub default_allow: bool,
    pub allowed_hosts: Vec<String>,
    pub blocked_hosts: Vec<String>,
    pub allow_private_ips: bool,
    pub allow_plaintext_secret_injection: bool,
    pub mitm_all_allowed_https: bool,
    pub secrets: Vec<ProxySecretBinding>,
    pub extra_upstream_ca_pem: Option<String>,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    #[serde(default)]
    pub dns_overrides: BTreeMap<String, IpAddr>,
    /// Optional host-side upstream proxy chaining policy (`http://`, `https://`, `socks5h://`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy: Option<UpstreamProxyConfig>,
}

impl Default for EgressProxyPolicy {
    fn default() -> Self {
        Self {
            default_allow: false,
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            allow_private_ips: false,
            allow_plaintext_secret_injection: false,
            mitm_all_allowed_https: false,
            secrets: Vec::new(),
            extra_upstream_ca_pem: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            dns_overrides: BTreeMap::new(),
            upstream_proxy: None,
        }
    }
}

impl EgressProxyPolicy {
    /// Returns `true` when `host` is permitted by `blocked_hosts`, `default_allow`, and
    /// `allowed_hosts`, delegating precedence to the formally verified
    /// `mabox_core::fsm::policy::evaluate_egress_decision` kernel.
    #[must_use]
    pub fn is_host_allowed(&self, host: &str) -> bool {
        use mabox_core::fsm::policy::{
            EgressHostKind, EgressPolicyInput, evaluate_egress_decision,
        };

        let matched_blocklist = self
            .blocked_hosts
            .iter()
            .any(|pattern| is_host_matched(host, pattern));
        let matched_allowlist = self
            .allowed_hosts
            .iter()
            .any(|pattern| is_host_matched(host, pattern));
        let host_kind = if host.trim().is_empty() {
            EgressHostKind::Invalid
        } else {
            EgressHostKind::Public
        };
        evaluate_egress_decision(EgressPolicyInput {
            egress_fenced: false,
            host_kind,
            allow_private_ips: self.allow_private_ips,
            default_allow: self.default_allow,
            matched_blocklist,
            matched_allowlist,
        })
        .is_allowed()
    }

    /// Returns `true` when an allowed HTTPS `CONNECT` to `host` requires TLS MITM inspection.
    #[must_use]
    pub fn requires_mitm(&self, host: &str) -> bool {
        self.mitm_all_allowed_https
            || self
                .secrets
                .iter()
                .any(|binding| !binding.placeholder.is_empty() && binding.matches_host(host))
    }

    pub(crate) fn lookup_dns_override(&self, host: &str) -> Option<IpAddr> {
        let normalized = normalize_host(host)?;
        if let Some(ip) = self.dns_overrides.get(&normalized) {
            return Some(*ip);
        }
        self.dns_overrides.iter().find_map(|(key, ip)| {
            normalize_host(key)
                .filter(|candidate| candidate == &normalized)
                .map(|_| *ip)
        })
    }
}

/// Outcome recorded for each proxied connection or HTTP request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ProxyDecision {
    AllowedTunnel,
    AllowedMitm,
    AllowedHttp,
    BlockedHost,
    BlockedIp,
    BlockedCrossHostExfil,
    BlockedPlaintextSecret,
    /// Blocked because the sandbox's egress channel was fenced (e.g. pause,
    /// migration, Spot preemption evacuation, or destroy).
    BlockedFenced,
    UpstreamError,
}

/// Structured audit record emitted for every proxied request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProxyAuditEvent {
    pub timestamp_unix_ms: u64,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub decision: ProxyDecision,
    pub secret_envs_injected: Vec<String>,
    pub cross_host_blocked: Vec<String>,
    /// Logical upstream route ID when traffic chained through an upstream proxy (never credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_route_id: Option<String>,
    /// Anonymized `scheme://host:port` upstream proxy endpoint (never credentials or session tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_proxy_host: Option<String>,
    /// Sanitized upstream error detail on failure (never credentials or session tokens).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_error: Option<String>,
}

impl ProxyAuditEvent {
    /// Serializes this audit event to compact JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if `serde_json` fails to serialize the event.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

/// Lock-free callback invoked when a proxy request reaches a decision.
pub type AuditCallback = Arc<dyn Fn(ProxyAuditEvent) + Send + Sync>;

/// Point-in-time snapshot of egress proxy counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProxyStatsSnapshot {
    pub requests_total: u64,
    pub allowed_tunnel: u64,
    pub allowed_mitm: u64,
    pub allowed_http: u64,
    pub secrets_injected: u64,
    pub blocked_host: u64,
    pub blocked_ip: u64,
    pub cross_host_exfil_attempts: u64,
    #[serde(default)]
    pub blocked_fenced: u64,
    #[serde(default)]
    pub active_connections: u64,
    #[serde(default)]
    pub upstream_chained_requests: u64,
    #[serde(default)]
    pub upstream_bypassed_requests: u64,
    #[serde(default)]
    pub upstream_errors: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Default)]
struct ProxyStats {
    requests_total: AtomicU64,
    allowed_tunnel: AtomicU64,
    allowed_mitm: AtomicU64,
    allowed_http: AtomicU64,
    secrets_injected: AtomicU64,
    blocked_host: AtomicU64,
    blocked_ip: AtomicU64,
    cross_host_exfil_attempts: AtomicU64,
    blocked_fenced: AtomicU64,
    active_connections: AtomicU64,
    upstream_chained_requests: AtomicU64,
    upstream_bypassed_requests: AtomicU64,
    upstream_errors: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

impl ProxyStats {
    fn snapshot(&self) -> ProxyStatsSnapshot {
        ProxyStatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            allowed_tunnel: self.allowed_tunnel.load(Ordering::Relaxed),
            allowed_mitm: self.allowed_mitm.load(Ordering::Relaxed),
            allowed_http: self.allowed_http.load(Ordering::Relaxed),
            secrets_injected: self.secrets_injected.load(Ordering::Relaxed),
            blocked_host: self.blocked_host.load(Ordering::Relaxed),
            blocked_ip: self.blocked_ip.load(Ordering::Relaxed),
            cross_host_exfil_attempts: self.cross_host_exfil_attempts.load(Ordering::Relaxed),
            blocked_fenced: self.blocked_fenced.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            upstream_chained_requests: self.upstream_chained_requests.load(Ordering::Relaxed),
            upstream_bypassed_requests: self.upstream_bypassed_requests.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }
}

/// Point-in-time snapshot of ingress forwarder counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct IngressStatsSnapshot {
    pub connections_total: u64,
    pub handshake_errors: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Default)]
struct IngressStats {
    connections_total: AtomicU64,
    handshake_errors: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

impl IngressStats {
    fn snapshot(&self) -> IngressStatsSnapshot {
        IngressStatsSnapshot {
            connections_total: self.connections_total.load(Ordering::Relaxed),
            handshake_errors: self.handshake_errors.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }
}

/// Matches a normalized hostname against an exact rule or strict subdomain wildcard
/// (`*.example.com`).
///
/// Trailing dots are trimmed and comparisons are ASCII case-insensitive. A wildcard pattern
/// `*.example.com` matches `api.example.com` and `a.b.example.com`, but never matches the bare
/// apex `example.com` or suffix-spoofed hosts like `evil-example.com`.
#[must_use]
pub fn is_host_matched(host: &str, pattern: &str) -> bool {
    let Some(norm_host) = normalize_host(host) else {
        return false;
    };
    let Some(norm_pattern) = normalize_pattern(pattern) else {
        return false;
    };

    if let Some(suffix) = norm_pattern.strip_prefix("*.") {
        if suffix.is_empty() || suffix.starts_with('.') || suffix.contains('*') {
            return false;
        }
        if norm_host.len() <= suffix.len() + 1 || !norm_host.ends_with(suffix) {
            return false;
        }
        let dot_index = norm_host.len() - suffix.len() - 1;
        norm_host.as_bytes()[dot_index] == b'.'
    } else {
        if norm_pattern.contains('*') {
            return false;
        }
        norm_host == norm_pattern
    }
}

/// Returns `true` when `ip` is a loopback, private, link-local, metadata, CGNAT, benchmark,
/// multicast, unspecified, documentation, or reserved address that should be blocked for SSRF
/// protection.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0xC0) == 64;
    let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
    let is_benchmark = octets[0] == 198 && (octets[1] & 0xFE) == 18;
    let is_reserved = octets[0] >= 240;

    is_this_network
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_ietf_protocol
        || is_benchmark
        || is_reserved
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    if let Some(v4) = v6.to_ipv4() {
        return is_blocked_ipv4(v4);
    }

    let segments = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 embeds an IPv4 address in the low 32 bits.
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        let hi = segments[6].to_be_bytes();
        let lo = segments[7].to_be_bytes();
        return is_blocked_ipv4(Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]));
    }

    let is_nat64_local = segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001;
    let is_6to4 = segments[0] == 0x2002;
    let is_teredo = segments[0] == 0x2001 && segments[1] == 0;
    let is_ula = (segments[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
    let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;

    is_nat64_local
        || is_6to4
        || is_teredo
        || is_ula
        || is_link_local
        || is_site_local
        || is_documentation
}

pub(crate) fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if stripped.is_empty()
        || stripped.starts_with('.')
        || stripped.ends_with('.')
        || stripped.contains("..")
        || stripped.contains('*')
        || stripped.contains('/')
        || stripped.contains('@')
    {
        return None;
    }
    Some(stripped.to_ascii_lowercase())
}

fn normalize_pattern(raw: &str) -> Option<String> {
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if stripped.is_empty()
        || stripped.starts_with('.')
        || stripped.ends_with('.')
        || stripped.contains("..")
    {
        return None;
    }
    Some(stripped.to_ascii_lowercase())
}

/// Ephemeral in-memory X.509 v3 Root CA with lock-free per-host TLS leaf certificate caching.
pub struct EphemeralCa {
    ca_cert: X509,
    ca_key: PKey<Private>,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    leaf_configs: ConcurrentHashMap<String, (Instant, Arc<ServerConfig>)>,
    serial_counter: AtomicU64,
    crypto_provider: Arc<CryptoProvider>,
}

impl fmt::Debug for EphemeralCa {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EphemeralCa")
            .field("cached_hosts", &self.leaf_configs.len())
            .finish_non_exhaustive()
    }
}

impl EphemeralCa {
    /// Generates a fresh ECDSA P-256 self-signed Root CA entirely in memory.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Certificate`] if OpenSSL key or X.509 generation fails.
    pub fn generate() -> Result<Self, ProxyError> {
        let crypto_provider = install_ring_provider();
        let ca_key = generate_p256_key()?;

        let mut name_builder = X509NameBuilder::new().cert_err()?;
        name_builder.append_entry_by_text("O", "mabox").cert_err()?;
        name_builder
            .append_entry_by_text("CN", "mabox-proxy ephemeral CA")
            .cert_err()?;
        let subject_name = name_builder.build();

        let now = unix_timestamp_secs();
        let not_before = Asn1Time::from_unix(now - CERT_BACKDATE_SECS).cert_err()?;
        let not_after = Asn1Time::from_unix(now + CA_VALIDITY_SECS).cert_err()?;
        let serial = bn_serial(1)?;

        let mut builder = X509::builder().cert_err()?;
        builder.set_version(2).cert_err()?;
        builder.set_serial_number(&serial).cert_err()?;
        builder.set_subject_name(&subject_name).cert_err()?;
        builder.set_issuer_name(&subject_name).cert_err()?;
        builder.set_pubkey(&ca_key).cert_err()?;
        builder.set_not_before(&not_before).cert_err()?;
        builder.set_not_after(&not_after).cert_err()?;

        let basic_constraints = BasicConstraints::new()
            .critical()
            .ca()
            .pathlen(0)
            .build()
            .cert_err()?;
        builder.append_extension(basic_constraints).cert_err()?;

        let key_usage = KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .cert_err()?;
        builder.append_extension(key_usage).cert_err()?;

        let ski = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .cert_err()?;
        builder.append_extension(ski).cert_err()?;

        builder.sign(&ca_key, MessageDigest::sha256()).cert_err()?;
        let ca_cert = builder.build();

        let ca_pem_bytes = ca_cert.to_pem().cert_err()?;
        let ca_cert_pem = String::from_utf8(ca_pem_bytes).cert_err()?;
        let ca_cert_der = CertificateDer::from(ca_cert.to_der().cert_err()?);

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_cert_der,
            leaf_configs: ConcurrentHashMap::new(),
            serial_counter: AtomicU64::new(2),
            crypto_provider,
        })
    }

    /// Returns the PEM-encoded Root CA certificate to inject into guest trust stores.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns a cached or newly minted `rustls::ServerConfig` with a leaf certificate signed for
    /// `host` (supporting both DNS names and IP literals in `SubjectAlternativeName`).
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::InvalidHost`], [`ProxyError::Certificate`], or [`ProxyError::Tls`] if
    /// `host` is invalid or certificate/config construction fails.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, ProxyError> {
        let cache_key =
            normalize_host(host).ok_or_else(|| ProxyError::InvalidHost(host.to_owned()))?;
        let now = Instant::now();
        let guard = self.leaf_configs.pin();
        if let Some((minted_at, existing)) = guard.get(&cache_key)
            && now.saturating_duration_since(*minted_at) < LEAF_CACHE_MAX_AGE
        {
            return Ok(Arc::clone(existing));
        }

        let config = Arc::new(self.mint_leaf_server_config(&cache_key)?);
        if guard.len() >= LEAF_CACHE_MAX_ENTRIES {
            let expired: Vec<String> = guard
                .iter()
                .filter(|(_, (ts, _))| now.saturating_duration_since(*ts) >= LEAF_CACHE_MAX_AGE)
                .map(|(k, _)| k.clone())
                .collect();
            for key in expired {
                guard.remove(&key);
            }
            if guard.len() >= LEAF_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(cache_key, (now, Arc::clone(&config)));
        Ok(config)
    }

    fn mint_leaf_server_config(&self, host: &str) -> Result<ServerConfig, ProxyError> {
        let leaf_key = generate_p256_key()?;
        let serial_num = self.serial_counter.fetch_add(1, Ordering::Relaxed);
        let serial = bn_serial(serial_num)?;

        let cn_value = if host.len() <= 64 { host } else { &host[..64] };
        let mut name_builder = X509NameBuilder::new().cert_err()?;
        name_builder
            .append_entry_by_text("CN", cn_value)
            .cert_err()?;
        let subject_name = name_builder.build();

        let now = unix_timestamp_secs();
        let not_before = Asn1Time::from_unix(now - CERT_BACKDATE_SECS).cert_err()?;
        let not_after = Asn1Time::from_unix(now + LEAF_VALIDITY_SECS).cert_err()?;

        let mut builder = X509::builder().cert_err()?;
        builder.set_version(2).cert_err()?;
        builder.set_serial_number(&serial).cert_err()?;
        builder.set_subject_name(&subject_name).cert_err()?;
        builder
            .set_issuer_name(self.ca_cert.subject_name())
            .cert_err()?;
        builder.set_pubkey(&leaf_key).cert_err()?;
        builder.set_not_before(&not_before).cert_err()?;
        builder.set_not_after(&not_after).cert_err()?;

        let basic_constraints = BasicConstraints::new().critical().build().cert_err()?;
        builder.append_extension(basic_constraints).cert_err()?;

        let key_usage = KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .cert_err()?;
        builder.append_extension(key_usage).cert_err()?;

        let ext_key_usage = ExtendedKeyUsage::new().server_auth().build().cert_err()?;
        builder.append_extension(ext_key_usage).cert_err()?;

        let mut san_builder = SubjectAlternativeName::new();
        if host.parse::<IpAddr>().is_ok() {
            san_builder.ip(host);
        } else {
            san_builder.dns(host);
        }
        let san = san_builder
            .build(&builder.x509v3_context(Some(&self.ca_cert), None))
            .cert_err()?;
        builder.append_extension(san).cert_err()?;

        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .issuer(false)
            .build(&builder.x509v3_context(Some(&self.ca_cert), None))
            .cert_err()?;
        builder.append_extension(aki).cert_err()?;

        builder
            .sign(&self.ca_key, MessageDigest::sha256())
            .cert_err()?;
        let leaf_cert = builder.build();

        let leaf_der = CertificateDer::from(leaf_cert.to_der().cert_err()?);
        let pkcs8_der = leaf_key.private_key_to_pkcs8().cert_err()?;
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der));

        let mut config = ServerConfig::builder_with_provider(Arc::clone(&self.crypto_provider))
            .with_safe_default_protocol_versions()
            .map_err(|err| ProxyError::Tls(err.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der, self.ca_cert_der.clone()], private_key)
            .map_err(|err| ProxyError::Tls(err.to_string()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// Installs `ring` as the process-wide default `rustls` [`CryptoProvider`] if
/// none is installed yet.
///
/// Call once at binary startup whenever a process links crates that pull in
/// both `ring` (e.g. `mabox-proxy`) and `aws-lc-rs` (e.g. `google-cloud-storage`).
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub(crate) fn install_ring_provider() -> Arc<CryptoProvider> {
    install_default_crypto_provider();
    Arc::new(rustls::crypto::ring::default_provider())
}

fn generate_p256_key() -> Result<PKey<Private>, ProxyError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).cert_err()?;
    let ec_key = EcKey::generate(&group).cert_err()?;
    PKey::from_ec_key(ec_key).cert_err()
}

fn bn_serial(value: u64) -> Result<openssl::asn1::Asn1Integer, ProxyError> {
    let bn = BigNum::from_dec_str(&value.to_string()).cert_err()?;
    bn.to_asn1_integer().cert_err()
}

fn unix_timestamp_secs() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    i64::try_from(secs).unwrap_or(i64::MAX)
}

fn unix_timestamp_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn build_upstream_tls_config(
    extra_upstream_ca_pem: Option<&str>,
) -> Result<Arc<ClientConfig>, ProxyError> {
    let crypto_provider = install_ring_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(pem) = extra_upstream_ca_pem
        && !pem.trim().is_empty()
    {
        let certs = X509::stack_from_pem(pem.as_bytes()).cert_err()?;
        if certs.is_empty() {
            return Err(ProxyError::Certificate(
                "extra_upstream_ca_pem did not contain any X.509 certificates".to_owned(),
            ));
        }
        for cert in certs {
            let der = CertificateDer::from(cert.to_der().cert_err()?);
            roots.add(der).cert_err()?;
        }
    }

    let mut config = ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| ProxyError::Tls(err.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

struct CompiledProxyRuntime {
    generation: u64,
    policy: EgressProxyPolicy,
    upstream_tls: Arc<ClientConfig>,
    upstream_proxy: Option<upstream::CompiledUpstreamProxy>,
    active_conns: AtomicU64,
}

impl CompiledProxyRuntime {
    fn compile(generation: u64, policy: EgressProxyPolicy) -> Result<Self, ProxyError> {
        let upstream_tls = build_upstream_tls_config(policy.extra_upstream_ca_pem.as_deref())?;
        let upstream_proxy = match policy.upstream_proxy.clone() {
            Some(cfg) => Some(upstream::CompiledUpstreamProxy::compile(
                cfg,
                policy.extra_upstream_ca_pem.as_deref(),
            )?),
            None => None,
        };
        Ok(Self {
            generation,
            policy,
            upstream_tls,
            upstream_proxy,
            active_conns: AtomicU64::new(0),
        })
    }
}

#[derive(Clone, Debug, Default)]
struct AuditRouteContext {
    route_id: Option<String>,
    proxy_host: Option<String>,
    error: Option<String>,
}

impl AuditRouteContext {
    fn from_upstream(compiled: &upstream::CompiledUpstreamProxy) -> Self {
        Self {
            route_id: compiled.route_id.clone(),
            proxy_host: Some(compiled.anonymized_endpoint.clone()),
            error: None,
        }
    }

    fn with_error(mut self, message: impl Into<String>) -> Self {
        self.error = Some(message.into());
        self
    }
}

struct ProxyState {
    runtime: RwLock<Arc<CompiledProxyRuntime>>,
    ca: EphemeralCa,
    stats: ProxyStats,
    audit: Option<AuditCallback>,
    observed_hosts: Mutex<BTreeSet<String>>,
    fenced: AtomicBool,
    fence_tx: watch::Sender<u64>,
    drain_tx: watch::Sender<u64>,
    active_drain: (Mutex<u64>, Condvar),
}

impl ProxyState {
    fn new(compiled: CompiledProxyRuntime, ca: EphemeralCa, audit: Option<AuditCallback>) -> Self {
        let (fence_tx, _fence_rx) = watch::channel(0_u64);
        let (drain_tx, _drain_rx) = watch::channel(0_u64);
        Self {
            runtime: RwLock::new(Arc::new(compiled)),
            ca,
            stats: ProxyStats::default(),
            audit,
            observed_hosts: Mutex::new(BTreeSet::new()),
            fenced: AtomicBool::new(false),
            fence_tx,
            drain_tx,
            active_drain: (Mutex::new(0), Condvar::new()),
        }
    }

    fn current_runtime(&self) -> Arc<CompiledProxyRuntime> {
        Arc::clone(
            &self
                .runtime
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    fn update_policy(
        &self,
        policy: EgressProxyPolicy,
        drain_active: bool,
    ) -> Result<(), ProxyError> {
        let mut compiled = CompiledProxyRuntime::compile(0, policy)?;
        let old_runtime = {
            let mut guard = self
                .runtime
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            compiled.generation = guard.generation.saturating_add(1);
            let old = std::mem::replace(&mut *guard, Arc::new(compiled));
            if drain_active {
                let _ = self.drain_tx.send_replace(old.generation);
            }
            old
        };

        if drain_active {
            self.wait_for_runtime_drain(&old_runtime, FENCE_DRAIN_TIMEOUT);
        }
        Ok(())
    }

    fn wait_for_runtime_drain(&self, old_runtime: &CompiledProxyRuntime, timeout_budget: Duration) {
        let mut count = self
            .active_drain
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut remaining = timeout_budget;
        while old_runtime.active_conns.load(Ordering::Acquire) > 0 && !remaining.is_zero() {
            let started = std::time::Instant::now();
            let (next, wait_res) = self
                .active_drain
                .1
                .wait_timeout(count, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            count = next;
            if wait_res.timed_out() {
                break;
            }
            remaining = remaining.saturating_sub(started.elapsed());
        }
    }

    fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::SeqCst)
    }

    fn fence_receiver(&self) -> watch::Receiver<u64> {
        self.fence_tx.subscribe()
    }

    fn drain_receiver(&self) -> watch::Receiver<u64> {
        self.drain_tx.subscribe()
    }

    fn enter_active_connection(
        self: &Arc<Self>,
        runtime: Arc<CompiledProxyRuntime>,
    ) -> ActiveConnectionGuard {
        let mut count = self
            .active_drain
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count = count.saturating_add(1);
        runtime.active_conns.fetch_add(1, Ordering::AcqRel);
        self.stats
            .active_connections
            .store(*count, Ordering::Relaxed);
        ActiveConnectionGuard {
            state: Arc::clone(self),
            runtime,
        }
    }

    fn fence_and_drain(&self, timeout: Duration) {
        self.fenced.store(true, Ordering::SeqCst);
        self.fence_tx.send_modify(|epoch| {
            *epoch = epoch.wrapping_add(1);
        });
        let deadline = Instant::now() + timeout;
        let mut count = self
            .active_drain
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *count > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next, _) = self
                .active_drain
                .1
                .wait_timeout(count, deadline.saturating_duration_since(now))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            count = next;
        }
    }

    fn unfence(&self) {
        self.fenced.store(false, Ordering::SeqCst);
    }

    fn emit_audit(
        &self,
        method: &str,
        host: &str,
        port: u16,
        decision: ProxyDecision,
        secret_envs_injected: Vec<String>,
        cross_host_blocked: Vec<String>,
    ) {
        self.emit_audit_with_route(
            method,
            host,
            port,
            decision,
            secret_envs_injected,
            cross_host_blocked,
            AuditRouteContext::default(),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_audit_with_route(
        &self,
        method: &str,
        host: &str,
        port: u16,
        decision: ProxyDecision,
        secret_envs_injected: Vec<String>,
        cross_host_blocked: Vec<String>,
        route: AuditRouteContext,
    ) {
        self.record_observed_host(host);
        if let Some(callback) = &self.audit {
            callback(ProxyAuditEvent {
                timestamp_unix_ms: unix_timestamp_ms(),
                method: method.to_owned(),
                host: host.to_owned(),
                port,
                decision,
                secret_envs_injected,
                cross_host_blocked,
                upstream_route_id: route.route_id,
                upstream_proxy_host: route.proxy_host,
                upstream_error: route.error,
            });
        }
    }

    fn record_observed_host(&self, raw_host: &str) {
        const MAX_OBSERVED_EGRESS_HOSTS: usize = 1024;
        let trimmed = raw_host.trim();
        if trimmed.is_empty()
            || trimmed.contains(['@', '/', '?', '#', '\\'])
            || trimmed.chars().any(char::is_whitespace)
        {
            return;
        }
        let normalized = trimmed
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() {
            return;
        }
        let mut hosts = self
            .observed_hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if hosts.len() < MAX_OBSERVED_EGRESS_HOSTS || hosts.contains(&normalized) {
            hosts.insert(normalized);
        }
    }

    fn observed_egress_hosts(&self) -> Vec<String> {
        self.observed_hosts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

struct ActiveConnectionGuard {
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        let prev_rt = self.runtime.active_conns.fetch_sub(1, Ordering::AcqRel);
        let mut count = self
            .state
            .active_drain
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count = count.saturating_sub(1);
        self.state
            .stats
            .active_connections
            .store(*count, Ordering::Relaxed);
        if *count == 0 || prev_rt == 1 {
            self.state.active_drain.1.notify_all();
        }
    }
}

/// Entrypoint for spawning TCP or Unix-domain-socket egress proxy instances.
pub struct EgressProxyServer;

/// Lock-free, cloneable handle for reading deduplicated egress hostnames
/// observed by a running [`ProxyServerHandle`] without holding runtime shard
/// locks.
#[derive(Clone)]
pub struct ObservedEgressHostsHandle {
    state: Arc<ProxyState>,
}

impl fmt::Debug for ObservedEgressHostsHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ObservedEgressHostsHandle")
            .finish_non_exhaustive()
    }
}

impl ObservedEgressHostsHandle {
    /// Returns deduplicated, lexicographically sorted lowercase egress hostnames
    /// observed by this host proxy instance (NEVER secret values or URLs).
    #[must_use]
    pub fn observed_egress_hosts(&self) -> Vec<String> {
        self.state.observed_egress_hosts()
    }
}

/// Owning handle to a running egress proxy background runtime.
///
/// Dropping this handle signals shutdown, joins the background thread, and cleans up any bound
/// Unix domain socket file.
pub struct ProxyServerHandle {
    local_addr: Option<SocketAddr>,
    transparent_addrs: Option<TransparentEgressAddrs>,
    unix_socket_path: Option<PathBuf>,
    state: Arc<ProxyState>,
    shared_registration: Option<transparent::SharedSandboxRegistration>,
    shutdown_tx: Option<watch::Sender<bool>>,
    join_handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for ProxyServerHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyServerHandle")
            .field("local_addr", &self.local_addr)
            .field("transparent_addrs", &self.transparent_addrs)
            .field("unix_socket_path", &self.unix_socket_path)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl ProxyServerHandle {
    /// Returns the bound TCP socket address when spawned with [`EgressProxyServer::spawn_tcp`].
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Returns the bound transparent DNS/HTTP/TLS listener addresses when
    /// spawned with transparent interception enabled (Issue #286).
    #[must_use]
    pub fn transparent_addrs(&self) -> Option<TransparentEgressAddrs> {
        self.transparent_addrs
    }

    /// Returns the bound Unix socket path when spawned with [`EgressProxyServer::spawn_unix`].
    #[must_use]
    pub fn unix_socket_path(&self) -> Option<&Path> {
        self.unix_socket_path.as_deref()
    }

    /// Updates the tracked Unix socket path after the owning sandbox directory is
    /// atomically moved into a generation-scoped reaping tombstone (`Issue #350`),
    /// preventing asynchronous shutdown from unlinking a newer generation's socket.
    pub fn relocate_unix_socket_path(&mut self, new_path: PathBuf) {
        if self.unix_socket_path.is_some() {
            self.unix_socket_path = Some(new_path);
        }
    }

    /// Returns the PEM-encoded ephemeral Root CA certificate used for TLS MITM interception.
    #[must_use]
    pub fn ca_cert_pem(&self) -> &str {
        self.state.ca.ca_cert_pem()
    }

    /// Returns a lock-free snapshot of proxy statistics.
    #[must_use]
    pub fn stats(&self) -> ProxyStatsSnapshot {
        self.state.stats.snapshot()
    }

    /// Returns deduplicated, lexicographically sorted lowercase egress hostnames
    /// observed by this host proxy instance (NEVER secret values or URLs).
    #[must_use]
    pub fn observed_egress_hosts(&self) -> Vec<String> {
        self.state.observed_egress_hosts()
    }

    /// Returns a cloneable lock-free handle for reading observed egress hostnames
    /// without acquiring the parent runtime's sandbox map lock.
    #[must_use]
    pub fn observed_egress_hosts_handle(&self) -> ObservedEgressHostsHandle {
        ObservedEgressHostsHandle {
            state: Arc::clone(&self.state),
        }
    }

    /// Returns a clone of the currently active [`EgressProxyPolicy`].
    #[must_use]
    pub fn policy(&self) -> EgressProxyPolicy {
        self.state.current_runtime().policy.clone()
    }

    /// Returns `(route_id, anonymized_endpoint)` when an upstream proxy is active.
    #[must_use]
    pub fn upstream_route_info(&self) -> Option<(Option<String>, String)> {
        self.state
            .current_runtime()
            .upstream_proxy
            .as_ref()
            .map(|up| (up.route_id.clone(), up.anonymized_endpoint.clone()))
    }

    /// Atomically hot-reloads the sandbox's [`EgressProxyPolicy`] without restarting
    /// the proxy listener or guest VM. New connections immediately observe the new
    /// policy; existing tunnels remain open until they finish.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if the new policy fails TLS or upstream proxy validation.
    pub fn update_policy(&self, policy: EgressProxyPolicy) -> Result<(), ProxyError> {
        self.state.update_policy(policy, false)
    }

    /// Atomically hot-reloads [`EgressProxyPolicy`], optionally draining active
    /// prior-generation tunnels within `FENCE_DRAIN_TIMEOUT` without rejecting new
    /// connections or changing fence state.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if the new policy fails TLS or upstream proxy validation.
    pub fn update_policy_with_drain(
        &self,
        policy: EgressProxyPolicy,
        drain_active: bool,
    ) -> Result<(), ProxyError> {
        self.state.update_policy(policy, drain_active)
    }

    /// Rotates or clears only the [`UpstreamProxyConfig`] slot on a running sandbox
    /// (preserving allowlist/blocklist/secret bindings), optionally draining active
    /// prior-generation tunnels within `FENCE_DRAIN_TIMEOUT`.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if the new upstream proxy configuration is invalid.
    pub fn update_upstream_proxy(
        &self,
        upstream_proxy: Option<UpstreamProxyConfig>,
        drain_active: bool,
    ) -> Result<(), ProxyError> {
        let mut next = self.policy();
        next.upstream_proxy = upstream_proxy;
        self.state.update_policy(next, drain_active)
    }

    /// Returns `true` when egress is currently fenced (blocking new requests and
    /// severing all previously active connections).
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.state.is_fenced()
    }

    /// Atomically fences egress for this sandbox: blocks all new outbound
    /// requests with HTTP 503 (`egress_fenced`), aborts every in-flight
    /// connection/tunnel, and waits until all active upstream sockets have been
    /// dropped (bounded by `FENCE_DRAIN_TIMEOUT`).
    ///
    /// Idempotent and reversible via [`ProxyServerHandle::unfence`] for
    /// same-node resume; keeps the UDS/TCP listener alive so resuming a live
    /// paused sandbox requires zero guest socket rebinding.
    pub fn fence(&self) {
        self.state.fence_and_drain(FENCE_DRAIN_TIMEOUT);
    }

    /// Lifts a previous [`ProxyServerHandle::fence`] (used only after a live
    /// same-node `resume` succeeds).
    pub fn unfence(&self) {
        self.state.unfence();
    }

    pub(crate) fn from_shared_transparent(
        transparent_addrs: TransparentEgressAddrs,
        state: Arc<ProxyState>,
        shared_registration: transparent::SharedSandboxRegistration,
    ) -> Self {
        Self {
            local_addr: None,
            transparent_addrs: Some(transparent_addrs),
            unix_socket_path: None,
            state,
            shared_registration: Some(shared_registration),
            shutdown_tx: None,
            join_handle: None,
        }
    }

    /// Signals graceful shutdown, immediately fences all active egress, waits
    /// for the proxy thread to exit, and removes any UDS file.
    pub fn shutdown(&mut self) {
        self.fence();
        if let Some(reg) = self.shared_registration.take() {
            reg.unregister(&self.state);
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
        if let Some(path) = self.unix_socket_path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for ProxyServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl EgressProxyServer {
    /// Spawns a zero-lock HTTP/1.1 + HTTPS `CONNECT` egress proxy bound to `bind_addr`.
    ///
    /// The socket is bound synchronously before returning so [`ProxyServerHandle::local_addr`] is
    /// immediately ready for connections.
    ///
    /// # Errors
    ///
    /// Returns an error if certificate generation, TLS configuration, socket binding, or Tokio
    /// runtime initialization fails.
    pub fn spawn_tcp(
        bind_addr: SocketAddr,
        policy: EgressProxyPolicy,
        audit: Option<AuditCallback>,
    ) -> Result<ProxyServerHandle, ProxyError> {
        let ca = EphemeralCa::generate()?;
        let compiled = CompiledProxyRuntime::compile(1, policy)?;
        let std_listener = std::net::TcpListener::bind(bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;

        let state = Arc::new(ProxyState::new(compiled, ca, audit));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel::<Result<(), ProxyError>>(1);
        let thread_state = Arc::clone(&state);

        let join_handle = thread::Builder::new()
            .name("mabox-proxy-tcp".to_owned())
            .spawn(move || {
                let runtime = match build_worker_runtime() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let listener = match TcpListener::from_std(std_listener) {
                        Ok(l) => l,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(()));
                    run_tcp_accept_loop(listener, thread_state, shutdown_rx).await;
                });
                runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
            })
            .map_err(|err| ProxyError::Runtime(err.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(ProxyServerHandle {
                local_addr: Some(local_addr),
                transparent_addrs: None,
                unix_socket_path: None,
                state,
                shared_registration: None,
                shutdown_tx: Some(shutdown_tx),
                join_handle: Some(join_handle),
            }),
            Ok(Err(err)) => {
                let _ = join_handle.join();
                Err(err)
            }
            Err(err) => {
                let _ = join_handle.join();
                Err(ProxyError::Runtime(format!(
                    "proxy startup channel closed unexpectedly: {err}"
                )))
            }
        }
    }

    /// Spawns a standalone transparent L7 egress interception server (managed
    /// UDP+TCP DNS + unified first-byte-sniffing TCP listener for HTTP / TLS
    /// SNI passthrough / on-demand MITM) with zero explicit `HTTP_PROXY`
    /// listener, sharing one `ProxyState`, policy hot-reload generation, and
    /// atomic egress fence (Issue #286).
    ///
    /// For multi-sandbox hosts, prefer [`SharedTransparentEgressServer`] so all
    /// sandboxes share a single host-wide `IP_TRANSPARENT` (`TPROXY`) TCP
    /// listener and managed DNS responder.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] if CA generation, policy compilation, socket
    /// binding, or Tokio runtime startup fails.
    pub fn spawn_transparent(
        transparent_bind_ip: IpAddr,
        policy: EgressProxyPolicy,
        audit: Option<AuditCallback>,
    ) -> Result<ProxyServerHandle, ProxyError> {
        let ca = EphemeralCa::generate()?;
        let compiled = CompiledProxyRuntime::compile(1, policy)?;
        let bound_transparent = transparent::BoundTransparentSockets::bind(
            transparent_bind_ip,
            0,
            transparent_bind_ip,
            0,
            false,
        )?;
        let transparent_addrs = bound_transparent.addrs;

        let state = Arc::new(ProxyState::new(compiled, ca, audit));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel::<Result<(), ProxyError>>(1);
        let thread_state = Arc::clone(&state);

        let join_handle = thread::Builder::new()
            .name("mabox-proxy-transparent".to_owned())
            .spawn(move || {
                let runtime = match build_worker_runtime() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let dns_udp = match tokio::net::UdpSocket::from_std(bound_transparent.dns_udp) {
                        Ok(s) => s,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let dns_tcp = match TcpListener::from_std(bound_transparent.dns_tcp) {
                        Ok(l) => l,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let tproxy_tcp = match TcpListener::from_std(bound_transparent.tproxy_tcp) {
                        Ok(l) => l,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(()));

                    transparent::run_transparent_accept_loops(
                        dns_udp,
                        dns_tcp,
                        tproxy_tcp,
                        transparent_addrs.tproxy_addr,
                        thread_state,
                        shutdown_rx,
                    )
                    .await;
                });
                runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
            })
            .map_err(|err| ProxyError::Runtime(err.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(ProxyServerHandle {
                local_addr: None,
                transparent_addrs: Some(transparent_addrs),
                unix_socket_path: None,
                state,
                shared_registration: None,
                shutdown_tx: Some(shutdown_tx),
                join_handle: Some(join_handle),
            }),
            Ok(Err(err)) => {
                let _ = join_handle.join();
                Err(err)
            }
            Err(err) => {
                let _ = join_handle.join();
                Err(ProxyError::Runtime(format!(
                    "transparent proxy startup channel closed unexpectedly: {err}"
                )))
            }
        }
    }

    /// Spawns a zero-lock HTTP/1.1 + HTTPS `CONNECT` egress proxy bound to a Unix domain socket.
    ///
    /// Any stale socket at `socket_path` is removed prior to binding, and the socket file is
    /// automatically deleted on [`ProxyServerHandle::shutdown`] or [`Drop`].
    ///
    /// # Errors
    ///
    /// Returns an error if certificate generation, TLS configuration, UDS binding, or Tokio
    /// runtime initialization fails.
    #[cfg(unix)]
    pub fn spawn_unix(
        socket_path: impl Into<PathBuf>,
        policy: EgressProxyPolicy,
        audit: Option<AuditCallback>,
    ) -> Result<ProxyServerHandle, ProxyError> {
        let socket_path = socket_path.into();
        let ca = EphemeralCa::generate()?;
        let compiled = CompiledProxyRuntime::compile(1, policy)?;

        match std::fs::remove_file(&socket_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ProxyError::Io(err)),
        }
        let std_listener = std::os::unix::net::UnixListener::bind(&socket_path)?;
        std_listener.set_nonblocking(true)?;

        let state = Arc::new(ProxyState::new(compiled, ca, audit));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = std_mpsc::sync_channel::<Result<(), ProxyError>>(1);
        let thread_state = Arc::clone(&state);

        let join_handle = thread::Builder::new()
            .name("mabox-proxy-uds".to_owned())
            .spawn(move || {
                let runtime = match build_worker_runtime() {
                    Ok(rt) => rt,
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let listener = match UnixListener::from_std(std_listener) {
                        Ok(l) => l,
                        Err(err) => {
                            let _ = ready_tx.send(Err(ProxyError::Io(err)));
                            return;
                        }
                    };
                    let _ = ready_tx.send(Ok(()));
                    run_unix_accept_loop(listener, thread_state, shutdown_rx).await;
                });
                runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
            })
            .map_err(|err| ProxyError::Runtime(err.to_string()))?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(ProxyServerHandle {
                local_addr: None,
                transparent_addrs: None,
                unix_socket_path: Some(socket_path),
                state,
                shared_registration: None,
                shutdown_tx: Some(shutdown_tx),
                join_handle: Some(join_handle),
            }),
            Ok(Err(err)) => {
                let _ = join_handle.join();
                let _ = std::fs::remove_file(&socket_path);
                Err(err)
            }
            Err(err) => {
                let _ = join_handle.join();
                let _ = std::fs::remove_file(&socket_path);
                Err(ProxyError::Runtime(format!(
                    "proxy startup channel closed unexpectedly: {err}"
                )))
            }
        }
    }
}

fn build_worker_runtime() -> Result<tokio::runtime::Runtime, ProxyError> {
    TokioRuntimeBuilder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|err| ProxyError::Runtime(err.to_string()))
}

async fn run_tcp_accept_loop(
    listener: TcpListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let conn_state = Arc::clone(&state);
                let conn_shutdown = shutdown_rx.clone();
                spawn_connection_task(stream, conn_state, conn_shutdown);
            }
        }
    }
}

#[cfg(unix)]
async fn run_unix_accept_loop(
    listener: UnixListener,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    continue;
                };
                let conn_state = Arc::clone(&state);
                let conn_shutdown = shutdown_rx.clone();
                spawn_connection_task(stream, conn_state, conn_shutdown);
            }
        }
    }
}

fn spawn_connection_task<S>(stream: S, state: Arc<ProxyState>, shutdown_rx: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if state.is_fenced() {
        tokio::spawn(async move {
            reject_fenced_connection(stream, state).await;
        });
        return;
    }
    let mut fence_rx = state.fence_receiver();
    let accepted_epoch = *fence_rx.borrow_and_update();
    let mut drain_rx = state.drain_receiver();
    let conn_runtime = state.current_runtime();
    let conn_generation = conn_runtime.generation;
    let active_guard = state.enter_active_connection(Arc::clone(&conn_runtime));
    // Double-check after subscribing & registering the active guard so a concurrent
    // `fence()` between the first check and guard registration cannot escape.
    if state.is_fenced() || *fence_rx.borrow() != accepted_epoch {
        drop(active_guard);
        tokio::spawn(async move {
            reject_fenced_connection(stream, state).await;
        });
        return;
    }
    let mut abort_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _guard = active_guard;
        tokio::select! {
            biased;
            () = wait_for_fence_drain_or_shutdown(
                &mut fence_rx,
                &mut drain_rx,
                &mut abort_shutdown,
                accepted_epoch,
                conn_generation,
            ) => {
                // Immediately drop client + upstream streams on fence/drain/shutdown.
            }
            () = handle_client_connection(stream, state, conn_runtime, shutdown_rx) => {}
        }
    });
}

async fn wait_for_fence_drain_or_shutdown(
    fence_rx: &mut watch::Receiver<u64>,
    drain_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
    accepted_epoch: u64,
    conn_generation: u64,
) {
    loop {
        if *fence_rx.borrow() != accepted_epoch
            || *drain_rx.borrow() >= conn_generation
            || *shutdown_rx.borrow()
        {
            return;
        }
        tokio::select! {
            changed = fence_rx.changed() => {
                if changed.is_err() || *fence_rx.borrow() != accepted_epoch {
                    return;
                }
            }
            changed = drain_rx.changed() => {
                if changed.is_err() || *drain_rx.borrow() >= conn_generation {
                    return;
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
            }
        }
    }
}

async fn reject_fenced_connection<S>(mut client: S, state: Arc<ProxyState>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = BytesMut::with_capacity(1024);
    let (method, host, port) =
        match read_http_head(&mut client, &mut buf, FENCED_REJECT_READ_TIMEOUT).await {
            Ok(Some(head)) => {
                let (h, p) = if head.method.eq_ignore_ascii_case("CONNECT") {
                    parse_host_port(&head.target, 443)
                        .unwrap_or_else(|_| (head.target.clone(), 443))
                } else {
                    parse_http_proxy_target(&head.target, &head.headers)
                        .map_or_else(|_| (head.target.clone(), 80), |(h, p, _)| (h, p))
                };
                (head.method, h, p)
            }
            _ => ("EGRESS".to_owned(), "<fenced>".to_owned(), 0),
        };
    state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
    state.stats.blocked_fenced.fetch_add(1, Ordering::Relaxed);
    state.emit_audit(
        &method,
        &host,
        port,
        ProxyDecision::BlockedFenced,
        Vec::new(),
        Vec::new(),
    );
    let _ = write_json_error(
        &mut client,
        503,
        "Service Unavailable",
        "egress_fenced",
        "sandbox egress is fenced for pause, migration, or shutdown",
    )
    .await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
}

async fn reject_if_fenced<W>(
    client: &mut W,
    method: &str,
    host: &str,
    port: u16,
    state: &ProxyState,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    if !state.is_fenced() {
        return false;
    }
    state.stats.blocked_fenced.fetch_add(1, Ordering::Relaxed);
    state.emit_audit(
        method,
        host,
        port,
        ProxyDecision::BlockedFenced,
        Vec::new(),
        Vec::new(),
    );
    let _ = write_json_error(
        client,
        503,
        "Service Unavailable",
        "egress_fenced",
        "sandbox egress is fenced for pause, migration, or shutdown",
    )
    .await;
    true
}

struct ParsedHttpHead {
    method: String,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
}

enum TargetRoute {
    Direct {
        addrs: Vec<SocketAddr>,
        bypassed_upstream: bool,
    },
    UpstreamProxy,
}

async fn handle_client_connection<S>(
    mut client: S,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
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
        handle_connect_request(client, buf, head, state, runtime, shutdown_rx).await;
    } else {
        handle_plain_http_request(client, buf, head, state, runtime, shutdown_rx).await;
    }
}

async fn handle_connect_request<S>(
    mut client: S,
    buf: BytesMut,
    head: ParsedHttpHead,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok((host, port)) = parse_host_port(&head.target, 443) else {
        let _ = write_json_error(
            &mut client,
            400,
            "Bad Request",
            "invalid_authority",
            "CONNECT request requires valid host:port authority",
        )
        .await;
        return;
    };

    let Some(route) =
        authorize_and_route(&mut client, "CONNECT", &host, port, &state, &runtime).await
    else {
        return;
    };

    if runtime.policy.requires_mitm(&host) {
        handle_mitm_connect(client, buf, &host, port, route, state, runtime, shutdown_rx).await;
    } else {
        handle_passthrough_connect(client, buf, &host, port, route, state, runtime, shutdown_rx)
            .await;
    }
}

async fn reject_blocked_ip<W>(
    client: &mut W,
    method: &str,
    host: &str,
    port: u16,
    state: &ProxyState,
) where
    W: AsyncWrite + Unpin,
{
    state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
    state.emit_audit(
        method,
        host,
        port,
        ProxyDecision::BlockedIp,
        Vec::new(),
        Vec::new(),
    );
    let _ = write_json_error(
        client,
        403,
        "Forbidden",
        "blocked_ip",
        "destination IP is blocked by SSRF policy",
    )
    .await;
}

async fn authorize_and_route<W>(
    client: &mut W,
    method: &str,
    host: &str,
    port: u16,
    state: &ProxyState,
    runtime: &CompiledProxyRuntime,
) -> Option<TargetRoute>
where
    W: AsyncWrite + Unpin,
{
    if reject_if_fenced(client, method, host, port, state).await {
        return None;
    }
    if !runtime.policy.is_host_allowed(host) {
        state.stats.blocked_host.fetch_add(1, Ordering::Relaxed);
        state.emit_audit(
            method,
            host,
            port,
            ProxyDecision::BlockedHost,
            Vec::new(),
            Vec::new(),
        );
        let _ = write_json_error(
            client,
            403,
            "Forbidden",
            "blocked_host",
            "destination host is not allowed by egress policy",
        )
        .await;
        return None;
    }

    if let Some(compiled) = &runtime.upstream_proxy
        && !compiled.should_bypass(host)
    {
        // Layer 1 target SSRF check BEFORE touching the upstream proxy.
        // Delegates precedence to `mabox_core::fsm::policy::evaluate_upstream_route_decision`
        // without leaking target DNS locally when chaining through `socks5h://` or forward proxies.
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
            reject_blocked_ip(client, method, host, port, state).await;
            return None;
        }
        return Some(TargetRoute::UpstreamProxy);
    }

    let bypassed_upstream = runtime.upstream_proxy.is_some();
    match resolve_and_validate_host(host, port, &runtime.policy).await {
        Ok(addrs) => Some(TargetRoute::Direct {
            addrs,
            bypassed_upstream,
        }),
        Err(ResolveError::BlockedIp) => {
            reject_blocked_ip(client, method, host, port, state).await;
            None
        }
        Err(ResolveError::Upstream(message)) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            state.emit_audit_with_route(
                method,
                host,
                port,
                ProxyDecision::UpstreamError,
                Vec::new(),
                Vec::new(),
                AuditRouteContext::default().with_error(message.clone()),
            );
            let _ = write_json_error(client, 502, "Bad Gateway", "upstream_error", &message).await;
            None
        }
    }
}

struct OpenedUpstreamStream {
    stream: PrefixedStream<upstream::UpstreamTransport>,
    route_ctx: AuditRouteContext,
    chained: bool,
    bypassed: bool,
}

async fn open_tunnel_stream<W>(
    client: &mut W,
    method: &str,
    host: &str,
    port: u16,
    route: &TargetRoute,
    state: &ProxyState,
    runtime: &CompiledProxyRuntime,
) -> Option<OpenedUpstreamStream>
where
    W: AsyncWrite + Unpin,
{
    if reject_if_fenced(client, method, host, port, state).await {
        return None;
    }

    match route {
        TargetRoute::Direct {
            addrs,
            bypassed_upstream,
        } => match connect_validated_addrs(addrs, runtime.policy.connect_timeout).await {
            Ok(stream) => Some(OpenedUpstreamStream {
                stream: PrefixedStream {
                    prefix: BytesMut::new(),
                    inner: upstream::UpstreamTransport::Tcp(stream),
                },
                route_ctx: AuditRouteContext::default(),
                chained: false,
                bypassed: *bypassed_upstream,
            }),
            Err(err) => {
                state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                let msg = err.to_string();
                state.emit_audit_with_route(
                    method,
                    host,
                    port,
                    ProxyDecision::UpstreamError,
                    Vec::new(),
                    Vec::new(),
                    AuditRouteContext::default().with_error(msg.clone()),
                );
                let _ =
                    write_json_error(client, 502, "Bad Gateway", "upstream_connect_failed", &msg)
                        .await;
                None
            }
        },
        TargetRoute::UpstreamProxy => {
            let Some(compiled) = runtime.upstream_proxy.as_ref() else {
                state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                let _ = write_json_error(
                    client,
                    502,
                    "Bad Gateway",
                    "upstream_proxy_missing",
                    "upstream proxy route selected but not configured",
                )
                .await;
                return None;
            };
            let route_ctx = AuditRouteContext::from_upstream(compiled);
            match upstream::establish_upstream_tunnel(compiled, host, port, &runtime.policy).await {
                Ok(stream) => Some(OpenedUpstreamStream {
                    stream,
                    route_ctx,
                    chained: true,
                    bypassed: false,
                }),
                Err(upstream::UpstreamDialError::BlockedIp(msg)) => {
                    state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
                    state.emit_audit_with_route(
                        method,
                        host,
                        port,
                        ProxyDecision::BlockedIp,
                        Vec::new(),
                        Vec::new(),
                        route_ctx.with_error(msg.clone()),
                    );
                    let _ = write_json_error(
                        client,
                        403,
                        "Forbidden",
                        "blocked_upstream_proxy_ip",
                        &msg,
                    )
                    .await;
                    None
                }
                Err(upstream::UpstreamDialError::Upstream(msg)) => {
                    state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    state.emit_audit_with_route(
                        method,
                        host,
                        port,
                        ProxyDecision::UpstreamError,
                        Vec::new(),
                        Vec::new(),
                        route_ctx.with_error(msg.clone()),
                    );
                    let _ =
                        write_json_error(client, 502, "Bad Gateway", "upstream_proxy_failed", &msg)
                            .await;
                    None
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_passthrough_connect<S>(
    mut client: S,
    leftover: BytesMut,
    host: &str,
    port: u16,
    route: TargetRoute,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(mut opened) =
        open_tunnel_stream(&mut client, "CONNECT", host, port, &route, &state, &runtime).await
    else {
        return;
    };

    if reject_if_fenced(&mut client, "CONNECT", host, port, &state).await {
        return;
    }

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || client.flush().await.is_err()
    {
        return;
    }

    state.stats.allowed_tunnel.fetch_add(1, Ordering::Relaxed);
    if opened.chained {
        state
            .stats
            .upstream_chained_requests
            .fetch_add(1, Ordering::Relaxed);
    } else if opened.bypassed {
        state
            .stats
            .upstream_bypassed_requests
            .fetch_add(1, Ordering::Relaxed);
    }
    state.emit_audit_with_route(
        "CONNECT",
        host,
        port,
        ProxyDecision::AllowedTunnel,
        Vec::new(),
        Vec::new(),
        opened.route_ctx,
    );

    if !leftover.is_empty() {
        if opened.stream.write_all(&leftover).await.is_err() {
            return;
        }
        state
            .stats
            .bytes_tx
            .fetch_add(leftover.len() as u64, Ordering::Relaxed);
    }

    let copy_result = tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            return;
        }
        result = tokio::io::copy_bidirectional(&mut client, &mut opened.stream) => result,
    };

    if let Ok((tx, rx)) = copy_result {
        state.stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        state.stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    }
}

pub(crate) struct PrefixedStream<S> {
    pub(crate) prefix: BytesMut,
    pub(crate) inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let to_copy = this.prefix.len().min(buf.remaining());
            let chunk = this.prefix.split_to(to_copy);
            buf.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn handle_mitm_connect<S>(
    mut client: S,
    leftover: BytesMut,
    host: &str,
    port: u16,
    route: TargetRoute,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let server_config = match state.ca.server_config_for_host(host) {
        Ok(cfg) => cfg,
        Err(err) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            state.emit_audit_with_route(
                "CONNECT",
                host,
                port,
                ProxyDecision::UpstreamError,
                Vec::new(),
                Vec::new(),
                AuditRouteContext::default().with_error(err.to_string()),
            );
            let _ = write_json_error(
                &mut client,
                502,
                "Bad Gateway",
                "mitm_cert_error",
                &err.to_string(),
            )
            .await;
            return;
        }
    };

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
        || client.flush().await.is_err()
    {
        return;
    }

    let acceptor = TlsAcceptor::from(server_config);
    let prefixed = PrefixedStream {
        prefix: leftover,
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
        port,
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
        port,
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
        port,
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

async fn read_full_inner_request<S>(
    stream: &mut S,
    io_timeout: Duration,
) -> Option<(ParsedHttpHead, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = BytesMut::with_capacity(4096);
    let head = match read_http_head(stream, &mut buf, io_timeout).await {
        Ok(Some(head)) => head,
        Ok(None) => return None,
        Err(err) => {
            let _ = write_json_error(
                stream,
                400,
                "Bad Request",
                "invalid_inner_request",
                &err.to_string(),
            )
            .await;
            return None;
        }
    };

    match read_http_body(stream, &mut buf, &head.headers, io_timeout).await {
        Ok(body) => Some((head, body)),
        Err(err) => {
            let _ = write_json_error(stream, 400, "Bad Request", "invalid_body", &err.to_string())
                .await;
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_rewrite_or_respond<W>(
    client: &mut W,
    method: &str,
    host: &str,
    port: u16,
    target: &[u8],
    headers: &[(String, Vec<u8>)],
    body: &[u8],
    state: &ProxyState,
    policy: &EgressProxyPolicy,
    is_tls: bool,
) -> Option<RewrittenRequest>
where
    W: AsyncWrite + Unpin,
{
    match inspect_and_rewrite_request(host, target, headers, body, policy, is_tls) {
        RewriteOutcome::Allowed(rewritten) => Some(rewritten),
        RewriteOutcome::BlockedCrossHostExfil(blocked_envs) => {
            state
                .stats
                .cross_host_exfil_attempts
                .fetch_add(1, Ordering::Relaxed);
            state.emit_audit(
                method,
                host,
                port,
                ProxyDecision::BlockedCrossHostExfil,
                Vec::new(),
                blocked_envs,
            );
            let _ = write_json_error(
                client,
                403,
                "Forbidden",
                "blocked_cross_host_exfil",
                "secret placeholder is not authorized for destination host",
            )
            .await;
            None
        }
        RewriteOutcome::BlockedPlaintextSecret => {
            state.emit_audit(
                method,
                host,
                port,
                ProxyDecision::BlockedPlaintextSecret,
                Vec::new(),
                Vec::new(),
            );
            let _ = write_json_error(
                client,
                403,
                "Forbidden",
                "blocked_plaintext_secret",
                "plaintext secret injection is disabled by egress policy",
            )
            .await;
            None
        }
        RewriteOutcome::PayloadTooLarge => {
            let _ = write_json_error(
                client,
                413,
                "Payload Too Large",
                "rewritten_payload_too_large",
                "rewritten HTTP request exceeds maximum allowed size",
            )
            .await;
            None
        }
    }
}

async fn connect_upstream_tls<W>(
    client: &mut W,
    method: &str,
    host: &str,
    port: u16,
    route: &TargetRoute,
    state: &ProxyState,
    runtime: &CompiledProxyRuntime,
) -> Option<(
    tokio_rustls::client::TlsStream<PrefixedStream<upstream::UpstreamTransport>>,
    AuditRouteContext,
    bool,
    bool,
)>
where
    W: AsyncWrite + Unpin,
{
    let opened = open_tunnel_stream(client, method, host, port, route, state, runtime).await?;

    let Ok(server_name) = ServerName::try_from(host.to_owned()) else {
        state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        state.emit_audit_with_route(
            method,
            host,
            port,
            ProxyDecision::UpstreamError,
            Vec::new(),
            Vec::new(),
            opened
                .route_ctx
                .with_error("failed to build TLS server name for upstream host"),
        );
        let _ = write_json_error(
            client,
            502,
            "Bad Gateway",
            "invalid_sni",
            "failed to build TLS server name for upstream host",
        )
        .await;
        return None;
    };

    let connector = TlsConnector::from(Arc::clone(&runtime.upstream_tls));
    match timeout(
        runtime.policy.connect_timeout,
        connector.connect(server_name, opened.stream),
    )
    .await
    {
        Ok(Ok(stream)) => Some((stream, opened.route_ctx, opened.chained, opened.bypassed)),
        Ok(Err(err)) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            let msg = err.to_string();
            state.emit_audit_with_route(
                method,
                host,
                port,
                ProxyDecision::UpstreamError,
                Vec::new(),
                Vec::new(),
                opened.route_ctx.with_error(msg.clone()),
            );
            let _ = write_json_error(client, 502, "Bad Gateway", "upstream_tls_failed", &msg).await;
            None
        }
        Err(_) => {
            state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            state.emit_audit_with_route(
                method,
                host,
                port,
                ProxyDecision::UpstreamError,
                Vec::new(),
                Vec::new(),
                opened
                    .route_ctx
                    .with_error("upstream TLS handshake timed out"),
            );
            let _ = write_json_error(
                client,
                504,
                "Gateway Timeout",
                "upstream_tls_timeout",
                "upstream TLS handshake timed out",
            )
            .await;
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_rewritten_request<C, U>(
    client: &mut C,
    mut upstream: U,
    method: &str,
    host: &str,
    port: u16,
    default_port: u16,
    rewritten: &RewrittenRequest,
    target_override: Option<&[u8]>,
    extra_proxy_headers: &[(String, String)],
    decision: ProxyDecision,
    route_ctx: AuditRouteContext,
    chained: bool,
    bypassed: bool,
    state: &ProxyState,
    policy: &EgressProxyPolicy,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    C: AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let wire_target = target_override.unwrap_or(&rewritten.target);
    let wire_request = serialize_http11_request(
        method,
        wire_target,
        &rewritten.headers,
        extra_proxy_headers,
        &rewritten.body,
        host,
        port,
        default_port,
        rewritten.had_body_framing,
        target_override.is_some(),
    );

    if reject_if_fenced(client, method, host, port, state).await {
        return;
    }

    if timeout(policy.io_timeout, upstream.write_all(&wire_request))
        .await
        .is_err()
        || timeout(policy.io_timeout, upstream.flush()).await.is_err()
    {
        state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        state.emit_audit_with_route(
            method,
            host,
            port,
            ProxyDecision::UpstreamError,
            Vec::new(),
            Vec::new(),
            route_ctx.with_error("failed to send request to upstream"),
        );
        let _ = write_json_error(
            client,
            502,
            "Bad Gateway",
            "upstream_write_failed",
            "failed to send request to upstream",
        )
        .await;
        return;
    }

    state
        .stats
        .bytes_tx
        .fetch_add(wire_request.len() as u64, Ordering::Relaxed);
    match decision {
        ProxyDecision::AllowedMitm => {
            state.stats.allowed_mitm.fetch_add(1, Ordering::Relaxed);
        }
        ProxyDecision::AllowedHttp => {
            state.stats.allowed_http.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    if chained {
        state
            .stats
            .upstream_chained_requests
            .fetch_add(1, Ordering::Relaxed);
    } else if bypassed {
        state
            .stats
            .upstream_bypassed_requests
            .fetch_add(1, Ordering::Relaxed);
    }
    if !rewritten.injected_envs.is_empty() {
        state
            .stats
            .secrets_injected
            .fetch_add(rewritten.injected_envs.len() as u64, Ordering::Relaxed);
    }
    state.emit_audit_with_route(
        method,
        host,
        port,
        decision,
        rewritten.injected_envs.clone(),
        Vec::new(),
        route_ctx,
    );

    let copy_result = tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            return;
        }
        result = tokio::io::copy(&mut upstream, client) => result,
    };

    if let Ok(rx) = copy_result {
        state.stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_plain_http_request<S>(
    client: S,
    buf: BytesMut,
    head: ParsedHttpHead,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_plain_http_request_with_default_port(client, buf, head, 80, state, runtime, shutdown_rx)
        .await;
}

#[allow(clippy::too_many_lines)]
async fn handle_plain_http_request_with_default_port<S>(
    mut client: S,
    mut buf: BytesMut,
    head: ParsedHttpHead,
    default_port: u16,
    state: Arc<ProxyState>,
    runtime: Arc<CompiledProxyRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok((host, port, origin_path)) =
        parse_http_proxy_target_with_default_port(&head.target, &head.headers, default_port)
    else {
        let _ = write_json_error(
            &mut client,
            400,
            "Bad Request",
            "invalid_http_target",
            "HTTP proxy request requires valid http://host[:port]/path target",
        )
        .await;
        return;
    };

    if let Err(err) = verify_host_header_matches(&head.headers, &host, default_port) {
        let _ = write_json_error(
            &mut client,
            400,
            "Bad Request",
            "host_header_mismatch",
            &err.to_string(),
        )
        .await;
        return;
    }

    let Some(route) =
        authorize_and_route(&mut client, &head.method, &host, port, &state, &runtime).await
    else {
        return;
    };

    let body = match read_http_body(
        &mut client,
        &mut buf,
        &head.headers,
        runtime.policy.io_timeout,
    )
    .await
    {
        Ok(body) => body,
        Err(err) => {
            let _ = write_json_error(
                &mut client,
                400,
                "Bad Request",
                "invalid_body",
                &err.to_string(),
            )
            .await;
            return;
        }
    };

    let Some(rewritten) = evaluate_rewrite_or_respond(
        &mut client,
        &head.method,
        &host,
        port,
        origin_path.as_bytes(),
        &head.headers,
        &body,
        &state,
        &runtime.policy,
        false,
    )
    .await
    else {
        return;
    };

    match &route {
        TargetRoute::UpstreamProxy
            if matches!(
                runtime.upstream_proxy.as_ref().map(|u| u.endpoint.scheme),
                Some(UpstreamProxyScheme::Http | UpstreamProxyScheme::Https)
            ) =>
        {
            if reject_if_fenced(&mut client, &head.method, &host, port, &state).await {
                return;
            }
            let Some(compiled) = runtime.upstream_proxy.as_ref() else {
                return;
            };
            let route_ctx = AuditRouteContext::from_upstream(compiled);
            let proxy_headers = match compiled.config.render_http_proxy_headers() {
                Ok(hdrs) => hdrs,
                Err(err) => {
                    state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    let msg = err.to_string();
                    state.emit_audit_with_route(
                        &head.method,
                        &host,
                        port,
                        ProxyDecision::UpstreamError,
                        Vec::new(),
                        Vec::new(),
                        route_ctx.with_error(msg.clone()),
                    );
                    let _ = write_json_error(
                        &mut client,
                        502,
                        "Bad Gateway",
                        "upstream_proxy_config_error",
                        &msg,
                    )
                    .await;
                    return;
                }
            };
            let transport =
                match upstream::connect_to_upstream_proxy(compiled, &runtime.policy).await {
                    Ok(stream) => stream,
                    Err(upstream::UpstreamDialError::BlockedIp(msg)) => {
                        state.stats.blocked_ip.fetch_add(1, Ordering::Relaxed);
                        state.emit_audit_with_route(
                            &head.method,
                            &host,
                            port,
                            ProxyDecision::BlockedIp,
                            Vec::new(),
                            Vec::new(),
                            route_ctx.with_error(msg.clone()),
                        );
                        let _ = write_json_error(
                            &mut client,
                            403,
                            "Forbidden",
                            "blocked_upstream_proxy_ip",
                            &msg,
                        )
                        .await;
                        return;
                    }
                    Err(upstream::UpstreamDialError::Upstream(msg)) => {
                        state.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                        state.emit_audit_with_route(
                            &head.method,
                            &host,
                            port,
                            ProxyDecision::UpstreamError,
                            Vec::new(),
                            Vec::new(),
                            route_ctx.with_error(msg.clone()),
                        );
                        let _ = write_json_error(
                            &mut client,
                            502,
                            "Bad Gateway",
                            "upstream_proxy_failed",
                            &msg,
                        )
                        .await;
                        return;
                    }
                };
            let absolute_target =
                upstream::format_absolute_http_target(&host, port, &rewritten.target);
            forward_rewritten_request(
                &mut client,
                transport,
                &head.method,
                &host,
                port,
                80,
                &rewritten,
                Some(&absolute_target),
                &proxy_headers,
                ProxyDecision::AllowedHttp,
                route_ctx,
                true,
                false,
                &state,
                &runtime.policy,
                shutdown_rx,
            )
            .await;
        }
        _ => {
            let Some(opened) = open_tunnel_stream(
                &mut client,
                &head.method,
                &host,
                port,
                &route,
                &state,
                &runtime,
            )
            .await
            else {
                return;
            };
            forward_rewritten_request(
                &mut client,
                opened.stream,
                &head.method,
                &host,
                port,
                80,
                &rewritten,
                None,
                &[],
                ProxyDecision::AllowedHttp,
                opened.route_ctx,
                opened.chained,
                opened.bypassed,
                &state,
                &runtime.policy,
                shutdown_rx,
            )
            .await;
        }
    }
    let _ = client.flush().await;
    let _ = client.shutdown().await;
}

fn verify_host_header_matches(
    headers: &[(String, Vec<u8>)],
    expected_host: &str,
    default_port: u16,
) -> Result<(), ProxyError> {
    let mut seen_host = false;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("host") {
            continue;
        }
        if seen_host {
            return Err(ProxyError::InvalidRequest(
                "duplicate Host headers are not permitted".to_owned(),
            ));
        }
        seen_host = true;
        let text = std::str::from_utf8(value)
            .map_err(|_| ProxyError::InvalidRequest("non-UTF8 Host header".to_owned()))?
            .trim();
        let (parsed_host, _) = parse_host_port(text, default_port)?;
        if parsed_host != expected_host {
            return Err(ProxyError::InvalidRequest(format!(
                "Host header {parsed_host} does not match target host {expected_host}"
            )));
        }
    }
    Ok(())
}

enum ResolveError {
    BlockedIp,
    Upstream(String),
}

async fn resolve_and_validate_host(
    host: &str,
    port: u16,
    policy: &EgressProxyPolicy,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let ip_blocked = |ip: IpAddr| {
        upstream::is_link_local_or_metadata_ip(ip)
            || (!policy.allow_private_ips && is_blocked_ip(ip))
    };

    if let Some(ip) = policy.lookup_dns_override(host) {
        if ip_blocked(ip) {
            return Err(ResolveError::BlockedIp);
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip_blocked(ip) {
            return Err(ResolveError::BlockedIp);
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let resolved = timeout(policy.connect_timeout, lookup_host((host, port)))
        .await
        .map_err(|_| ResolveError::Upstream(format!("DNS resolution timed out for {host}")))?
        .map_err(|err| {
            ResolveError::Upstream(format!("DNS resolution failed for {host}: {err}"))
        })?;

    let addrs: Vec<SocketAddr> = resolved.collect();
    if addrs.is_empty() {
        return Err(ResolveError::Upstream(format!(
            "DNS resolution returned no addresses for {host}"
        )));
    }

    if addrs.iter().any(|addr| ip_blocked(addr.ip())) {
        return Err(ResolveError::BlockedIp);
    }

    Ok(addrs)
}

pub(crate) async fn connect_validated_addrs(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let mut last_error: Option<io::Error> = None;
    for &addr in addrs {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(err)) => last_error = Some(err),
            Err(_) => {
                last_error = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect to {addr} timed out"),
                ));
            }
        }
    }
    Err(ProxyError::Io(last_error.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, "no upstream addresses")
    })))
}

async fn read_http_head<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    io_timeout: Duration,
) -> Result<Option<ParsedHttpHead>, ProxyError>
where
    R: AsyncRead + Unpin,
{
    loop {
        if !buf.is_empty() {
            let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut req = httparse::Request::new(&mut raw_headers);
            match req.parse(buf) {
                Ok(httparse::Status::Complete(head_len)) => {
                    let method = req
                        .method
                        .ok_or_else(|| ProxyError::InvalidRequest("missing method".to_owned()))?
                        .to_owned();
                    let target = req
                        .path
                        .ok_or_else(|| ProxyError::InvalidRequest("missing target".to_owned()))?
                        .to_owned();
                    let headers = req
                        .headers
                        .iter()
                        .map(|h| (h.name.to_owned(), h.value.to_vec()))
                        .collect();
                    let _ = buf.split_to(head_len);
                    return Ok(Some(ParsedHttpHead {
                        method,
                        target,
                        headers,
                    }));
                }
                Ok(httparse::Status::Partial) => {
                    if buf.len() >= MAX_HEADER_BYTES {
                        return Err(ProxyError::InvalidRequest(
                            "HTTP request headers exceed 64 KiB limit".to_owned(),
                        ));
                    }
                }
                Err(err) => {
                    return Err(ProxyError::InvalidRequest(format!(
                        "malformed HTTP/1.1 request: {err}"
                    )));
                }
            }
        }

        if buf.len() >= MAX_HEADER_BYTES {
            return Err(ProxyError::InvalidRequest(
                "HTTP request headers exceed 64 KiB limit".to_owned(),
            ));
        }

        let read_bytes = timeout(io_timeout, reader.read_buf(buf))
            .await
            .map_err(|_| ProxyError::InvalidRequest("timed out reading HTTP headers".to_owned()))?
            .map_err(ProxyError::Io)?;
        if read_bytes == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(ProxyError::InvalidRequest(
                "unexpected EOF while reading HTTP headers".to_owned(),
            ));
        }
    }
}

async fn read_http_body<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    headers: &[(String, Vec<u8>)],
    io_timeout: Duration,
) -> Result<Vec<u8>, ProxyError>
where
    R: AsyncRead + Unpin,
{
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let text = std::str::from_utf8(value)
                .map_err(|_| ProxyError::InvalidRequest("non-UTF8 Content-Length".to_owned()))?
                .trim();
            let parsed = text.parse::<usize>().map_err(|_| {
                ProxyError::InvalidRequest("invalid Content-Length value".to_owned())
            })?;
            if let Some(existing) = content_length
                && existing != parsed
            {
                return Err(ProxyError::InvalidRequest(
                    "conflicting Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            let text = std::str::from_utf8(value)
                .map_err(|_| ProxyError::InvalidRequest("non-UTF8 Transfer-Encoding".to_owned()))?
                .trim();
            if text.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(ProxyError::InvalidRequest(format!(
                    "unsupported Transfer-Encoding: {text}"
                )));
            }
        }
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err(ProxyError::InvalidRequest(
            "both Transfer-Encoding and Content-Length present".to_owned(),
        ));
    }

    if is_chunked {
        return read_chunked_body(reader, buf, io_timeout).await;
    }

    let Some(expected_len) = content_length else {
        return Ok(Vec::new());
    };
    if expected_len > MAX_BODY_BYTES {
        return Err(ProxyError::InvalidRequest(format!(
            "request body length {expected_len} exceeds 8 MiB limit"
        )));
    }

    let mut body = Vec::with_capacity(expected_len.min(64 * 1024));
    let take_from_buf = buf.len().min(expected_len);
    body.extend_from_slice(&buf.split_to(take_from_buf));

    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let mut chunk = vec![0_u8; remaining.min(16 * 1024)];
        let n = timeout(io_timeout, reader.read(&mut chunk))
            .await
            .map_err(|_| ProxyError::InvalidRequest("timed out reading HTTP body".to_owned()))?
            .map_err(ProxyError::Io)?;
        if n == 0 {
            return Err(ProxyError::InvalidRequest(
                "unexpected EOF while reading HTTP body".to_owned(),
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(body)
}

async fn read_chunked_body<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    io_timeout: Duration,
) -> Result<Vec<u8>, ProxyError>
where
    R: AsyncRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let line = read_crlf_line(reader, buf, MAX_CHUNK_LINE_BYTES, io_timeout).await?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ProxyError::InvalidRequest("invalid chunk size".to_owned()))?;
        if chunk_size == 0 {
            let mut trailer_count = 0_usize;
            let mut trailer_bytes = 0_usize;
            loop {
                let trailer = read_crlf_line(reader, buf, MAX_CHUNK_LINE_BYTES, io_timeout).await?;
                if trailer.is_empty() {
                    break;
                }
                trailer_count += 1;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len().saturating_add(2));
                if trailer_count > MAX_HEADERS || trailer_bytes > MAX_HEADER_BYTES {
                    return Err(ProxyError::InvalidRequest(
                        "chunked request trailers exceed header limit".to_owned(),
                    ));
                }
            }
            return Ok(body);
        }
        if body.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(ProxyError::InvalidRequest(
                "chunked request body exceeds 8 MiB limit".to_owned(),
            ));
        }

        let needed = chunk_size + 2;
        while buf.len() < needed {
            let n = timeout(io_timeout, reader.read_buf(buf))
                .await
                .map_err(|_| {
                    ProxyError::InvalidRequest("timed out reading chunk payload".to_owned())
                })?
                .map_err(ProxyError::Io)?;
            if n == 0 {
                return Err(ProxyError::InvalidRequest(
                    "unexpected EOF inside chunked body".to_owned(),
                ));
            }
        }
        body.extend_from_slice(&buf.split_to(chunk_size));
        let crlf = buf.split_to(2);
        if &crlf[..] != b"\r\n" {
            return Err(ProxyError::InvalidRequest(
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
    }
}

async fn read_crlf_line<R>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_len: usize,
    io_timeout: Duration,
) -> Result<String, ProxyError>
where
    R: AsyncRead + Unpin,
{
    loop {
        if let Some(pos) = find_subslice(buf, b"\r\n") {
            let line_bytes = buf.split_to(pos);
            let _ = buf.split_to(2);
            return String::from_utf8(line_bytes.to_vec())
                .map_err(|_| ProxyError::InvalidRequest("non-UTF8 chunk framing line".to_owned()));
        }
        if buf.len() > max_len {
            return Err(ProxyError::InvalidRequest(
                "chunk framing line exceeds limit".to_owned(),
            ));
        }
        let n = timeout(io_timeout, reader.read_buf(buf))
            .await
            .map_err(|_| ProxyError::InvalidRequest("timed out reading chunk line".to_owned()))?
            .map_err(ProxyError::Io)?;
        if n == 0 {
            return Err(ProxyError::InvalidRequest(
                "unexpected EOF while reading chunk line".to_owned(),
            ));
        }
    }
}

pub(crate) fn parse_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16), ProxyError> {
    if authority.is_empty()
        || authority.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'/' | b'@' | b'?' | b'#')
        })
    {
        return Err(ProxyError::InvalidHost(authority.to_owned()));
    }

    let (raw_host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| ProxyError::InvalidHost(authority.to_owned()))?;
        let ipv6_str = &rest[..close];
        let ipv6: Ipv6Addr = ipv6_str
            .parse()
            .map_err(|_| ProxyError::InvalidHost(authority.to_owned()))?;
        let tail = &rest[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_nonzero_port(port_str)?
        } else {
            return Err(ProxyError::InvalidHost(authority.to_owned()));
        };
        (ipv6.to_string(), port)
    } else if let Some((host_part, port_part)) = authority.rsplit_once(':') {
        if host_part.contains(':') {
            return Err(ProxyError::InvalidHost(authority.to_owned()));
        }
        (host_part.to_owned(), parse_nonzero_port(port_part)?)
    } else {
        (authority.to_owned(), default_port)
    };

    let host =
        normalize_host(&raw_host).ok_or_else(|| ProxyError::InvalidHost(authority.to_owned()))?;
    Ok((host, port))
}

fn parse_nonzero_port(raw: &str) -> Result<u16, ProxyError> {
    let port: u16 = raw
        .parse()
        .map_err(|_| ProxyError::InvalidHost(format!("invalid port: {raw}")))?;
    if port == 0 {
        return Err(ProxyError::InvalidHost("port 0 is not allowed".to_owned()));
    }
    Ok(port)
}

fn parse_http_proxy_target(
    target: &str,
    headers: &[(String, Vec<u8>)],
) -> Result<(String, u16, String), ProxyError> {
    parse_http_proxy_target_with_default_port(target, headers, 80)
}

fn parse_http_proxy_target_with_default_port(
    target: &str,
    headers: &[(String, Vec<u8>)],
    default_port: u16,
) -> Result<(String, u16, String), ProxyError> {
    if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
        let rest = &target[7..];
        let split_pos = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..split_pos];
        let remainder = &rest[split_pos..];
        let origin_path = if remainder.is_empty() {
            "/".to_owned()
        } else if remainder.starts_with('?') {
            format!("/{remainder}")
        } else {
            remainder.to_owned()
        };
        let (host, port) = parse_host_port(authority, default_port)?;
        return Ok((host, port, origin_path));
    }

    if target.starts_with('/') {
        let host_header = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .and_then(|(_, val)| std::str::from_utf8(val).ok())
            .map(str::trim)
            .ok_or_else(|| ProxyError::InvalidRequest("missing Host header".to_owned()))?;
        let (host, port) = parse_host_port(host_header, default_port)?;
        return Ok((host, port, target.to_owned()));
    }

    Err(ProxyError::InvalidRequest(format!(
        "unsupported HTTP proxy target: {target}"
    )))
}

fn extract_inner_target(target: &str) -> String {
    if target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://") {
        let rest = &target[8..];
        let split_pos = rest.find(['/', '?']).unwrap_or(rest.len());
        let remainder = &rest[split_pos..];
        if remainder.is_empty() {
            "/".to_owned()
        } else if remainder.starts_with('?') {
            format!("/{remainder}")
        } else {
            remainder.to_owned()
        }
    } else if target.is_empty() {
        "/".to_owned()
    } else {
        target.to_owned()
    }
}

struct RewrittenRequest {
    target: Vec<u8>,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    injected_envs: Vec<String>,
    had_body_framing: bool,
}

enum RewriteOutcome {
    Allowed(RewrittenRequest),
    BlockedCrossHostExfil(Vec<String>),
    BlockedPlaintextSecret,
    PayloadTooLarge,
}

fn inspect_and_rewrite_request(
    host: &str,
    target: &[u8],
    headers: &[(String, Vec<u8>)],
    body: &[u8],
    policy: &EgressProxyPolicy,
    is_tls: bool,
) -> RewriteOutcome {
    let mut cross_host_blocked = Vec::new();
    for binding in &policy.secrets {
        if binding.placeholder.is_empty() || binding.matches_host(host) {
            continue;
        }
        let needle = binding.placeholder.as_bytes();
        if request_contains_bytes(target, headers, body, needle)
            && !cross_host_blocked.contains(&binding.env_name)
        {
            cross_host_blocked.push(binding.env_name.clone());
        }
    }
    if !cross_host_blocked.is_empty() {
        return RewriteOutcome::BlockedCrossHostExfil(cross_host_blocked);
    }

    let matching_present: Vec<&ProxySecretBinding> = policy
        .secrets
        .iter()
        .filter(|binding| {
            !binding.placeholder.is_empty()
                && binding.matches_host(host)
                && request_contains_bytes(target, headers, body, binding.placeholder.as_bytes())
        })
        .collect();

    if !matching_present.is_empty() && !is_tls && !policy.allow_plaintext_secret_injection {
        return RewriteOutcome::BlockedPlaintextSecret;
    }

    let had_body_framing = headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
    });

    let mut new_target = target.to_vec();
    let mut new_headers: Vec<(String, Vec<u8>)> = headers.to_vec();
    let mut new_body = body.to_vec();
    let mut injected_envs = Vec::new();

    for binding in matching_present {
        let needle = binding.placeholder.as_bytes();
        let replacement = binding.secret_value.as_bytes();
        let mut replaced_any = false;

        let Ok((updated_target, changed)) =
            replace_subslice_bounded(&new_target, needle, replacement, MAX_HEADER_BYTES)
        else {
            return RewriteOutcome::PayloadTooLarge;
        };
        if changed {
            new_target = updated_target;
            replaced_any = true;
        }

        for (name, value) in &mut new_headers {
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            let Ok((updated_val, changed)) =
                replace_subslice_bounded(value, needle, replacement, MAX_HEADER_BYTES)
            else {
                return RewriteOutcome::PayloadTooLarge;
            };
            if changed {
                *value = updated_val;
                replaced_any = true;
            }
        }

        let Ok((updated_body, changed)) =
            replace_subslice_bounded(&new_body, needle, replacement, MAX_BODY_BYTES)
        else {
            return RewriteOutcome::PayloadTooLarge;
        };
        if changed {
            new_body = updated_body;
            replaced_any = true;
        }

        if replaced_any && !injected_envs.contains(&binding.env_name) {
            injected_envs.push(binding.env_name.clone());
        }
    }

    RewriteOutcome::Allowed(RewrittenRequest {
        target: new_target,
        headers: new_headers,
        body: new_body,
        injected_envs,
        had_body_framing,
    })
}

fn request_contains_bytes(
    target: &[u8],
    headers: &[(String, Vec<u8>)],
    body: &[u8],
    needle: &[u8],
) -> bool {
    if contains_subslice(target, needle) || contains_subslice(body, needle) {
        return true;
    }
    headers.iter().any(|(name, val)| {
        contains_subslice(name.as_bytes(), needle) || contains_subslice(val, needle)
    })
}

#[allow(clippy::too_many_arguments)]
fn serialize_http11_request(
    method: &str,
    target: &[u8],
    headers: &[(String, Vec<u8>)],
    extra_proxy_headers: &[(String, String)],
    body: &[u8],
    host: &str,
    port: u16,
    default_port: u16,
    had_body_framing: bool,
    via_http_upstream_proxy: bool,
) -> Vec<u8> {
    let extra_hop_by_hop = collect_connection_header_tokens(headers);
    let mut has_host = false;
    let mut out = Vec::with_capacity(256 + body.len());

    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target);
    out.extend_from_slice(b" HTTP/1.1\r\n");

    for (name, value) in headers {
        if is_hop_by_hop_header(name, &extra_hop_by_hop)
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || extra_proxy_headers
                .iter()
                .any(|(proxy_hdr, _)| name.eq_ignore_ascii_case(proxy_hdr))
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }

    if !has_host {
        out.extend_from_slice(b"Host: ");
        let host_header = format_host_header(host, port, default_port);
        out.extend_from_slice(host_header.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    for (name, value) in extra_proxy_headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if via_http_upstream_proxy {
        out.extend_from_slice(b"Proxy-Connection: close\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n");
    if had_body_framing || !body.is_empty() {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

pub(crate) fn format_host_header(host: &str, port: u16, default_port: u16) -> String {
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

fn collect_connection_header_tokens(headers: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut tokens = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection")
            && let Ok(text) = std::str::from_utf8(value)
        {
            for item in text.split(',') {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    tokens.push(trimmed.to_ascii_lowercase());
                }
            }
        }
    }
    tokens
}

fn is_hop_by_hop_header(name: &str, extra_tokens: &[String]) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("upgrade")
        || extra_tokens
            .iter()
            .any(|token| name.eq_ignore_ascii_case(token))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}

fn replace_subslice_bounded(
    haystack: &[u8],
    needle: &[u8],
    replacement: &[u8],
    max_output_bytes: usize,
) -> Result<(Vec<u8>, bool), ()> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Ok((haystack.to_vec(), false));
    }
    let mut out = Vec::with_capacity(haystack.len().min(max_output_bytes));
    let mut cursor = 0;
    let mut changed = false;

    while let Some(rel_pos) = find_subslice(&haystack[cursor..], needle) {
        let abs_pos = cursor + rel_pos;
        let prefix_len = abs_pos - cursor;
        if out
            .len()
            .saturating_add(prefix_len)
            .saturating_add(replacement.len())
            > max_output_bytes
        {
            return Err(());
        }
        out.extend_from_slice(&haystack[cursor..abs_pos]);
        out.extend_from_slice(replacement);
        cursor = abs_pos + needle.len();
        changed = true;
    }
    if changed {
        let tail_len = haystack.len() - cursor;
        if out.len().saturating_add(tail_len) > max_output_bytes {
            return Err(());
        }
        out.extend_from_slice(&haystack[cursor..]);
        Ok((out, true))
    } else {
        Ok((haystack.to_vec(), false))
    }
}

#[derive(Serialize)]
struct ErrorPayload<'a> {
    error: &'a str,
    message: &'a str,
}

async fn write_json_error<W>(
    writer: &mut W,
    status: u16,
    reason: &str,
    code: &str,
    message: &str,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let body = serde_json::to_string(&ErrorPayload {
        error: code,
        message,
    })
    .unwrap_or_else(|_| format!("{{\"error\":\"{code}\"}}"));
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    writer.write_all(response.as_bytes()).await?;
    writer.flush().await
}

/// Zero-lock TCP-to-Firecracker-`vsock` ingress forwarder handle.
///
/// Accepts host TCP connections, performs the Firecracker `vsock` `CONNECT <port>\n` / `OK ...\n`
/// handshake over the microVM's `vsock` Unix socket, optionally writes a 2-byte big-endian guest
/// port header for multiplexed ingress listeners, and bidirectionally splices traffic.
pub struct IngressForwarderHandle {
    local_addr: SocketAddr,
    stats: Arc<IngressStats>,
    shutdown_tx: Option<watch::Sender<bool>>,
    join_handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for IngressForwarderHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IngressForwarderHandle")
            .field("local_addr", &self.local_addr)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl IngressForwarderHandle {
    /// Spawns a TCP ingress forwarder targeting a direct Firecracker `vsock` port (`CONNECT
    /// <guest_port>\n`).
    ///
    /// # Errors
    ///
    /// Returns an error if the TCP listener cannot bind or the Tokio runtime fails to start.
    pub fn spawn_tcp_to_vsock(
        bind_addr: SocketAddr,
        vsock_uds_path: impl Into<PathBuf>,
        guest_port: u16,
    ) -> Result<Self, ProxyError> {
        Self::spawn_tcp_to_firecracker_vsock(bind_addr, vsock_uds_path, u32::from(guest_port), None)
    }

    /// Spawns a TCP ingress forwarder targeting a Firecracker `vsock` UDS socket.
    ///
    /// For every accepted TCP stream, connects to `vsock_uds_path`, sends `CONNECT <vsock_port>\n`,
    /// verifies the `OK ...` handshake line, optionally writes `target_guest_port` as a 2-byte
    /// big-endian integer (for multiplexed ingress on port [`MULTIPLEXED_INGRESS_VSOCK_PORT`]), and
    /// splices data bidirectionally.
    ///
    /// # Errors
    ///
    /// Returns an error if the TCP listener cannot bind, the Tokio runtime fails to start, or the
    /// host does not support Unix domain sockets.
    pub fn spawn_tcp_to_firecracker_vsock(
        bind_addr: SocketAddr,
        vsock_uds_path: impl Into<PathBuf>,
        vsock_port: u32,
        target_guest_port: Option<u16>,
    ) -> Result<Self, ProxyError> {
        #[cfg(unix)]
        {
            let vsock_uds_path = vsock_uds_path.into();
            let std_listener = std::net::TcpListener::bind(bind_addr)?;
            std_listener.set_nonblocking(true)?;
            let local_addr = std_listener.local_addr()?;

            let stats = Arc::new(IngressStats::default());
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let (ready_tx, ready_rx) = std_mpsc::sync_channel::<Result<(), ProxyError>>(1);
            let thread_stats = Arc::clone(&stats);

            let join_handle = thread::Builder::new()
                .name("mabox-ingress-fwd".to_owned())
                .spawn(move || {
                    let runtime = match build_worker_runtime() {
                        Ok(rt) => rt,
                        Err(err) => {
                            let _ = ready_tx.send(Err(err));
                            return;
                        }
                    };
                    runtime.block_on(async move {
                        let listener = match TcpListener::from_std(std_listener) {
                            Ok(l) => l,
                            Err(err) => {
                                let _ = ready_tx.send(Err(ProxyError::Io(err)));
                                return;
                            }
                        };
                        let _ = ready_tx.send(Ok(()));
                        run_ingress_accept_loop(
                            listener,
                            Arc::new(vsock_uds_path),
                            vsock_port,
                            target_guest_port,
                            thread_stats,
                            shutdown_rx,
                        )
                        .await;
                    });
                    runtime.shutdown_timeout(SHUTDOWN_TIMEOUT);
                })
                .map_err(|err| ProxyError::Runtime(err.to_string()))?;

            match ready_rx.recv() {
                Ok(Ok(())) => Ok(Self {
                    local_addr,
                    stats,
                    shutdown_tx: Some(shutdown_tx),
                    join_handle: Some(join_handle),
                }),
                Ok(Err(err)) => {
                    let _ = join_handle.join();
                    Err(err)
                }
                Err(err) => {
                    let _ = join_handle.join();
                    Err(ProxyError::Runtime(format!(
                        "ingress startup channel closed unexpectedly: {err}"
                    )))
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (
                bind_addr,
                vsock_uds_path.into(),
                vsock_port,
                target_guest_port,
            );
            Err(ProxyError::Runtime(
                "Firecracker vsock ingress requires Unix".to_owned(),
            ))
        }
    }

    /// Returns the local TCP listen address.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a lock-free snapshot of ingress forwarder counters.
    #[must_use]
    pub fn stats(&self) -> IngressStatsSnapshot {
        self.stats.snapshot()
    }

    /// Signals graceful shutdown and joins the background worker thread.
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for IngressForwarderHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(unix)]
async fn run_ingress_accept_loop(
    listener: TcpListener,
    vsock_uds_path: Arc<PathBuf>,
    vsock_port: u32,
    target_guest_port: Option<u16>,
    stats: Arc<IngressStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((tcp_stream, _peer)) = accepted else {
                    continue;
                };
                let _ = tcp_stream.set_nodelay(true);
                let uds_path = Arc::clone(&vsock_uds_path);
                let conn_stats = Arc::clone(&stats);
                let conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    handle_ingress_connection(
                        tcp_stream,
                        &uds_path,
                        vsock_port,
                        target_guest_port,
                        conn_stats,
                        conn_shutdown,
                    )
                    .await;
                });
            }
        }
    }
}

#[cfg(unix)]
async fn handle_ingress_connection(
    mut tcp_stream: TcpStream,
    vsock_uds_path: &Path,
    vsock_port: u32,
    target_guest_port: Option<u16>,
    stats: Arc<IngressStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    stats.connections_total.fetch_add(1, Ordering::Relaxed);

    let Ok(Ok(mut vsock_stream)) =
        timeout(DEFAULT_CONNECT_TIMEOUT, UnixStream::connect(vsock_uds_path)).await
    else {
        stats.handshake_errors.fetch_add(1, Ordering::Relaxed);
        return;
    };

    if perform_vsock_connect_handshake(&mut vsock_stream, vsock_port, target_guest_port)
        .await
        .is_err()
    {
        stats.handshake_errors.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let copy_result = tokio::select! {
        changed = shutdown_rx.changed() => {
            let _ = changed;
            return;
        }
        result = tokio::io::copy_bidirectional(&mut tcp_stream, &mut vsock_stream) => result,
    };

    if let Ok((tx, rx)) = copy_result {
        stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    }
}

#[cfg(unix)]
pub(crate) async fn perform_vsock_connect_handshake(
    vsock_stream: &mut UnixStream,
    vsock_port: u32,
    target_guest_port: Option<u16>,
) -> Result<(), ProxyError> {
    let connect_line = format!("CONNECT {vsock_port}\n");
    timeout(
        DEFAULT_CONNECT_TIMEOUT,
        vsock_stream.write_all(connect_line.as_bytes()),
    )
    .await
    .map_err(|_| ProxyError::Handshake("timed out writing vsock CONNECT".to_owned()))?
    .map_err(ProxyError::Io)?;
    timeout(DEFAULT_CONNECT_TIMEOUT, vsock_stream.flush())
        .await
        .map_err(|_| ProxyError::Handshake("timed out flushing vsock CONNECT".to_owned()))?
        .map_err(ProxyError::Io)?;

    // Read one byte at a time until '\n' so payload bytes are never over-read.
    let mut ack = Vec::with_capacity(32);
    loop {
        let mut byte = [0_u8; 1];
        let n = timeout(DEFAULT_CONNECT_TIMEOUT, vsock_stream.read(&mut byte))
            .await
            .map_err(|_| ProxyError::Handshake("timed out reading vsock ACK".to_owned()))?
            .map_err(ProxyError::Io)?;
        if n == 0 {
            return Err(ProxyError::Handshake(
                "unexpected EOF during vsock handshake".to_owned(),
            ));
        }
        ack.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if ack.len() >= MAX_VSOCK_HANDSHAKE_LINE_BYTES {
            return Err(ProxyError::Handshake(
                "vsock handshake response exceeded line limit".to_owned(),
            ));
        }
    }

    let ack_text = String::from_utf8(ack)
        .map_err(|_| ProxyError::Handshake("non-UTF8 vsock handshake response".to_owned()))?;
    if !ack_text.starts_with("OK ") {
        return Err(ProxyError::Handshake(format!(
            "unexpected vsock handshake response: {}",
            ack_text.trim()
        )));
    }

    if let Some(guest_port) = target_guest_port {
        timeout(
            DEFAULT_CONNECT_TIMEOUT,
            vsock_stream.write_all(&guest_port.to_be_bytes()),
        )
        .await
        .map_err(|_| ProxyError::Handshake("timed out writing guest port header".to_owned()))?
        .map_err(ProxyError::Io)?;
        timeout(DEFAULT_CONNECT_TIMEOUT, vsock_stream.flush())
            .await
            .map_err(|_| ProxyError::Handshake("timed out flushing guest port header".to_owned()))?
            .map_err(ProxyError::Io)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::sync::mpsc as tokio_mpsc;

    fn unique_temp_socket_path(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = {
            let tmp = std::env::temp_dir();
            if tmp.as_os_str().len() > 32 && std::path::Path::new("/tmp").is_dir() {
                PathBuf::from("/tmp")
            } else {
                tmp
            }
        };
        base.join(format!(
            "mabox-proxy-{label}-{}-{}.sock",
            std::process::id(),
            nanos % 1_000_000
        ))
    }

    async fn read_response_to_end<R: AsyncRead + Unpin>(stream: &mut R) -> String {
        let mut bytes = Vec::new();
        stream
            .read_to_end(&mut bytes)
            .await
            .expect("read HTTP response");
        String::from_utf8(bytes).expect("valid UTF-8 response")
    }

    async fn read_connect_headers<R: AsyncRead + Unpin>(stream: &mut R) -> String {
        let mut raw = Vec::new();
        let mut byte = [0_u8; 1];
        loop {
            let n = stream.read(&mut byte).await.expect("read connect byte");
            assert!(n > 0, "unexpected EOF while reading CONNECT headers");
            raw.push(byte[0]);
            if raw.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(raw).expect("valid UTF-8 connect response")
    }

    fn build_test_tls_client(ca_pem: &str) -> TlsConnector {
        let config = build_upstream_tls_config(Some(ca_pem)).expect("build test TLS client config");
        TlsConnector::from(config)
    }

    fn extract_auth_header(headers: &[(String, Vec<u8>)]) -> String {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map_or_default(|(_, v)| String::from_utf8_lossy(v).into_owned())
    }

    async fn spawn_mock_tls_upstream(
        upstream_ca: Arc<EphemeralCa>,
    ) -> (
        u16,
        tokio_mpsc::UnboundedReceiver<String>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream TLS");
        let port = listener.local_addr().expect("upstream TLS addr").port();
        let (tx, rx) = tokio_mpsc::unbounded_channel::<String>();

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let ca = Arc::clone(&upstream_ca);
                let req_tx = tx.clone();
                tokio::spawn(async move {
                    let acceptor = tokio_rustls::LazyConfigAcceptor::new(
                        rustls::server::Acceptor::default(),
                        tcp,
                    );
                    let Ok(start) = acceptor.await else {
                        return;
                    };
                    let sni = start
                        .client_hello()
                        .server_name()
                        .unwrap_or("localhost")
                        .to_owned();
                    let Ok(cfg) = ca.server_config_for_host(&sni) else {
                        return;
                    };
                    let Ok(mut tls) = start.into_stream(cfg).await else {
                        return;
                    };
                    let mut buf = BytesMut::with_capacity(4096);
                    if let Ok(Some(head)) =
                        read_http_head(&mut tls, &mut buf, DEFAULT_IO_TIMEOUT).await
                    {
                        let body =
                            read_http_body(&mut tls, &mut buf, &head.headers, DEFAULT_IO_TIMEOUT)
                                .await
                                .unwrap_or_default();
                        let auth = extract_auth_header(&head.headers);
                        let record = format!(
                            "sni={sni}|method={}|target={}|auth={auth}|body={}",
                            head.method,
                            head.target,
                            String::from_utf8_lossy(&body)
                        );
                        let _ = req_tx.send(record);
                        let resp_body = format!("ok:{sni}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        (port, rx, task)
    }

    async fn spawn_mock_http_upstream() -> (
        u16,
        tokio_mpsc::UnboundedReceiver<String>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream HTTP");
        let port = listener.local_addr().expect("upstream HTTP addr").port();
        let (tx, rx) = tokio_mpsc::unbounded_channel::<String>();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let req_tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = BytesMut::with_capacity(4096);
                    if let Ok(Some(head)) =
                        read_http_head(&mut tcp, &mut buf, DEFAULT_IO_TIMEOUT).await
                    {
                        let body =
                            read_http_body(&mut tcp, &mut buf, &head.headers, DEFAULT_IO_TIMEOUT)
                                .await
                                .unwrap_or_default();
                        let auth = extract_auth_header(&head.headers);
                        let record = format!(
                            "target={}|auth={auth}|body={}",
                            head.target,
                            String::from_utf8_lossy(&body)
                        );
                        let _ = req_tx.send(record);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nhttp-ok";
                        let _ = tcp.write_all(resp.as_bytes()).await;
                        let _ = tcp.flush().await;
                        let _ = tcp.shutdown().await;
                    }
                });
            }
        });
        (port, rx, task)
    }

    async fn send_https_via_proxy(
        proxy_addr: SocketAddr,
        host: &str,
        upstream_port: u16,
        tls_connector: &TlsConnector,
        inner_http: &str,
    ) -> String {
        let mut conn = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        let connect_req = format!(
            "CONNECT {host}:{upstream_port} HTTP/1.1\r\nHost: {host}:{upstream_port}\r\n\r\n"
        );
        conn.write_all(connect_req.as_bytes())
            .await
            .expect("send CONNECT");
        let connect_resp = read_connect_headers(&mut conn).await;
        assert!(connect_resp.starts_with("HTTP/1.1 200"));

        let sni = ServerName::try_from(host.to_owned()).expect("valid SNI");
        let mut tls = tls_connector
            .connect(sni, conn)
            .await
            .expect("TLS handshake over CONNECT tunnel");
        tls.write_all(inner_http.as_bytes())
            .await
            .expect("write inner HTTP");
        tls.flush().await.expect("flush inner HTTP");
        read_response_to_end(&mut tls).await
    }

    fn build_mitm_test_policy(upstream_ca_pem: &str) -> EgressProxyPolicy {
        let mut dns_overrides = BTreeMap::new();
        for host in ["api.github.test", "other.secret.test", "passthrough.test"] {
            dns_overrides.insert(host.to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        EgressProxyPolicy {
            default_allow: false,
            allowed_hosts: vec![
                "api.github.test".to_owned(),
                "other.secret.test".to_owned(),
                "passthrough.test".to_owned(),
            ],
            allow_private_ips: true,
            allow_plaintext_secret_injection: false,
            mitm_all_allowed_https: false,
            secrets: vec![
                ProxySecretBinding {
                    env_name: "GITHUB_TOKEN".to_owned(),
                    placeholder: "mabox_secret_gh_123".to_owned(),
                    allowed_hosts: vec!["api.github.test".to_owned()],
                    secret_value: "REAL_GH_TOKEN_999".to_owned(),
                },
                ProxySecretBinding {
                    env_name: "OTHER_TOKEN".to_owned(),
                    placeholder: "mabox_secret_other_456".to_owned(),
                    allowed_hosts: vec!["other.secret.test".to_owned()],
                    secret_value: "REAL_OTHER_TOKEN_777".to_owned(),
                },
            ],
            extra_upstream_ca_pem: Some(upstream_ca_pem.to_owned()),
            dns_overrides,
            ..EgressProxyPolicy::default()
        }
    }

    #[test]
    fn secret_binding_debug_redacts_secret_value() {
        let binding = ProxySecretBinding {
            env_name: "GITHUB_TOKEN".to_owned(),
            placeholder: "mabox_secret_gh_123".to_owned(),
            allowed_hosts: vec!["api.github.com".to_owned()],
            secret_value: "ghp_SUPER_SECRET_VALUE_999".to_owned(),
        };
        let policy = EgressProxyPolicy {
            secrets: vec![binding.clone()],
            ..EgressProxyPolicy::default()
        };

        let binding_debug = format!("{binding:?}");
        let policy_debug = format!("{policy:?}");
        assert!(binding_debug.contains("[REDACTED]"));
        assert!(!binding_debug.contains("ghp_SUPER_SECRET_VALUE_999"));
        assert!(policy_debug.contains("[REDACTED]"));
        assert!(!policy_debug.contains("ghp_SUPER_SECRET_VALUE_999"));
    }

    #[test]
    fn ephemeral_ca_caches_leaf_configs_and_supports_ip_literals() {
        let ca = EphemeralCa::generate().expect("generate ephemeral CA");
        assert!(ca.ca_cert_pem().contains("BEGIN CERTIFICATE"));

        let cfg1 = ca
            .server_config_for_host("API.Example.COM.")
            .expect("mint DNS cert");
        let cfg2 = ca
            .server_config_for_host("api.example.com")
            .expect("cache hit DNS cert");
        assert!(
            Arc::ptr_eq(&cfg1, &cfg2),
            "normalized hostname must hit lock-free papaya cache"
        );

        let ip4_cfg = ca
            .server_config_for_host("127.0.0.1")
            .expect("mint IPv4 cert");
        let ip6_cfg = ca.server_config_for_host("[::1]").expect("mint IPv6 cert");
        assert!(!Arc::ptr_eq(&ip4_cfg, &ip6_cfg));
        assert!(ca.server_config_for_host("bad host").is_err());
    }

    #[test]
    fn host_matching_and_ssrf_ip_blocking_cover_edge_cases() {
        assert!(is_host_matched("api.github.com", "api.github.com"));
        assert!(is_host_matched("API.GITHUB.COM.", "api.github.com."));
        assert!(!is_host_matched("github.com", "api.github.com"));
        assert!(!is_host_matched("", "api.github.com"));
        assert!(!is_host_matched("api.github.com", ""));

        assert!(is_host_matched("api.github.com", "*.github.com"));
        assert!(is_host_matched("v1.api.github.com.", "*.github.com."));
        assert!(!is_host_matched("github.com", "*.github.com"));
        assert!(!is_host_matched(".github.com", "*.github.com"));
        assert!(!is_host_matched("..github.com", "*.github.com"));
        assert!(!is_host_matched("evil-github.com", "*.github.com"));
        assert!(!is_host_matched("evilgithub.com", "*.github.com"));
        assert!(!is_host_matched("api.github.com", "*github.com"));
        assert!(!is_host_matched("api.github.com", "*."));

        let policy = EgressProxyPolicy {
            default_allow: false,
            allowed_hosts: vec!["*.github.com".to_owned()],
            blocked_hosts: vec!["internal.github.com".to_owned()],
            ..EgressProxyPolicy::default()
        };
        assert!(policy.is_host_allowed("api.github.com"));
        assert!(!policy.is_host_allowed("internal.github.com"));
        assert!(!policy.is_host_allowed("github.com"));

        // Reject userinfo authority spoofing and port 0.
        assert!(parse_host_port("allowed.test@evil.test:80", 80).is_err());
        assert!(parse_host_port("allowed.test:0", 80).is_err());

        let blocked_ips = [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "192.0.2.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
            "::ffff:100.64.1.1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "2001:db8::1",
            "64:ff9b::169.254.169.254",
        ];
        for raw in blocked_ips {
            let ip: IpAddr = raw.parse().expect("valid test IP");
            assert!(is_blocked_ip(ip), "expected IP {raw} to be blocked");
        }

        let allowed_ips = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.32.0.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ];
        for raw in allowed_ips {
            let ip: IpAddr = raw.parse().expect("valid test IP");
            assert!(!is_blocked_ip(ip), "expected IP {raw} to be allowed");
        }
    }

    #[tokio::test]
    async fn blocks_unlisted_hosts_and_ssrf_metadata_ips() {
        let (audit_tx, mut audit_rx) = tokio_mpsc::unbounded_channel();
        let audit: AuditCallback = Arc::new(move |event| {
            let _ = audit_tx.send(event);
        });

        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert(
            "metadata.allowed.test".to_owned(),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        );

        let policy = EgressProxyPolicy {
            default_allow: false,
            allowed_hosts: vec![
                "169.254.169.254".to_owned(),
                "metadata.allowed.test".to_owned(),
            ],
            allow_private_ips: false,
            dns_overrides,
            ..EgressProxyPolicy::default()
        };

        let proxy = EgressProxyServer::spawn_tcp(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            policy,
            Some(audit),
        )
        .expect("spawn TCP proxy");
        let proxy_addr = proxy.local_addr().expect("proxy TCP addr");

        let mut s1 = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        s1.write_all(
            b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n",
        )
        .await
        .expect("write CONNECT");
        assert!(
            read_response_to_end(&mut s1)
                .await
                .starts_with("HTTP/1.1 403 Forbidden")
        );

        let mut s2 = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        s2.write_all(
            b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        )
        .await
        .expect("write metadata GET");
        assert!(
            read_response_to_end(&mut s2)
                .await
                .starts_with("HTTP/1.1 403 Forbidden")
        );

        let mut s3 = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        s3.write_all(
            b"CONNECT metadata.allowed.test:443 HTTP/1.1\r\nHost: metadata.allowed.test:443\r\n\r\n",
        )
        .await
        .expect("write rebind CONNECT");
        assert!(
            read_response_to_end(&mut s3)
                .await
                .starts_with("HTTP/1.1 403 Forbidden")
        );

        let stats = proxy.stats();
        assert_eq!(stats.requests_total, 3);
        assert_eq!(stats.blocked_host, 1);
        assert_eq!(stats.blocked_ip, 2);

        let mut decisions = Vec::new();
        while let Ok(event) = audit_rx.try_recv() {
            assert_ne!(event.to_json().expect("audit JSON"), "");
            decisions.push(event.decision);
        }
        assert_eq!(
            decisions,
            vec![
                ProxyDecision::BlockedHost,
                ProxyDecision::BlockedIp,
                ProxyDecision::BlockedIp,
            ]
        );
    }

    async fn send_plain_http_via_proxy(proxy_addr: SocketAddr, request: &str) -> String {
        let mut conn = TcpStream::connect(proxy_addr).await.expect("connect proxy");
        conn.write_all(request.as_bytes())
            .await
            .expect("write plain HTTP");
        read_response_to_end(&mut conn).await
    }

    #[tokio::test]
    async fn end_to_end_tls_mitm_injects_secret_for_allowed_host_and_blocks_cross_host_exfil() {
        let upstream_ca = Arc::new(EphemeralCa::generate().expect("generate upstream CA"));
        let (tls_port, mut tls_req_rx, tls_task) =
            spawn_mock_tls_upstream(Arc::clone(&upstream_ca)).await;
        let (http_port, mut http_req_rx, http_task) = spawn_mock_http_upstream().await;

        let (audit_tx, mut audit_rx) = tokio_mpsc::unbounded_channel();
        let audit: AuditCallback = Arc::new(move |event| {
            let _ = audit_tx.send(event);
        });

        let policy = build_mitm_test_policy(upstream_ca.ca_cert_pem());
        let proxy = EgressProxyServer::spawn_tcp(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            policy,
            Some(audit),
        )
        .expect("spawn proxy");
        let proxy_addr = proxy.local_addr().expect("proxy addr");
        let mitm_tls = build_test_tls_client(proxy.ca_cert_pem());
        let direct_tls = build_test_tls_client(upstream_ca.ca_cert_pem());

        // 1. Allowed host secret injection across URI, header, and body over TLS MITM.
        let body = r#"{"token":"mabox_secret_gh_123"}"#;
        let inner = format!(
            "POST /user?k=mabox_secret_gh_123 HTTP/1.1\r\nHost: api.github.test\r\nAuthorization: Bearer mabox_secret_gh_123\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp =
            send_https_via_proxy(proxy_addr, "api.github.test", tls_port, &mitm_tls, &inner).await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("ok:api.github.test"));
        let captured = tls_req_rx.recv().await.expect("captured MITM request");
        assert!(captured.contains("auth=Bearer REAL_GH_TOKEN_999"));
        assert!(captured.contains("target=/user?k=REAL_GH_TOKEN_999"));
        assert!(captured.contains(r#"body={"token":"REAL_GH_TOKEN_999"}"#));
        assert!(!captured.contains("mabox_secret_gh_123"));

        // 2. Cross-host placeholder exfiltration blocked before touching upstream.
        let exfil_resp = send_https_via_proxy(
            proxy_addr,
            "other.secret.test",
            tls_port,
            &mitm_tls,
            "GET /steal HTTP/1.1\r\nHost: other.secret.test\r\nAuthorization: Bearer mabox_secret_gh_123\r\n\r\n",
        )
        .await;
        assert!(exfil_resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(exfil_resp.contains("blocked_cross_host_exfil"));
        assert!(tls_req_rx.try_recv().is_err());

        // 3. Non-secret allowed HTTPS host uses zero-MITM L4 tunnel (verified against upstream CA).
        let tunnel_resp = send_https_via_proxy(
            proxy_addr,
            "passthrough.test",
            tls_port,
            &direct_tls,
            "GET /ping HTTP/1.1\r\nHost: passthrough.test\r\n\r\n",
        )
        .await;
        assert!(tunnel_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(tunnel_resp.ends_with("ok:passthrough.test"));
        assert!(
            tls_req_rx
                .recv()
                .await
                .expect("tunnel capture")
                .contains("sni=passthrough.test")
        );

        // 4. Plain HTTP secret injection blocked by default (`allow_plaintext_secret_injection=false`).
        let plain_req = format!(
            "GET http://api.github.test:{http_port}/plain HTTP/1.1\r\nHost: api.github.test:{http_port}\r\nAuthorization: Bearer mabox_secret_gh_123\r\n\r\n"
        );
        let plain_resp = send_plain_http_via_proxy(proxy_addr, &plain_req).await;
        assert!(plain_resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(plain_resp.contains("blocked_plaintext_secret"));
        assert!(http_req_rx.try_recv().is_err());

        let stats = proxy.stats();
        assert_eq!(stats.allowed_mitm, 1);
        assert_eq!(stats.secrets_injected, 1);
        assert_eq!(stats.cross_host_exfil_attempts, 1);
        assert_eq!(stats.allowed_tunnel, 1);
        assert_eq!(stats.allowed_http, 0);
        assert!(stats.bytes_tx > 0 && stats.bytes_rx > 0);

        let mut events = Vec::new();
        while let Ok(event) = audit_rx.try_recv() {
            events.push(event);
        }
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].decision, ProxyDecision::AllowedMitm);
        assert_eq!(events[0].secret_envs_injected, vec!["GITHUB_TOKEN"]);
        assert_eq!(events[1].decision, ProxyDecision::BlockedCrossHostExfil);
        assert_eq!(events[1].cross_host_blocked, vec!["GITHUB_TOKEN"]);
        assert_eq!(events[2].decision, ProxyDecision::AllowedTunnel);
        assert_eq!(events[3].decision, ProxyDecision::BlockedPlaintextSecret);

        tls_task.abort();
        http_task.abort();
    }

    #[tokio::test]
    async fn plaintext_chunked_secret_injection_and_mitm_all_exfil_blocking() {
        let upstream_ca = Arc::new(EphemeralCa::generate().expect("generate upstream CA"));
        let (tls_port, mut tls_req_rx, tls_task) =
            spawn_mock_tls_upstream(Arc::clone(&upstream_ca)).await;
        let (http_port, mut http_req_rx, http_task) = spawn_mock_http_upstream().await;

        let mut policy = build_mitm_test_policy(upstream_ca.ca_cert_pem());
        policy.allow_plaintext_secret_injection = true;
        policy.mitm_all_allowed_https = true;
        let proxy =
            EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy, None)
                .expect("spawn plaintext+mitm-all proxy");
        let proxy_addr = proxy.local_addr().expect("proxy addr");

        // Plain HTTP chunked body with secret placeholder is dechunked, injected, and reframed.
        let chunk_payload = "secret=mabox_secret_gh_123";
        let chunked_req = format!(
            "POST http://api.github.test:{http_port}/chunked HTTP/1.1\r\nHost: api.github.test:{http_port}\r\nTransfer-Encoding: chunked\r\nAuthorization: Bearer mabox_secret_gh_123\r\n\r\n{:x}\r\n{chunk_payload}\r\n0\r\n\r\n",
            chunk_payload.len()
        );
        let chunked_resp = send_plain_http_via_proxy(proxy_addr, &chunked_req).await;
        assert!(chunked_resp.starts_with("HTTP/1.1 200 OK"));
        let captured_http = http_req_rx.recv().await.expect("captured chunked HTTP");
        assert!(captured_http.contains("auth=Bearer REAL_GH_TOKEN_999"));
        assert!(captured_http.contains("body=secret=REAL_GH_TOKEN_999"));

        // With `mitm_all_allowed_https = true`, even non-secret allowed hosts block placeholder exfil.
        let mitm_all_tls = build_test_tls_client(proxy.ca_cert_pem());
        let exfil_resp = send_https_via_proxy(
            proxy_addr,
            "passthrough.test",
            tls_port,
            &mitm_all_tls,
            "GET /exfil?t=mabox_secret_gh_123 HTTP/1.1\r\nHost: passthrough.test\r\n\r\n",
        )
        .await;
        assert!(exfil_resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(exfil_resp.contains("blocked_cross_host_exfil"));
        assert!(tls_req_rx.try_recv().is_err());

        let stats = proxy.stats();
        assert_eq!(stats.allowed_http, 1);
        assert_eq!(stats.secrets_injected, 1);
        assert_eq!(stats.cross_host_exfil_attempts, 1);

        tls_task.abort();
        http_task.abort();
    }

    #[tokio::test]
    async fn rejects_request_smuggling_and_host_header_mismatch() {
        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert("allowed.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        let policy = EgressProxyPolicy {
            allowed_hosts: vec!["allowed.test".to_owned()],
            allow_private_ips: true,
            dns_overrides,
            ..EgressProxyPolicy::default()
        };
        let proxy =
            EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), policy, None)
                .expect("spawn proxy");
        let proxy_addr = proxy.local_addr().expect("proxy addr");

        // Domain fronting via mismatched Host header is rejected.
        let fronting_resp = send_plain_http_via_proxy(
            proxy_addr,
            "GET http://allowed.test:80/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
        )
        .await;
        assert!(fronting_resp.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(fronting_resp.contains("host_header_mismatch"));

        // CL.TE request smuggling attempt is rejected.
        let cl_te_resp = send_plain_http_via_proxy(
            proxy_addr,
            "POST http://allowed.test:80/ HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert!(cl_te_resp.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(cl_te_resp.contains("invalid_body"));

        // Conflicting Content-Length headers are rejected.
        let dup_cl_resp = send_plain_http_via_proxy(
            proxy_addr,
            "POST http://allowed.test:80/ HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\ntest",
        )
        .await;
        assert!(dup_cl_resp.starts_with("HTTP/1.1 400 Bad Request"));
        assert!(dup_cl_resp.contains("invalid_body"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_proxy_accepts_connections_and_cleans_up_on_drop() {
        let socket_path = unique_temp_socket_path("egress");
        let policy = EgressProxyPolicy::default();

        {
            let proxy =
                EgressProxyServer::spawn_unix(&socket_path, policy, None).expect("spawn UDS proxy");
            assert_eq!(proxy.unix_socket_path(), Some(socket_path.as_path()));
            assert!(proxy.local_addr().is_none());
            assert!(socket_path.exists());

            let mut client = UnixStream::connect(&socket_path)
                .await
                .expect("connect to UDS proxy");
            client
                .write_all(
                    b"CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\n\r\n",
                )
                .await
                .expect("write UDS request");
            let resp = read_response_to_end(&mut client).await;
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
            assert_eq!(proxy.stats().blocked_host, 1);
        }

        assert!(
            !socket_path.exists(),
            "UDS socket file must be removed when ProxyServerHandle drops"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ingress_forwarder_bridges_tcp_to_mock_firecracker_vsock() {
        let vsock_path = unique_temp_socket_path("vsock");
        let _ = std::fs::remove_file(&vsock_path);
        let mock_vsock = UnixListener::bind(&vsock_path).expect("bind mock vsock UDS");

        let (handshake_tx, mut handshake_rx) =
            tokio_mpsc::unbounded_channel::<(String, Option<u16>)>();
        let mock_task = tokio::spawn(async move {
            // Connection 1: multiplexed port 1026 with 2-byte big-endian guest port 8080.
            let (mut s1, _) = mock_vsock.accept().await.expect("accept conn 1");
            let mut line = Vec::new();
            let mut b = [0_u8; 1];
            loop {
                assert!(s1.read(&mut b).await.expect("read handshake") > 0);
                line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            let handshake1 = String::from_utf8(line).expect("UTF-8 handshake");
            s1.write_all(b"OK 54321\n").await.expect("write OK ack");
            s1.flush().await.expect("flush OK ack");
            let mut port_bytes = [0_u8; 2];
            s1.read_exact(&mut port_bytes)
                .await
                .expect("read guest port");
            let _ = handshake_tx.send((handshake1, Some(u16::from_be_bytes(port_bytes))));
            let mut payload = [0_u8; 11];
            s1.read_exact(&mut payload).await.expect("read payload");
            assert_eq!(&payload, b"hello guest");
            s1.write_all(b"hello host!").await.expect("write reply");
            s1.flush().await.expect("flush reply");
            let _ = s1.shutdown().await;

            // Connection 2: direct vsock port 9090 without guest port framing.
            let (mut s2, _) = mock_vsock.accept().await.expect("accept conn 2");
            let mut line2 = Vec::new();
            loop {
                assert!(s2.read(&mut b).await.expect("read handshake 2") > 0);
                line2.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            let handshake2 = String::from_utf8(line2).expect("UTF-8 handshake 2");
            s2.write_all(b"OK 54322\n").await.expect("write OK ack 2");
            s2.flush().await.expect("flush OK ack 2");
            let _ = handshake_tx.send((handshake2, None));
            let mut ping = [0_u8; 4];
            s2.read_exact(&mut ping).await.expect("read ping");
            assert_eq!(&ping, b"ping");
            s2.write_all(b"pong").await.expect("write pong");
            s2.flush().await.expect("flush pong");
            let _ = s2.shutdown().await;
        });

        let mut mux_forwarder = IngressForwarderHandle::spawn_tcp_to_firecracker_vsock(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &vsock_path,
            MULTIPLEXED_INGRESS_VSOCK_PORT,
            Some(8080),
        )
        .expect("spawn multiplexed ingress forwarder");

        let mut c1 = TcpStream::connect(mux_forwarder.local_addr())
            .await
            .expect("connect mux ingress");
        c1.write_all(b"hello guest").await.expect("write payload");
        c1.flush().await.expect("flush payload");
        let mut reply1 = [0_u8; 11];
        c1.read_exact(&mut reply1).await.expect("read reply 1");
        assert_eq!(&reply1, b"hello host!");

        let mut direct_forwarder = IngressForwarderHandle::spawn_tcp_to_vsock(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            &vsock_path,
            9090,
        )
        .expect("spawn direct ingress forwarder");

        let mut c2 = TcpStream::connect(direct_forwarder.local_addr())
            .await
            .expect("connect direct ingress");
        c2.write_all(b"ping").await.expect("write ping");
        c2.flush().await.expect("flush ping");
        let mut reply2 = [0_u8; 4];
        c2.read_exact(&mut reply2).await.expect("read pong");
        assert_eq!(&reply2, b"pong");

        assert_eq!(
            handshake_rx.recv().await.expect("handshake 1"),
            ("CONNECT 1026\n".to_owned(), Some(8080))
        );
        assert_eq!(
            handshake_rx.recv().await.expect("handshake 2"),
            ("CONNECT 9090\n".to_owned(), None)
        );

        mock_task.await.expect("mock task completed");
        assert_eq!(mux_forwarder.stats().connections_total, 1);
        assert_eq!(mux_forwarder.stats().handshake_errors, 0);
        assert_eq!(direct_forwarder.stats().connections_total, 1);
        assert_eq!(direct_forwarder.stats().handshake_errors, 0);

        mux_forwarder.shutdown();
        direct_forwarder.shutdown();
        let _ = std::fs::remove_file(&vsock_path);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn egress_fence_aborts_inflight_tunnel_blocks_new_requests_and_unfence_restores_traffic()
    {
        let upstream_hits = Arc::new(AtomicU64::new(0));
        let upstream_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream");
        let upstream_port = upstream_listener.local_addr().expect("addr").port();
        let hits_for_task = Arc::clone(&upstream_hits);
        let upstream_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_for_task);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 512];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("HOLD") {
                        // Keep the CONNECT passthrough tunnel open until the proxy fences & drops it.
                        let _ = sock.write_all(b"HELD\n").await;
                        let _ = sock.flush().await;
                        let mut drain = [0_u8; 64];
                        while matches!(sock.read(&mut drain).await, Ok(k) if k > 0) {}
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let decisions: Arc<Mutex<Vec<ProxyDecision>>> = Arc::new(Mutex::new(Vec::new()));
        let decisions_cb = Arc::clone(&decisions);
        let audit: AuditCallback = Arc::new(move |ev| {
            decisions_cb.lock().expect("audit lock").push(ev.decision);
        });

        let mut dns_overrides = BTreeMap::new();
        dns_overrides.insert(
            "side-effect.test".to_owned(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        );
        let policy = EgressProxyPolicy {
            default_allow: false,
            allowed_hosts: vec!["side-effect.test".to_owned()],
            allow_private_ips: true,
            dns_overrides,
            connect_timeout: Duration::from_secs(3),
            io_timeout: Duration::from_secs(3),
            ..EgressProxyPolicy::default()
        };
        let mut proxy = EgressProxyServer::spawn_tcp(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            policy,
            Some(audit),
        )
        .expect("spawn proxy");
        let proxy_addr = proxy.local_addr().expect("local addr");

        // 1) Pre-fence HTTP request succeeds cleanly.
        {
            let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
            let req = format!(
                "GET http://side-effect.test:{upstream_port}/pay HTTP/1.1\r\nHost: side-effect.test:{upstream_port}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.expect("write");
            let resp = read_response_to_end(&mut client).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "got {resp}");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
        }

        // 2) Open an active CONNECT passthrough tunnel before fencing.
        let mut tunnel = TcpStream::connect(proxy_addr)
            .await
            .expect("connect tunnel");
        let connect_req = format!(
            "CONNECT side-effect.test:{upstream_port} HTTP/1.1\r\nHost: side-effect.test:{upstream_port}\r\n\r\n"
        );
        tunnel
            .write_all(connect_req.as_bytes())
            .await
            .expect("write connect");
        let mut connect_resp = vec![0_u8; 64];
        let n = tunnel.read(&mut connect_resp).await.expect("read connect");
        assert!(
            String::from_utf8_lossy(&connect_resp[..n]).starts_with("HTTP/1.1 200"),
            "CONNECT must establish before fence"
        );
        tunnel.write_all(b"HOLD\n").await.expect("write hold");
        tunnel.flush().await.expect("flush hold");
        let mut held = [0_u8; 5];
        tunnel.read_exact(&mut held).await.expect("read held");
        assert_eq!(&held, b"HELD\n");
        assert_eq!(proxy.stats().active_connections, 1);

        // 3) Fence egress -> active tunnel is severed immediately and active_connections hits 0!
        assert!(!proxy.is_fenced());
        proxy.fence();
        assert!(proxy.is_fenced());
        assert_eq!(
            proxy.stats().active_connections,
            0,
            "fence() must drain active upstream sockets before returning"
        );

        let mut eof_buf = [0_u8; 16];
        let severed = timeout(Duration::from_secs(2), tunnel.read(&mut eof_buf))
            .await
            .expect("severed tunnel must not hang");
        assert!(
            matches!(severed, Ok(0) | Err(_)),
            "in-flight tunnel must be closed immediately on fence; got {severed:?}"
        );

        // 4) New HTTP POST & CONNECT requests while fenced return 503 egress_fenced with ZERO upstream hits!
        for raw_req in [
            format!(
                "POST http://side-effect.test:{upstream_port}/charge HTTP/1.1\r\nHost: side-effect.test:{upstream_port}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
            ),
            format!(
                "CONNECT side-effect.test:{upstream_port} HTTP/1.1\r\nHost: side-effect.test:{upstream_port}\r\n\r\n"
            ),
        ] {
            let mut client = TcpStream::connect(proxy_addr)
                .await
                .expect("connect fenced");
            client.write_all(raw_req.as_bytes()).await.expect("write");
            let resp = read_response_to_end(&mut client).await;
            assert!(
                resp.starts_with("HTTP/1.1 503 Service Unavailable")
                    && resp.contains("egress_fenced"),
                "fenced proxy must return 503 egress_fenced; got {resp}"
            );
        }
        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            1,
            "ZERO requests may reach upstream while egress is fenced"
        );
        assert!(proxy.stats().blocked_fenced >= 2);
        assert!(
            decisions
                .lock()
                .expect("lock")
                .contains(&ProxyDecision::BlockedFenced)
        );

        // 5) Unfence (simulating live same-node resume) -> outbound traffic resumes cleanly.
        proxy.unfence();
        assert!(!proxy.is_fenced());
        {
            let mut client = TcpStream::connect(proxy_addr)
                .await
                .expect("connect unfenced");
            let req = format!(
                "GET http://side-effect.test:{upstream_port}/after-resume HTTP/1.1\r\nHost: side-effect.test:{upstream_port}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.expect("write");
            let resp = read_response_to_end(&mut client).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "got {resp}");
            assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);
        }

        proxy.shutdown();
        upstream_task.abort();
    }

    #[test]
    fn ipv6_ssrf_blocks_nat64_local_6to4_and_teredo() {
        assert!(is_blocked_ipv6(
            "64:ff9b:1::1".parse().expect("nat64 local")
        ));
        assert!(is_blocked_ipv6("2002:7f00:1::1".parse().expect("6to4")));
        assert!(is_blocked_ipv6(
            "2001::4136:e378:8000:63bf:3fff:fdd2"
                .parse()
                .expect("teredo")
        ));
        // Public global unicast IPv6 remains allowed.
        assert!(!is_blocked_ipv6(
            "2606:4700:4700::1111".parse().expect("public v6")
        ));
    }

    #[test]
    fn ephemeral_ca_remints_expired_leaf_certs() {
        let ca = EphemeralCa::generate().expect("generate ca");
        let cfg1 = ca
            .server_config_for_host("refresh.example.com")
            .expect("mint initial");
        // Backdate the cached entry past LEAF_CACHE_MAX_AGE and verify it remints.
        if let Some(expired_ts) =
            Instant::now().checked_sub(LEAF_CACHE_MAX_AGE + Duration::from_secs(60))
        {
            let guard = ca.leaf_configs.pin();
            guard.insert(
                "refresh.example.com".to_owned(),
                (expired_ts, Arc::clone(&cfg1)),
            );
            drop(guard);
            let cfg2 = ca
                .server_config_for_host("refresh.example.com")
                .expect("remint expired");
            assert!(
                !Arc::ptr_eq(&cfg1, &cfg2),
                "expired cached leaf cert must be reminted"
            );
        }
    }

    #[tokio::test]
    async fn prefixed_stream_replays_pipelined_bytes_before_inner_reads() {
        let (mut writer, reader) = tokio::io::duplex(64);
        writer.write_all(b"inner-tail").await.expect("write inner");
        drop(writer);

        let mut prefixed = PrefixedStream {
            prefix: BytesMut::from(&b"pipelined-head:"[..]),
            inner: reader,
        };
        let mut out = Vec::new();
        prefixed.read_to_end(&mut out).await.expect("read all");
        assert_eq!(out, b"pipelined-head:inner-tail");
    }

    #[tokio::test]
    async fn chunked_body_rejects_excessive_trailers_and_secret_rewrite_caps_amplification() {
        // Bug #14a: unbounded chunked trailers must be rejected at MAX_HEADERS.
        let mut wire = Vec::from(&b"0\r\n"[..]);
        for i in 0..(MAX_HEADERS + 16) {
            wire.extend_from_slice(format!("X-T-{i}: 1\r\n").as_bytes());
        }
        wire.extend_from_slice(b"\r\n");
        let mut cursor = io::Cursor::new(wire);
        let mut buf = BytesMut::new();
        let res = read_chunked_body(&mut cursor, &mut buf, Duration::from_secs(2)).await;
        assert!(
            res.is_err(),
            "Bug #14a: read_chunked_body accepted unbounded trailer headers!"
        );

        // Bug #14b: secret placeholder expansion must never exceed MAX_BODY_BYTES.
        let mut policy = EgressProxyPolicy::default();
        policy.secrets.push(ProxySecretBinding {
            env_name: "BIG_SECRET".to_owned(),
            placeholder: "P".to_owned(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_value: "S".repeat(4096),
        });
        // 4096 repetitions of 1-byte placeholder -> 16 MiB (> 8 MiB MAX_BODY_BYTES)!
        let body = vec![b'P'; 4096];
        let outcome =
            inspect_and_rewrite_request("api.example.com", b"/", &[], &body, &policy, true);
        if let RewriteOutcome::Allowed(rewritten) = outcome {
            assert!(
                rewritten.body.len() <= MAX_BODY_BYTES,
                "Bug #14b: secret placeholder replacement amplified body to {} bytes (> MAX_BODY_BYTES={MAX_BODY_BYTES})!",
                rewritten.body.len()
            );
        }
    }

    #[test]
    fn proxy_state_tracks_normalized_deduplicated_observed_egress_hosts_without_secrets() {
        let compiled = CompiledProxyRuntime::compile(0, EgressProxyPolicy::default())
            .expect("compile default policy");
        let ca = EphemeralCa::generate().expect("ephemeral ca");
        let state = ProxyState::new(compiled, ca, None);

        state.emit_audit(
            "CONNECT",
            "API.GitHub.com.",
            443,
            ProxyDecision::AllowedTunnel,
            vec!["GITHUB_TOKEN".to_owned()],
            Vec::new(),
        );
        state.emit_audit(
            "GET",
            "crates.io",
            443,
            ProxyDecision::AllowedHttp,
            Vec::new(),
            Vec::new(),
        );
        state.emit_audit(
            "CONNECT",
            "api.github.com",
            443,
            ProxyDecision::AllowedTunnel,
            Vec::new(),
            Vec::new(),
        );
        // Strings with userinfo / paths / whitespace are rejected so secrets/URLs never leak.
        state.emit_audit(
            "GET",
            "user:secret_tok@evil.example/path?token=123",
            80,
            ProxyDecision::BlockedHost,
            Vec::new(),
            Vec::new(),
        );

        assert_eq!(
            state.observed_egress_hosts(),
            vec!["api.github.com".to_owned(), "crates.io".to_owned()]
        );
    }

    #[test]
    fn proxy_server_handle_debug_includes_addrs_and_stats() {
        let mut handle = EgressProxyServer::spawn_tcp(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            EgressProxyPolicy::default(),
            None,
        )
        .expect("spawn tcp proxy");
        let addr = handle.local_addr().expect("local addr");
        let debug_str = format!("{handle:?}");
        assert!(debug_str.contains("ProxyServerHandle"), "got: {debug_str}");
        assert!(debug_str.contains(&addr.to_string()), "got: {debug_str}");
        assert!(debug_str.contains("transparent_addrs"), "got: {debug_str}");
        assert!(debug_str.contains("unix_socket_path"), "got: {debug_str}");
        assert!(debug_str.contains("stats"), "got: {debug_str}");
        handle.shutdown();
    }

    #[test]
    fn parse_http_proxy_target_handles_absolute_origin_ipv6_and_invalid_targets() {
        assert_eq!(
            parse_http_proxy_target("http://API.Example.COM/v1/items?a=1", &[])
                .expect("absolute url with default port"),
            ("api.example.com".to_owned(), 80, "/v1/items?a=1".to_owned())
        );
        assert_eq!(
            parse_http_proxy_target("http://example.com:8080?x=1", &[])
                .expect("absolute url with explicit port and query"),
            ("example.com".to_owned(), 8080, "/?x=1".to_owned())
        );
        assert_eq!(
            parse_http_proxy_target("http://example.com", &[]).expect("absolute url root"),
            ("example.com".to_owned(), 80, "/".to_owned())
        );
        assert_eq!(
            parse_http_proxy_target("http://[2001:db8::1]:8443/status", &[])
                .expect("ipv6 authority with port"),
            ("2001:db8::1".to_owned(), 8443, "/status".to_owned())
        );
        assert_eq!(
            parse_http_proxy_target("http://[2001:db8::1]/status", &[])
                .expect("ipv6 authority with default port"),
            ("2001:db8::1".to_owned(), 80, "/status".to_owned())
        );
        assert_eq!(
            parse_http_proxy_target(
                "/health",
                &[("Host".to_owned(), b"Service.Local:9000".to_vec())],
            )
            .expect("origin-form with explicit port"),
            ("service.local".to_owned(), 9000, "/health".to_owned())
        );
        assert_eq!(
            parse_http_proxy_target("/health", &[("Host".to_owned(), b"service.local".to_vec())])
                .expect("origin-form with default port"),
            ("service.local".to_owned(), 80, "/health".to_owned())
        );

        assert!(parse_http_proxy_target("", &[]).is_err());
        assert!(parse_http_proxy_target("https://example.com/path", &[]).is_err());
        assert!(parse_http_proxy_target("/health", &[]).is_err());
        assert!(parse_http_proxy_target("http://user:pass@example.com/path", &[]).is_err());
        assert!(parse_http_proxy_target("http://example.com:0/path", &[]).is_err());
        assert!(parse_http_proxy_target("ftp://example.com/file", &[]).is_err());
    }

    #[test]
    fn relocate_unix_socket_path_only_updates_unix_handles_and_preserves_canonical_socket() {
        let mut tcp = EgressProxyServer::spawn_tcp(
            "127.0.0.1:0".parse().expect("loopback"),
            EgressProxyPolicy::default(),
            None,
        )
        .expect("spawn tcp proxy");
        tcp.relocate_unix_socket_path(PathBuf::from("/tmp/should-not-attach.sock"));
        assert!(tcp.unix_socket_path().is_none());
        tcp.shutdown();

        #[cfg(unix)]
        {
            let dir = PathBuf::from("/tmp").join(format!(
                "mb-prx-rel-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
                    % 1_000_000
            ));
            let old_dir = dir.join("sb-live");
            let tomb_dir = dir.join("sb-tomb");
            std::fs::create_dir_all(&old_dir).expect("mkdir old");
            let old_sock = old_dir.join("proxy.sock");
            let mut uds =
                EgressProxyServer::spawn_unix(&old_sock, EgressProxyPolicy::default(), None)
                    .expect("spawn uds proxy");
            assert_eq!(uds.unix_socket_path(), Some(old_sock.as_path()));
            std::fs::rename(&old_dir, &tomb_dir).expect("rename dir");
            let tomb_sock = tomb_dir.join("proxy.sock");
            uds.relocate_unix_socket_path(tomb_sock.clone());
            assert_eq!(uds.unix_socket_path(), Some(tomb_sock.as_path()));
            std::fs::create_dir_all(&old_dir).expect("recreate canonical dir");
            std::fs::write(&old_sock, b"gen2-socket").expect("write gen2 sentinel");
            uds.shutdown();
            assert!(
                old_sock.exists(),
                "gen 1 shutdown must not unlink gen 2's canonical socket"
            );
            assert!(
                !tomb_sock.exists(),
                "gen 1 shutdown must unlink relocated tombstone socket"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
