//! Host-side upstream proxy chaining (`http://`, `https://`, and `socks5h://`)
//! with sticky-session templating, split-horizon `bypass_hosts`, mTLS/custom CA
//! support, and dual-layer SSRF protection.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::BytesMut;
use mabox_core::fsm::policy::{EgressHostKind, PrivateUpstreamAccess};
use openssl::pkey::PKey;
use openssl::x509::X509;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::{
    EgressProxyPolicy, MAX_HEADER_BYTES, MAX_HEADERS, PrefixedStream, ProxyError,
    connect_validated_addrs, format_host_header, install_ring_provider, is_blocked_ip,
    is_host_matched, normalize_host, parse_host_port,
};

/// Operator environment variable allowing explicit private/loopback/RFC1918
/// upstream forward proxies (comma- or whitespace-separated hosts, `*.domain`
/// wildcards, IP literals, or IPv4/IPv6 CIDRs). Link-local and cloud metadata
/// addresses remain unconditionally blocked.
pub const ALLOWED_PRIVATE_UPSTREAMS_ENV: &str = "MABOX_PROXY_ALLOWED_PRIVATE_UPSTREAMS";

/// Supported upstream proxy transport protocols.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpstreamProxyScheme {
    /// Plaintext HTTP/1.1 forward proxy (`http://`).
    Http,
    /// TLS-encrypted HTTP/1.1 forward proxy (`https://`, optional custom CA & mTLS).
    Https,
    /// SOCKS5 proxy with remote DNS resolution (`socks5h://` / `socks5://`, RFC 1928 ATYP `0x03`).
    Socks5h,
}

impl UpstreamProxyScheme {
    /// Canonical lowercase scheme name used in anonymized audit records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Socks5h => "socks5h",
        }
    }

    /// Default TCP port when omitted from the upstream proxy endpoint URL.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
            Self::Socks5h => 1080,
        }
    }
}

/// Parsed, validated, credential-free upstream proxy endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedUpstreamEndpoint {
    pub scheme: UpstreamProxyScheme,
    pub host: String,
    pub port: u16,
}

impl ParsedUpstreamEndpoint {
    /// Returns a safe `scheme://host:port` string suitable for audit logs and metrics
    /// (guaranteed to never include credentials, paths, or query parameters).
    #[must_use]
    pub fn anonymized(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("{}://{host}:{}", self.scheme.as_str(), self.port)
    }
}

/// Host-side upstream proxy chaining configuration for [`EgressProxyPolicy`].
///
/// Credentials, sticky session keys, and client mTLS private keys live strictly
/// in host memory and are redacted in [`fmt::Debug`] and excluded from all audit
/// logs and guest environments.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    /// Upstream proxy endpoint (`http://host:port`, `https://host:port`, or `socks5h://host:port`).
    /// Embedded `user:pass@` userinfo is rejected so credentials never enter endpoint strings.
    pub endpoint: String,
    /// Optional logical route identifier emitted in `ProxyAuditEvent` (never credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_id: Option<String>,
    /// Optional host-side username template supporting `{sandbox_id}` and `{session_key}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional host-side password (HTTP `Proxy-Authorization: Basic` or SOCKS5 RFC 1929 auth).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Optional host-side extra HTTP headers sent ONLY to `http://` / `https://` upstream proxies
    /// (e.g. `Proxy-Authorization: Bearer ...` or vendor session headers). Header values support
    /// `{sandbox_id}` and `{session_key}` interpolation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    /// Sandbox identifier used for `{sandbox_id}` interpolation and default `{session_key}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    /// Sticky session key used for `{session_key}` interpolation. Defaults to `sandbox_id`
    /// when unset; `pause`/`resume` preserves it, while `fork` assigns a distinct per-child key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    /// Destination host patterns (`example.com`, `*.internal.corp`, IP literals) that bypass
    /// the upstream proxy and dial directly (still subject to `EgressProxyPolicy` allowlist,
    /// blocklist, SSRF, and secret-injection enforcement).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_hosts: Vec<String>,
    /// Optional extra root CA PEM bundle for verifying TLS certificates of `https://` upstreams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_ca_pem: Option<String>,
    /// Optional mTLS client certificate chain PEM for `https://` upstreams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_pem: Option<String>,
    /// Optional mTLS client private key PEM for `https://` upstreams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_pem: Option<String>,
    /// Explicit operator allowlist of private/loopback/RFC1918 upstream proxy hosts,
    /// `*.domain` wildcards, IP literals, or IPv4/IPv6 CIDRs (`10.0.0.0/8`, `127.0.0.1/32`).
    /// Combined with [`ALLOWED_PRIVATE_UPSTREAMS_ENV`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_private_upstreams: Vec<String>,
}

impl fmt::Debug for UpstreamProxyConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_endpoint = self
            .parse_endpoint()
            .map_or_else(|_| "[INVALID_ENDPOINT]".to_owned(), |p| p.anonymized());
        let header_names: Vec<&str> = self.extra_headers.keys().map(String::as_str).collect();
        formatter
            .debug_struct("UpstreamProxyConfig")
            .field("endpoint", &safe_endpoint)
            .field("route_id", &self.route_id)
            .field("username", &self.username.as_ref().map(|_| "[REDACTED]"))
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("extra_header_names", &header_names)
            .field("sandbox_id", &self.sandbox_id)
            .field(
                "session_key",
                &self.session_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bypass_hosts", &self.bypass_hosts)
            .field("has_extra_ca_pem", &self.extra_ca_pem.is_some())
            .field("has_client_cert_pem", &self.client_cert_pem.is_some())
            .field(
                "client_key_pem",
                &self.client_key_pem.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_private_upstreams", &self.allowed_private_upstreams)
            .finish()
    }
}

impl UpstreamProxyConfig {
    /// Parses and validates the upstream proxy endpoint URL.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::InvalidHost`] if the scheme is unsupported, embedded
    /// credentials (`@`) are present, or the host/port is malformed.
    pub fn parse_endpoint(&self) -> Result<ParsedUpstreamEndpoint, ProxyError> {
        parse_upstream_endpoint(&self.endpoint)
    }

    /// Returns a safe anonymized `scheme://host:port` string when the endpoint is valid.
    #[must_use]
    pub fn anonymized_endpoint(&self) -> Option<String> {
        self.parse_endpoint().ok().map(|p| p.anonymized())
    }

    /// Returns the effective sticky session key (`session_key` when set and non-empty,
    /// otherwise `sandbox_id`).
    #[must_use]
    pub fn effective_session_key(&self) -> Option<&str> {
        self.session_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.sandbox_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }

    /// Returns `true` when `target_host` matches any pattern in `bypass_hosts`.
    #[must_use]
    pub fn should_bypass(&self, target_host: &str) -> bool {
        self.bypass_hosts
            .iter()
            .any(|pattern| is_host_matched(target_host, pattern))
    }

    /// Interpolates `{sandbox_id}` and `{session_key}` placeholders inside a host-side
    /// credential or header template.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::InvalidRequest`] if the template or substituted value
    /// contains ASCII control characters (CRLF/NUL injection defense) or references
    /// a placeholder with no configured value.
    pub fn render_template(&self, template: &str) -> Result<String, ProxyError> {
        if has_forbidden_control_bytes(template) {
            return Err(ProxyError::InvalidRequest(
                "upstream proxy template contains forbidden control characters".to_owned(),
            ));
        }
        let mut rendered = template.to_owned();
        if rendered.contains("{sandbox_id}") {
            let sandbox_id = self
                .sandbox_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProxyError::InvalidRequest(
                        "upstream proxy template references {sandbox_id}, but sandbox_id is unset"
                            .to_owned(),
                    )
                })?;
            if has_forbidden_control_bytes(sandbox_id) {
                return Err(ProxyError::InvalidRequest(
                    "upstream proxy sandbox_id contains forbidden control characters".to_owned(),
                ));
            }
            rendered = rendered.replace("{sandbox_id}", sandbox_id);
        }
        if rendered.contains("{session_key}") {
            let session_key = self.effective_session_key().ok_or_else(|| {
                ProxyError::InvalidRequest(
                    "upstream proxy template references {session_key}, but neither session_key nor sandbox_id is set"
                        .to_owned(),
                )
            })?;
            if has_forbidden_control_bytes(session_key) {
                return Err(ProxyError::InvalidRequest(
                    "upstream proxy session_key contains forbidden control characters".to_owned(),
                ));
            }
            rendered = rendered.replace("{session_key}", session_key);
        }
        Ok(rendered)
    }

    /// Validates all endpoint, header, templating, auth, and mTLS invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError`] on any invalid endpoint, header, template, or mTLS pair.
    pub fn validate(&self) -> Result<ParsedUpstreamEndpoint, ProxyError> {
        let parsed = self.parse_endpoint()?;

        if let Some(route_id) = &self.route_id
            && (route_id.trim().is_empty() || has_forbidden_control_bytes(route_id))
        {
            return Err(ProxyError::InvalidRequest(
                "upstream proxy route_id must be non-empty and free of control characters"
                    .to_owned(),
            ));
        }

        if let Some(sandbox_id) = &self.sandbox_id
            && has_forbidden_control_bytes(sandbox_id)
        {
            return Err(ProxyError::InvalidRequest(
                "upstream proxy sandbox_id contains forbidden control characters".to_owned(),
            ));
        }
        if let Some(session_key) = &self.session_key
            && has_forbidden_control_bytes(session_key)
        {
            return Err(ProxyError::InvalidRequest(
                "upstream proxy session_key contains forbidden control characters".to_owned(),
            ));
        }

        let rendered_user = match &self.username {
            Some(user_tpl) => Some(self.render_template(user_tpl)?),
            None => None,
        };
        if let Some(pass) = &self.password
            && has_forbidden_control_bytes(pass)
        {
            return Err(ProxyError::InvalidRequest(
                "upstream proxy password contains forbidden control characters".to_owned(),
            ));
        }

        if parsed.scheme == UpstreamProxyScheme::Socks5h {
            if let Some(user) = &rendered_user
                && user.len() > 255
            {
                return Err(ProxyError::InvalidRequest(
                    "SOCKS5 rendered username exceeds RFC 1929 255-byte limit".to_owned(),
                ));
            }
            if let Some(pass) = &self.password
                && pass.len() > 255
            {
                return Err(ProxyError::InvalidRequest(
                    "SOCKS5 password exceeds RFC 1929 255-byte limit".to_owned(),
                ));
            }
        }

        for (name, value_tpl) in &self.extra_headers {
            validate_upstream_header_name(name)?;
            let _ = self.render_template(value_tpl)?;
        }

        if self.client_cert_pem.is_some() != self.client_key_pem.is_some() {
            return Err(ProxyError::Certificate(
                "upstream proxy client_cert_pem and client_key_pem must both be provided for mTLS"
                    .to_owned(),
            ));
        }

        for entry in &self.allowed_private_upstreams {
            if entry.trim().is_empty()
                || entry
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(ProxyError::InvalidHost(format!(
                    "invalid allowed_private_upstreams entry: {entry:?}"
                )));
            }
        }

        Ok(parsed)
    }

    /// Renders HTTP upstream proxy headers (`Proxy-Authorization` + `extra_headers`).
    pub(crate) fn render_http_proxy_headers(&self) -> Result<Vec<(String, String)>, ProxyError> {
        let mut headers = Vec::with_capacity(self.extra_headers.len() + 1);
        let has_explicit_proxy_auth = self
            .extra_headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("proxy-authorization"));

        if !has_explicit_proxy_auth && (self.username.is_some() || self.password.is_some()) {
            let user = match &self.username {
                Some(tpl) => self.render_template(tpl)?,
                None => String::new(),
            };
            let pass = self.password.as_deref().unwrap_or("");
            if has_forbidden_control_bytes(pass) {
                return Err(ProxyError::InvalidRequest(
                    "upstream proxy password contains forbidden control characters".to_owned(),
                ));
            }
            let raw_creds = format!("{user}:{pass}");
            let encoded = base64_std_encode(raw_creds.as_bytes());
            headers.push(("Proxy-Authorization".to_owned(), format!("Basic {encoded}")));
        }

        for (name, value_tpl) in &self.extra_headers {
            validate_upstream_header_name(name)?;
            let value = self.render_template(value_tpl)?;
            headers.push((name.clone(), value));
        }

        Ok(headers)
    }
}

pub(crate) struct CompiledUpstreamProxy {
    pub(crate) config: UpstreamProxyConfig,
    pub(crate) endpoint: ParsedUpstreamEndpoint,
    pub(crate) anonymized_endpoint: String,
    pub(crate) route_id: Option<String>,
    pub(crate) proxy_tls: Option<Arc<ClientConfig>>,
}

impl CompiledUpstreamProxy {
    pub(crate) fn compile(
        config: UpstreamProxyConfig,
        policy_extra_ca_pem: Option<&str>,
    ) -> Result<Self, ProxyError> {
        let endpoint = config.validate()?;
        let anonymized_endpoint = endpoint.anonymized();
        let route_id = config.route_id.clone();

        let proxy_tls = if endpoint.scheme == UpstreamProxyScheme::Https {
            Some(build_upstream_proxy_tls_config(
                policy_extra_ca_pem,
                config.extra_ca_pem.as_deref(),
                config.client_cert_pem.as_deref(),
                config.client_key_pem.as_deref(),
            )?)
        } else {
            None
        };

        Ok(Self {
            config,
            endpoint,
            anonymized_endpoint,
            route_id,
            proxy_tls,
        })
    }

    pub(crate) fn should_bypass(&self, target_host: &str) -> bool {
        self.config.should_bypass(target_host)
    }
}

/// Transport connected either directly to an origin/upstream proxy via TCP or via TLS.
pub(crate) enum UpstreamTransport {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(crate) enum UpstreamDialError {
    BlockedIp(String),
    Upstream(String),
}

pub(crate) fn parse_upstream_endpoint(raw: &str) -> Result<ParsedUpstreamEndpoint, ProxyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ProxyError::InvalidHost(
            "upstream proxy endpoint must be non-empty and free of whitespace/control characters"
                .to_owned(),
        ));
    }

    let (scheme, rest) = if let Some(rest) = strip_scheme_ascii_ci(trimmed, "http://") {
        (UpstreamProxyScheme::Http, rest)
    } else if let Some(rest) = strip_scheme_ascii_ci(trimmed, "https://") {
        (UpstreamProxyScheme::Https, rest)
    } else if let Some(rest) = strip_scheme_ascii_ci(trimmed, "socks5h://") {
        (UpstreamProxyScheme::Socks5h, rest)
    } else if let Some(rest) = strip_scheme_ascii_ci(trimmed, "socks5://") {
        (UpstreamProxyScheme::Socks5h, rest)
    } else {
        return Err(ProxyError::InvalidHost(
            "upstream proxy endpoint must use http://, https://, socks5h://, or socks5:// scheme"
                .to_owned(),
        ));
    };

    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('@') {
        return Err(ProxyError::InvalidHost(
            "upstream proxy endpoint must not embed credentials (user:pass@); supply username/password via host-side secret config"
                .to_owned(),
        ));
    }
    if authority.contains(['/', '?', '#']) {
        return Err(ProxyError::InvalidHost(
            "upstream proxy endpoint must not include a path, query, or fragment".to_owned(),
        ));
    }

    let (host, port) = parse_host_port(authority, scheme.default_port())?;
    Ok(ParsedUpstreamEndpoint { scheme, host, port })
}

fn strip_scheme_ascii_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len() && input[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn has_forbidden_control_bytes(value: &str) -> bool {
    value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
}

fn validate_upstream_header_name(name: &str) -> Result<(), ProxyError> {
    if name.is_empty()
        || !name.bytes().all(|b| {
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
    {
        return Err(ProxyError::InvalidRequest(format!(
            "invalid upstream proxy header name: {name:?}"
        )));
    }
    if name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
    {
        return Err(ProxyError::InvalidRequest(format!(
            "upstream proxy extra_headers may not override framing header {name:?}"
        )));
    }
    Ok(())
}

/// Returns `true` when `ip` is a link-local or cloud metadata address
/// (`169.254.0.0/16`, `fe80::/10`, or IPv4-mapped / NAT64 encodings thereof).
#[must_use]
pub fn is_link_local_or_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                return v4.is_link_local();
            }
            let segments = v6.segments();
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && segments[2] == 0
                && segments[3] == 0
                && segments[4] == 0
                && segments[5] == 0
            {
                let hi = segments[6].to_be_bytes();
                let lo = segments[7].to_be_bytes();
                return Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]).is_link_local();
            }
            (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Classifies an [`IpAddr`] into the pure FVDD [`EgressHostKind`] taxonomy.
#[must_use]
pub fn classify_ip_host_kind(ip: IpAddr) -> EgressHostKind {
    if is_link_local_or_metadata_ip(ip) {
        EgressHostKind::LinkLocalOrMetadata
    } else if is_blocked_ip(ip) {
        EgressHostKind::PrivateOrLoopback
    } else {
        EgressHostKind::Public
    }
}

/// Parses alternate POSIX `inet_aton` IPv4 encodings (decimal integer `2852039166`,
/// hex `0x7f000001`, octal `0177.0.0.1`, shorthand `127.1`) to prevent literal
/// SSRF bypasses when DNS resolution is delegated to an upstream proxy.
#[must_use]
pub fn parse_nonstandard_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() {
            return None;
        }
        let val = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            if !part.bytes().all(|b| matches!(b, b'0'..=b'7')) {
                return None;
            }
            u32::from_str_radix(part, 8).ok()?
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u32>().ok()?
        };
        vals.push(val);
    }

    let addr = match vals.as_slice() {
        [a] => *a,
        [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
        [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => (*a << 24) | (*b << 16) | *c,
        [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr))
}

/// Classifies a target host string BEFORE forwarding it to an upstream proxy
/// (catching literal IPv4/IPv6/non-standard IPv4 addresses, cloud metadata hostnames,
/// loopback hostnames, and static `dns_overrides` without leaking target DNS locally).
#[must_use]
pub fn classify_target_host_pre_upstream(host: &str, policy: &EgressProxyPolicy) -> EgressHostKind {
    let Some(norm) = normalize_host(host) else {
        return EgressHostKind::Invalid;
    };
    if is_metadata_hostname(&norm) {
        return EgressHostKind::LinkLocalOrMetadata;
    }
    if let Some(ip) = policy.lookup_dns_override(&norm) {
        return classify_ip_host_kind(ip);
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return classify_ip_host_kind(ip);
    }
    if let Some(v4) = parse_nonstandard_ipv4(&norm) {
        return classify_ip_host_kind(IpAddr::V4(v4));
    }
    if norm == "localhost"
        || norm == "localhost.localdomain"
        || norm.ends_with(".localhost")
        || norm.ends_with(".localhost.localdomain")
    {
        return EgressHostKind::PrivateOrLoopback;
    }
    EgressHostKind::Public
}

fn is_metadata_hostname(normalized_host: &str) -> bool {
    matches!(
        normalized_host,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
    )
}

fn parse_cidr(raw: &str) -> Option<(IpAddr, u8)> {
    let (ip_part, prefix_part) = raw.split_once('/')?;
    let ip_trimmed = ip_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(ip_part);
    let ip: IpAddr = ip_trimmed.parse().ok()?;
    let prefix: u8 = prefix_part.parse().ok()?;
    let max_bits = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max_bits {
        return None;
    }
    Some((ip, prefix))
}

fn cidr_contains(network: IpAddr, prefix_len: u8, candidate: IpAddr) -> bool {
    match (network, candidate) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix_len))
                .unwrap_or(0);
            (u32::from(net) & mask) == (u32::from(addr) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            if prefix_len == 0 {
                return true;
            }
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix_len))
                .unwrap_or(0);
            (u128::from(net) & mask) == (u128::from(addr) & mask)
        }
        _ => false,
    }
}

fn entry_allows_private_upstream(entry: &str, endpoint_host: &str, ip: IpAddr) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((net, prefix_len)) = parse_cidr(trimmed) {
        return cidr_contains(net, prefix_len, ip);
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(allowed_ip) = unbracketed.parse::<IpAddr>() {
        return allowed_ip == ip;
    }
    is_host_matched(endpoint_host, trimmed)
}

/// Evaluates whether a private/loopback upstream proxy IP is explicitly allowlisted
/// via `config_allowlist` or [`ALLOWED_PRIVATE_UPSTREAMS_ENV`].
#[must_use]
pub fn evaluate_private_upstream_access(
    endpoint_host: &str,
    addrs: &[SocketAddr],
    config_allowlist: &[String],
) -> (EgressHostKind, PrivateUpstreamAccess) {
    if addrs.is_empty() {
        return (EgressHostKind::Invalid, PrivateUpstreamAccess::Denied);
    }
    let env_entries: Vec<String> = std::env::var(ALLOWED_PRIVATE_UPSTREAMS_ENV)
        .ok()
        .map_or_default(|raw| {
            raw.split([',', ';', ' ', '\t'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        });

    let mut worst_kind = EgressHostKind::Public;
    let mut all_private_allowed = true;

    for addr in addrs {
        let kind = classify_ip_host_kind(addr.ip());
        match kind {
            EgressHostKind::LinkLocalOrMetadata => {
                // Link-local / cloud metadata is unconditionally denied.
                return (
                    EgressHostKind::LinkLocalOrMetadata,
                    PrivateUpstreamAccess::Denied,
                );
            }
            EgressHostKind::Invalid => {
                return (EgressHostKind::Invalid, PrivateUpstreamAccess::Denied);
            }
            EgressHostKind::PrivateOrLoopback => {
                worst_kind = EgressHostKind::PrivateOrLoopback;
                let ip_allowed = config_allowlist
                    .iter()
                    .chain(env_entries.iter())
                    .any(|entry| entry_allows_private_upstream(entry, endpoint_host, addr.ip()));
                if !ip_allowed {
                    all_private_allowed = false;
                }
            }
            EgressHostKind::Public => {}
        }
    }

    let access = if worst_kind == EgressHostKind::PrivateOrLoopback && all_private_allowed {
        PrivateUpstreamAccess::ExplicitlyAllowed
    } else {
        PrivateUpstreamAccess::Denied
    };
    (worst_kind, access)
}

/// Resolves and SSRF-validates the configured upstream proxy endpoint itself.
pub(crate) async fn resolve_and_validate_upstream_proxy(
    compiled: &CompiledUpstreamProxy,
    policy: &EgressProxyPolicy,
) -> Result<Vec<SocketAddr>, UpstreamDialError> {
    let host = &compiled.endpoint.host;
    let port = compiled.endpoint.port;

    if is_metadata_hostname(host) {
        return Err(UpstreamDialError::BlockedIp(
            "upstream proxy metadata hostname is blocked by SSRF policy".to_owned(),
        ));
    }

    let addrs = if let Some(ip) = policy.lookup_dns_override(host) {
        vec![SocketAddr::new(ip, port)]
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if let Some(v4) = parse_nonstandard_ipv4(host) {
        vec![SocketAddr::new(IpAddr::V4(v4), port)]
    } else {
        let resolved = timeout(policy.connect_timeout, lookup_host((host.as_str(), port)))
            .await
            .map_err(|_| {
                UpstreamDialError::Upstream(format!(
                    "DNS resolution timed out for upstream proxy {}",
                    compiled.anonymized_endpoint
                ))
            })?
            .map_err(|err| {
                UpstreamDialError::Upstream(format!(
                    "DNS resolution failed for upstream proxy {}: {err}",
                    compiled.anonymized_endpoint
                ))
            })?;
        let collected: Vec<SocketAddr> = resolved.collect();
        if collected.is_empty() {
            return Err(UpstreamDialError::Upstream(format!(
                "DNS resolution returned no addresses for upstream proxy {}",
                compiled.anonymized_endpoint
            )));
        }
        collected
    };

    let (upstream_kind, private_access) =
        evaluate_private_upstream_access(host, &addrs, &compiled.config.allowed_private_upstreams);

    let route_verdict = mabox_core::fsm::policy::evaluate_upstream_route_decision(
        mabox_core::fsm::policy::UpstreamRouteInput {
            target: mabox_core::fsm::policy::EgressPolicyInput {
                egress_fenced: false,
                host_kind: EgressHostKind::Public,
                allow_private_ips: policy.allow_private_ips,
                default_allow: true,
                matched_blocklist: false,
                matched_allowlist: true,
            },
            selection: mabox_core::fsm::policy::UpstreamProxySelection::Chained,
            upstream_host_kind: upstream_kind,
            private_upstream_access: private_access,
        },
    );

    if route_verdict != mabox_core::fsm::policy::UpstreamRouteVerdict::ChainUpstream {
        return Err(UpstreamDialError::BlockedIp(format!(
            "upstream proxy {} resolved to a private/link-local address blocked by SSRF policy",
            compiled.anonymized_endpoint
        )));
    }

    Ok(addrs)
}

/// Opens a TCP or TLS transport connection to the upstream proxy itself after
/// resolving and SSRF-validating its endpoint.
pub(crate) async fn connect_to_upstream_proxy(
    compiled: &CompiledUpstreamProxy,
    policy: &EgressProxyPolicy,
) -> Result<UpstreamTransport, UpstreamDialError> {
    let addrs = resolve_and_validate_upstream_proxy(compiled, policy).await?;
    let tcp = connect_validated_addrs(&addrs, policy.connect_timeout)
        .await
        .map_err(|err| {
            UpstreamDialError::Upstream(format!(
                "failed to connect to upstream proxy {}: {err}",
                compiled.anonymized_endpoint
            ))
        })?;

    if let Some(tls_cfg) = &compiled.proxy_tls {
        let server_name = ServerName::try_from(compiled.endpoint.host.clone()).map_err(|_| {
            UpstreamDialError::Upstream(format!(
                "invalid TLS server name for upstream proxy {}",
                compiled.anonymized_endpoint
            ))
        })?;
        let connector = TlsConnector::from(Arc::clone(tls_cfg));
        let tls_stream = timeout(policy.connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| {
                UpstreamDialError::Upstream(format!(
                    "TLS handshake timed out with upstream proxy {}",
                    compiled.anonymized_endpoint
                ))
            })?
            .map_err(|err| {
                UpstreamDialError::Upstream(format!(
                    "TLS handshake failed with upstream proxy {}: {err}",
                    compiled.anonymized_endpoint
                ))
            })?;
        Ok(UpstreamTransport::Tls(Box::new(tls_stream)))
    } else {
        Ok(UpstreamTransport::Tcp(tcp))
    }
}

/// Establishes a raw bidirectional byte tunnel to `(target_host, target_port)`
/// through the configured upstream proxy (`HTTP CONNECT`, `HTTPS CONNECT`, or `SOCKS5h`).
pub(crate) async fn establish_upstream_tunnel(
    compiled: &CompiledUpstreamProxy,
    target_host: &str,
    target_port: u16,
    policy: &EgressProxyPolicy,
) -> Result<PrefixedStream<UpstreamTransport>, UpstreamDialError> {
    let transport = connect_to_upstream_proxy(compiled, policy).await?;
    match compiled.endpoint.scheme {
        UpstreamProxyScheme::Http | UpstreamProxyScheme::Https => {
            perform_http_connect_handshake(transport, compiled, target_host, target_port, policy)
                .await
        }
        UpstreamProxyScheme::Socks5h => {
            perform_socks5_connect_handshake(transport, compiled, target_host, target_port, policy)
                .await
        }
    }
}

fn build_http_connect_request(
    compiled: &CompiledUpstreamProxy,
    target_host: &str,
    target_port: u16,
) -> Result<Vec<u8>, UpstreamDialError> {
    let authority = format_authority(target_host, target_port);
    let proxy_headers = compiled
        .config
        .render_http_proxy_headers()
        .map_err(|err| UpstreamDialError::Upstream(err.to_string()))?;

    let mut req = Vec::with_capacity(256);
    req.extend_from_slice(b"CONNECT ");
    req.extend_from_slice(authority.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(authority.as_bytes());
    req.extend_from_slice(b"\r\n");
    for (name, value) in proxy_headers {
        req.extend_from_slice(name.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(value.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"Proxy-Connection: keep-alive\r\n\r\n");
    Ok(req)
}

async fn perform_http_connect_handshake(
    mut transport: UpstreamTransport,
    compiled: &CompiledUpstreamProxy,
    target_host: &str,
    target_port: u16,
    policy: &EgressProxyPolicy,
) -> Result<PrefixedStream<UpstreamTransport>, UpstreamDialError> {
    let req = build_http_connect_request(compiled, target_host, target_port)?;
    let endpoint = &compiled.anonymized_endpoint;

    timeout(policy.connect_timeout, async {
        transport.write_all(&req).await?;
        transport.flush().await
    })
    .await
    .map_err(|_| {
        UpstreamDialError::Upstream(format!(
            "timed out writing CONNECT to upstream proxy {endpoint}"
        ))
    })?
    .map_err(|err| {
        UpstreamDialError::Upstream(format!(
            "failed writing CONNECT to upstream proxy {endpoint}: {err}"
        ))
    })?;

    let mut buf = BytesMut::with_capacity(1024);
    loop {
        if !buf.is_empty() {
            let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut resp = httparse::Response::new(&mut raw_headers);
            match resp.parse(&buf) {
                Ok(httparse::Status::Complete(head_len)) => {
                    let status = resp.code.unwrap_or(0);
                    let _ = buf.split_to(head_len);
                    if (200..300).contains(&status) {
                        return Ok(PrefixedStream {
                            prefix: buf,
                            inner: transport,
                        });
                    }
                    return Err(UpstreamDialError::Upstream(format!(
                        "upstream proxy {endpoint} rejected CONNECT with HTTP status {status}"
                    )));
                }
                Ok(httparse::Status::Partial) if buf.len() >= MAX_HEADER_BYTES => {
                    return Err(UpstreamDialError::Upstream(format!(
                        "upstream proxy {endpoint} CONNECT response headers exceeded limit"
                    )));
                }
                Ok(httparse::Status::Partial) => {}
                Err(err) => {
                    return Err(UpstreamDialError::Upstream(format!(
                        "upstream proxy {endpoint} returned malformed HTTP CONNECT response: {err}"
                    )));
                }
            }
        }

        let n = timeout(policy.connect_timeout, transport.read_buf(&mut buf))
            .await
            .map_err(|_| {
                UpstreamDialError::Upstream(format!(
                    "timed out reading CONNECT response from upstream proxy {endpoint}"
                ))
            })?
            .map_err(|err| {
                UpstreamDialError::Upstream(format!(
                    "I/O error reading CONNECT response from upstream proxy {endpoint}: {err}"
                ))
            })?;
        if n == 0 {
            return Err(UpstreamDialError::Upstream(format!(
                "upstream proxy {endpoint} closed connection during CONNECT handshake"
            )));
        }
    }
}

async fn socks5_negotiate_auth(
    transport: &mut UpstreamTransport,
    compiled: &CompiledUpstreamProxy,
) -> Result<(), String> {
    let endpoint = &compiled.anonymized_endpoint;
    let use_auth = compiled.config.username.is_some() || compiled.config.password.is_some();
    let offered_method: u8 = if use_auth { 0x02 } else { 0x00 };

    // 1. RFC 1928 method negotiation.
    transport
        .write_all(&[0x05, 0x01, offered_method])
        .await
        .map_err(|err| format!("SOCKS5 greeting write failed for {endpoint}: {err}"))?;
    transport
        .flush()
        .await
        .map_err(|err| format!("SOCKS5 greeting flush failed for {endpoint}: {err}"))?;

    let mut method_reply = [0_u8; 2];
    transport
        .read_exact(&mut method_reply)
        .await
        .map_err(|err| format!("SOCKS5 method reply failed for {endpoint}: {err}"))?;
    if method_reply[0] != 0x05 {
        return Err(format!(
            "SOCKS5 proxy {endpoint} returned unsupported version {}",
            method_reply[0]
        ));
    }
    if method_reply[1] == 0xFF {
        return Err(format!(
            "SOCKS5 proxy {endpoint} rejected offered authentication method"
        ));
    }
    if method_reply[1] != offered_method {
        return Err(format!(
            "SOCKS5 proxy {endpoint} selected unexpected auth method {}",
            method_reply[1]
        ));
    }

    // 2. Optional RFC 1929 username/password sub-negotiation.
    if use_auth {
        let user = match &compiled.config.username {
            Some(tpl) => compiled
                .config
                .render_template(tpl)
                .map_err(|err| err.to_string())?,
            None => String::new(),
        };
        let pass = compiled.config.password.as_deref().unwrap_or("");
        let user_len = u8::try_from(user.len())
            .map_err(|_| "SOCKS5 rendered username exceeds 255 bytes".to_owned())?;
        let pass_len =
            u8::try_from(pass.len()).map_err(|_| "SOCKS5 password exceeds 255 bytes".to_owned())?;

        let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
        auth_req.push(0x01);
        auth_req.push(user_len);
        auth_req.extend_from_slice(user.as_bytes());
        auth_req.push(pass_len);
        auth_req.extend_from_slice(pass.as_bytes());
        transport
            .write_all(&auth_req)
            .await
            .map_err(|err| format!("SOCKS5 auth write failed for {endpoint}: {err}"))?;
        transport
            .flush()
            .await
            .map_err(|err| format!("SOCKS5 auth flush failed for {endpoint}: {err}"))?;

        let mut auth_reply = [0_u8; 2];
        transport
            .read_exact(&mut auth_reply)
            .await
            .map_err(|err| format!("SOCKS5 auth reply failed for {endpoint}: {err}"))?;
        if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
            return Err(format!(
                "SOCKS5 proxy {endpoint} authentication failed (status {})",
                auth_reply[1]
            ));
        }
    }

    Ok(())
}

async fn socks5_send_connect_and_read_reply(
    transport: &mut UpstreamTransport,
    endpoint: &str,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    // 3. RFC 1928 CONNECT request (using ATYP 0x03 remote DNS for hostnames).
    let mut connect_req = Vec::with_capacity(6 + target_host.len());
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                connect_req.push(0x01);
                connect_req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                connect_req.push(0x04);
                connect_req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let domain_len = u8::try_from(target_host.len())
            .map_err(|_| "target hostname exceeds SOCKS5 255-byte domain limit".to_owned())?;
        connect_req.push(0x03);
        connect_req.push(domain_len);
        connect_req.extend_from_slice(target_host.as_bytes());
    }
    connect_req.extend_from_slice(&target_port.to_be_bytes());

    transport
        .write_all(&connect_req)
        .await
        .map_err(|err| format!("SOCKS5 CONNECT write failed for {endpoint}: {err}"))?;
    transport
        .flush()
        .await
        .map_err(|err| format!("SOCKS5 CONNECT flush failed for {endpoint}: {err}"))?;

    let mut head = [0_u8; 4];
    transport
        .read_exact(&mut head)
        .await
        .map_err(|err| format!("SOCKS5 CONNECT reply failed for {endpoint}: {err}"))?;
    if head[0] != 0x05 {
        return Err(format!(
            "SOCKS5 proxy {endpoint} returned invalid reply version {}",
            head[0]
        ));
    }
    if head[1] != 0x00 {
        return Err(format!(
            "SOCKS5 proxy {endpoint} rejected CONNECT: {} (code 0x{:02x})",
            socks5_reply_reason(head[1]),
            head[1]
        ));
    }

    match head[3] {
        0x01 => {
            let mut skip = [0_u8; 6];
            transport
                .read_exact(&mut skip)
                .await
                .map_err(|err| format!("SOCKS5 IPv4 BND.ADDR read failed: {err}"))?;
        }
        0x04 => {
            let mut skip = [0_u8; 18];
            transport
                .read_exact(&mut skip)
                .await
                .map_err(|err| format!("SOCKS5 IPv6 BND.ADDR read failed: {err}"))?;
        }
        0x03 => {
            let mut len_buf = [0_u8; 1];
            transport
                .read_exact(&mut len_buf)
                .await
                .map_err(|err| format!("SOCKS5 domain BND.ADDR length read failed: {err}"))?;
            let mut skip = vec![0_u8; usize::from(len_buf[0]) + 2];
            transport
                .read_exact(&mut skip)
                .await
                .map_err(|err| format!("SOCKS5 domain BND.ADDR read failed: {err}"))?;
        }
        atyp => {
            return Err(format!(
                "SOCKS5 proxy {endpoint} returned unknown BND ATYP 0x{atyp:02x}"
            ));
        }
    }

    Ok(())
}

async fn perform_socks5_connect_handshake(
    mut transport: UpstreamTransport,
    compiled: &CompiledUpstreamProxy,
    target_host: &str,
    target_port: u16,
    policy: &EgressProxyPolicy,
) -> Result<PrefixedStream<UpstreamTransport>, UpstreamDialError> {
    let endpoint = &compiled.anonymized_endpoint;
    let handshake = async {
        socks5_negotiate_auth(&mut transport, compiled).await?;
        socks5_send_connect_and_read_reply(&mut transport, endpoint, target_host, target_port).await
    };

    match timeout(policy.connect_timeout, handshake).await {
        Ok(Ok(())) => Ok(PrefixedStream {
            prefix: BytesMut::new(),
            inner: transport,
        }),
        Ok(Err(message)) => Err(UpstreamDialError::Upstream(message)),
        Err(_) => Err(UpstreamDialError::Upstream(format!(
            "SOCKS5 handshake timed out with upstream proxy {endpoint}"
        ))),
    }
}

const fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unassigned SOCKS5 error",
    }
}

pub(crate) fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn format_absolute_http_target(host: &str, port: u16, origin_target: &[u8]) -> Vec<u8> {
    let host_port = format_host_header(host, port, 80);
    let mut out = Vec::with_capacity(7 + host_port.len() + origin_target.len() + 1);
    out.extend_from_slice(b"http://");
    out.extend_from_slice(host_port.as_bytes());
    if !origin_target.starts_with(b"/") {
        out.push(b'/');
    }
    out.extend_from_slice(origin_target);
    out
}

fn build_upstream_proxy_tls_config(
    policy_extra_ca_pem: Option<&str>,
    upstream_extra_ca_pem: Option<&str>,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&str>,
) -> Result<Arc<ClientConfig>, ProxyError> {
    let crypto_provider = install_ring_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    for pem in [policy_extra_ca_pem, upstream_extra_ca_pem]
        .into_iter()
        .flatten()
    {
        if pem.trim().is_empty() {
            continue;
        }
        let certs = X509::stack_from_pem(pem.as_bytes())
            .map_err(|err| ProxyError::Certificate(err.to_string()))?;
        if certs.is_empty() {
            return Err(ProxyError::Certificate(
                "upstream proxy CA PEM did not contain any X.509 certificates".to_owned(),
            ));
        }
        for cert in certs {
            let der = CertificateDer::from(
                cert.to_der()
                    .map_err(|err| ProxyError::Certificate(err.to_string()))?,
            );
            roots
                .add(der)
                .map_err(|err| ProxyError::Certificate(err.to_string()))?;
        }
    }

    let builder = ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| ProxyError::Tls(err.to_string()))?
        .with_root_certificates(roots);

    let mut config = match (client_cert_pem, client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let certs = X509::stack_from_pem(cert_pem.as_bytes())
                .map_err(|err| ProxyError::Certificate(err.to_string()))?;
            if certs.is_empty() {
                return Err(ProxyError::Certificate(
                    "upstream proxy client_cert_pem did not contain any X.509 certificates"
                        .to_owned(),
                ));
            }
            let mut cert_chain = Vec::with_capacity(certs.len());
            for cert in certs {
                cert_chain.push(CertificateDer::from(
                    cert.to_der()
                        .map_err(|err| ProxyError::Certificate(err.to_string()))?,
                ));
            }
            let pkey = PKey::private_key_from_pem(key_pem.as_bytes())
                .map_err(|err| ProxyError::Certificate(err.to_string()))?;
            let pkcs8 = pkey
                .private_key_to_pkcs8()
                .map_err(|err| ProxyError::Certificate(err.to_string()))?;
            let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8));
            builder
                .with_client_auth_cert(cert_chain, private_key)
                .map_err(|err| ProxyError::Tls(err.to_string()))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(ProxyError::Certificate(
                "upstream proxy client_cert_pem and client_key_pem must both be provided for mTLS"
                    .to_owned(),
            ));
        }
    };

    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn base64_std_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_endpoint_parsing_and_anonymization_rejects_embedded_credentials() {
        let http = parse_upstream_endpoint("http://proxy.example.com:8080").expect("http");
        assert_eq!(http.scheme, UpstreamProxyScheme::Http);
        assert_eq!(http.host, "proxy.example.com");
        assert_eq!(http.port, 8080);
        assert_eq!(http.anonymized(), "http://proxy.example.com:8080");

        let https = parse_upstream_endpoint("HTTPS://gw.example.com/").expect("https default port");
        assert_eq!(https.scheme, UpstreamProxyScheme::Https);
        assert_eq!(https.port, 443);

        let socks = parse_upstream_endpoint("socks5h://[::1]:1080").expect("socks5h v6");
        assert_eq!(socks.scheme, UpstreamProxyScheme::Socks5h);
        assert_eq!(socks.host, "::1");
        assert_eq!(socks.anonymized(), "socks5h://[::1]:1080");

        let socks_plain = parse_upstream_endpoint("socks5://proxy.vendor.net").expect("socks5");
        assert_eq!(socks_plain.scheme, UpstreamProxyScheme::Socks5h);
        assert_eq!(socks_plain.port, 1080);

        // Embedded user:pass@ MUST fail closed.
        assert!(parse_upstream_endpoint("http://user:pass@proxy.example.com:8080").is_err());
        assert!(parse_upstream_endpoint("socks5h://u:p@proxy.example.com:1080").is_err());
        assert!(parse_upstream_endpoint("ftp://proxy.example.com:21").is_err());
        assert!(parse_upstream_endpoint("http://proxy.example.com:8080/path").is_err());
        assert!(parse_upstream_endpoint("http://proxy.example.com:0").is_err());
    }

    #[test]
    fn upstream_config_debug_redacts_all_credentials_and_session_tokens() {
        let mut extra = BTreeMap::new();
        extra.insert(
            "Proxy-Authorization".to_owned(),
            "Bearer TOP_SECRET_BEARER_123".to_owned(),
        );
        let cfg = UpstreamProxyConfig {
            endpoint: "https://gw.vendor.test:8443".to_owned(),
            route_id: Some("us-res-1".to_owned()),
            username: Some("acct-secret-user-{session_key}".to_owned()),
            password: Some("SUPER_SECRET_PROXY_PASS".to_owned()),
            extra_headers: extra,
            sandbox_id: Some("sb-1".to_owned()),
            session_key: Some("sticky-tok-999".to_owned()),
            client_key_pem: Some("PRIVATE-KEY-MATERIAL-XYZ".to_owned()),
            ..UpstreamProxyConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("https://gw.vendor.test:8443"));
        assert!(dbg.contains("us-res-1"));
        assert!(!dbg.contains("acct-secret-user"));
        assert!(!dbg.contains("SUPER_SECRET_PROXY_PASS"));
        assert!(!dbg.contains("TOP_SECRET_BEARER_123"));
        assert!(!dbg.contains("sticky-tok-999"));
        assert!(!dbg.contains("PRIVATE-KEY-MATERIAL-XYZ"));
    }

    #[test]
    fn sticky_session_template_interpolation_and_crlf_defense() {
        let cfg = UpstreamProxyConfig {
            endpoint: "http://proxy.vendor.test:8080".to_owned(),
            username: Some("cust-session-{session_key}-sb-{sandbox_id}".to_owned()),
            sandbox_id: Some("sb-alpha".to_owned()),
            session_key: None,
            ..UpstreamProxyConfig::default()
        };
        assert_eq!(cfg.effective_session_key(), Some("sb-alpha"));
        assert_eq!(
            cfg.render_template(cfg.username.as_deref().unwrap())
                .expect("render"),
            "cust-session-sb-alpha-sb-sb-alpha"
        );

        let mut explicit = cfg.clone();
        explicit.session_key = Some("sticky-custom-42".to_owned());
        assert_eq!(
            explicit
                .render_template(explicit.username.as_deref().unwrap())
                .expect("render explicit"),
            "cust-session-sticky-custom-42-sb-sb-alpha"
        );

        // CRLF injection rejected.
        let mut injected = cfg;
        injected.session_key = Some("ok\r\nX-Injected: evil".to_owned());
        assert!(injected.validate().is_err());
    }

    #[test]
    fn nonstandard_ipv4_and_cidr_matching_prevent_ssrf_bypasses() {
        assert_eq!(
            parse_nonstandard_ipv4("2130706433"),
            Some(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            parse_nonstandard_ipv4("2852039166"),
            Some(Ipv4Addr::new(169, 254, 169, 254))
        );
        assert_eq!(
            parse_nonstandard_ipv4("0x7f000001"),
            Some(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            parse_nonstandard_ipv4("0177.0.0.1"),
            Some(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(parse_nonstandard_ipv4("127.1"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(parse_nonstandard_ipv4("api.example.com"), None);

        let policy = EgressProxyPolicy::default();
        assert_eq!(
            classify_target_host_pre_upstream("169.254.169.254", &policy),
            EgressHostKind::LinkLocalOrMetadata
        );
        assert_eq!(
            classify_target_host_pre_upstream("2852039166", &policy),
            EgressHostKind::LinkLocalOrMetadata
        );
        assert_eq!(
            classify_target_host_pre_upstream("metadata.google.internal", &policy),
            EgressHostKind::LinkLocalOrMetadata
        );
        assert_eq!(
            classify_target_host_pre_upstream("127.1", &policy),
            EgressHostKind::PrivateOrLoopback
        );
        assert_eq!(
            classify_target_host_pre_upstream("fc00::1", &policy),
            EgressHostKind::PrivateOrLoopback
        );
        assert_eq!(
            classify_target_host_pre_upstream("localhost", &policy),
            EgressHostKind::PrivateOrLoopback
        );
        assert_eq!(
            classify_target_host_pre_upstream("example.com", &policy),
            EgressHostKind::Public
        );

        let (kind, access) = evaluate_private_upstream_access(
            "proxy.corp.internal",
            &[SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4)),
                8080,
            )],
            &["10.20.0.0/16".to_owned()],
        );
        assert_eq!(kind, EgressHostKind::PrivateOrLoopback);
        assert_eq!(access, PrivateUpstreamAccess::ExplicitlyAllowed);

        // Link-local is NEVER allowed even if explicitly listed!
        let (ll_kind, ll_access) = evaluate_private_upstream_access(
            "169.254.169.254",
            &[SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                80,
            )],
            &["169.254.0.0/16".to_owned(), "169.254.169.254".to_owned()],
        );
        assert_eq!(ll_kind, EgressHostKind::LinkLocalOrMetadata);
        assert_eq!(ll_access, PrivateUpstreamAccess::Denied);
    }
}
