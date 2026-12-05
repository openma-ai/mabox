//! Fail-closed outbound SSRF protection for arbitrary BYOC object-store and
//! OCI registry endpoints (ADR-015 §4.1).
//!
//! Enforces HTTPS by default, rejects embedded userinfo credentials, resolves
//! DNS hostnames, and inspects **every** returned IPv4/IPv6 address (including
//! IPv4-mapped IPv6 addresses) to block loopback, RFC1918 private networks,
//! CGNAT, cloud metadata link-local (`169.254.0.0/16`), and IPv6 ULA ranges
//! unless explicitly allowlisted by the cluster operator via
//! `MABOX_VFS_ALLOWED_PRIVATE_ENDPOINTS`.

use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use crate::VfsError;

/// Operator-controlled outbound endpoint policy for `mabox-vfs`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OutboundEndpointPolicy {
    /// Explicit private hosts / `host:port` patterns permitted by the operator
    /// (e.g. `minio.internal:9000`, `oss-cn-hangzhou-internal.aliyuncs.com`,
    /// `*.internal.corp`).
    pub allowed_private_endpoints: Vec<String>,
    /// Permits `http://` only for endpoints explicitly matched by
    /// `allowed_private_endpoints` (e.g. local VPC `MinIO` without TLS).
    pub allow_http_for_allowlisted: bool,
}

impl OutboundEndpointPolicy {
    /// Loads policy from `MABOX_VFS_ALLOWED_PRIVATE_ENDPOINTS` (comma-separated
    /// host or `host:port` patterns) and `MABOX_VFS_ALLOW_PRIVATE_HTTP`.
    #[must_use]
    pub fn from_env() -> Self {
        let allowed_private_endpoints = env::var("MABOX_VFS_ALLOWED_PRIVATE_ENDPOINTS")
            .ok()
            .map_or_default(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_ascii_lowercase)
                    .collect()
            });
        let allow_http_for_allowlisted = env::var("MABOX_VFS_ALLOW_PRIVATE_HTTP").is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        Self {
            allowed_private_endpoints,
            allow_http_for_allowlisted,
        }
    }

    /// Returns `true` when `(host, port)` matches an operator allowlist entry.
    #[must_use]
    pub fn is_allowlisted_private(&self, host: &str, port: u16) -> bool {
        let host_lower = host.trim().to_ascii_lowercase();
        let host_port = format!("{host_lower}:{port}");
        self.allowed_private_endpoints.iter().any(|entry| {
            let pattern = entry.trim().to_ascii_lowercase();
            if pattern.is_empty() {
                return false;
            }
            if pattern == host_lower || pattern == host_port {
                return true;
            }
            if let Some(suffix) = pattern.strip_prefix("*.") {
                return host_lower.ends_with(&format!(".{suffix}"));
            }
            false
        })
    }
}

/// Verified outbound endpoint metadata returned by [`validate_outbound_endpoint`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedEndpoint {
    pub normalized_url: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
    pub allowlisted_private: bool,
}

/// Returns `true` when `ip` falls inside any non-public / SSRF-sensitive IP
/// range (loopback, RFC1918, CGNAT, cloud metadata link-local `169.254.0.0/16`,
/// unspecified, multicast, broadcast, IPv6 ULA, or IPv4-mapped IPv6 equivalents).
#[must_use]
pub const fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

const fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC6598 CGNAT / Tailscale / internal cloud mesh)
    if a == 100 && (b & 0b1100_0000) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & cloud metadata 169.254.169.254)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC1918)
    if a == 172 && (b & 0b1111_0000) == 16 {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments) & 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return true;
    }
    // 192.168.0.0/16 (RFC1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2) & 203.0.113.0/24 (TEST-NET-3)
    if (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
    if a >= 224 {
        return true;
    }
    false
}

const fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    // Unwrap IPv4-mapped (`::ffff:a.b.c.d`) and IPv4-compatible addresses.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    // fc00::/7 (Unique Local Addresses)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (Link-Local)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fec0::/10 (deprecated Site-Local)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // 2001:db8::/32 (Documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known prefix embedding IPv4)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_forbidden_ipv4(embedded);
    }
    false
}

fn parse_endpoint_url(raw_url: &str) -> Result<(String, String, u16, String), VfsError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(VfsError::InvalidInput(
            "endpoint URL must not be empty or contain whitespace".into(),
        ));
    }
    let (raw_scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| VfsError::InvalidInput(format!("endpoint {trimmed:?} is missing scheme")))?;
    let scheme = raw_scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(VfsError::SsrfBlocked(format!(
            "unsupported scheme {scheme:?}; only https is allowed"
        )));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "endpoint {trimmed:?} has empty host authority"
        )));
    }
    if authority.contains('@') {
        return Err(VfsError::SsrfBlocked(
            "endpoint URL must not contain embedded userinfo credentials".into(),
        ));
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (v6, tail) = bracketed
            .split_once(']')
            .ok_or_else(|| VfsError::InvalidInput(format!("malformed IPv6 host in {trimmed:?}")))?;
        let port = if let Some(raw_port) = tail.strip_prefix(':') {
            raw_port.parse::<u16>().map_err(|_| {
                VfsError::InvalidInput(format!("invalid port {raw_port:?} in {trimmed:?}"))
            })?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(VfsError::InvalidInput(format!(
                "unexpected authority suffix {tail:?} in {trimmed:?}"
            )));
        };
        (v6.to_owned(), port)
    } else if let Some((h, raw_port)) = authority.rsplit_once(':') {
        let port = raw_port.parse::<u16>().map_err(|_| {
            VfsError::InvalidInput(format!("invalid port {raw_port:?} in {trimmed:?}"))
        })?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), default_port)
    };
    if host.is_empty() {
        return Err(VfsError::InvalidInput(format!(
            "endpoint {trimmed:?} has empty host"
        )));
    }
    let normalized_url = trimmed.trim_end_matches('/').to_owned();
    Ok((scheme, host, port, normalized_url))
}

/// Validates an outbound object-store / OCI registry endpoint using system DNS
/// resolution and fail-closed SSRF filtering.
///
/// # Errors
///
/// Returns [`VfsError::SsrfBlocked`] or [`VfsError::InvalidInput`] if the URL,
/// scheme, hostname, or any resolved IP violates the outbound policy.
pub fn validate_outbound_endpoint(
    raw_url: &str,
    policy: &OutboundEndpointPolicy,
) -> Result<ValidatedEndpoint, VfsError> {
    validate_outbound_endpoint_with_resolver(raw_url, policy, |host, port| {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        (host, port)
            .to_socket_addrs()
            .map(Iterator::collect)
            .map_err(|err| {
                VfsError::BackendIo(format!("DNS resolution failed for {host}:{port}: {err}"))
            })
    })
}

/// Validates an outbound endpoint using a caller-supplied DNS resolver closure
/// (enables deterministic offline unit testing of DNS rebinding and metadata IP blocking).
///
/// # Errors
///
/// Returns [`VfsError::SsrfBlocked`], [`VfsError::InvalidInput`], or [`VfsError::BackendIo`].
pub fn validate_outbound_endpoint_with_resolver<F>(
    raw_url: &str,
    policy: &OutboundEndpointPolicy,
    resolve: F,
) -> Result<ValidatedEndpoint, VfsError>
where
    F: FnOnce(&str, u16) -> Result<Vec<SocketAddr>, VfsError>,
{
    let (scheme, host, port, normalized_url) = parse_endpoint_url(raw_url)?;
    let allowlisted_private = policy.is_allowlisted_private(&host, port);

    if scheme == "http" && !(allowlisted_private && policy.allow_http_for_allowlisted) {
        return Err(VfsError::SsrfBlocked(format!(
            "insecure http:// endpoint {normalized_url:?} rejected (HTTPS required)"
        )));
    }

    let host_lower = host.to_ascii_lowercase();
    if !allowlisted_private
        && (host_lower == "localhost"
            || host_lower.ends_with(".localhost")
            || host_lower == "metadata.google.internal"
            || host_lower == "metadata")
    {
        return Err(VfsError::SsrfBlocked(format!(
            "reserved local/metadata hostname {host:?} rejected"
        )));
    }

    let resolved_addrs = resolve(&host, port)?;
    if resolved_addrs.is_empty() {
        return Err(VfsError::BackendIo(format!(
            "DNS resolution for {host}:{port} returned zero addresses"
        )));
    }

    if !allowlisted_private {
        for addr in &resolved_addrs {
            if is_forbidden_ip(addr.ip()) {
                return Err(VfsError::SsrfBlocked(format!(
                    "endpoint {host:?} resolved to forbidden non-public IP {}",
                    addr.ip()
                )));
            }
        }
    }

    Ok(ValidatedEndpoint {
        normalized_url,
        scheme,
        host,
        port,
        resolved_addrs,
        allowlisted_private,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_metadata_rfc1918_loopback_and_ipv4_mapped_ipv6() {
        let policy = OutboundEndpointPolicy::default();

        // Direct AWS/GCP metadata IP.
        let err = validate_outbound_endpoint_with_resolver(
            "https://169.254.169.254",
            &policy,
            |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                    port,
                )])
            },
        )
        .unwrap_err();
        assert!(matches!(err, VfsError::SsrfBlocked(_)));

        // DNS rebinding / dual-answer with one public + one private IP MUST fail closed!
        let err = validate_outbound_endpoint_with_resolver(
            "https://rebind.attacker.example",
            &policy,
            |_, port| {
                Ok(vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), port),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), port),
                ])
            },
        )
        .unwrap_err();
        assert!(matches!(err, VfsError::SsrfBlocked(_)));

        // IPv4-mapped IPv6 metadata bypass attempt (::ffff:169.254.169.254).
        let mapped: Ipv6Addr = "::ffff:169.254.169.254".parse().unwrap();
        let err = validate_outbound_endpoint_with_resolver(
            "https://v6-bypass.example",
            &policy,
            |_, port| Ok(vec![SocketAddr::new(IpAddr::V6(mapped), port)]),
        )
        .unwrap_err();
        assert!(matches!(err, VfsError::SsrfBlocked(_)));

        // Plain HTTP rejected by default.
        let err = validate_outbound_endpoint_with_resolver(
            "http://s3.us-east-1.amazonaws.com",
            &policy,
            |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(52, 216, 1, 1)),
                    port,
                )])
            },
        )
        .unwrap_err();
        assert!(matches!(err, VfsError::SsrfBlocked(_)));

        // GCP metadata hostname rejected immediately.
        let err = validate_outbound_endpoint_with_resolver(
            "https://metadata.google.internal",
            &policy,
            |_, _| panic!("must fail before DNS"),
        )
        .unwrap_err();
        assert!(matches!(err, VfsError::SsrfBlocked(_)));
    }

    #[test]
    fn permits_public_https_and_operator_allowlisted_private_endpoints() {
        let default_policy = OutboundEndpointPolicy::default();
        let ok = validate_outbound_endpoint_with_resolver(
            "https://oss-cn-hangzhou.aliyuncs.com/",
            &default_policy,
            |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(47, 110, 1, 1)),
                    port,
                )])
            },
        )
        .unwrap();
        assert_eq!(ok.normalized_url, "https://oss-cn-hangzhou.aliyuncs.com");
        assert!(!ok.allowlisted_private);

        let private_policy = OutboundEndpointPolicy {
            allowed_private_endpoints: vec![
                "minio.internal:9000".to_owned(),
                "*.vpc.aliyuncs.com".to_owned(),
            ],
            allow_http_for_allowlisted: true,
        };
        let minio = validate_outbound_endpoint_with_resolver(
            "http://minio.internal:9000",
            &private_policy,
            |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(10, 10, 0, 12)),
                    port,
                )])
            },
        )
        .unwrap();
        assert!(minio.allowlisted_private);
        assert_eq!(minio.port, 9000);

        let vpc_oss = validate_outbound_endpoint_with_resolver(
            "https://oss-cn-shanghai.vpc.aliyuncs.com",
            &private_policy,
            |_, port| {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(100, 118, 1, 2)),
                    port,
                )])
            },
        )
        .unwrap();
        assert!(vpc_oss.allowlisted_private);
    }
}
