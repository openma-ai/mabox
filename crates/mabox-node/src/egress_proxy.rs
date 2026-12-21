//! Shared host-side egress proxy policy compilation and hot-reload helpers
//! across all `mabox-node` runtime backends.
//!
//! All upstream proxy credentials (`username_secret_ref`, `password_secret_ref`,
//! `extra_header_secret_refs`, `client_key_secret_ref`) are resolved strictly
//! into host `mabox-proxy` memory and are NEVER exposed in guest environment
//! variables, guest config files, VM checkpoints, or audit logs.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, OnceLock};

use mabox_control::{NetworkAction, NetworkPolicy, SandboxPolicy, UpstreamProxyPolicy};
use mabox_core::SandboxId;
use mabox_proxy::{
    AuditCallback, EgressProxyPolicy, EgressProxyServer, ProxySecretBinding, ProxyServerHandle,
    SharedTransparentConfig, SharedTransparentEgressServer, UpstreamProxyConfig,
};

use crate::engine_kit::TransparentEgressPorts;
use crate::secret_resolver::SecretResolver;

/// High-16-bit Linux `fwmark` (`"MB"` = `0x4d42`) stamped by `nftables tproxy`
/// rules so low 16 bits remain free for host operators.
pub const MABOX_TPROXY_FWMARK: u32 = 0x4d42_0000;
/// Bitmask for [`MABOX_TPROXY_FWMARK`].
pub const MABOX_TPROXY_FWMARK_MASK: u32 = 0xffff_0000;
/// Dedicated Linux policy routing table ID delivering `TPROXY`-marked packets
/// locally (`ip route replace local 0.0.0.0/0 dev lo table 109`).
pub const MABOX_TPROXY_ROUTE_TABLE: u32 = 109;

fn global_live_tproxy_server() -> &'static Mutex<Option<Arc<SharedTransparentEgressServer>>> {
    static SERVER: OnceLock<Mutex<Option<Arc<SharedTransparentEgressServer>>>> = OnceLock::new();
    SERVER.get_or_init(|| Mutex::new(None))
}

#[cfg(target_os = "linux")]
fn ensure_linux_tproxy_policy_routing() -> Result<(), String> {
    ensure_linux_tproxy_policy_routing_with_cmd("ip")
}

#[cfg(target_os = "linux")]
fn ensure_linux_tproxy_policy_routing_with_cmd(ip_bin: &str) -> Result<(), String> {
    use std::process::Command;

    let fwmark_spec = format!("{MABOX_TPROXY_FWMARK:#x}/{MABOX_TPROXY_FWMARK_MASK:#x}");
    let table_str = MABOX_TPROXY_ROUTE_TABLE.to_string();

    let list_out = Command::new(ip_bin)
        .args(["-4", "rule", "list"])
        .output()
        .map_err(|err| format!("failed to run `ip -4 rule list` for TPROXY routing: {err}"))?;
    if !list_out.status.success() {
        return Err(format!(
            "`ip -4 rule list` failed: {}",
            String::from_utf8_lossy(&list_out.stderr).trim()
        ));
    }
    let existing = String::from_utf8_lossy(&list_out.stdout).to_ascii_lowercase();
    let expected_mark = format!("fwmark {MABOX_TPROXY_FWMARK:#x}/{MABOX_TPROXY_FWMARK_MASK:#x}");
    let expected_lookup = format!("lookup {MABOX_TPROXY_ROUTE_TABLE}");
    let rule_present = existing
        .lines()
        .any(|line| line.contains(&expected_mark) && line.contains(&expected_lookup));

    if !rule_present {
        let add_rule = Command::new(ip_bin)
            .args([
                "-4",
                "rule",
                "add",
                "fwmark",
                &fwmark_spec,
                "lookup",
                &table_str,
            ])
            .output()
            .map_err(|err| format!("failed to run `ip -4 rule add` for TPROXY routing: {err}"))?;
        if !add_rule.status.success() {
            return Err(format!(
                "`ip -4 rule add fwmark {fwmark_spec} lookup {table_str}` failed: {}",
                String::from_utf8_lossy(&add_rule.stderr).trim()
            ));
        }
    }

    let add_route = Command::new(ip_bin)
        .args([
            "-4",
            "route",
            "replace",
            "local",
            "0.0.0.0/0",
            "dev",
            "lo",
            "table",
            &table_str,
        ])
        .output()
        .map_err(|err| format!("failed to run `ip -4 route replace` for TPROXY routing: {err}"))?;
    if !add_route.status.success() {
        return Err(format!(
            "`ip -4 route replace local 0.0.0.0/0 dev lo table {table_str}` failed: {}",
            String::from_utf8_lossy(&add_route.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn ensure_linux_tproxy_policy_routing() -> Result<(), String> {
    Err("Linux TPROXY policy routing is only supported on Linux".to_owned())
}

fn get_or_init_live_tproxy_server() -> Result<Arc<SharedTransparentEgressServer>, String> {
    let mut guard = global_live_tproxy_server()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = guard.as_ref() {
        return Ok(Arc::clone(existing));
    }
    ensure_linux_tproxy_policy_routing()?;
    let spawned = Arc::new(
        SharedTransparentEgressServer::spawn(SharedTransparentConfig {
            tproxy_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            tproxy_port: 0,
            dns_bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            dns_port: 0,
            enable_ip_transparent: true,
        })
        .map_err(|err| format!("spawn host-wide TPROXY transparent server: {err}"))?,
    );
    *guard = Some(Arc::clone(&spawned));
    Ok(spawned)
}

/// Ensures the host-wide live Linux `IP_TRANSPARENT` (`TPROXY`) server and
/// policy routing table are active, returning its fixed host ports so callers
/// can render slot `nftables` rules in one pass before registering `sandbox_ip`.
///
/// # Errors
///
/// Returns an error if Linux policy routing or `IP_TRANSPARENT` binding fails.
pub(crate) fn ensure_live_tproxy_ports() -> Result<TransparentEgressPorts, String> {
    let server = get_or_init_live_tproxy_server()?;
    let addrs = server.addrs();
    Ok(TransparentEgressPorts {
        dns_port: addrs.dns_addr.port(),
        tproxy_port: addrs.tproxy_addr.port(),
        fwmark: MABOX_TPROXY_FWMARK,
        route_table: MABOX_TPROXY_ROUTE_TABLE,
    })
}

/// Registers a sandbox for pure transparent L7 egress interception (zero
/// `HTTP_PROXY` / `HTTPS_PROXY` env vars; arbitrary TCP ports via first-byte
/// protocol sniffing + SNI zero-CA passthrough / on-demand secret MITM).
///
/// - On live Linux (`live_linux_tproxy == true`): uses a single process-wide
///   shared [`SharedTransparentEgressServer`] (`IP_TRANSPARENT` TCP listener on
///   `127.0.0.1:<port>` + shared managed DNS on `0.0.0.0:<port>` + idempotent
///   Linux policy routing table 109), multiplexing all Firecracker / `crun` /
///   `gVisor` sandboxes by `sandbox_ip` with O(1) host sockets.
/// - In `DryRun` / non-Linux mode (`live_linux_tproxy == false`): spawns an
///   isolated loopback transparent listener on `127.0.0.1:0` exercising the
///   exact same unified first-byte-sniffing HTTP/TLS/DNS engine.
///
/// # Errors
///
/// Returns an error if Linux policy routing, `IP_TRANSPARENT` socket binding,
/// CA generation, or policy compilation fails.
pub(crate) fn register_transparent_sandbox(
    live_linux_tproxy: bool,
    sandbox_ip: IpAddr,
    policy: EgressProxyPolicy,
    audit: Option<AuditCallback>,
) -> Result<(ProxyServerHandle, TransparentEgressPorts), String> {
    if live_linux_tproxy {
        let server = get_or_init_live_tproxy_server()?;
        let handle = server
            .register_sandbox(sandbox_ip, policy, audit)
            .map_err(|err| format!("register sandbox {sandbox_ip} on host TPROXY server: {err}"))?;
        let addrs = server.addrs();
        let ports = TransparentEgressPorts {
            dns_port: addrs.dns_addr.port(),
            tproxy_port: addrs.tproxy_addr.port(),
            fwmark: MABOX_TPROXY_FWMARK,
            route_table: MABOX_TPROXY_ROUTE_TABLE,
        };
        return Ok((handle, ports));
    }

    let handle =
        EgressProxyServer::spawn_transparent(IpAddr::V4(Ipv4Addr::LOCALHOST), policy, audit)
            .map_err(|err| format!("spawn loopback transparent L7 egress proxy: {err}"))?;
    let addrs = handle
        .transparent_addrs()
        .ok_or_else(|| "transparent proxy handle missing listener addresses".to_owned())?;
    let ports = TransparentEgressPorts {
        dns_port: addrs.dns_addr.port(),
        tproxy_port: addrs.tproxy_addr.port(),
        fwmark: MABOX_TPROXY_FWMARK,
        route_table: MABOX_TPROXY_ROUTE_TABLE,
    };
    Ok((handle, ports))
}

/// Resolves a secret reference for `mabox-proxy` placeholder injection or upstream
/// proxy credentials via [`SecretResolver`], keeping plaintext strictly in host RAM.
///
/// # Errors
///
/// Returns a redacted error message if URI parsing, tenant scoping, or secret
/// retrieval fails.
pub(crate) fn resolve_proxy_secret(
    resolver: &SecretResolver,
    secret_overrides: &BTreeMap<String, String>,
    secret_ref: &str,
    alias: &str,
    tenant: Option<&str>,
) -> Result<String, String> {
    resolver
        .resolve_string(secret_ref, secret_overrides, Some(alias), tenant)
        .map_err(|err| format!("secret {alias} ({secret_ref}): {err}"))
}

/// Returns `true` when `policy` requires spawning the host-side `mabox-proxy`
/// egress daemon for secret injection, host filtering, or upstream proxy chaining.
///
/// Note: `policy.network.allow_private_ips` controls whether private RFC1918 /
/// loopback destinations are allowed when an egress proxy or L3 firewall is active;
/// it MUST NOT by itself force the built-in proxy to activate (Issue #286).
#[must_use]
pub(crate) fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
    !policy.secrets.is_empty()
        || !policy.network.allowed_hosts.is_empty()
        || !policy.network.blocked_hosts.is_empty()
        || policy.network.upstream_proxy.is_some()
}

/// Returns `true` when `policy` requires TLS MITM interception and therefore
/// needs the ephemeral proxy CA certificate injected into the guest trust store
/// (e.g. secret placeholder replacement). Pure domain allowlist/blocklist/audit
/// rules use SNI / CONNECT passthrough and do NOT inject a custom CA (Issue #286).
#[must_use]
pub(crate) fn policy_requires_mitm_ca(policy: &SandboxPolicy) -> bool {
    !policy.secrets.is_empty()
}

/// Resolves a durable [`UpstreamProxyPolicy`] (containing only secret references)
/// into a host-memory [`UpstreamProxyConfig`] bound to `sandbox_id`.
///
/// # Errors
///
/// Returns an error message when any referenced secret cannot be resolved or the
/// resulting upstream proxy configuration fails validation.
pub(crate) fn resolve_upstream_proxy_config<F>(
    sandbox_id: &SandboxId,
    policy: &UpstreamProxyPolicy,
    mut resolve_secret: F,
) -> Result<UpstreamProxyConfig, String>
where
    F: FnMut(&str, &str) -> Result<String, String>,
{
    let username = match &policy.username_secret_ref {
        Some(secret_ref) => Some(resolve_secret(secret_ref, "upstream_proxy.username")?),
        None => policy.username.clone(),
    };
    let password = match &policy.password_secret_ref {
        Some(secret_ref) => Some(resolve_secret(secret_ref, "upstream_proxy.password")?),
        None => None,
    };

    let mut extra_headers = policy.extra_headers.clone();
    for (header_name, secret_ref) in &policy.extra_header_secret_refs {
        let label = format!("upstream_proxy.extra_headers[{header_name}]");
        let resolved = resolve_secret(secret_ref, &label)?;
        extra_headers.insert(header_name.clone(), resolved);
    }

    let client_key_pem = match &policy.client_key_secret_ref {
        Some(secret_ref) => Some(resolve_secret(secret_ref, "upstream_proxy.client_key")?),
        None => None,
    };

    let cfg = UpstreamProxyConfig {
        endpoint: policy.endpoint.clone(),
        route_id: policy.route_id.clone(),
        username,
        password,
        extra_headers,
        sandbox_id: Some(sandbox_id.as_str().to_owned()),
        session_key: policy.session_key.clone(),
        bypass_hosts: policy.bypass_hosts.clone(),
        extra_ca_pem: policy.extra_ca_pem.clone(),
        client_cert_pem: policy.client_cert_pem.clone(),
        client_key_pem,
        allowed_private_upstreams: policy.allowed_private_upstreams.clone(),
    };
    cfg.validate().map_err(|err| err.to_string())?;
    Ok(cfg)
}

/// Builds a compiled host-side [`EgressProxyPolicy`] plus guest-visible
/// secret placeholder environment variables (NEVER plaintext secrets or upstream
/// proxy credentials).
///
/// # Errors
///
/// Returns an error message when secret binding validation, secret resolution,
/// or upstream proxy configuration fails.
pub(crate) fn build_egress_proxy_policy<F>(
    sandbox_id: &SandboxId,
    policy: &SandboxPolicy,
    extra_upstream_ca_pem: Option<String>,
    dns_overrides: BTreeMap<String, IpAddr>,
    mut resolve_secret: F,
) -> Result<(EgressProxyPolicy, BTreeMap<String, String>), String>
where
    F: FnMut(&str, &str) -> Result<String, String>,
{
    let mut secret_placeholder_env = BTreeMap::new();
    let mut proxy_secrets = Vec::with_capacity(policy.secrets.len());
    for binding in &policy.secrets {
        if binding.env_name.is_empty() || binding.placeholder.is_empty() {
            return Err("secret binding requires non-empty env_name and placeholder".to_owned());
        }
        if binding.allowed_hosts.is_empty() {
            return Err(format!(
                "secret {} requires at least one allowed_host",
                binding.env_name
            ));
        }
        let secret_value = resolve_secret(&binding.secret_ref, &binding.env_name)?;
        secret_placeholder_env.insert(binding.env_name.clone(), binding.placeholder.clone());
        proxy_secrets.push(ProxySecretBinding {
            env_name: binding.env_name.clone(),
            placeholder: binding.placeholder.clone(),
            allowed_hosts: binding.allowed_hosts.clone(),
            secret_value,
        });
    }

    let upstream_proxy = match &policy.network.upstream_proxy {
        Some(upstream) => Some(resolve_upstream_proxy_config(
            sandbox_id,
            upstream,
            &mut resolve_secret,
        )?),
        None => None,
    };

    let default_allow = policy.network.default_egress == NetworkAction::Allow
        && policy.network.allowed_hosts.is_empty();
    let proxy_policy = EgressProxyPolicy {
        default_allow,
        allowed_hosts: policy.network.allowed_hosts.clone(),
        blocked_hosts: policy.network.blocked_hosts.clone(),
        allow_private_ips: policy.network.allow_private_ips,
        allow_plaintext_secret_injection: false,
        mitm_all_allowed_https: false,
        secrets: proxy_secrets,
        extra_upstream_ca_pem,
        dns_overrides,
        upstream_proxy,
        ..EgressProxyPolicy::default()
    };

    Ok((proxy_policy, secret_placeholder_env))
}

/// Hot-reloads an active [`ProxyServerHandle`] with an updated [`NetworkPolicy`]
/// while preserving existing secret bindings and host TLS/DNS settings.
///
/// Returns anonymized `(upstream_route_id, upstream_proxy_host)` metadata on success.
///
/// # Errors
///
/// Returns an error message when secret resolution, upstream validation, or
/// TLS configuration fails.
pub(crate) fn hot_reload_proxy_handle<F>(
    sandbox_id: &SandboxId,
    handle: &ProxyServerHandle,
    network: &NetworkPolicy,
    drain_active: bool,
    resolve_secret: F,
) -> Result<(Option<String>, Option<String>), String>
where
    F: FnMut(&str, &str) -> Result<String, String>,
{
    let mut next = handle.policy();
    next.default_allow =
        network.default_egress == NetworkAction::Allow && network.allowed_hosts.is_empty();
    next.allowed_hosts.clone_from(&network.allowed_hosts);
    next.blocked_hosts.clone_from(&network.blocked_hosts);
    next.allow_private_ips = network.allow_private_ips;
    next.upstream_proxy = match &network.upstream_proxy {
        Some(upstream) => Some(resolve_upstream_proxy_config(
            sandbox_id,
            upstream,
            resolve_secret,
        )?),
        None => None,
    };

    handle
        .update_policy_with_drain(next, drain_active)
        .map_err(|err| err.to_string())?;

    let (route_id, proxy_host) = match handle.upstream_route_info() {
        Some((rid, host)) => (rid, Some(host)),
        None => (None, None),
    };
    Ok((route_id, proxy_host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    use mabox_control::SecretBinding;
    use mabox_proxy::EgressProxyServer;

    #[test]
    fn policy_uses_builtin_proxy_activates_when_only_upstream_proxy_is_configured() {
        let mut policy = SandboxPolicy::default();
        assert!(!policy_uses_builtin_proxy(&policy));
        assert!(!policy_requires_mitm_ca(&policy));

        // Issue #286: allow_private_ips alone MUST NOT activate the built-in MITM proxy.
        policy.network.allow_private_ips = true;
        assert!(!policy_uses_builtin_proxy(&policy));
        assert!(!policy_requires_mitm_ca(&policy));

        policy.network.allow_private_ips = false;
        policy.network.upstream_proxy = Some(UpstreamProxyPolicy {
            endpoint: "socks5h://res.vendor.example:1080".to_owned(),
            ..UpstreamProxyPolicy::default()
        });
        assert!(policy_uses_builtin_proxy(&policy));
        assert!(!policy_requires_mitm_ca(&policy));
    }

    #[test]
    fn policy_requires_mitm_ca_only_when_secrets_configured() {
        let mut policy = SandboxPolicy::default();
        policy.network.allowed_hosts = vec!["api.github.com".to_owned()];
        assert!(policy_uses_builtin_proxy(&policy));
        assert!(!policy_requires_mitm_ca(&policy));

        policy.secrets.push(SecretBinding {
            env_name: "GH_TOKEN".to_owned(),
            secret_ref: "env://GH_TOKEN".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.github.com".to_owned()],
        });
        assert!(policy_requires_mitm_ca(&policy));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn build_and_hot_reload_resolve_secrets_strictly_on_host_without_guest_env_leaks() {
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "vault://proxy/user".to_owned(),
            "acct-secret-{session_key}".to_owned(),
        );
        overrides.insert(
            "vault://proxy/pass".to_owned(),
            "SUPER_SECRET_UPSTREAM_PASS".to_owned(),
        );
        overrides.insert(
            "vault://proxy/bearer".to_owned(),
            "Bearer TOP_SECRET_PROXY_BEARER".to_owned(),
        );
        overrides.insert("vault://gh".to_owned(), "ghp_REAL_GH_KEY".to_owned());

        let mut policy = SandboxPolicy {
            network: NetworkPolicy {
                default_egress: NetworkAction::Allow,
                upstream_proxy: Some(UpstreamProxyPolicy {
                    endpoint: "http://proxy.vendor.example:8080".to_owned(),
                    route_id: Some("pool-a".to_owned()),
                    username_secret_ref: Some("vault://proxy/user".to_owned()),
                    password_secret_ref: Some("vault://proxy/pass".to_owned()),
                    extra_header_secret_refs: BTreeMap::from([(
                        "Proxy-Authorization".to_owned(),
                        "vault://proxy/bearer".to_owned(),
                    )]),
                    session_key: Some("sticky-initial".to_owned()),
                    bypass_hosts: vec!["*.direct.internal".to_owned()],
                    ..UpstreamProxyPolicy::default()
                }),
                ..NetworkPolicy::default()
            },
            secrets: vec![SecretBinding {
                env_name: "GITHUB_TOKEN".to_owned(),
                placeholder: "mabox_ph_gh_1".to_owned(),
                allowed_hosts: vec!["api.github.com".to_owned()],
                secret_ref: "vault://gh".to_owned(),
            }],
            ..SandboxPolicy::default()
        };
        policy.ensure_secret_placeholders();

        let sb_id = SandboxId::new("sb-host-only").unwrap();
        let (compiled, guest_env) = build_egress_proxy_policy(
            &sb_id,
            &policy,
            None,
            BTreeMap::new(),
            |secret_ref, _label| {
                overrides
                    .get(secret_ref)
                    .cloned()
                    .ok_or_else(|| format!("missing {secret_ref}"))
            },
        )
        .expect("build policy");

        // Guest env MUST contain ONLY secret placeholders and ZERO upstream credentials/URLs!
        assert_eq!(
            guest_env.get("GITHUB_TOKEN").map(String::as_str),
            Some("mabox_ph_gh_1")
        );
        assert_eq!(guest_env.len(), 1);
        let env_dump = format!("{guest_env:?}");
        assert!(!env_dump.contains("SUPER_SECRET_UPSTREAM_PASS"));
        assert!(!env_dump.contains("TOP_SECRET_PROXY_BEARER"));
        assert!(!env_dump.contains("acct-secret"));
        assert!(!env_dump.contains("sticky-initial"));
        assert!(!env_dump.contains("proxy.vendor.example"));

        let upstream = compiled.upstream_proxy.as_ref().expect("upstream resolved");
        assert_eq!(upstream.sandbox_id.as_deref(), Some("sb-host-only"));
        assert_eq!(upstream.session_key.as_deref(), Some("sticky-initial"));
        assert_eq!(
            upstream.password.as_deref(),
            Some("SUPER_SECRET_UPSTREAM_PASS")
        );

        // Live hot-reload preserves existing `secrets` and swaps upstream route + session_key!
        let mut handle =
            EgressProxyServer::spawn_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), compiled, None)
                .expect("spawn proxy");
        assert_eq!(
            handle.upstream_route_info(),
            Some((
                Some("pool-a".to_owned()),
                "http://proxy.vendor.example:8080".to_owned()
            ))
        );

        let rotated_net = NetworkPolicy {
            default_egress: NetworkAction::Allow,
            upstream_proxy: Some(UpstreamProxyPolicy {
                endpoint: "socks5h://gw2.vendor.example:1080".to_owned(),
                route_id: Some("pool-b".to_owned()),
                username_secret_ref: Some("vault://proxy/user".to_owned()),
                password_secret_ref: Some("vault://proxy/pass".to_owned()),
                session_key: Some("sticky-rotated".to_owned()),
                ..UpstreamProxyPolicy::default()
            }),
            ..NetworkPolicy::default()
        };
        let (route_id, proxy_host) =
            hot_reload_proxy_handle(&sb_id, &handle, &rotated_net, true, |secret_ref, _| {
                overrides
                    .get(secret_ref)
                    .cloned()
                    .ok_or_else(|| format!("missing {secret_ref}"))
            })
            .expect("hot reload");
        assert_eq!(route_id.as_deref(), Some("pool-b"));
        assert_eq!(
            proxy_host.as_deref(),
            Some("socks5h://gw2.vendor.example:1080")
        );
        // Secret bindings survived rotation intact!
        assert_eq!(handle.policy().secrets.len(), 1);
        assert_eq!(handle.policy().secrets[0].env_name, "GITHUB_TOKEN");

        handle.shutdown();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn egress_proxy_resolves_vault_gcp_and_aws_sm_with_tenant_isolation() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        use crate::secret_resolver::{SecretBytes, SecretResolver, SecretResolverConfig};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock secret server");
        let addr = listener.local_addr().expect("local addr");
        let gcp_b64 = mabox_oci::base64_encode(b"gcp_real_proxy_pass");
        let srv = thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("");
                let body = if first_line.contains("/v1/secret/data/tenant-a/gh") {
                    serde_json::json!({
                        "data": {
                            "data": { "token": "vault_ghp_real_secret" },
                            "metadata": { "version": 1, "destroyed": false, "deletion_time": "" }
                        }
                    })
                    .to_string()
                } else if first_line
                    .contains("/v1/projects/p1/secrets/tenant-a-proxy/versions/latest:access")
                {
                    serde_json::json!({ "payload": { "data": gcp_b64 } }).to_string()
                } else {
                    serde_json::json!({ "SecretString": r#"{"user":"aws_proxy_user"}"# })
                        .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let cfg = SecretResolverConfig {
            vault_addr: Some(format!("http://{addr}")),
            vault_token: Some(SecretBytes::from_string("hvs.proxy-test".to_owned())),
            gcp_secret_api_base: format!("http://{addr}"),
            gcp_secret_api_base_explicit: true,
            gcp_secret_token: Some(SecretBytes::from_string("ya29.proxy-test".to_owned())),
            aws_sm_endpoint: Some(format!("http://{addr}")),
            aws_region: Some("us-east-1".to_owned()),
            aws_access_key_id: Some("AKIAPROXY".to_owned()),
            aws_secret_access_key: Some(SecretBytes::from_string("SECRETPROXY".to_owned())),
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        let mut policy = SandboxPolicy {
            network: NetworkPolicy {
                default_egress: NetworkAction::Allow,
                upstream_proxy: Some(UpstreamProxyPolicy {
                    endpoint: "http://proxy.vendor.example:8080".to_owned(),
                    username_secret_ref: Some("aws-sm://tenant-a/proxy#user".to_owned()),
                    password_secret_ref: Some("gcp://p1/tenant-a-proxy".to_owned()),
                    ..UpstreamProxyPolicy::default()
                }),
                ..NetworkPolicy::default()
            },
            secrets: vec![SecretBinding {
                env_name: "GITHUB_TOKEN".to_owned(),
                placeholder: "mabox_ph_gh_ext".to_owned(),
                allowed_hosts: vec!["api.github.com".to_owned()],
                secret_ref: "vault://secret/tenant-a/gh#token".to_owned(),
            }],
            ..SandboxPolicy::default()
        };
        policy
            .labels
            .insert("mabox.tenant".to_owned(), "tenant-a".to_owned());
        let overrides = BTreeMap::new();
        let sb_id = SandboxId::new("sb-ext-proxy").unwrap();
        let tenant = policy.labels.get("mabox.tenant").map(String::as_str);

        let (compiled, guest_env) = build_egress_proxy_policy(
            &sb_id,
            &policy,
            None,
            BTreeMap::new(),
            |secret_ref, label| {
                resolve_proxy_secret(&resolver, &overrides, secret_ref, label, tenant)
            },
        )
        .expect("build proxy policy with external resolvers");

        // Plaintext stays strictly in host-side compiled policy, NEVER in guest env!
        assert_eq!(
            guest_env.get("GITHUB_TOKEN").map(String::as_str),
            Some("mabox_ph_gh_ext")
        );
        assert!(!format!("{guest_env:?}").contains("vault_ghp_real_secret"));
        assert!(!format!("{guest_env:?}").contains("gcp_real_proxy_pass"));
        assert!(!format!("{guest_env:?}").contains("aws_proxy_user"));
        assert_eq!(compiled.secrets[0].secret_value, "vault_ghp_real_secret");
        let upstream = compiled.upstream_proxy.as_ref().expect("upstream");
        assert_eq!(upstream.username.as_deref(), Some("aws_proxy_user"));
        assert_eq!(upstream.password.as_deref(), Some("gcp_real_proxy_pass"));

        // Cross-tenant secret ref in proxy binding is rejected deterministically!
        let mut bad_policy = policy;
        bad_policy.secrets[0].secret_ref = "vault://secret/tenant-b/gh#token".to_owned();
        let err = build_egress_proxy_policy(
            &sb_id,
            &bad_policy,
            None,
            BTreeMap::new(),
            |secret_ref, label| {
                resolve_proxy_secret(&resolver, &overrides, secret_ref, label, Some("tenant-a"))
            },
        )
        .unwrap_err();
        assert!(err.contains("tenant secret isolation violation"));

        srv.join().expect("mock server");
    }

    #[test]
    fn global_tproxy_server_singleton_and_loopback_registration() {
        assert!(
            std::ptr::eq(global_live_tproxy_server(), global_live_tproxy_server()),
            "global_live_tproxy_server must return a single process-wide Mutex"
        );

        let mut blocked_only = SandboxPolicy::default();
        blocked_only.network.blocked_hosts = vec!["evil.example".to_owned()];
        assert!(policy_uses_builtin_proxy(&blocked_only));
        assert!(!policy_requires_mitm_ca(&blocked_only));

        let (mut handle, ports) = register_transparent_sandbox(
            false,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            EgressProxyPolicy::default(),
            None,
        )
        .expect("spawn loopback transparent proxy");
        assert!(ports.dns_port > 0);
        assert!(ports.tproxy_port > 0);
        assert_eq!(ports.fwmark, MABOX_TPROXY_FWMARK);
        assert_eq!(ports.route_table, MABOX_TPROXY_ROUTE_TABLE);
        assert!(handle.transparent_addrs().is_some());
        handle.shutdown();
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_tproxy_policy_routing_fails_closed() {
        let err = ensure_linux_tproxy_policy_routing().expect_err("non-linux must fail closed");
        assert!(err.contains("Linux"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn linux_tproxy_policy_routing_handles_rule_matching_and_errors() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir =
            std::env::temp_dir().join(format!("mabox-tproxy-route-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let write_mock_ip = |name: &str, body: &str| -> String {
            let path = dir.join(name);
            std::fs::write(&path, body).expect("write mock ip");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            path.to_string_lossy().into_owned()
        };

        // 1. `ip -4 rule list` failure must surface Err.
        let ip_list_fail = write_mock_ip(
            "ip-list-fail.sh",
            "#!/bin/sh\necho 'list denied' >&2\nexit 1\n",
        );
        let err = ensure_linux_tproxy_policy_routing_with_cmd(&ip_list_fail)
            .expect_err("rule list failure must error");
        assert!(err.contains("rule list"));

        // 2. Partial-match lines (mark without table 109, table 109 without mark) MUST
        //    NOT satisfy `rule_present` (`&&`, not `||`) and MUST invoke `rule add` + `route replace`.
        let log_partial = dir.join("partial.log");
        let ip_partial = write_mock_ip(
            "ip-partial.sh",
            &format!(
                "#!/bin/sh\n\
                 echo \"$*\" >> '{}'\n\
                 if [ \"$2\" = \"rule\" ] && [ \"$3\" = \"list\" ]; then\n\
                   echo '100: from all fwmark 0x4d420000/0xffff0000 lookup 200'\n\
                   echo '101: from all fwmark 0x00010000/0xffff0000 lookup 109'\n\
                   exit 0\n\
                 fi\n\
                 exit 0\n",
                log_partial.display()
            ),
        );
        ensure_linux_tproxy_policy_routing_with_cmd(&ip_partial)
            .expect("partial lines must install rule + route");
        let calls = std::fs::read_to_string(&log_partial).expect("read partial log");
        assert!(
            calls.contains("-4 rule add fwmark 0x4d420000/0xffff0000 lookup 109"),
            "missing exact rule must trigger rule add: {calls}"
        );
        assert!(
            calls.contains("-4 route replace local 0.0.0.0/0 dev lo table 109"),
            "must install local TPROXY route: {calls}"
        );

        // 3. Exact existing rule MUST skip `rule add` and only run `route replace`.
        let log_present = dir.join("present.log");
        let ip_present = write_mock_ip(
            "ip-present.sh",
            &format!(
                "#!/bin/sh\n\
                 echo \"$*\" >> '{}'\n\
                 if [ \"$2\" = \"rule\" ] && [ \"$3\" = \"list\" ]; then\n\
                   echo '100: from all fwmark 0x4d420000/0xffff0000 lookup 109'\n\
                   exit 0\n\
                 fi\n\
                 if [ \"$2\" = \"rule\" ] && [ \"$3\" = \"add\" ]; then\n\
                   echo 'duplicate rule add' >&2\n\
                   exit 9\n\
                 fi\n\
                 exit 0\n",
                log_present.display()
            ),
        );
        ensure_linux_tproxy_policy_routing_with_cmd(&ip_present)
            .expect("existing rule must skip duplicate rule add");
        let present_calls = std::fs::read_to_string(&log_present).expect("read present log");
        assert!(!present_calls.contains("rule add"));
        assert!(present_calls.contains("route replace local 0.0.0.0/0 dev lo table 109"));

        // 4. `ip -4 rule add` failure must surface Err.
        let ip_add_fail = write_mock_ip(
            "ip-add-fail.sh",
            "#!/bin/sh\n\
             if [ \"$2\" = \"rule\" ] && [ \"$3\" = \"list\" ]; then exit 0; fi\n\
             if [ \"$2\" = \"rule\" ] && [ \"$3\" = \"add\" ]; then echo 'eperm' >&2; exit 1; fi\n\
             exit 0\n",
        );
        let err = ensure_linux_tproxy_policy_routing_with_cmd(&ip_add_fail)
            .expect_err("rule add failure must error");
        assert!(err.contains("rule add"));

        // 5. `ip -4 route replace` failure must surface Err.
        let ip_route_fail = write_mock_ip(
            "ip-route-fail.sh",
            "#!/bin/sh\n\
             if [ \"$2\" = \"route\" ] && [ \"$3\" = \"replace\" ]; then echo 'route err' >&2; exit 1; fi\n\
             exit 0\n",
        );
        let err = ensure_linux_tproxy_policy_routing_with_cmd(&ip_route_fail)
            .expect_err("route replace failure must error");
        assert!(err.contains("route replace"));

        // 6. On unprivileged Linux runners (non-root), the default `ip` invocation fails closed
        //    without mutating host routing tables.
        let uid = std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
        if uid.as_deref() != Some("0") {
            assert!(
                ensure_linux_tproxy_policy_routing().is_err(),
                "unprivileged Linux host cannot mutate policy routing table 109"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
