//! Shared host-side egress proxy policy compilation and hot-reload helpers
//! across all `mabox-node` runtime backends.
//!
//! All upstream proxy credentials (`username_secret_ref`, `password_secret_ref`,
//! `extra_header_secret_refs`, `client_key_secret_ref`) are resolved strictly
//! into host `mabox-proxy` memory and are NEVER exposed in guest environment
//! variables, guest config files, VM checkpoints, or audit logs.

use std::collections::BTreeMap;
use std::net::IpAddr;

use mabox_control::{NetworkAction, NetworkPolicy, SandboxPolicy, UpstreamProxyPolicy};
use mabox_core::SandboxId;
use mabox_proxy::{EgressProxyPolicy, ProxySecretBinding, ProxyServerHandle, UpstreamProxyConfig};

/// Returns `true` when `policy` requires spawning the host-side `mabox-proxy`
/// egress daemon for secret injection, host filtering, or upstream proxy chaining.
#[must_use]
pub(crate) fn policy_uses_builtin_proxy(policy: &SandboxPolicy) -> bool {
    !policy.secrets.is_empty()
        || !policy.network.allowed_hosts.is_empty()
        || !policy.network.blocked_hosts.is_empty()
        || policy.network.upstream_proxy.is_some()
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

        policy.network.upstream_proxy = Some(UpstreamProxyPolicy {
            endpoint: "socks5h://res.vendor.example:1080".to_owned(),
            ..UpstreamProxyPolicy::default()
        });
        assert!(policy_uses_builtin_proxy(&policy));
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
}
