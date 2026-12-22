//! Pool-local zero-lock Edge Ingress Proxy binary (`mabox-edge-proxy`).
//!
//! Co-located in the same cloud and region as a KVM worker pool, accepting
//! outbound reverse tunnels (`MABOX_EDGE_TUNNEL_ADDR`) from private-subnet
//! `mabox-node-agent` hosts and routing public wildcard HTTP/1.1, WebSocket,
//! KasmVNC/noVNC, PTY, and `CONNECT` TCP streams (`MABOX_EDGE_PUBLIC_ADDR`).

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_proxy::edge_proxy::{
    EdgeControlTlsOptions, EdgeProxyConfig, EdgeProxyHandle, EdgeRegistrationConfig,
    HttpControlRouteResolver,
};
use mabox_proxy::preview_token::DEFAULT_POOL_ID;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

#[derive(Default)]
struct EdgeLogVisitor {
    fields: BTreeMap<String, serde_json::Value>,
}

impl Visit for EdgeLogVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), serde_json::Value::from(value));
    }
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), serde_json::Value::from(value));
    }
    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), serde_json::Value::from(value));
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields.insert(
            field.name().to_owned(),
            serde_json::Value::String(value.to_owned()),
        );
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields.insert(
            field.name().to_owned(),
            serde_json::Value::String(format!("{value:?}")),
        );
    }
}

struct EdgeLogLayer {
    json: bool,
    max_level: Level,
}

impl<S> Layer<S> for EdgeLogLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() > self.max_level {
            return;
        }
        let mut visitor = EdgeLogVisitor::default();
        event.record(&mut visitor);
        let message = visitor
            .fields
            .remove("message")
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let line = if self.json {
            let mut obj = serde_json::Map::new();
            obj.insert("ts_unix_ms".to_owned(), serde_json::Value::from(ts_ms));
            obj.insert(
                "level".to_owned(),
                serde_json::Value::String(meta.level().to_string()),
            );
            obj.insert(
                "service".to_owned(),
                serde_json::Value::String("mabox-edge-proxy".to_owned()),
            );
            obj.insert(
                "target".to_owned(),
                serde_json::Value::String(meta.target().to_owned()),
            );
            obj.insert("message".to_owned(), serde_json::Value::String(message));
            for (k, v) in visitor.fields {
                obj.insert(k, v);
            }
            serde_json::to_string(&serde_json::Value::Object(obj)).unwrap_or_default()
        } else {
            let mut out = format!(
                "{} [mabox-edge-proxy] {}: {message}",
                meta.level(),
                meta.target()
            );
            for (k, v) in visitor.fields {
                match v {
                    serde_json::Value::String(s) => {
                        let _ = write!(out, " {k}={s}");
                    }
                    other => {
                        let _ = write!(out, " {k}={other}");
                    }
                }
            }
            out
        };
        let mut stderr = io::stderr().lock();
        let _ = writeln!(stderr, "{line}");
    }
}

fn init_edge_tracing() {
    let json = env_non_empty("MABOX_LOG_FORMAT")
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "json" | "ndjson"));
    let max_level = match env_non_empty("MABOX_LOG")
        .or_else(|| env_non_empty("RUST_LOG"))
        .unwrap_or_else(|| "info".to_owned())
        .to_ascii_lowercase()
        .as_str()
    {
        "error" => Level::ERROR,
        "warn" | "warning" => Level::WARN,
        "debug" => Level::DEBUG,
        "trace" => Level::TRACE,
        _ => Level::INFO,
    };
    let sub = tracing_subscriber::registry().with(EdgeLogLayer { json, max_level });
    let _ = tracing::subscriber::set_global_default(sub);
}

fn env_non_empty(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn env_bool(name: &str, default: bool) -> bool {
    env_non_empty(name).map_or(default, |v| {
        matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
    })
}

fn env_port_set(name: &str) -> HashSet<u16> {
    env_non_empty(name).map_or_default(|raw| {
        raw.split(',')
            .filter_map(|p| p.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .collect()
    })
}

#[allow(clippy::too_many_lines)]
fn main() -> ExitCode {
    init_edge_tracing();
    let args: Vec<String> = env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("-h" | "--help" | "help")
    ) {
        println!(
            "mabox-edge-proxy {}\n\nUsage:\n  mabox-edge-proxy [--force]",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }
    let force_preflight = mabox_core::preflight::parse_force_flag(&args);
    let env_pairs: Vec<(String, String)> = env::vars().collect();
    let mut preflight_findings = mabox_core::preflight::evaluate_env_guards(
        &env_pairs,
        "mabox-edge-proxy",
        mabox_core::preflight::EDGE_PROXY_ENV_GUARDS,
    );
    preflight_findings.extend(
        mabox_core::preflight::probe_linux_host_network_preflight_in(std::path::Path::new(
            mabox_core::preflight::LINUX_PROC_IPV4_DIR,
        )),
    );
    match mabox_core::preflight::enforce_preflight(preflight_findings, force_preflight) {
        Ok(warnings) => {
            for warning in warnings {
                tracing::warn!(
                    code = warning.code,
                    hint = warning.hint.unwrap_or(""),
                    "{}",
                    warning.message
                );
            }
        }
        Err(err) => {
            tracing::error!("{err}");
            return ExitCode::FAILURE;
        }
    }
    let public_addr: SocketAddr = match env_non_empty("MABOX_EDGE_PUBLIC_ADDR")
        .unwrap_or_else(|| "0.0.0.0:8443".to_owned())
        .parse()
    {
        Ok(addr) => addr,
        Err(err) => {
            tracing::error!(error = %err, "invalid MABOX_EDGE_PUBLIC_ADDR");
            return ExitCode::FAILURE;
        }
    };
    let tunnel_addr: SocketAddr = match env_non_empty("MABOX_EDGE_TUNNEL_ADDR")
        .unwrap_or_else(|| "0.0.0.0:9443".to_owned())
        .parse()
    {
        Ok(addr) => addr,
        Err(err) => {
            tracing::error!(error = %err, "invalid MABOX_EDGE_TUNNEL_ADDR");
            return ExitCode::FAILURE;
        }
    };
    let metrics_bind: Option<SocketAddr> = match env_non_empty("MABOX_EDGE_METRICS_ADDR") {
        Some(raw) => match raw.parse() {
            Ok(addr) => Some(addr),
            Err(err) => {
                tracing::error!(error = %err, "invalid MABOX_EDGE_METRICS_ADDR");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let control_endpoint = env_non_empty("MABOX_CONTROL_ENDPOINT")
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
    let control_api_token = env_non_empty("MABOX_CONTROL_API_TOKEN");

    let control_tls_opts = match EdgeControlTlsOptions::from_env() {
        Ok(opts) => opts,
        Err(err) => {
            tracing::error!(error = %err, "invalid MABOX_TLS_* client configuration");
            return ExitCode::FAILURE;
        }
    };

    let resolver = match HttpControlRouteResolver::parse_with_tls(
        &control_endpoint,
        control_api_token.clone(),
        &control_tls_opts,
    ) {
        Ok(r) => Arc::new(r),
        Err(err) => {
            tracing::error!(error = %err, "invalid MABOX_CONTROL_ENDPOINT or TLS config");
            return ExitCode::FAILURE;
        }
    };

    let config = EdgeProxyConfig {
        pool: env_non_empty("MABOX_EDGE_POOL").unwrap_or_else(|| DEFAULT_POOL_ID.to_owned()),
        preview_domain: env_non_empty("MABOX_EDGE_PREVIEW_DOMAIN")
            .unwrap_or_else(|| "preview.mabox.local".to_owned()),
        preview_signing_secret: env_non_empty("MABOX_EDGE_PREVIEW_SECRET")
            .or_else(|| env_non_empty("MABOX_PREVIEW_SIGNING_SECRET")),
        control_api_token,
        node_registration_token: env_non_empty("MABOX_EDGE_TUNNEL_SECRET")
            .or_else(|| env_non_empty("MABOX_NODE_REGISTRATION_TOKEN")),
        control_registration_token: env_non_empty("MABOX_NODE_REGISTRATION_TOKEN"),
        public_ports: env_port_set("MABOX_EDGE_PUBLIC_PORTS"),
        blocked_ports: env_port_set("MABOX_EDGE_BLOCKED_PORTS"),
        rewrite_host_header: env_bool("MABOX_EDGE_REWRITE_HOST", true),
        secure_cookies: env_bool("MABOX_EDGE_SECURE_COOKIES", true),
        auto_resume: env_bool("MABOX_EDGE_AUTO_RESUME", true),
        auto_resume_timeout: Duration::from_secs(
            env_non_empty("MABOX_EDGE_AUTO_RESUME_TIMEOUT_SECS")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(30),
        ),
        route_cache_ttl: Duration::from_millis(
            env_non_empty("MABOX_EDGE_ROUTE_CACHE_MS")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(2_000),
        ),
        route_cache_capacity: env_non_empty("MABOX_EDGE_ROUTE_CACHE_CAPACITY")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(EdgeProxyConfig::default().route_cache_capacity),
        metrics_bind,
        registration: env_non_empty("MABOX_EDGE_ADVERTISE_TUNNEL_ADDR").map(
            |advertise_tunnel_addr| EdgeRegistrationConfig {
                edge_id: env_non_empty("MABOX_EDGE_ID")
                    .or_else(|| env_non_empty("HOSTNAME"))
                    .unwrap_or_else(|| format!("edge-{}", std::process::id())),
                advertise_tunnel_addr,
                advertise_public_addr: env_non_empty("MABOX_EDGE_ADVERTISE_PUBLIC_ADDR")
                    .unwrap_or_default(),
                heartbeat_interval: Duration::from_secs(
                    env_non_empty("MABOX_EDGE_HEARTBEAT_SECS")
                        .and_then(|v| v.parse::<u64>().ok())
                        .filter(|&v| v > 0)
                        .unwrap_or(10),
                ),
            },
        ),
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("mabox-edge")
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            tracing::error!(error = %err, "failed to build tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let handle =
            match EdgeProxyHandle::bind(public_addr, tunnel_addr, config.clone(), resolver).await {
                Ok(h) => h,
                Err(err) => {
                    tracing::error!(error = %err, "failed to start mabox-edge-proxy");
                    return ExitCode::FAILURE;
                }
            };
        let _otlp_metrics_exporter =
            handle.start_otlp_metrics_exporter_from_env("mabox-edge-proxy");
        tracing::info!(
            pool = %config.pool,
            public = %handle.public_addr(),
            tunnel = %handle.tunnel_addr(),
            metrics = ?handle.metrics_addr(),
            domain = %config.preview_domain,
            "mabox-edge-proxy ready"
        );
        let lb_drain_delay = Duration::from_secs(
            env_non_empty("MABOX_EDGE_LB_DRAIN_DELAY_SECS")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(10),
        );
        let stream_drain_timeout = Duration::from_secs(
            env_non_empty("MABOX_EDGE_DRAIN_TIMEOUT_SECS")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(120),
        );
        wait_for_shutdown_signal().await;
        eprintln!(
            "mabox-edge-proxy received shutdown signal; starting two-phase drain (lb_delay={}s, stream_timeout={}s, active_streams={})",
            lb_drain_delay.as_secs(),
            stream_drain_timeout.as_secs(),
            handle.active_streams(),
        );
        let report = handle
            .graceful_shutdown(lb_drain_delay, stream_drain_timeout)
            .await;
        eprintln!(
            "mabox-edge-proxy drain complete deregistered={} remaining_streams={} elapsed_ms={}",
            report.deregistered, report.remaining_streams, report.elapsed_ms
        );
        ExitCode::SUCCESS
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let mut sigint =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
        match (sigterm.as_mut(), sigint.as_mut()) {
            (Some(term), Some(int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            (Some(term), None) => {
                let _ = term.recv().await;
            }
            (None, Some(int)) => {
                let _ = int.recv().await;
            }
            (None, None) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
