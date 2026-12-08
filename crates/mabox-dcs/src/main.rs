//! `mabox-dcs` CLI binary: Active-Standby SlateDB-on-OSS Distributed
//! Configuration Store for Patroni & HA leader leases.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use mabox_dcs::{
    ConditionalPutMode, DEFAULT_BLOCK_CACHE_BYTES, DEFAULT_FLUSH_INTERVAL_MS,
    DEFAULT_LEADER_PREFIX, DEFAULT_SLATEDB_PREFIX, DEFAULT_STANDBY_POLL_INTERVAL_MS,
    DcsCoordinator, DcsCoordinatorConfig, DcsEngine, DcsHttpServer, DcsTimingPolicy,
    ObjectStoreBackendConfig, S3BackendConfig, SystemDcsClock, build_object_store,
};
use tokio::sync::watch;
use tracing::{error, info};

#[derive(Debug)]
struct CliConfig {
    listen_addr: SocketAddr,
    coordinator: DcsCoordinatorConfig,
    backend: ObjectStoreBackendConfig,
}

fn print_help() {
    println!(
        "mabox-dcs — Lightweight etcd-replacement DCS backed by SlateDB on OSS

USAGE:
    mabox-dcs [OPTIONS]

OPTIONS:
    --listen <ADDR>                HTTP bind address (default: 127.0.0.1:2379, env: MABOX_DCS_LISTEN)
    --node-id <ID>                 Unique node identifier (default: hostname/pid, env: MABOX_DCS_NODE_ID)
    --advertise-url <URL>          Reachable URL for X-Mabox-Dcs-Leader hints (default: http://<listen>)
    --backend <KIND>               Object store backend: memory | local | s3 (default: s3 if --endpoint/--bucket set, else local)
    --data-dir <PATH>              Root directory for --backend local (default: ./mabox-dcs-data)
    --endpoint <URL>               S3 / Alibaba Cloud OSS endpoint URL (env: MABOX_DCS_ENDPOINT)
    --bucket <NAME>                S3 / OSS bucket name (env: MABOX_DCS_BUCKET)
    --region <REGION>              Optional region override (auto-derived from endpoint by default)
    --conditional-put-mode <MODE>  auto | if-none-match | oss-forbid-overwrite (default: auto)
    --leader-prefix <PREFIX>       OSS leader epoch prefix (default: {DEFAULT_LEADER_PREFIX})
    --slatedb-prefix <PREFIX>      OSS SlateDB prefix (default: {DEFAULT_SLATEDB_PREFIX})
    --flush-interval-ms <MS>       SlateDB group-commit flush interval (default: {DEFAULT_FLUSH_INTERVAL_MS})
    --block-cache-mib <MIB>        SlateDB Moka block cache size in MiB (default: {})
    --lease-ttl-ms <MS>            Active OSS leader lease TTL (default: {})
    --renew-interval-ms <MS>       Active lease renewal interval (default: {})
    --local-margin-ms <MS>         Local monotonic serve deadline safety margin (default: {})
    --clock-skew-margin-ms <MS>    Standby takeover clock-skew margin (default: {})
    --standby-poll-ms <MS>         Passive Standby poll interval (default: {DEFAULT_STANDBY_POLL_INTERVAL_MS})
    -h, --help                     Print this help message",
        DEFAULT_BLOCK_CACHE_BYTES / (1024 * 1024),
        DcsTimingPolicy::default().lease_ttl_ms,
        DcsTimingPolicy::default().renew_interval_ms,
        DcsTimingPolicy::default().local_lease_safety_margin_ms,
        DcsTimingPolicy::default().clock_skew_margin_ms,
    );
}

#[allow(clippy::too_many_lines)]
fn parse_args() -> Result<Option<CliConfig>, String> {
    let mut listen_raw =
        env::var("MABOX_DCS_LISTEN").unwrap_or_else(|_| "127.0.0.1:2379".to_string());
    let mut node_id = env::var("MABOX_DCS_NODE_ID")
        .unwrap_or_else(|_| format!("mabox-dcs-{}", std::process::id()));
    let mut advertise_url = env::var("MABOX_DCS_ADVERTISE_URL").ok();
    let mut backend_kind = env::var("MABOX_DCS_BACKEND").ok();
    let mut data_dir = env::var("MABOX_DCS_DATA_DIR")
        .map_or_else(|_| PathBuf::from("./mabox-dcs-data"), PathBuf::from);
    let mut endpoint = env::var("MABOX_DCS_ENDPOINT").ok();
    let mut bucket = env::var("MABOX_DCS_BUCKET").ok();
    let mut region = env::var("MABOX_DCS_REGION").ok();
    let mut conditional_put_mode = ConditionalPutMode::Auto;
    let mut leader_prefix = DEFAULT_LEADER_PREFIX.to_string();
    let mut slatedb_prefix = DEFAULT_SLATEDB_PREFIX.to_string();
    let mut flush_interval_ms = DEFAULT_FLUSH_INTERVAL_MS;
    let mut block_cache_bytes = DEFAULT_BLOCK_CACHE_BYTES;
    let mut timing = DcsTimingPolicy::default();
    let mut standby_poll_interval_ms = DEFAULT_STANDBY_POLL_INTERVAL_MS;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "--listen" => listen_raw = next_val(&mut args, "--listen")?,
            "--node-id" => node_id = next_val(&mut args, "--node-id")?,
            "--advertise-url" => advertise_url = Some(next_val(&mut args, "--advertise-url")?),
            "--backend" => backend_kind = Some(next_val(&mut args, "--backend")?),
            "--data-dir" => data_dir = PathBuf::from(next_val(&mut args, "--data-dir")?),
            "--endpoint" => endpoint = Some(next_val(&mut args, "--endpoint")?),
            "--bucket" => bucket = Some(next_val(&mut args, "--bucket")?),
            "--region" => region = Some(next_val(&mut args, "--region")?),
            "--conditional-put-mode" => {
                let raw = next_val(&mut args, "--conditional-put-mode")?;
                conditional_put_mode = match raw.as_str() {
                    "auto" => ConditionalPutMode::Auto,
                    "if-none-match" | "standard" => ConditionalPutMode::StandardIfNoneMatch,
                    "oss-forbid-overwrite" | "oss" => ConditionalPutMode::AlibabaOssForbidOverwrite,
                    other => {
                        return Err(format!("unsupported --conditional-put-mode `{other}`"));
                    }
                };
            }
            "--leader-prefix" => leader_prefix = next_val(&mut args, "--leader-prefix")?,
            "--slatedb-prefix" => slatedb_prefix = next_val(&mut args, "--slatedb-prefix")?,
            "--flush-interval-ms" => {
                flush_interval_ms = parse_u64(&next_val(&mut args, "--flush-interval-ms")?)?;
            }
            "--block-cache-mib" => {
                let mib = parse_u64(&next_val(&mut args, "--block-cache-mib")?)?;
                block_cache_bytes = mib.saturating_mul(1024 * 1024);
            }
            "--lease-ttl-ms" => {
                timing.lease_ttl_ms = parse_u64(&next_val(&mut args, "--lease-ttl-ms")?)?;
            }
            "--renew-interval-ms" => {
                timing.renew_interval_ms = parse_u64(&next_val(&mut args, "--renew-interval-ms")?)?;
            }
            "--local-margin-ms" => {
                timing.local_lease_safety_margin_ms =
                    parse_u64(&next_val(&mut args, "--local-margin-ms")?)?;
            }
            "--clock-skew-margin-ms" => {
                timing.clock_skew_margin_ms =
                    parse_u64(&next_val(&mut args, "--clock-skew-margin-ms")?)?;
            }
            "--standby-poll-ms" => {
                standby_poll_interval_ms = parse_u64(&next_val(&mut args, "--standby-poll-ms")?)?;
            }
            other => return Err(format!("unknown argument `{other}` (use --help)")),
        }
    }

    let listen_addr: SocketAddr = listen_raw
        .parse()
        .map_err(|e| format!("invalid --listen address `{listen_raw}`: {e}"))?;
    let advertise = advertise_url.unwrap_or_else(|| format!("http://{listen_addr}"));

    let effective_kind = backend_kind.unwrap_or_else(|| {
        if endpoint.is_some() || bucket.is_some() {
            "s3".to_string()
        } else {
            "local".to_string()
        }
    });

    let backend = match effective_kind.as_str() {
        "memory" => ObjectStoreBackendConfig::Memory,
        "local" => ObjectStoreBackendConfig::Local { root: data_dir },
        "s3" | "oss" => {
            let endpoint = endpoint.ok_or_else(|| {
                "--endpoint (or MABOX_DCS_ENDPOINT) is required for s3 backend".to_string()
            })?;
            let bucket = bucket.ok_or_else(|| {
                "--bucket (or MABOX_DCS_BUCKET) is required for s3 backend".to_string()
            })?;
            ObjectStoreBackendConfig::S3(S3BackendConfig {
                endpoint,
                bucket,
                region,
                access_key_id: env::var("AWS_ACCESS_KEY_ID").ok(),
                secret_access_key: env::var("AWS_SECRET_ACCESS_KEY").ok(),
                session_token: env::var("AWS_SESSION_TOKEN").ok(),
                virtual_hosted_style: None,
                allow_http: None,
                conditional_put_mode,
            })
        }
        other => return Err(format!("unsupported --backend `{other}`")),
    };

    let mut coordinator = DcsCoordinatorConfig::new(node_id, advertise);
    coordinator.leader_prefix = leader_prefix;
    coordinator.slatedb_prefix = slatedb_prefix;
    coordinator.timing = timing;
    coordinator.flush_interval_ms = flush_interval_ms;
    coordinator.block_cache_bytes = block_cache_bytes;
    coordinator.standby_poll_interval_ms = standby_poll_interval_ms;
    coordinator
        .validate()
        .map_err(|e| format!("invalid coordinator config: {e}"))?;

    Ok(Some(CliConfig {
        listen_addr,
        coordinator,
        backend,
    }))
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for `{flag}`"))
}

fn parse_u64(raw: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|e| format!("expected unsigned integer, got `{raw}`: {e}"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt::try_init();

    let cfg = match parse_args() {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    if let ObjectStoreBackendConfig::Local { ref root } = cfg.backend
        && let Err(err) = std::fs::create_dir_all(root)
    {
        error!(path = %root.display(), error = %err, "failed to create local DCS data directory");
        return ExitCode::FAILURE;
    }

    let object_store = match build_object_store(&cfg.backend) {
        Ok(store) => store,
        Err(err) => {
            error!(error = %err, "failed to initialize object store backend");
            return ExitCode::FAILURE;
        }
    };

    let clock = Arc::new(SystemDcsClock::new());
    let engine = Arc::new(DcsEngine::new(cfg.coordinator.node_id.clone(), clock));
    let coordinator = match DcsCoordinator::new(cfg.coordinator, object_store, Arc::clone(&engine))
    {
        Ok(c) => Arc::new(c),
        Err(err) => {
            error!(error = %err, "failed to initialize DCS coordinator");
            return ExitCode::FAILURE;
        }
    };

    let server = match DcsHttpServer::bind(cfg.listen_addr, Arc::clone(&engine)).await {
        Ok(s) => s,
        Err(err) => {
            error!(listen = %cfg.listen_addr, error = %err, "failed to bind DCS HTTP server");
            return ExitCode::FAILURE;
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let coord_task = tokio::spawn(coordinator.run_until_shutdown(shutdown_rx));

    info!(
        node_id = %engine.node_id(),
        url = %server.base_url(),
        "mabox-dcs started"
    );

    if let Err(err) = tokio::signal::ctrl_c().await {
        error!(error = %err, "failed waiting for Ctrl-C");
    }

    info!("mabox-dcs shutting down gracefully");
    let _ = shutdown_tx.send(true);
    server.shutdown().await;
    let _ = coord_task.await;
    ExitCode::SUCCESS
}
