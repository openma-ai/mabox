//! Standalone HTTP + PostgreSQL v3 Wire server binary for `mabox duck` (RFC-0005).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::sync::Arc;

use mabox_duck::{
    DEFAULT_DUCK_LISTEN_ADDR, PgWireServerOptions, ServerCliConfig, ServerOptions,
    serve_on_listener, serve_pg_wire_on_listener,
};
use tokio::net::TcpListener;

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> ExitCode {
    let mut merged = Vec::new();
    for (env_key, flag) in [
        ("MABOX_DUCK_LISTEN", "--listen"),
        ("MABOX_DUCK_PG_LISTEN", "--pg-listen"),
        ("MABOX_DUCK_PG_STORE_URL", "--pg-store-url"),
        ("MABOX_DUCK_PG_CATALOG_URL", "--pg-catalog-url"),
        ("MABOX_DUCK_REPLICA_ID", "--replica-id"),
        ("MABOX_DUCK_ATTESTATION_SECRET", "--attestation-secret"),
        ("MABOX_DUCK_DATA_DIR", "--data-dir"),
        ("MABOX_DUCK_BACKEND", "--backend"),
        ("MABOX_DUCK_BIN", "--duckdb-bin"),
        ("MABOX_ENDPOINT", "--mabox-endpoint"),
        ("MABOX_API_TOKEN", "--mabox-token"),
        ("MABOX_DUCK_AUTH_TOKEN", "--auth-token"),
        ("MABOX_DUCK_DEFAULT_TENANT", "--default-tenant"),
    ] {
        if let Ok(val) = env::var(env_key)
            && !val.trim().is_empty()
        {
            merged.push(flag.to_owned());
            merged.push(val);
        }
    }
    merged.extend(env::args().skip(1));

    let cfg = match ServerCliConfig::parse_args(&merged) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("mabox-duck-server error: {err}");
            return ExitCode::FAILURE;
        }
    };
    if cfg.show_help {
        println!(
            "mabox-duck-server — Serverless DuckDB + DuckLake Gateway (RFC-0005)\n\n\
             USAGE\n  mabox-duck-server [OPTIONS]\n\n\
             OPTIONS\n\
               --listen ADDR              HTTP bind address (default {DEFAULT_DUCK_LISTEN_ADDR})\n\
               --pg-listen ADDR           Optional PostgreSQL v3 wire bind address (e.g. 127.0.0.1:5433)\n\
               --pg-store-url URL         Optional PostgreSQL URL for stateless multi-replica HA PgDuckStore\n\
               --pg-catalog-url URL       Optional #90 HA PostgreSQL DuckLake catalog URL\n\
               --replica-id ID            Stateless replica identifier stamped in health & #125 receipts\n\
               --attestation-secret KEY   Optional host-side HMAC-SHA256 signing secret for #125 receipts\n\
               --max-concurrent-queries N Per-tenant concurrent query ceiling (default 8)\n\
               --max-scan-bytes N         Per-tenant max estimated remote scan bytes (default 10 GiB)\n\
               --max-memory-mib N         Per-tenant aggregate memory reservation MiB (default 4096)\n\
               --data-dir PATH            Local SQLite metadata & staging directory (default .mabox-duck)\n\
               --backend MODE             Execution backend: embedded | local_duckdb | sandbox (default embedded)\n\
               --duckdb-bin PATH          Path to local duckdb binary when --backend local_duckdb (default duckdb)\n\
               --mabox-endpoint URL       mabox-control public HTTP URL when --backend sandbox (default http://127.0.0.1:8080)\n\
               --mabox-token TOKEN        Optional bearer token for mabox-control API\n\
               --auth-token TOKEN         Optional bearer token / PG password required on requests\n\
               --default-tenant ID        Fallback tenant when X-Mabox-Tenant header is omitted (default default)\n\
               -h, --help                 Show this help message"
        );
        return ExitCode::SUCCESS;
    }

    let service = match cfg.build_service() {
        Ok(svc) => svc,
        Err(err) => {
            eprintln!("mabox-duck-server error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let pg_listener = match cfg.pg_listen_addr {
        Some(pg_addr) => match TcpListener::bind(pg_addr).await {
            Ok(bound) => Some((bound, pg_addr)),
            Err(err) => {
                eprintln!("mabox-duck-server error: bind PG wire {pg_addr}: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let options = Arc::new(ServerOptions {
        listen_addr: cfg.listen_addr,
        default_tenant: cfg.default_tenant.clone(),
        auth_token: cfg.auth_token.clone(),
        pg_wire_listen: pg_listener.as_ref().map(|(_, a)| a.to_string()),
    });
    let listener = match TcpListener::bind(cfg.listen_addr).await {
        Ok(bound) => bound,
        Err(err) => {
            eprintln!("mabox-duck-server error: bind {}: {err}", cfg.listen_addr);
            return ExitCode::FAILURE;
        }
    };
    let health = service.health();
    eprintln!(
        "mabox-duck-server listening on http://{} (backend={}, store={}, replica={})",
        cfg.listen_addr, health.engine_backend, health.store_backend, health.replica_id,
    );

    let run_res = if let Some((pg_bound, pg_addr)) = pg_listener {
        eprintln!("mabox-duck-server PG v3 wire listening on postgres://{pg_addr}");
        let pg_opts = Arc::new(PgWireServerOptions {
            listen_addr: pg_addr,
            default_tenant: cfg.default_tenant,
            auth_token: cfg.auth_token,
        });
        tokio::select! {
            res = serve_on_listener(listener, Arc::clone(&service), options) => res,
            res = serve_pg_wire_on_listener(pg_bound, service, pg_opts) => res,
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    } else {
        tokio::select! {
            res = serve_on_listener(listener, service, options) => res,
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    };
    match run_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mabox-duck-server error: {err}");
            ExitCode::FAILURE
        }
    }
}
