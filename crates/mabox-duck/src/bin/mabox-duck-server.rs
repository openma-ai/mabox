//! Standalone HTTP + PostgreSQL v3 Wire server binary for `mabox duck` (RFC-0005).

#![forbid(unsafe_code)]

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use mabox_duck::{
    DEFAULT_DUCK_LISTEN_ADDR, DuckQueryExecutor, DuckService, EmbeddedSqlExecutor,
    HttpMaboxControlClient, InMemoryMaboxControlClient, LocalDuckCliExecutor, LocalWormPrefixStore,
    MaboxControlClient, OrphanParquetCompactor, PgDuckLakeCatalogClient, PgWireServerOptions,
    SandboxDuckExecutor, ServerOptions, SqliteDuckStore, serve_on_listener,
    serve_pg_wire_on_listener,
};
use tokio::net::TcpListener;

fn print_help() {
    println!(
        "mabox-duck-server — Serverless DuckDB + DuckLake Gateway (RFC-0005)\n\n\
         USAGE\n\
           mabox-duck-server [OPTIONS]\n\n\
         OPTIONS\n\
           --listen ADDR          HTTP bind address (default {DEFAULT_DUCK_LISTEN_ADDR})\n\
           --pg-listen ADDR       Optional PostgreSQL v3 wire bind address (e.g. 127.0.0.1:5433)\n\
           --pg-catalog-url URL   Optional #90 HA PostgreSQL DuckLake catalog URL\n\
           --data-dir PATH        Local SQLite metadata & staging directory (default .mabox-duck)\n\
           --backend MODE         Execution backend: embedded | local_duckdb | sandbox (default embedded)\n\
           --duckdb-bin PATH      Path to local duckdb binary when --backend local_duckdb (default duckdb)\n\
           --mabox-endpoint URL   mabox-control public HTTP URL when --backend sandbox (default http://127.0.0.1:8080)\n\
           --mabox-token TOKEN    Optional bearer token for mabox-control API\n\
           --auth-token TOKEN     Optional bearer token / PG password required on requests\n\
           --default-tenant ID    Fallback tenant when X-Mabox-Tenant header is omitted (default default)\n\
           -h, --help             Show this help message"
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("mabox-duck-server error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut listen_str =
        env::var("MABOX_DUCK_LISTEN").unwrap_or_else(|_| DEFAULT_DUCK_LISTEN_ADDR.to_owned());
    let mut pg_listen_str = env::var("MABOX_DUCK_PG_LISTEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut pg_catalog_url = env::var("MABOX_DUCK_PG_CATALOG_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut data_dir =
        PathBuf::from(env::var("MABOX_DUCK_DATA_DIR").unwrap_or_else(|_| ".mabox-duck".to_owned()));
    let mut backend = env::var("MABOX_DUCK_BACKEND").unwrap_or_else(|_| "embedded".to_owned());
    let mut duckdb_bin = env::var("MABOX_DUCK_BIN").unwrap_or_else(|_| "duckdb".to_owned());
    let mut mabox_endpoint =
        env::var("MABOX_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:8080".to_owned());
    let mut mabox_token = env::var("MABOX_API_TOKEN").ok();
    let mut auth_token = env::var("MABOX_DUCK_AUTH_TOKEN").ok();
    let mut default_tenant =
        env::var("MABOX_DUCK_DEFAULT_TENANT").unwrap_or_else(|_| "default".to_owned());

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match flag {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--listen" => listen_str = next_val(&mut i, "--listen")?,
            "--pg-listen" => pg_listen_str = Some(next_val(&mut i, "--pg-listen")?),
            "--pg-catalog-url" => pg_catalog_url = Some(next_val(&mut i, "--pg-catalog-url")?),
            "--data-dir" => data_dir = PathBuf::from(next_val(&mut i, "--data-dir")?),
            "--backend" => backend = next_val(&mut i, "--backend")?,
            "--duckdb-bin" => duckdb_bin = next_val(&mut i, "--duckdb-bin")?,
            "--mabox-endpoint" => mabox_endpoint = next_val(&mut i, "--mabox-endpoint")?,
            "--mabox-token" => mabox_token = Some(next_val(&mut i, "--mabox-token")?),
            "--auth-token" => auth_token = Some(next_val(&mut i, "--auth-token")?),
            "--default-tenant" => default_tenant = next_val(&mut i, "--default-tenant")?,
            other => return Err(format!("unknown argument `{other}` (use --help)")),
        }
        i += 1;
    }

    let listen_addr: SocketAddr = listen_str
        .parse()
        .map_err(|e| format!("invalid --listen address `{listen_str}`: {e}"))?;

    let store = Arc::new(
        SqliteDuckStore::open(&data_dir.join("metadata.sqlite3"))
            .map_err(|e| format!("open metadata store: {e}"))?,
    );

    let (control, executor): (Arc<dyn MaboxControlClient>, Arc<dyn DuckQueryExecutor>) =
        match backend.as_str() {
            "sandbox" => {
                let client: Arc<dyn MaboxControlClient> = Arc::new(
                    HttpMaboxControlClient::new(mabox_endpoint, mabox_token)
                        .map_err(|e| e.to_string())?,
                );
                let exec: Arc<dyn DuckQueryExecutor> =
                    Arc::new(SandboxDuckExecutor::new(Arc::clone(&client), 60_000));
                (client, exec)
            }
            "local_duckdb" => {
                let client: Arc<dyn MaboxControlClient> =
                    Arc::new(InMemoryMaboxControlClient::new());
                let exec: Arc<dyn DuckQueryExecutor> =
                    Arc::new(LocalDuckCliExecutor::new(&data_dir, duckdb_bin));
                (client, exec)
            }
            "embedded" => {
                let client: Arc<dyn MaboxControlClient> =
                    Arc::new(InMemoryMaboxControlClient::new());
                let exec: Arc<dyn DuckQueryExecutor> =
                    Arc::new(EmbeddedSqlExecutor::new(&data_dir));
                (client, exec)
            }
            other => {
                return Err(format!(
                    "invalid --backend `{other}`; expected embedded | local_duckdb | sandbox"
                ));
            }
        };

    let compactor = Arc::new(OrphanParquetCompactor::new(Arc::new(
        LocalWormPrefixStore::new(data_dir.join("worm_lake")),
    )));
    let mut service_builder = DuckService::new(store, control, executor).with_compactor(compactor);
    if let Some(pg_url) = pg_catalog_url {
        let pg_client = Arc::new(
            PgDuckLakeCatalogClient::new(pg_url)
                .map_err(|e| format!("invalid --pg-catalog-url: {e}"))?,
        );
        service_builder = service_builder.with_pg_catalog(pg_client);
    }
    let service = Arc::new(service_builder);

    let pg_listener = match pg_listen_str {
        Some(ref raw) => {
            let pg_addr: SocketAddr = raw
                .parse()
                .map_err(|e| format!("invalid --pg-listen address `{raw}`: {e}"))?;
            let bound = TcpListener::bind(pg_addr)
                .await
                .map_err(|e| format!("bind PG wire {pg_addr}: {e}"))?;
            Some((bound, pg_addr))
        }
        None => None,
    };

    let options = Arc::new(ServerOptions {
        listen_addr,
        default_tenant: default_tenant.clone(),
        auth_token: auth_token.clone(),
        pg_wire_listen: pg_listener.as_ref().map(|(_, a)| a.to_string()),
    });
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("bind {listen_addr}: {e}"))?;

    eprintln!(
        "mabox-duck-server listening on http://{listen_addr} (backend={})",
        service.health().engine_backend
    );

    if let Some((pg_bound, pg_addr)) = pg_listener {
        eprintln!("mabox-duck-server PG v3 wire listening on postgres://{pg_addr}");
        let pg_opts = Arc::new(PgWireServerOptions {
            listen_addr: pg_addr,
            default_tenant,
            auth_token,
        });
        tokio::select! {
            res = serve_on_listener(listener, Arc::clone(&service), options) => {
                res.map_err(|e| format!("HTTP server accept loop failed: {e}"))
            }
            res = serve_pg_wire_on_listener(pg_bound, service, pg_opts) => {
                res.map_err(|e| format!("PG wire accept loop failed: {e}"))
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("mabox-duck-server shutting down cleanly");
                Ok(())
            }
        }
    } else {
        tokio::select! {
            res = serve_on_listener(listener, service, options) => {
                res.map_err(|e| format!("server accept loop failed: {e}"))
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("mabox-duck-server shutting down cleanly");
                Ok(())
            }
        }
    }
}
