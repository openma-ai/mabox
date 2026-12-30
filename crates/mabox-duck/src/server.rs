//! Hyper HTTP/1.1 server for `mabox-duck-server` (RFC-0005 §6.2 & Phase 3 `#174`).
//!
//! Routes:
//! - `GET  /healthz`
//! - `GET  /v1/lakes`
//! - `POST /v1/lakes`
//! - `GET  /v1/lakes/{lake_id}`
//! - `POST /v1/lakes/{lake_id}/query`
//! - `GET  /v1/lakes/{lake_id}/branches`
//! - `POST /v1/lakes/{lake_id}/branches`
//! - `POST /v1/lakes/{lake_id}/sessions/pause`
//! - `GET  /v1/lakes/{lake_id}/mount-spec`
//! - `GET  /v1/lakes/{lake_id}/dual-engine-plan`
//! - `POST /v1/lakes/{lake_id}/gc`
//! - `POST /v1/lakes/{lake_id}/flight/query`
//! - `GET  /v1/lakes/{lake_id}/flight/info`
//! - `POST /v1/lakes/{lake_id}/hybrid/plan`
//! - `POST /v1/lakes/{lake_id}/hybrid/query`

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::config::DEFAULT_DUCK_LISTEN_ADDR;
use crate::executor::{
    DuckQueryExecutor, EmbeddedSqlExecutor, LocalDuckCliExecutor, SandboxDuckExecutor,
};
use crate::gc::{LocalWormPrefixStore, OrphanParquetCompactor};
use crate::mabox_api::{HttpMaboxControlClient, InMemoryMaboxControlClient, MaboxControlClient};
use crate::pg_catalog::PgDuckLakeCatalogClient;
use crate::phase3::{HybridQueryRequest, QueryAttestationSigner, TenantQuotaPolicy, TenantRole};
use crate::service::{
    CallerIdentity, CreateBranchRequest, CreateLakeRequest, DuckService, PauseSessionRequest,
    QueryLakeRequest, RunOrphanGcRequest, ServiceError,
};
use crate::store::{DuckStore, PgDuckStore, SqliteDuckStore};

/// Strict maximum HTTP request body size (8 MiB) to bound memory allocation.
pub const MAX_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Server options for `mabox-duck-server`.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub listen_addr: SocketAddr,
    pub default_tenant: String,
    /// Optional shared bearer token required on all `/v1/*` routes when set (fail-closed).
    pub auth_token: Option<String>,
    /// Optional PostgreSQL v3 wire gateway listen address advertised via `/flight/info`.
    pub pg_wire_listen: Option<String>,
}

/// Starts serving HTTP requests on an already-bound [`TcpListener`].
///
/// # Errors
///
/// Returns an I/O error if accepting connections fails fatally.
pub async fn serve_on_listener(
    listener: TcpListener,
    service: Arc<DuckService>,
    options: Arc<ServerOptions>,
) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let svc = Arc::clone(&service);
        let opts = Arc::clone(&options);
        tokio::spawn(async move {
            let conn = http1::Builder::new().serve_connection(
                io,
                service_fn(move |req| {
                    let svc = Arc::clone(&svc);
                    let opts = Arc::clone(&opts);
                    async move { Ok::<_, Infallible>(handle_request(req, &svc, &opts).await) }
                }),
            );
            let _ = conn.await;
        });
    }
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"{}"))))
}

fn error_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    json_response(status, &json!({ "error": message }))
}

fn service_error_response(err: &ServiceError) -> Response<Full<Bytes>> {
    let status =
        StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    error_response(status, &err.to_string())
}

fn parse_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let raw = query?;
    for pair in raw.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_owned());
        }
    }
    None
}

fn extract_caller(
    req: &Request<Incoming>,
    options: &ServerOptions,
) -> Result<CallerIdentity, Box<Response<Full<Bytes>>>> {
    if let Some(expected_tok) = &options.auth_token {
        let auth = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        if auth != Some(expected_tok.as_str()) {
            return Err(Box::new(error_response(
                StatusCode::UNAUTHORIZED,
                "missing or invalid bearer token",
            )));
        }
    }
    let tenant = req
        .headers()
        .get("x-mabox-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| options.default_tenant.clone(), ToOwned::to_owned);
    let role_header = req
        .headers()
        .get("x-mabox-role")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let (role, is_admin) = match role_header {
        Some(raw) => {
            let Some(parsed) = TenantRole::parse_header(raw) else {
                return Err(Box::new(error_response(
                    StatusCode::FORBIDDEN,
                    "INV-SEC15: unrecognized X-Mabox-Role header",
                )));
            };
            if parsed == TenantRole::Admin {
                if options.auth_token.is_some() {
                    (TenantRole::Admin, true)
                } else {
                    (TenantRole::Writer, false)
                }
            } else {
                (parsed, false)
            }
        }
        None => (TenantRole::Writer, false),
    };
    Ok(CallerIdentity {
        tenant,
        is_admin,
        role,
    })
}

async fn read_bounded_body(req: Request<Incoming>) -> Result<Bytes, Box<Response<Full<Bytes>>>> {
    let collected = req.into_body().collect().await.map_err(|e| {
        Box::new(error_response(
            StatusCode::BAD_REQUEST,
            &format!("read body failed: {e}"),
        ))
    })?;
    let bytes = collected.to_bytes();
    if bytes.len() > MAX_REQUEST_BODY_BYTES {
        return Err(Box::new(error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds 8 MiB limit",
        )));
    }
    Ok(bytes)
}

async fn handle_request(
    req: Request<Incoming>,
    service: &DuckService,
    options: &ServerOptions,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(ToOwned::to_owned);

    if method == Method::GET && path == "/healthz" {
        return json_response(StatusCode::OK, &service.health());
    }

    let caller = match extract_caller(&req, options) {
        Ok(c) => c,
        Err(resp) => return *resp,
    };

    if method == Method::GET && path == "/v1/lakes" {
        return match service.list_lakes(&caller).await {
            Ok(lakes) => json_response(StatusCode::OK, &json!({ "lakes": lakes })),
            Err(err) => service_error_response(&err),
        };
    }

    if method == Method::POST && path == "/v1/lakes" {
        let body = match read_bounded_body(req).await {
            Ok(b) => b,
            Err(resp) => return *resp,
        };
        let parsed: CreateLakeRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                return error_response(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}"));
            }
        };
        return match service.create_lake(&caller, parsed).await {
            Ok(detail) => json_response(StatusCode::CREATED, &detail),
            Err(err) => service_error_response(&err),
        };
    }

    if let Some(rest) = path.strip_prefix("/v1/lakes/")
        && let Some(resp) = handle_lake_subroute(
            method,
            rest,
            query.as_deref(),
            req,
            &caller,
            service,
            options,
        )
        .await
    {
        return resp;
    }

    let _unused: Value = json!(null);
    error_response(StatusCode::NOT_FOUND, &format!("route not found: {path}"))
}

#[allow(clippy::too_many_lines)]
async fn handle_lake_subroute(
    method: Method,
    subpath: &str,
    query: Option<&str>,
    req: Request<Incoming>,
    caller: &CallerIdentity,
    service: &DuckService,
    options: &ServerOptions,
) -> Option<Response<Full<Bytes>>> {
    let segments: Vec<&str> = subpath.split('/').collect();
    match (method, segments.as_slice()) {
        (Method::GET, [lake_id]) => Some(match service.get_lake_detail(caller, lake_id).await {
            Ok(detail) => json_response(StatusCode::OK, &detail),
            Err(err) => service_error_response(&err),
        }),
        (Method::POST, [lake_id, "query"]) => {
            let body = match read_bounded_body(req).await {
                Ok(b) => b,
                Err(resp) => return Some(*resp),
            };
            let parsed: QueryLakeRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return Some(error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid query JSON: {e}"),
                    ));
                }
            };
            Some(match service.query_lake(caller, lake_id, parsed).await {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(err) => service_error_response(&err),
            })
        }
        (Method::GET, [lake_id, "branches"]) => {
            Some(match service.list_branches(caller, lake_id).await {
                Ok(branches) => json_response(StatusCode::OK, &json!({ "branches": branches })),
                Err(err) => service_error_response(&err),
            })
        }
        (Method::POST, [lake_id, "branches"]) => {
            let body = match read_bounded_body(req).await {
                Ok(b) => b,
                Err(resp) => return Some(*resp),
            };
            let parsed: CreateBranchRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return Some(error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid branch JSON: {e}"),
                    ));
                }
            };
            Some(match service.create_branch(caller, lake_id, parsed).await {
                Ok(branch) => json_response(StatusCode::CREATED, &branch),
                Err(err) => service_error_response(&err),
            })
        }
        (Method::POST, [lake_id, "sessions", "pause"]) => {
            let body = match read_bounded_body(req).await {
                Ok(b) => b,
                Err(resp) => return Some(*resp),
            };
            let parsed: PauseSessionRequest = if body.is_empty() {
                PauseSessionRequest { branch: None }
            } else {
                match serde_json::from_slice(&body) {
                    Ok(r) => r,
                    Err(e) => {
                        return Some(error_response(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid pause JSON: {e}"),
                        ));
                    }
                }
            };
            Some(match service.pause_session(caller, lake_id, parsed).await {
                Ok(state) => json_response(StatusCode::OK, &json!({ "session": state })),
                Err(err) => service_error_response(&err),
            })
        }
        (Method::GET, [lake_id, "mount-spec"]) => {
            let branch = parse_query_param(query, "branch");
            let read_only =
                parse_query_param(query, "read_only").is_some_and(|v| v == "true" || v == "1");
            Some(
                match service
                    .get_mount_plan(caller, lake_id, branch.as_deref(), read_only)
                    .await
                {
                    Ok(plan) => json_response(StatusCode::OK, &plan),
                    Err(err) => service_error_response(&err),
                },
            )
        }
        (Method::GET, [lake_id, "dual-engine-plan"]) => {
            let branch = parse_query_param(query, "branch");
            let read_only =
                parse_query_param(query, "read_only").is_some_and(|v| v == "true" || v == "1");
            Some(
                match service
                    .get_dual_engine_plan(caller, lake_id, branch.as_deref(), read_only)
                    .await
                {
                    Ok(plan) => json_response(StatusCode::OK, &plan),
                    Err(err) => service_error_response(&err),
                },
            )
        }
        (Method::POST, [lake_id, "gc"]) => {
            let body = match read_bounded_body(req).await {
                Ok(b) => b,
                Err(resp) => return Some(*resp),
            };
            let parsed: RunOrphanGcRequest = if body.is_empty() {
                RunOrphanGcRequest::default()
            } else {
                match serde_json::from_slice(&body) {
                    Ok(r) => r,
                    Err(e) => {
                        return Some(error_response(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid gc JSON: {e}"),
                        ));
                    }
                }
            };
            Some(match service.run_orphan_gc(caller, lake_id, parsed).await {
                Ok(report) => json_response(StatusCode::OK, &report),
                Err(err) => service_error_response(&err),
            })
        }
        (Method::POST, [lake_id, "flight", "query"]) => {
            let body = match read_bounded_body(req).await {
                Ok(b) => b,
                Err(resp) => return Some(*resp),
            };
            let parsed: QueryLakeRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return Some(error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid flight query JSON: {e}"),
                    ));
                }
            };
            Some(
                match service.query_columnar(caller, lake_id, parsed).await {
                    Ok(resp) => json_response(StatusCode::OK, &resp),
                    Err(err) => service_error_response(&err),
                },
            )
        }
        (Method::GET, [lake_id, "flight", "info"]) => Some(
            match service
                .protocol_info(caller, lake_id, options.pg_wire_listen.clone())
                .await
            {
                Ok(info) => json_response(StatusCode::OK, &info),
                Err(err) => service_error_response(&err),
            },
        ),
        (Method::POST, [lake_id, "hybrid", "plan"]) => {
            let body = match read_bounded_body(req).await {
                Ok(b) => b,
                Err(resp) => return Some(*resp),
            };
            let parsed: HybridQueryRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return Some(error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid hybrid plan JSON: {e}"),
                    ));
                }
            };
            Some(
                match service.plan_hybrid_query(caller, lake_id, &parsed).await {
                    Ok(plan) => json_response(StatusCode::OK, &plan),
                    Err(err) => service_error_response(&err),
                },
            )
        }
        (Method::POST, [lake_id, "hybrid", "query"]) => {
            let body = match read_bounded_body(req).await {
                Ok(b) => b,
                Err(resp) => return Some(*resp),
            };
            let parsed: HybridQueryRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return Some(error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid hybrid query JSON: {e}"),
                    ));
                }
            };
            Some(
                match service.execute_hybrid_query(caller, lake_id, parsed).await {
                    Ok(resp) => json_response(StatusCode::OK, &resp),
                    Err(err) => service_error_response(&err),
                },
            )
        }
        _ => None,
    }
}

/// Parsed CLI + environment configuration for `mabox-duck-server` (`#174`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerCliConfig {
    pub show_help: bool,
    pub listen_addr: SocketAddr,
    pub pg_listen_addr: Option<SocketAddr>,
    pub pg_store_url: Option<String>,
    pub pg_catalog_url: Option<String>,
    pub replica_id: String,
    pub attestation_secret: Option<String>,
    pub quota_policy: TenantQuotaPolicy,
    pub data_dir: PathBuf,
    pub backend: String,
    pub duckdb_bin: String,
    pub mabox_endpoint: String,
    pub mabox_token: Option<String>,
    pub auth_token: Option<String>,
    pub default_tenant: String,
}

impl ServerCliConfig {
    /// Prepends non-empty environment variable overrides ahead of explicit CLI args.
    #[must_use]
    pub fn merge_env_and_args<F>(env_get: F, cli_args: &[String]) -> Vec<String>
    where
        F: Fn(&str) -> Option<String>,
    {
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
            if let Some(val) = env_get(env_key)
                && !val.trim().is_empty()
            {
                merged.push(flag.to_owned());
                merged.push(val);
            }
        }
        merged.extend(cli_args.iter().cloned());
        merged
    }

    /// Parses CLI arguments layered over default values.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on unknown flags, missing values,
    /// invalid socket addresses, or invalid quota bounds.
    #[allow(clippy::too_many_lines)]
    pub fn parse_args(args: &[String]) -> Result<Self, String> {
        let mut listen_str = DEFAULT_DUCK_LISTEN_ADDR.to_owned();
        let mut pg_listen_str: Option<String> = None;
        let mut pg_store_url: Option<String> = None;
        let mut pg_catalog_url: Option<String> = None;
        let mut replica_id = "replica-0".to_owned();
        let mut attestation_secret: Option<String> = None;
        let mut quota_policy = TenantQuotaPolicy::default();
        let mut data_dir = PathBuf::from(".mabox-duck");
        let mut backend = "embedded".to_owned();
        let mut duckdb_bin = "duckdb".to_owned();
        let mut mabox_endpoint = "http://127.0.0.1:8080".to_owned();
        let mut mabox_token: Option<String> = None;
        let mut auth_token: Option<String> = None;
        let mut default_tenant = "default".to_owned();

        let mut iter = args.iter();
        while let Some(flag_s) = iter.next() {
            let next_val =
                |it: &mut std::slice::Iter<'_, String>, name: &str| -> Result<String, String> {
                    it.next()
                        .cloned()
                        .ok_or_else(|| format!("missing value for {name}"))
                };
            match flag_s.as_str() {
                "-h" | "--help" => {
                    return Ok(Self {
                        show_help: true,
                        listen_addr: DEFAULT_DUCK_LISTEN_ADDR
                            .parse()
                            .unwrap_or_else(|_| unreachable!("static default listen addr")),
                        pg_listen_addr: None,
                        pg_store_url: None,
                        pg_catalog_url: None,
                        replica_id,
                        attestation_secret: None,
                        quota_policy,
                        data_dir,
                        backend,
                        duckdb_bin,
                        mabox_endpoint,
                        mabox_token: None,
                        auth_token: None,
                        default_tenant,
                    });
                }
                "--listen" => listen_str = next_val(&mut iter, "--listen")?,
                "--pg-listen" => pg_listen_str = Some(next_val(&mut iter, "--pg-listen")?),
                "--pg-store-url" => pg_store_url = Some(next_val(&mut iter, "--pg-store-url")?),
                "--pg-catalog-url" => {
                    pg_catalog_url = Some(next_val(&mut iter, "--pg-catalog-url")?);
                }
                "--replica-id" => replica_id = next_val(&mut iter, "--replica-id")?,
                "--attestation-secret" => {
                    attestation_secret = Some(next_val(&mut iter, "--attestation-secret")?);
                }
                "--max-concurrent-queries" => {
                    let raw = next_val(&mut iter, "--max-concurrent-queries")?;
                    quota_policy.max_concurrent_queries = raw
                        .parse::<u32>()
                        .map_err(|e| format!("invalid --max-concurrent-queries `{raw}`: {e}"))?;
                }
                "--max-scan-bytes" => {
                    let raw = next_val(&mut iter, "--max-scan-bytes")?;
                    quota_policy.max_scan_bytes = raw
                        .parse::<u64>()
                        .map_err(|e| format!("invalid --max-scan-bytes `{raw}`: {e}"))?;
                }
                "--max-memory-mib" => {
                    let raw = next_val(&mut iter, "--max-memory-mib")?;
                    quota_policy.max_memory_mib = raw
                        .parse::<u32>()
                        .map_err(|e| format!("invalid --max-memory-mib `{raw}`: {e}"))?;
                }
                "--data-dir" => data_dir = PathBuf::from(next_val(&mut iter, "--data-dir")?),
                "--backend" => backend = next_val(&mut iter, "--backend")?,
                "--duckdb-bin" => duckdb_bin = next_val(&mut iter, "--duckdb-bin")?,
                "--mabox-endpoint" => mabox_endpoint = next_val(&mut iter, "--mabox-endpoint")?,
                "--mabox-token" => mabox_token = Some(next_val(&mut iter, "--mabox-token")?),
                "--auth-token" => auth_token = Some(next_val(&mut iter, "--auth-token")?),
                "--default-tenant" => default_tenant = next_val(&mut iter, "--default-tenant")?,
                other => return Err(format!("unknown argument `{other}` (use --help)")),
            }
        }

        quota_policy.validate().map_err(ToOwned::to_owned)?;
        let listen_addr: SocketAddr = listen_str
            .parse()
            .map_err(|e| format!("invalid --listen address `{listen_str}`: {e}"))?;
        let pg_listen_addr = match pg_listen_str {
            Some(ref raw) => Some(
                raw.parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --pg-listen address `{raw}`: {e}"))?,
            ),
            None => None,
        };
        Ok(Self {
            show_help: false,
            listen_addr,
            pg_listen_addr,
            pg_store_url,
            pg_catalog_url,
            replica_id,
            attestation_secret,
            quota_policy,
            data_dir,
            backend,
            duckdb_bin,
            mabox_endpoint,
            mabox_token,
            auth_token,
            default_tenant,
        })
    }

    /// Constructs a production [`DuckService`] from this parsed CLI configuration.
    ///
    /// # Errors
    ///
    /// Returns a descriptive error string on invalid store, backend, attestation, or catalog config.
    pub fn build_service(&self) -> Result<Arc<DuckService>, String> {
        let store: Arc<dyn DuckStore> = if let Some(ref pg_url) = self.pg_store_url {
            Arc::new(
                PgDuckStore::new(pg_url.clone()).map_err(|e| format!("open PgDuckStore: {e}"))?,
            )
        } else {
            Arc::new(
                SqliteDuckStore::open(&self.data_dir.join("metadata.sqlite3"))
                    .map_err(|e| format!("open metadata store: {e}"))?,
            )
        };

        let (control, executor): (Arc<dyn MaboxControlClient>, Arc<dyn DuckQueryExecutor>) =
            match self.backend.as_str() {
                "sandbox" => {
                    let client: Arc<dyn MaboxControlClient> = Arc::new(
                        HttpMaboxControlClient::new(
                            self.mabox_endpoint.clone(),
                            self.mabox_token.clone(),
                        )
                        .map_err(|e| e.to_string())?,
                    );
                    let exec: Arc<dyn DuckQueryExecutor> =
                        Arc::new(SandboxDuckExecutor::new(Arc::clone(&client), 60_000));
                    (client, exec)
                }
                "local_duckdb" => {
                    let client: Arc<dyn MaboxControlClient> =
                        Arc::new(InMemoryMaboxControlClient::new());
                    let exec: Arc<dyn DuckQueryExecutor> = Arc::new(LocalDuckCliExecutor::new(
                        &self.data_dir,
                        self.duckdb_bin.clone(),
                    ));
                    (client, exec)
                }
                "embedded" => {
                    let client: Arc<dyn MaboxControlClient> =
                        Arc::new(InMemoryMaboxControlClient::new());
                    let exec: Arc<dyn DuckQueryExecutor> =
                        Arc::new(EmbeddedSqlExecutor::new(&self.data_dir));
                    (client, exec)
                }
                other => {
                    return Err(format!(
                        "invalid --backend `{other}`; expected embedded | local_duckdb | sandbox"
                    ));
                }
            };

        let compactor = Arc::new(OrphanParquetCompactor::new(Arc::new(
            LocalWormPrefixStore::new(self.data_dir.join("worm_lake")),
        )));
        let mut service_builder = DuckService::with_store(store, control, executor)
            .with_compactor(compactor)
            .with_quota_policy(self.quota_policy)
            .with_replica_id(self.replica_id.clone());
        if let Some(ref secret) = self.attestation_secret {
            let signer =
                QueryAttestationSigner::new("mabox-duck-host-k1", secret.as_bytes().to_vec())?;
            service_builder = service_builder.with_attestation_signer(signer);
        }
        if let Some(ref pg_url) = self.pg_catalog_url {
            let pg_client = Arc::new(
                PgDuckLakeCatalogClient::new(pg_url.clone())
                    .map_err(|e| format!("invalid --pg-catalog-url: {e}"))?,
            );
            service_builder = service_builder.with_pg_catalog(pg_client);
        }
        Ok(Arc::new(service_builder))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_strings(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn server_cli_config_parses_all_phase3_flags_and_rejects_invalid_inputs() {
        let merged = ServerCliConfig::merge_env_and_args(
            |k| match k {
                "MABOX_DUCK_REPLICA_ID" => Some("env-replica".to_owned()),
                "MABOX_DUCK_LISTEN" => Some("   ".to_owned()),
                _ => None,
            },
            &to_strings(&["--default-tenant", "beta"]),
        );
        assert_eq!(
            merged,
            to_strings(&["--replica-id", "env-replica", "--default-tenant", "beta"])
        );

        let help = ServerCliConfig::parse_args(&to_strings(&["--help"])).expect("help");
        assert!(help.show_help);

        let cfg = ServerCliConfig::parse_args(&to_strings(&[
            "--listen",
            "127.0.0.1:9092",
            "--pg-listen",
            "127.0.0.1:5433",
            "--pg-store-url",
            "postgres://duck:pw@127.0.0.1:5432/mabox_duck",
            "--pg-catalog-url",
            "postgres://cat:pw@127.0.0.1:5432/ducklake",
            "--replica-id",
            "replica-ha-2",
            "--attestation-secret",
            "host-hmac-secret",
            "--max-concurrent-queries",
            "16",
            "--max-scan-bytes",
            "104857600",
            "--max-memory-mib",
            "8192",
            "--data-dir",
            "/tmp/duck-cli-test",
            "--backend",
            "local_duckdb",
            "--duckdb-bin",
            "/usr/local/bin/duckdb",
            "--mabox-endpoint",
            "http://127.0.0.1:8081",
            "--mabox-token",
            "mbx-tok",
            "--auth-token",
            "srv-tok",
            "--default-tenant",
            "acme",
        ]))
        .expect("full cli config");
        assert!(!cfg.show_help);
        assert_eq!(cfg.listen_addr.port(), 9092);
        assert_eq!(cfg.pg_listen_addr.unwrap().port(), 5433);
        assert_eq!(
            cfg.pg_store_url.as_deref(),
            Some("postgres://duck:pw@127.0.0.1:5432/mabox_duck")
        );
        assert_eq!(
            cfg.pg_catalog_url.as_deref(),
            Some("postgres://cat:pw@127.0.0.1:5432/ducklake")
        );
        assert_eq!(cfg.replica_id, "replica-ha-2");
        assert_eq!(cfg.attestation_secret.as_deref(), Some("host-hmac-secret"));
        assert_eq!(cfg.quota_policy.max_concurrent_queries, 16);
        assert_eq!(cfg.quota_policy.max_scan_bytes, 104_857_600);
        assert_eq!(cfg.quota_policy.max_memory_mib, 8192);
        assert_eq!(cfg.data_dir, PathBuf::from("/tmp/duck-cli-test"));
        assert_eq!(cfg.backend, "local_duckdb");
        assert_eq!(cfg.duckdb_bin, "/usr/local/bin/duckdb");
        assert_eq!(cfg.mabox_endpoint, "http://127.0.0.1:8081");
        assert_eq!(cfg.mabox_token.as_deref(), Some("mbx-tok"));
        assert_eq!(cfg.auth_token.as_deref(), Some("srv-tok"));
        assert_eq!(cfg.default_tenant, "acme");

        // Error branches
        assert!(
            ServerCliConfig::parse_args(&to_strings(&["-h"]))
                .expect("-h")
                .show_help
        );
        assert!(ServerCliConfig::parse_args(&to_strings(&["--unknown"])).is_err());
        assert!(ServerCliConfig::parse_args(&to_strings(&["--listen"])).is_err());
        assert!(ServerCliConfig::parse_args(&to_strings(&["--pg-store-url"])).is_err());
        assert!(ServerCliConfig::parse_args(&to_strings(&["--listen", "bad"])).is_err());
        assert!(ServerCliConfig::parse_args(&to_strings(&["--pg-listen", "bad"])).is_err());
        assert!(
            ServerCliConfig::parse_args(&to_strings(&["--max-concurrent-queries", "0"])).is_err()
        );
        assert!(ServerCliConfig::parse_args(&to_strings(&["--max-scan-bytes", "0"])).is_err());
        assert!(ServerCliConfig::parse_args(&to_strings(&["--max-memory-mib", "0"])).is_err());
        assert!(
            ServerCliConfig::parse_args(&to_strings(&["--max-concurrent-queries", "abc"])).is_err()
        );
        assert!(ServerCliConfig::parse_args(&to_strings(&["--max-scan-bytes", "abc"])).is_err());
        assert!(ServerCliConfig::parse_args(&to_strings(&["--max-memory-mib", "abc"])).is_err());

        // Exercise `build_service` across PgDuckStore, SqliteDuckStore, all 3 backends, and invalid configs
        let svc_pg = cfg
            .build_service()
            .expect("build pg + local_duckdb service");
        assert_eq!(svc_pg.health().store_backend, "postgres");
        assert_eq!(svc_pg.health().replica_id, "replica-ha-2");
        assert_eq!(svc_pg.attestation_signer().key_id(), "mabox-duck-host-k1");

        let mut cfg_bad_pg = cfg.clone();
        cfg_bad_pg.pg_store_url = Some("   ".to_owned());
        assert!(cfg_bad_pg.build_service().is_err());

        let mut cfg_bad_att = cfg.clone();
        cfg_bad_att.attestation_secret = Some(String::new());
        assert!(cfg_bad_att.build_service().is_err());

        let mut cfg_bad_cat = cfg.clone();
        cfg_bad_cat.pg_catalog_url = Some("   ".to_owned());
        assert!(cfg_bad_cat.build_service().is_err());

        let mut cfg_emb = cfg.clone();
        cfg_emb.pg_store_url = None;
        cfg_emb.backend = "embedded".to_owned();
        cfg_emb.data_dir =
            std::env::temp_dir().join(format!("mabox-duck-cli-build-{}", std::process::id()));
        let svc_sqlite = cfg_emb.build_service().expect("build sqlite + embedded");
        assert_eq!(svc_sqlite.health().store_backend, "sqlite");
        let _ = std::fs::remove_dir_all(&cfg_emb.data_dir);

        let mut cfg_sbx = cfg.clone();
        cfg_sbx.backend = "sandbox".to_owned();
        assert!(cfg_sbx.build_service().is_ok());

        let mut cfg_bad = cfg;
        cfg_bad.backend = "unknown".to_owned();
        assert!(cfg_bad.build_service().is_err());
    }
}
