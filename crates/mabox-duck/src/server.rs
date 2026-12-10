//! Hyper HTTP/1.1 server for `mabox-duck-server` (RFC-0005 §6.2).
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
//! - `POST /v1/lakes/{lake_id}/gc`
//! - `POST /v1/lakes/{lake_id}/flight/query`
//! - `GET  /v1/lakes/{lake_id}/flight/info`

use std::convert::Infallible;
use std::net::SocketAddr;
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

use crate::service::{
    CallerIdentity, CreateBranchRequest, CreateLakeRequest, DuckService, PauseSessionRequest,
    QueryLakeRequest, RunOrphanGcRequest, ServiceError,
};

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
    let is_admin = req
        .headers()
        .get("x-mabox-role")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|r| r.eq_ignore_ascii_case("admin"))
        && options.auth_token.is_some();
    Ok(CallerIdentity { tenant, is_admin })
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
        return match service.list_lakes(&caller) {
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
        return match service.create_lake(&caller, parsed) {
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
        (Method::GET, [lake_id]) => Some(match service.get_lake_detail(caller, lake_id) {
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
            Some(match service.list_branches(caller, lake_id) {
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
                match service.get_mount_plan(caller, lake_id, branch.as_deref(), read_only) {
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
            match service.protocol_info(caller, lake_id, options.pg_wire_listen.clone()) {
                Ok(info) => json_response(StatusCode::OK, &info),
                Err(err) => service_error_response(&err),
            },
        ),
        _ => None,
    }
}
