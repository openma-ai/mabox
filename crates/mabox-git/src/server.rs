//! Standalone HTTP API & Cloud-Native Git Smart HTTP Server for `mabox-git-server`
//! (RFC-0003 Phase 1–3).
//!
//! Exposes:
//! - `GET  /healthz`
//! - `GET  /v1/mirrors`
//! - `POST /v1/mirrors`
//! - `POST /v1/webhooks/github`
//! - `GET  /v1/changes`
//! - `GET  /v1/changes/{id}`
//! - `POST /v1/issues/{id}/run`
//! - `POST /v1/changes/{id}/deploy`
//! - `POST /v1/changes/{id}/merge`
//! - `GET  /v1/changes/{id}/attach`
//! - `GET  /v1/trajectories/{id}`
//! - `POST /v1/datasets/export`
//! - `GET  /git/{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack`
//! - `POST /git/{owner}/{repo}.git/git-upload-pack`
//! - `POST /git/{owner}/{repo}.git/git-receive-pack`

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;

use crate::dataset_export::DatasetExportRequest;
use crate::git_gateway::{GitService, SmartHttpResponse};
use crate::runner::{
    CompanionError, DeployChangeRequest, ForgeCompanion, MergeChangeRequest, RegisterMirrorRequest,
    RunIssueRequest,
};

const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Runs `mabox-git-server` on an already-bound [`TcpListener`] until shutdown.
///
/// # Errors
///
/// Returns an I/O error string if accepting connections fails.
pub async fn serve_listener(
    listener: TcpListener,
    companion: Arc<ForgeCompanion>,
) -> Result<(), String> {
    loop {
        let (stream, _peer) = listener
            .accept()
            .await
            .map_err(|e| format!("accept failed: {e}"))?;
        let io = TokioIo::new(stream);
        let state = Arc::clone(&companion);
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let state = Arc::clone(&state);
                async move { Ok::<_, Infallible>(handle_request(req, state).await) }
            });
            let _ = http1::Builder::new().serve_connection(io, service).await;
        });
    }
}

/// Binds to `addr` and serves the `mabox-git-server` HTTP API.
///
/// # Errors
///
/// Returns an error string if binding fails.
pub async fn serve_addr(addr: SocketAddr, companion: Arc<ForgeCompanion>) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;
    serve_listener(listener, companion).await
}

/// Routes a single HTTP request to [`ForgeCompanion`].
#[allow(clippy::too_many_lines)]
pub async fn handle_request(
    req: Request<Incoming>,
    companion: Arc<ForgeCompanion>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or_default().to_owned();
    let github_event = req
        .headers()
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let github_sig = req
        .headers()
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let body_bytes = match collect_body(req.into_body()).await {
        Ok(b) => b,
        Err(msg) => return error_response(StatusCode::PAYLOAD_TOO_LARGE, &msg),
    };

    if method == Method::GET && path == "/healthz" {
        return json_response(
            StatusCode::OK,
            &json!({
                "status": "ok",
                "service": "mabox-git-server",
                "mabox_endpoint": companion.mabox_endpoint(),
            }),
        );
    }

    if method == Method::GET && path == "/v1/mirrors" {
        return match companion.list_mirrors() {
            Ok(mirrors) => json_response(StatusCode::OK, &json!({ "mirrors": mirrors })),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::POST && path == "/v1/mirrors" {
        let parsed: RegisterMirrorRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid mirror request JSON: {err}"),
                );
            }
        };
        return match companion.register_mirror(parsed).await {
            Ok(resp) => json_response(StatusCode::CREATED, &resp),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::POST && path == "/v1/webhooks/github" {
        let Some(event) = github_event else {
            return error_response(StatusCode::BAD_REQUEST, "missing X-GitHub-Event header");
        };
        return match companion
            .handle_github_webhook(&event, github_sig.as_deref(), &body_bytes)
            .await
        {
            Ok(outcome) => json_response(StatusCode::OK, &outcome),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::GET && path == "/v1/changes" {
        let repo_filter = parse_query_param(&query, "repo_id");
        return match companion.list_changes(repo_filter.as_deref()) {
            Ok(changes) => json_response(StatusCode::OK, &json!({ "changes": changes })),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::POST
        && let Some(rest) = path.strip_prefix("/v1/issues/")
        && let Some(issue_id) = rest.strip_suffix("/run")
        && !issue_id.is_empty()
    {
        let mut parsed: RunIssueRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid issue run request JSON: {err}"),
                );
            }
        };
        if parsed.issue_id.trim().is_empty() {
            parsed.issue_id = percent_decode(issue_id);
        }
        return match companion.run_issue_multi_harness(parsed).await {
            Ok(resp) => json_response(StatusCode::OK, &resp),
            Err(err) => companion_error_response(&err),
        };
    }

    if let Some(rest) = path.strip_prefix("/v1/changes/") {
        if method == Method::POST
            && let Some(change_id) = rest.strip_suffix("/deploy")
            && !change_id.is_empty()
        {
            let parsed: DeployChangeRequest = if body_bytes.is_empty() {
                DeployChangeRequest {
                    prod: false,
                    canary_pct: None,
                    mode: crate::config::DeployMode::Auto,
                    domain: None,
                    distill_input: None,
                }
            } else {
                match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(err) => {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid deploy request JSON: {err}"),
                        );
                    }
                }
            };
            return match companion
                .deploy_change(&percent_decode(change_id), parsed)
                .await
            {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(err) => companion_error_response(&err),
            };
        }

        if method == Method::POST
            && let Some(change_id) = rest.strip_suffix("/merge")
            && !change_id.is_empty()
        {
            let parsed: MergeChangeRequest = if body_bytes.is_empty() {
                MergeChangeRequest::default()
            } else {
                match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(err) => {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid merge request JSON: {err}"),
                        );
                    }
                }
            };
            return match companion
                .merge_change(&percent_decode(change_id), parsed)
                .await
            {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(err) => companion_error_response(&err),
            };
        }

        if method == Method::GET
            && let Some(change_id) = rest.strip_suffix("/attach")
            && !change_id.is_empty()
        {
            return match companion.resolve_attach_target(&percent_decode(change_id)) {
                Ok(target) => json_response(StatusCode::OK, &target),
                Err(err) => companion_error_response(&err),
            };
        }

        if method == Method::GET && !rest.is_empty() && !rest.contains('/') {
            return match companion.get_change_detail(&percent_decode(rest)) {
                Ok(detail) => json_response(StatusCode::OK, &detail),
                Err(err) => companion_error_response(&err),
            };
        }
    }

    if method == Method::GET
        && let Some(trace_id) = path.strip_prefix("/v1/trajectories/")
        && !trace_id.is_empty()
        && !trace_id.contains('/')
    {
        return match companion.get_trajectory_detail(&percent_decode(trace_id)) {
            Ok(detail) => json_response(StatusCode::OK, &detail),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::POST && path == "/v1/datasets/export" {
        let parsed: DatasetExportRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid dataset export JSON: {err}"),
                );
            }
        };
        return match companion.export_datasets(&parsed) {
            Ok(resp) => json_response(StatusCode::OK, &resp),
            Err(err) => companion_error_response(&err),
        };
    }

    // Cloud-Native Git Smart HTTP Wire Gateway:
    //   GET  /git/{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack
    //   POST /git/{owner}/{repo}.git/git-upload-pack
    //   POST /git/{owner}/{repo}.git/git-receive-pack
    if let Some((owner, repo, endpoint)) = parse_git_smart_http_route(&path) {
        if method == Method::GET && endpoint == "info/refs" {
            let Some(service_raw) = parse_query_param(&query, "service") else {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "missing required ?service=git-upload-pack|git-receive-pack query parameter",
                );
            };
            let service = match GitService::parse(&service_raw) {
                Ok(s) => s,
                Err(err) => return error_response(StatusCode::BAD_REQUEST, &err.to_string()),
            };
            return match companion.git_info_refs(&owner, &repo, service).await {
                Ok(resp) => smart_http_response(resp),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::POST && endpoint == "git-receive-pack" {
            return match companion.git_receive_pack(&owner, &repo, &body_bytes).await {
                Ok(outcome) => smart_http_response(outcome.response),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::POST && endpoint == "git-upload-pack" {
            return match companion.git_upload_pack(&owner, &repo, &body_bytes).await {
                Ok(resp) => smart_http_response(resp),
                Err(err) => companion_error_response(&err),
            };
        }
    }

    error_response(
        StatusCode::NOT_FOUND,
        &format!("route not found: {method} {path}"),
    )
}

async fn collect_body(mut body: Incoming) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| format!("failed to read request body: {e}"))?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > MAX_REQUEST_BODY_BYTES {
                return Err("request body exceeds 8 MiB limit".to_owned());
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

fn smart_http_response(resp: SmartHttpResponse) -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", resp.content_type)
        .header("cache-control", "no-cache")
        .body(Full::new(Bytes::from(resp.body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn parse_git_smart_http_route(path: &str) -> Option<(String, String, String)> {
    let rest = path.strip_prefix("/git/")?;
    let (owner, after_owner) = rest.split_once('/')?;
    let (repo_raw, endpoint) = after_owner.split_once('/')?;
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);
    if owner.is_empty() || repo.is_empty() || endpoint.is_empty() {
        return None;
    }
    Some((
        percent_decode(owner),
        percent_decode(repo),
        endpoint.to_owned(),
    ))
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"{}"))))
}

fn error_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    json_response(status, &json!({ "error": message }))
}

fn companion_error_response(err: &CompanionError) -> Response<Full<Bytes>> {
    let status =
        StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    error_response(status, &err.to_string())
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
