//! Standalone HTTP API, Cloud-Native Git Smart HTTP Server & Static UI Host
//! for `mabox-git-server` (RFC-0003 Phase 1–3 + Web Frontend).
//!
//! Exposes:
//! - `GET  /healthz`
//! - `GET  /v1/spaces`
//! - `POST /v1/spaces`
//! - `POST /v1/spaces/{owner}/{repo}/bake`
//! - `GET  /v1/mirrors`
//! - `POST /v1/mirrors`
//! - `POST /v1/mirrors/{owner}/{repo}/bake`
//! - `POST /v1/webhooks/github`
//! - `GET  /v1/intents` · `POST /v1/intents` · `GET /v1/intents/{id}`
//! - `POST /v1/intents/{id}/claim` · `POST /v1/intents/{id}/sub-intents`
//! - `POST /v1/grants` · `GET /v1/grants/{id}` · `POST /v1/grants/{id}/attenuate`
//! - `GET  /v1/changes`
//! - `GET  /v1/changes/{id}`
//! - `POST /v1/issues/{id}/run`
//! - `POST /v1/changes/{id}/verify` · `POST /v1/changes/{id}/review` (`/feedback`, `/approve`, `/reject`)
//! - `POST /v1/changes/{id}/deploy`
//! - `POST /v1/changes/{id}/merge`
//! - `GET  /v1/changes/{id}/attach`
//! - `GET  /v1/decisions` · `POST /v1/decisions` · `GET /v1/decisions/{id}` · `POST /v1/decisions/{id}/resolve`
//! - `GET  /v1/repos/{owner}/{repo}/commit-guard` · `PUT /v1/repos/{owner}/{repo}/commit-guard`
//! - `GET  /v1/repos/{owner}/{repo}/policy` · `PUT /v1/repos/{owner}/{repo}/policy`
//! - `GET  /v1/merge-queue`
//! - `GET  /v1/trajectories` · `GET /v1/trajectories/{id}` · `POST /v1/trajectories/{id}/opt-in`
//! - `POST /v1/datasets/export`
//! - `GET  /v1/repos/{owner}/{repo}/refs`
//! - `GET  /v1/repos/{owner}/{repo}/wal`
//! - `GET  /git/{owner}/{repo}.git/info/refs?service=git-upload-pack|git-receive-pack`
//! - `POST /git/{owner}/{repo}.git/git-upload-pack`
//! - `POST /git/{owner}/{repo}.git/git-receive-pack`
//! - `GET  /*` (Static `git-console/dist` SPA host with traversal protection & fallback landing page)

use std::convert::Infallible;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;

use crate::dataset_export::DatasetExportRequest;
use crate::domain::{DecisionStatus, ReviewDecision};
use crate::git_gateway::{GitService, SmartHttpResponse};
use crate::runner::{
    AttenuateGrantRequest, BakeMirrorRequest, ClaimIntentRequest, CompanionError,
    CreateDecisionRequest, CreateIntentRequest, CreateSubIntentRequest, DeployChangeRequest,
    ForgeCompanion, IssueGrantRequest, MergeChangeRequest, RegisterMirrorRequest,
    ResolveDecisionRequest, ReviewChangeRequest, RunIssueRequest, SetCommitGuardRequest,
    SetRepoPolicyRequest, SetTrajectoryOptInRequest, VerifyChangeRequest,
};

const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;

const LANDING_FALLBACK_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>mabox git — Forge Server</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0; min-height: 100vh; display: grid; place-items: center;
      background: #08080a; color: #f2f2f5;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .card {
      max-width: 640px; margin: 24px; padding: 28px 32px;
      border: 1px solid rgba(255,255,255,0.09); border-radius: 10px;
      background: #0d0d10; box-shadow: 0 24px 60px rgba(0,0,0,0.75);
    }
    h1 { margin: 0 0 8px; font-size: 20px; letter-spacing: -0.02em; }
    p { margin: 8px 0; color: #9494a0; font-size: 13.5px; line-height: 1.55; }
    pre {
      margin: 14px 0; padding: 12px 14px; border-radius: 7px;
      background: #040405; border: 1px solid rgba(255,255,255,0.08);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
      color: #34d399; overflow-x: auto;
    }
    ul { margin: 12px 0 0; padding-left: 18px; color: #9494a0; font-size: 12.5px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: #f2f2f5; }
  </style>
</head>
<body>
  <main class="card">
    <h1>mabox-git-server is running</h1>
    <p>Static UI bundle (<code>git-console/dist</code>) was not found on disk. Build the frontend or pass <code>--ui-dir &lt;path&gt;</code> / <code>MABOX_GIT_UI_DIR</code>:</p>
    <pre>cd git-console &amp;&amp; pnpm install &amp;&amp; pnpm build</pre>
    <p>All Forge HTTP &amp; Cloud-Native Git Smart HTTP endpoints remain active:</p>
    <ul>
      <li><code>GET /healthz</code></li>
      <li><code>GET /v1/mirrors</code> · <code>POST /v1/mirrors</code></li>
      <li><code>GET /v1/changes</code> · <code>GET /v1/changes/{id}</code></li>
      <li><code>GET /v1/merge-queue</code> · <code>GET /v1/trajectories</code></li>
      <li><code>GET /v1/repos/{owner}/{repo}/refs</code> · <code>GET /v1/repos/{owner}/{repo}/wal</code></li>
      <li><code>GET /git/{owner}/{repo}.git/info/refs?service=git-upload-pack</code></li>
    </ul>
  </main>
</body>
</html>
"#;

/// Static UI hosting options for [`serve_listener_with_options`] and
/// [`handle_request_with_options`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServerOptions {
    /// Directory containing built `git-console/dist` static assets (`index.html`).
    pub ui_dir: Option<PathBuf>,
    /// Explicitly disables static UI & fallback landing page (`--no-ui`).
    pub ui_disabled: bool,
}

impl ServerOptions {
    /// Auto-discovers `git-console/dist` from `MABOX_GIT_UI_DIR`, `./git-console/dist`,
    /// or `<exe_dir>/../../git-console/dist`.
    #[must_use]
    pub fn auto_discovered() -> Self {
        Self {
            ui_dir: detect_local_ui_dir(),
            ui_disabled: false,
        }
    }
}

/// Discovers a pre-built `git-console` bundle (`index.html`) from `MABOX_GIT_UI_DIR`,
/// `./git-console/dist`, or `<exe_dir>/../../git-console/dist`.
#[must_use]
pub fn detect_local_ui_dir() -> Option<PathBuf> {
    if let Some(env_dir) = env::var_os("MABOX_GIT_UI_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.join("index.html").is_file())
    {
        return Some(env_dir);
    }
    if let Ok(cwd) = env::current_dir() {
        let candidate = cwd.join("git-console").join("dist");
        if candidate.join("index.html").is_file() {
            return Some(candidate);
        }
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(4) {
            let candidate = ancestor.join("git-console").join("dist");
            if candidate.join("index.html").is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Runs `mabox-git-server` on an already-bound [`TcpListener`] until shutdown.
///
/// # Errors
///
/// Returns an I/O error string if accepting connections fails.
pub async fn serve_listener(
    listener: TcpListener,
    companion: Arc<ForgeCompanion>,
) -> Result<(), String> {
    serve_listener_with_options(listener, companion, ServerOptions::default()).await
}

/// Runs `mabox-git-server` on an already-bound [`TcpListener`] with custom [`ServerOptions`].
///
/// # Errors
///
/// Returns an I/O error string if accepting connections fails.
pub async fn serve_listener_with_options(
    listener: TcpListener,
    companion: Arc<ForgeCompanion>,
    options: ServerOptions,
) -> Result<(), String> {
    let options = Arc::new(options);
    loop {
        let (stream, _peer) = listener
            .accept()
            .await
            .map_err(|e| format!("accept failed: {e}"))?;
        let io = TokioIo::new(stream);
        let state = Arc::clone(&companion);
        let opts = Arc::clone(&options);
        tokio::spawn(async move {
            let service = service_fn(move |req| {
                let state = Arc::clone(&state);
                let opts = Arc::clone(&opts);
                async move { Ok::<_, Infallible>(handle_request_with_options(req, state, &opts).await) }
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
    serve_addr_with_options(addr, companion, ServerOptions::auto_discovered()).await
}

/// Binds to `addr` and serves `mabox-git-server` with explicit [`ServerOptions`].
///
/// # Errors
///
/// Returns an error string if binding fails.
pub async fn serve_addr_with_options(
    addr: SocketAddr,
    companion: Arc<ForgeCompanion>,
    options: ServerOptions,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("failed to bind {addr}: {e}"))?;
    serve_listener_with_options(listener, companion, options).await
}

/// Routes a single HTTP request to [`ForgeCompanion`] using default [`ServerOptions`].
pub async fn handle_request(
    req: Request<Incoming>,
    companion: Arc<ForgeCompanion>,
) -> Response<Full<Bytes>> {
    handle_request_with_options(req, companion, &ServerOptions::default()).await
}

/// Routes a single HTTP request to [`ForgeCompanion`] or the static `git-console` UI host.
#[allow(clippy::too_many_lines)]
pub async fn handle_request_with_options(
    req: Request<Incoming>,
    companion: Arc<ForgeCompanion>,
    options: &ServerOptions,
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
    let grant_header = req
        .headers()
        .get("x-mabox-grant")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if method == Method::OPTIONS {
        return with_cors_headers(
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header("access-control-max-age", "86400")
                .body(Full::new(Bytes::new()))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        );
    }

    let resp = dispatch_request(
        method,
        path,
        query,
        github_event,
        github_sig,
        grant_header,
        req.into_body(),
        companion,
        options,
    )
    .await;
    with_cors_headers(resp)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn dispatch_request(
    method: Method,
    path: String,
    query: String,
    github_event: Option<String>,
    github_sig: Option<String>,
    grant_header: Option<String>,
    body: Incoming,
    companion: Arc<ForgeCompanion>,
    options: &ServerOptions,
) -> Response<Full<Bytes>> {
    let body_bytes = match collect_body(body).await {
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
                "ui_enabled": !options.ui_disabled && options.ui_dir.as_deref().is_some_and(|d| d.join("index.html").is_file()),
            }),
        );
    }

    if method == Method::GET && path == "/v1/spaces" {
        return match companion.list_mirror_views() {
            Ok(spaces) => json_response(StatusCode::OK, &json!({ "spaces": spaces })),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::POST && path == "/v1/spaces" {
        let mut parsed: RegisterMirrorRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid space request JSON: {err}"),
                );
            }
        };
        parsed.local_only = true;
        return match companion.register_mirror(parsed).await {
            Ok(resp) => json_response(StatusCode::CREATED, &resp),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::GET && path == "/v1/mirrors" {
        return match companion.list_mirror_views() {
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

    if method == Method::POST
        && let Some((owner, repo)) = parse_mirror_bake_route(&path)
    {
        let parsed: BakeMirrorRequest = if body_bytes.is_empty() {
            BakeMirrorRequest::default()
        } else {
            match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid bake request JSON: {err}"),
                    );
                }
            }
        };
        return match companion
            .bake_mirror(&owner, &repo, parsed.commit_sha.as_deref())
            .await
        {
            Ok(resp) => json_response(StatusCode::OK, &resp),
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
        return match companion.list_change_views(repo_filter.as_deref()) {
            Ok(changes) => json_response(StatusCode::OK, &json!({ "changes": changes })),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::GET && path == "/v1/merge-queue" {
        let repo_filter = parse_query_param(&query, "repo_id");
        return match companion.get_merge_queue_snapshot(repo_filter.as_deref()) {
            Ok(snapshot) => json_response(StatusCode::OK, &snapshot),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::GET && path == "/v1/trajectories" {
        let repo_filter = parse_query_param(&query, "repo_id");
        return match companion.list_trajectories(repo_filter.as_deref()) {
            Ok(trajectories) => {
                json_response(StatusCode::OK, &json!({ "trajectories": trajectories }))
            }
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::GET && path == "/v1/intents" {
        let repo_filter = parse_query_param(&query, "repo_id");
        return match companion.list_intents(repo_filter.as_deref()) {
            Ok(intents) => json_response(StatusCode::OK, &json!({ "intents": intents })),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::POST && path == "/v1/intents" {
        let parsed: CreateIntentRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid intent request JSON: {err}"),
                );
            }
        };
        return match companion.create_intent(parsed, grant_header.as_deref()) {
            Ok(intent) => json_response(StatusCode::CREATED, &intent),
            Err(err) => companion_error_response(&err),
        };
    }

    if let Some(rest) = path.strip_prefix("/v1/intents/") {
        if method == Method::POST
            && let Some(intent_id) = rest.strip_suffix("/claim")
            && !intent_id.is_empty()
        {
            let parsed: ClaimIntentRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid intent claim JSON: {err}"),
                    );
                }
            };
            return match companion.claim_intent(
                &percent_decode(intent_id),
                &parsed,
                grant_header.as_deref(),
            ) {
                Ok(claim) => json_response(StatusCode::OK, &claim),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::POST
            && let Some(intent_id) = rest.strip_suffix("/sub-intents")
            && !intent_id.is_empty()
        {
            let parsed: CreateSubIntentRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid sub-intent request JSON: {err}"),
                    );
                }
            };
            return match companion.create_sub_intent(
                &percent_decode(intent_id),
                parsed,
                grant_header.as_deref(),
            ) {
                Ok(resp) => json_response(StatusCode::CREATED, &resp),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::GET && !rest.is_empty() && !rest.contains('/') {
            return match companion.get_intent_detail(&percent_decode(rest)) {
                Ok(detail) => json_response(StatusCode::OK, &detail),
                Err(err) => companion_error_response(&err),
            };
        }
    }

    if method == Method::POST && path == "/v1/grants" {
        let parsed: IssueGrantRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid grant request JSON: {err}"),
                );
            }
        };
        return match companion.issue_grant(parsed) {
            Ok(grant) => json_response(StatusCode::CREATED, &grant),
            Err(err) => companion_error_response(&err),
        };
    }

    if let Some(rest) = path.strip_prefix("/v1/grants/") {
        if method == Method::POST
            && let Some(parent_id) = rest.strip_suffix("/attenuate")
            && !parent_id.is_empty()
        {
            let parsed: AttenuateGrantRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid grant attenuate JSON: {err}"),
                    );
                }
            };
            return match companion.attenuate_grant(&percent_decode(parent_id), parsed) {
                Ok(grant) => json_response(StatusCode::CREATED, &grant),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::GET && !rest.is_empty() && !rest.contains('/') {
            return match companion.get_grant_view(&percent_decode(rest)) {
                Ok(grant) => json_response(StatusCode::OK, &grant),
                Err(err) => companion_error_response(&err),
            };
        }
    }

    if method == Method::GET && path == "/v1/decisions" {
        let repo_filter = parse_query_param(&query, "repo_id");
        let status_filter = match parse_query_param(&query, "status") {
            Some(raw) => match DecisionStatus::parse(&raw) {
                Ok(st) => Some(st),
                Err(err) => return error_response(StatusCode::BAD_REQUEST, &err.to_string()),
            },
            None => None,
        };
        return match companion.list_decisions(repo_filter.as_deref(), status_filter) {
            Ok(decisions) => json_response(StatusCode::OK, &json!({ "decisions": decisions })),
            Err(err) => companion_error_response(&err),
        };
    }

    if method == Method::POST && path == "/v1/decisions" {
        let parsed: CreateDecisionRequest = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("invalid decision request JSON: {err}"),
                );
            }
        };
        return match companion.create_decision(parsed) {
            Ok(decision) => json_response(StatusCode::CREATED, &decision),
            Err(err) => companion_error_response(&err),
        };
    }

    if let Some(rest) = path.strip_prefix("/v1/decisions/") {
        if method == Method::POST
            && let Some(decision_id) = rest.strip_suffix("/resolve")
            && !decision_id.is_empty()
        {
            let parsed: ResolveDecisionRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid decision resolve JSON: {err}"),
                    );
                }
            };
            return match companion.resolve_decision(
                &percent_decode(decision_id),
                parsed,
                grant_header.as_deref(),
            ) {
                Ok(decision) => json_response(StatusCode::OK, &decision),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::GET && !rest.is_empty() && !rest.contains('/') {
            return match companion.get_decision(&percent_decode(rest)) {
                Ok(decision) => json_response(StatusCode::OK, &decision),
                Err(err) => companion_error_response(&err),
            };
        }
    }

    if let Some((owner, repo, sub)) = parse_repo_api_route(&path) {
        if method == Method::GET && sub == "refs" {
            return match companion.list_repo_refs(&owner, &repo).await {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::GET && sub == "wal" {
            return match companion.list_repo_wal(&owner, &repo) {
                Ok(resp) => json_response(StatusCode::OK, &resp),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::GET && sub == "commit-guard" {
            return match companion.get_commit_guard(&owner, &repo) {
                Ok(policy) => json_response(StatusCode::OK, &policy),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::PUT && sub == "commit-guard" {
            let parsed: SetCommitGuardRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid commit-guard JSON: {err}"),
                    );
                }
            };
            return match companion.set_commit_guard(&owner, &repo, parsed, grant_header.as_deref())
            {
                Ok(policy) => json_response(StatusCode::OK, &policy),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::GET && sub == "policy" {
            return match companion.get_repo_policy(&owner, &repo) {
                Ok(policy) => json_response(StatusCode::OK, &policy),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::PUT && sub == "policy" {
            let parsed: SetRepoPolicyRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid repo policy JSON: {err}"),
                    );
                }
            };
            return match companion.set_repo_policy_with_grant(
                &owner,
                &repo,
                &parsed,
                grant_header.as_deref(),
            ) {
                Ok(policy) => json_response(StatusCode::OK, &policy),
                Err(err) => companion_error_response(&err),
            };
        }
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
        return match companion
            .run_issue_multi_harness_with_grant(parsed, grant_header.as_deref())
            .await
        {
            Ok(resp) => json_response(StatusCode::OK, &resp),
            Err(err) => companion_error_response(&err),
        };
    }

    if let Some(rest) = path.strip_prefix("/v1/changes/") {
        if method == Method::POST
            && let Some(change_id) = rest.strip_suffix("/verify")
            && !change_id.is_empty()
        {
            let parsed: VerifyChangeRequest = if body_bytes.is_empty() {
                VerifyChangeRequest::default()
            } else {
                match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(err) => {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid verify request JSON: {err}"),
                        );
                    }
                }
            };
            return match companion
                .verify_change(&percent_decode(change_id), parsed, grant_header.as_deref())
                .await
            {
                Ok(verdict) => json_response(StatusCode::OK, &verdict),
                Err(err) => companion_error_response(&err),
            };
        }

        if method == Method::POST
            && let Some((change_id, forced_decision)) = rest
                .strip_suffix("/review")
                .map(|id| (id, None))
                .or_else(|| rest.strip_suffix("/feedback").map(|id| (id, None)))
                .or_else(|| {
                    rest.strip_suffix("/approve")
                        .map(|id| (id, Some(ReviewDecision::Approve)))
                })
                .or_else(|| {
                    rest.strip_suffix("/reject")
                        .map(|id| (id, Some(ReviewDecision::Reject)))
                })
            && !change_id.is_empty()
        {
            let mut parsed: ReviewChangeRequest = if body_bytes.is_empty() {
                ReviewChangeRequest {
                    reviewer: "human".to_owned(),
                    decision: forced_decision.unwrap_or(ReviewDecision::Comment),
                    comment: String::new(),
                    takeover_acp_diff: None,
                    grant_id: None,
                }
            } else {
                match serde_json::from_slice(&body_bytes) {
                    Ok(v) => v,
                    Err(err) => {
                        return error_response(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid review request JSON: {err}"),
                        );
                    }
                }
            };
            if let Some(dec) = forced_decision {
                parsed.decision = dec;
            }
            return match companion.review_change(
                &percent_decode(change_id),
                parsed,
                grant_header.as_deref(),
            ) {
                Ok(review) => json_response(StatusCode::OK, &review),
                Err(err) => companion_error_response(&err),
            };
        }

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
                .deploy_change_with_grant(
                    &percent_decode(change_id),
                    parsed,
                    grant_header.as_deref(),
                )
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
                .merge_change_with_grant(
                    &percent_decode(change_id),
                    parsed,
                    grant_header.as_deref(),
                )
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

    if let Some(rest) = path.strip_prefix("/v1/trajectories/") {
        if method == Method::POST
            && let Some(trace_id) = rest.strip_suffix("/opt-in")
            && !trace_id.is_empty()
        {
            let parsed: SetTrajectoryOptInRequest = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return error_response(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid trajectory opt-in JSON: {err}"),
                    );
                }
            };
            return match companion.set_trajectory_opt_in_with_grant(
                &percent_decode(trace_id),
                &parsed,
                grant_header.as_deref(),
            ) {
                Ok(record) => json_response(StatusCode::OK, &record),
                Err(err) => companion_error_response(&err),
            };
        }
        if method == Method::GET && !rest.is_empty() && !rest.contains('/') {
            return match companion.get_trajectory_detail(&percent_decode(rest)) {
                Ok(detail) => json_response(StatusCode::OK, &detail),
                Err(err) => companion_error_response(&err),
            };
        }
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
        return match companion.export_datasets_with_grant(&parsed, grant_header.as_deref()) {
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

    // Static `git-console/dist` SPA Hosting & helpful landing fallback for non-API GET/HEAD routes.
    if (method == Method::GET || method == Method::HEAD)
        && !options.ui_disabled
        && path != "/v1"
        && !path.starts_with("/v1/")
        && path != "/git"
        && !path.starts_with("/git/")
    {
        let head_only = method == Method::HEAD;
        if let Some(ui_root) = options.ui_dir.as_deref()
            && ui_root.join("index.html").is_file()
        {
            return serve_ui_asset(ui_root, &path, head_only);
        }
        return static_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            "no-cache",
            if head_only {
                Bytes::new()
            } else {
                Bytes::from_static(LANDING_FALLBACK_HTML.as_bytes())
            },
        );
    }

    error_response(
        StatusCode::NOT_FOUND,
        &format!("route not found: {method} {path}"),
    )
}

fn serve_ui_asset(root: &Path, raw_path: &str, head_only: bool) -> Response<Full<Bytes>> {
    let decoded_path = percent_decode(raw_path);
    if has_unsafe_path_tokens(raw_path) || has_unsafe_path_tokens(&decoded_path) {
        return static_response(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            "no-cache",
            Bytes::from_static(b"invalid asset path"),
        );
    }

    let Ok(canon_root) = fs::canonicalize(root) else {
        return static_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            "no-cache",
            if head_only {
                Bytes::new()
            } else {
                Bytes::from_static(LANDING_FALLBACK_HTML.as_bytes())
            },
        );
    };

    let rel = decoded_path.trim_start_matches('/');
    let rel_target = if rel.is_empty() { "index.html" } else { rel };
    let candidate = canon_root.join(rel_target);

    // Fail closed if an existing path or symlink escapes `canon_root`.
    if fs::symlink_metadata(&candidate).is_ok() {
        match fs::canonicalize(&candidate) {
            Ok(canon) if canon.starts_with(&canon_root) => {
                if canon.is_file() {
                    return serve_file_bytes(&canon, rel_target, head_only);
                }
            }
            _ => {
                return static_response(
                    StatusCode::FORBIDDEN,
                    "text/plain; charset=utf-8",
                    "no-cache",
                    Bytes::from_static(b"forbidden asset path"),
                );
            }
        }
    }

    // Missing file with an explicit extension -> 404 (never serve index.html for missing JS/CSS).
    if Path::new(rel_target).extension().is_some() {
        return static_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "no-cache",
            if head_only {
                Bytes::new()
            } else {
                Bytes::from_static(b"asset not found")
            },
        );
    }

    // SPA fallback to `index.html` for client-side routes (e.g. `/changes/chg-1`, `/queue`).
    let index_candidate = canon_root.join("index.html");
    match fs::canonicalize(&index_candidate) {
        Ok(canon) if canon.starts_with(&canon_root) && canon.is_file() => {
            serve_file_bytes(&canon, "index.html", head_only)
        }
        _ => static_response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "no-cache",
            Bytes::from_static(b"index.html unavailable"),
        ),
    }
}

fn serve_file_bytes(file_path: &Path, rel_target: &str, head_only: bool) -> Response<Full<Bytes>> {
    let Ok(bytes) = fs::read(file_path) else {
        return static_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "text/plain; charset=utf-8",
            "no-cache",
            Bytes::from_static(b"failed to read static asset"),
        );
    };
    let content_type = ui_mime_type(file_path);
    let cache_control =
        if rel_target.starts_with("assets/") && content_type != "text/html; charset=utf-8" {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        };
    static_response(
        StatusCode::OK,
        content_type,
        cache_control,
        if head_only {
            Bytes::new()
        } else {
            Bytes::from(bytes)
        },
    )
}

fn has_unsafe_path_tokens(path: &str) -> bool {
    path.contains('\0') || path.contains('\\') || path.split('/').any(|seg| seg == "..")
}

fn ui_mime_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json" | "map") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        Some("ttf") => "font/ttf",
        Some("wasm") => "application/wasm",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn static_response(
    status: StatusCode,
    content_type: &'static str,
    cache_control: &'static str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("cache-control", cache_control)
        .header("x-content-type-options", "nosniff")
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn with_cors_headers(mut resp: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("access-control-allow-origin"),
        HeaderValue::from_static("*"),
    );
    headers.insert(
        HeaderName::from_static("access-control-allow-methods"),
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        HeaderName::from_static("access-control-allow-headers"),
        HeaderValue::from_static(
            "Content-Type, Authorization, X-Mabox-Grant, X-GitHub-Event, X-Hub-Signature-256",
        ),
    );
    resp
}

async fn collect_body(mut body: Incoming) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| format!("failed to read request body: {e}"))?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > MAX_REQUEST_BODY_BYTES {
                return Err("request body exceeds 32 MiB limit".to_owned());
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

fn parse_mirror_bake_route(path: &str) -> Option<(String, String)> {
    let rest = path
        .strip_prefix("/v1/mirrors/")
        .or_else(|| path.strip_prefix("/v1/spaces/"))?;
    let trimmed = rest.strip_suffix("/bake")?;
    let (owner, repo) = trimmed.split_once('/')?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return None;
    }
    Some((percent_decode(owner), percent_decode(repo)))
}

fn parse_repo_api_route(path: &str) -> Option<(String, String, String)> {
    let rest = path.strip_prefix("/v1/repos/")?;
    let (owner, after_owner) = rest.split_once('/')?;
    let (repo, sub) = after_owner.split_once('/')?;
    if owner.is_empty() || repo.is_empty() || sub.is_empty() || sub.contains('/') {
        return None;
    }
    Some((percent_decode(owner), percent_decode(repo), sub.to_owned()))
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
    if let CompanionError::NeedsDecision(decision) = err {
        return json_response(
            status,
            &json!({
                "error": err.to_string(),
                "code": "needs_decision",
                "decision_id": decision.decision_id,
                "guard_id": decision.guard_id,
                "decision": decision,
            }),
        );
    }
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
