//! Hyper 1.x HTTP/JSON Patroni-ready DCS API server (`mabox-dcs`).
//!
//! Endpoints:
//! - `GET  /healthz`                                   — liveness + phase/epoch/leader info
//! - `GET  /readyz`                                    — `200` iff Active within `local_lease_deadline`, else `503` + `X-Mabox-Dcs-Leader`
//! - `GET  /v1/clusters/{cluster_id}`                  — full live cluster snapshot
//! - `DELETE /v1/clusters/{cluster_id}`                — wipe cluster namespace (`delete_cluster`)
//! - `GET  /v1/clusters/{cluster_id}/watch?wait_index=&wait_ms=` — real-time durable long-poll watch
//! - `POST /v1/clusters/{cluster_id}/leader/acquire`   — atomic leader acquisition (`MustNotExist` + TTL)
//! - `POST /v1/clusters/{cluster_id}/leader/renew`     — atomic leader renewal (`ExpectedOwner` + TTL)
//! - `POST /v1/clusters/{cluster_id}/leader/release`   — atomic leader release (`ExpectedOwner`)
//! - `GET  /v1/clusters/{cluster_id}/kv/{key...}`      — single key read (`404` if absent/expired)
//! - `PUT  /v1/clusters/{cluster_id}/kv/{key...}`      — linearizable CAS upsert
//! - `DELETE /v1/clusters/{cluster_id}/kv/{key...}`    — linearizable conditional delete

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, info, warn};

use crate::store::{
    AcquireLeaderRequest, DcsEngine, DcsError, DeleteKvRequest, PutKvRequest, ReleaseLeaderRequest,
    RenewLeaderRequest,
};

/// Header returned on `503 Service Unavailable` responses indicating the
/// currently known Active `mabox-dcs` URL for immediate client failover/redirect.
pub const LEADER_HINT_HEADER: &str = "x-mabox-dcs-leader";

/// Maximum request body size accepted by the DCS HTTP API (1 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// Running HTTP DCS server bound to a local TCP socket.
pub struct DcsHttpServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl DcsHttpServer {
    /// Binds a TCP listener on `listen_addr` and spawns the Hyper HTTP/1.1 server
    /// serving `engine`.
    ///
    /// # Errors
    ///
    /// Returns [`std::io::Error`] if binding the TCP listener fails.
    pub async fn bind(listen_addr: SocketAddr, engine: Arc<DcsEngine>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join_handle = tokio::spawn(serve_loop(listener, engine, shutdown_rx));
        info!(%local_addr, "mabox-dcs HTTP server listening");
        Ok(Self {
            local_addr,
            shutdown_tx,
            join_handle,
        })
    }

    /// Returns the bound local socket address (useful when binding `:0` in tests).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the base HTTP URL for this bound server (`http://ip:port`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Gracefully stops accepting new connections and waits for the accept loop to exit.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

async fn serve_loop(
    listener: TcpListener,
    engine: Arc<DcsEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "mabox-dcs accept error");
                        continue;
                    }
                };
                let engine_clone = Arc::clone(&engine);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let eng = Arc::clone(&engine_clone);
                        async move { Ok::<_, Infallible>(handle_request(eng, req).await) }
                    });
                    if let Err(err) = http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(io, svc)
                        .await
                    {
                        debug!(%peer_addr, error = %err, "mabox-dcs HTTP connection closed");
                    }
                });
            }
        }
    }
}

/// Dispatches a single HTTP request against `engine`.
#[allow(clippy::too_many_lines)]
pub async fn handle_request(
    engine: Arc<DcsEngine>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();

    if method == Method::GET && path == "/healthz" {
        return json_response(
            StatusCode::OK,
            &json!({
                "status": "ok",
                "node_id": engine.node_id(),
                "phase": engine.phase().as_str(),
                "epoch": engine.active_epoch(),
                "ready": engine.is_ready(),
                "leader_url": engine.known_leader_url(),
            }),
            None,
        );
    }

    if method == Method::GET && path == "/readyz" {
        let ready = engine.is_ready();
        let status = if ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        let leader_hint = if ready {
            None
        } else {
            engine.known_leader_url()
        };
        return json_response(
            status,
            &json!({
                "ready": ready,
                "node_id": engine.node_id(),
                "phase": engine.phase().as_str(),
                "epoch": engine.active_epoch(),
                "leader_url": engine.known_leader_url(),
            }),
            leader_hint.as_deref(),
        );
    }

    let Some(cluster_path) = path.strip_prefix("/v1/clusters/") else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": "not_found", "path": path }),
            None,
        );
    };

    let (raw_cluster_id, sub_path) = match cluster_path.split_once('/') {
        Some((cluster, tail)) => (cluster, Some(tail)),
        None => (cluster_path, None),
    };
    let cluster_id = percent_decode(raw_cluster_id);

    match (method, sub_path) {
        (Method::GET, None | Some("")) => match engine.get_cluster_snapshot(&cluster_id).await {
            Ok(snapshot) => json_response(StatusCode::OK, &snapshot, None),
            Err(err) => error_response(&err),
        },
        (Method::DELETE, None | Some("")) => match engine.delete_cluster(&cluster_id).await {
            Ok(outcome) => json_response(StatusCode::OK, &outcome, None),
            Err(err) => error_response(&err),
        },
        (Method::GET, Some("watch")) => {
            let wait_index = parse_query_u64(&query, "wait_index").unwrap_or(0);
            let wait_ms = parse_query_u64(&query, "wait_ms").unwrap_or(10_000);
            match engine.watch_cluster(&cluster_id, wait_index, wait_ms).await {
                Ok(outcome) => json_response(StatusCode::OK, &outcome, None),
                Err(err) => error_response(&err),
            }
        }
        (Method::POST, Some("leader/acquire")) => {
            let body: AcquireLeaderRequest = match read_json_body(req).await {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };
            match engine.acquire_leader(&cluster_id, body).await {
                Ok(outcome) => json_response(
                    StatusCode::OK,
                    &json!({
                        "acquired": true,
                        "cluster_index": outcome.cluster_index,
                        "record": outcome.record,
                    }),
                    None,
                ),
                Err(DcsError::Conflict { current_version }) => json_response(
                    StatusCode::CONFLICT,
                    &json!({
                        "acquired": false,
                        "error": "conflict",
                        "current_version": current_version,
                    }),
                    None,
                ),
                Err(err) => error_response(&err),
            }
        }
        (Method::POST, Some("leader/renew")) => {
            let body: RenewLeaderRequest = match read_json_body(req).await {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };
            match engine.renew_leader(&cluster_id, body).await {
                Ok(outcome) => json_response(
                    StatusCode::OK,
                    &json!({
                        "renewed": true,
                        "cluster_index": outcome.cluster_index,
                        "record": outcome.record,
                    }),
                    None,
                ),
                Err(DcsError::Conflict { current_version }) => json_response(
                    StatusCode::CONFLICT,
                    &json!({
                        "renewed": false,
                        "error": "conflict",
                        "current_version": current_version,
                    }),
                    None,
                ),
                Err(err) => error_response(&err),
            }
        }
        (Method::POST, Some("leader/release")) => {
            let body: ReleaseLeaderRequest = match read_json_body(req).await {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };
            match engine.release_leader(&cluster_id, body).await {
                Ok(outcome) => json_response(
                    StatusCode::OK,
                    &json!({
                        "released": outcome.deleted,
                        "cluster_index": outcome.cluster_index,
                    }),
                    None,
                ),
                Err(DcsError::Conflict { current_version }) => json_response(
                    StatusCode::CONFLICT,
                    &json!({
                        "released": false,
                        "error": "conflict",
                        "current_version": current_version,
                    }),
                    None,
                ),
                Err(err) => error_response(&err),
            }
        }
        (Method::GET, Some(tail)) if tail.starts_with("kv/") => {
            let key = percent_decode(tail.trim_start_matches("kv/"));
            match engine.get_kv(&cluster_id, &key).await {
                Ok(record) => json_response(StatusCode::OK, &record, None),
                Err(err) => error_response(&err),
            }
        }
        (Method::PUT, Some(tail)) if tail.starts_with("kv/") => {
            let key = percent_decode(tail.trim_start_matches("kv/"));
            let body: PutKvRequest = match read_json_body(req).await {
                Ok(v) => v,
                Err(err_resp) => return *err_resp,
            };
            match engine.put_kv(&cluster_id, &key, body).await {
                Ok(outcome) => json_response(StatusCode::OK, &outcome, None),
                Err(err) => error_response(&err),
            }
        }
        (Method::DELETE, Some(tail)) if tail.starts_with("kv/") => {
            let key = percent_decode(tail.trim_start_matches("kv/"));
            let mut delete_req = DeleteKvRequest {
                expected_version: parse_query_u64(&query, "expected_version"),
                expected_owner: parse_query_string(&query, "expected_owner"),
            };
            if delete_req.expected_version.is_none() && delete_req.expected_owner.is_none() {
                match read_optional_json_body::<DeleteKvRequest>(req).await {
                    Ok(Some(body)) => delete_req = body,
                    Ok(None) => {}
                    Err(err_resp) => return *err_resp,
                }
            }
            match engine.delete_kv(&cluster_id, &key, delete_req).await {
                Ok(outcome) => json_response(StatusCode::OK, &outcome, None),
                Err(err) => error_response(&err),
            }
        }
        _ => json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": "method_not_allowed" }),
            None,
        ),
    }
}

async fn read_json_body<T: DeserializeOwned>(
    req: Request<Incoming>,
) -> Result<T, Box<Response<Full<Bytes>>>> {
    let limited = Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES);
    let bytes = limited
        .collect()
        .await
        .map_err(|err| {
            Box::new(json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": "invalid_body", "message": err.to_string() }),
                None,
            ))
        })?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|err| {
        Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "invalid_json", "message": err.to_string() }),
            None,
        ))
    })
}

async fn read_optional_json_body<T: DeserializeOwned>(
    req: Request<Incoming>,
) -> Result<Option<T>, Box<Response<Full<Bytes>>>> {
    let limited = Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES);
    let bytes = limited
        .collect()
        .await
        .map_err(|err| {
            Box::new(json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": "invalid_body", "message": err.to_string() }),
                None,
            ))
        })?
        .to_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice(&bytes).map(Some).map_err(|err| {
        Box::new(json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "invalid_json", "message": err.to_string() }),
            None,
        ))
    })
}

fn error_response(err: &DcsError) -> Response<Full<Bytes>> {
    match err {
        DcsError::InvalidInput(msg) => json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "invalid_input", "message": msg }),
            None,
        ),
        DcsError::NotFound(key) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": "not_found", "key": key }),
            None,
        ),
        DcsError::Conflict { current_version } => json_response(
            StatusCode::CONFLICT,
            &json!({ "error": "conflict", "current_version": current_version }),
            None,
        ),
        DcsError::NotActive { leader_url } => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "not_active",
                "message": err.to_string(),
                "leader_url": leader_url,
            }),
            leader_url.as_deref(),
        ),
        DcsError::LeaseExpired { leader_url } => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "lease_expired",
                "message": err.to_string(),
                "leader_url": leader_url,
            }),
            leader_url.as_deref(),
        ),
        DcsError::Fenced { leader_url } => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "fenced",
                "message": err.to_string(),
                "leader_url": leader_url,
            }),
            leader_url.as_deref(),
        ),
        DcsError::Storage(msg) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": "storage_error", "message": msg }),
            None,
        ),
    }
}

fn json_response<T: Serialize>(
    status: StatusCode,
    payload: &T,
    leader_hint: Option<&str>,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json");
    if let Some(hint) = leader_hint
        && let Ok(val) = HeaderValue::from_str(hint)
    {
        builder = builder.header(HeaderName::from_static(LEADER_HINT_HEADER), val);
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from_static(b"{}"))))
}

fn parse_query_string(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn parse_query_u64(query: &str, name: &str) -> Option<u64> {
    parse_query_string(query, name)?.parse::<u64>().ok()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
