//! Scoped Docker Engine API compatibility shim (`~/.mabox/docker.sock`) for `mabox dev`.
//!
//! Opt-in via `mabox dev --docker-sock [PATH]` so developer tooling (`docker` CLI,
//! Testcontainers, Docker SDKs) works via `DOCKER_HOST=unix://$HOME/.mabox/docker.sock`
//! backed directly by `ControlServer` + `LocalIngressManager` + `PrivateMesh` +
//! `MountKind::Volume` + `StartServiceProcess`.
//!
//! Follows `AGENTS.md` §2 fail-closed discipline: privileged / host-namespace / `DinD` /
//! Swarm / `docker push` requests return explicit `501 Not Implemented` / `400 Bad Request`
//! errors rather than compromising microVM isolation.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::http_server::ControlServer;
use mabox_control::{MountKind, MountSpec, MountWriteMode};
use mabox_core::SandboxId;
use mabox_node::NodeShard;
#[cfg(unix)]
use mabox_node::worker_shard_index;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, watch};
use tokio::task::JoinHandle;

use crate::dev_ingress::{LocalIngressManager, PublishedPortSpec};

const DOCKER_API_VERSION: &str = "1.45";
const DOCKER_MIN_API_VERSION: &str = "1.24";
const DOCKER_SERVER_VERSION: &str = "27.0.0-mabox";
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;

static DOCKER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default Unix socket path for `mabox dev --docker-sock` (`~/.mabox/docker.sock`).
#[must_use]
pub(crate) fn default_docker_sock_path() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".mabox").join("docker.sock");
    }
    std::env::temp_dir().join("mabox-docker.sock")
}

/// Validates Docker `HostConfig` against `mabox` fail-closed security boundaries
/// by delegating to the verified pure FSM [`mabox_core::fsm::local_volume_container::evaluate_docker_host_config_admission`] (`INV-SEC10`).
///
/// Explicitly rejects `--privileged`, `--pid=host`, `--ipc=host`, `--uts=host`,
/// `--network=host`, `--device`, `--cap-add`, and Docker-in-Docker socket mounts (`docker.sock`).
pub(crate) fn validate_docker_host_config(host_cfg: &Value) -> Result<(), (u16, String)> {
    use mabox_core::fsm::local_volume_container::{
        DockerHostConfigPosture, evaluate_docker_host_config_admission,
    };

    let binds_docker_socket =
        host_cfg
            .get("Binds")
            .and_then(Value::as_array)
            .is_some_and(|binds| {
                binds.iter().filter_map(Value::as_str).any(|bind| {
                    bind.split_once(':').is_some_and(|(src, _)| {
                        let lower = src.to_ascii_lowercase();
                        lower.ends_with("docker.sock") || lower.contains("/docker.sock")
                    })
                })
            });
    let has_host_devices = host_cfg
        .get("Devices")
        .and_then(Value::as_array)
        .is_some_and(|devs| !devs.is_empty());
    let caps = host_cfg.get("CapAdd").and_then(Value::as_array);
    let requests_sys_admin_cap = caps.is_some_and(|arr| {
        arr.iter().filter_map(Value::as_str).any(|c| {
            let up = c.trim().to_ascii_uppercase();
            up == "SYS_ADMIN" || up == "CAP_SYS_ADMIN" || up == "ALL"
        })
    });

    let posture = DockerHostConfigPosture {
        privileged: host_cfg.get("Privileged").and_then(Value::as_bool) == Some(true),
        network_mode: host_cfg
            .get("NetworkMode")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        pid_mode: host_cfg
            .get("PidMode")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        ipc_mode: host_cfg
            .get("IpcMode")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        uts_mode: host_cfg
            .get("UTSMode")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        has_host_devices,
        binds_docker_socket,
        requests_sys_admin_cap,
    };
    evaluate_docker_host_config_admission(&posture).map_err(|err| (501, err.to_string()))?;

    if caps.is_some_and(|arr| !arr.is_empty()) {
        return Err((
            501,
            "adding Linux capabilities (--cap-add) is unsupported on mabox microVMs (fail-closed)"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Strips optional Docker API version prefix (e.g. `/v1.45/containers/json` -> `/containers/json`).
#[must_use]
pub(crate) fn strip_docker_api_version(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("/v")
        && let Some(slash) = rest.find('/')
    {
        let ver = &rest[..slash];
        if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return &rest[slash..];
        }
    }
    path
}

/// Encodes `payload` into a Docker multiplexed stream frame (`[stream_type, 0, 0, 0, len_be32]`).
/// `stream_type`: `1` = stdout, `2` = stderr.
#[must_use]
pub(crate) fn encode_docker_mux_frame(stream_type: u8, payload: &[u8]) -> Vec<u8> {
    if payload.is_empty() {
        return Vec::new();
    }
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(stream_type);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&payload[..len as usize]);
    out
}

#[derive(Clone, Debug)]
struct SingleFileBind {
    host_path: PathBuf,
    guest_path: String,
    mode: u32,
}

#[derive(Clone, Debug)]
struct DockerContainerRecord {
    id: String,
    name: String,
    sandbox_id: String,
    tenant: String,
    image: String,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
    env: BTreeMap<String, String>,
    working_dir: Option<String>,
    tty: bool,
    labels: BTreeMap<String, String>,
    exposed_ports: Vec<u16>,
    requested_port_bindings: Vec<(u16, IpAddr, u16)>, // (guest_port, host_ip, requested_host_port)
    bound_ports: Vec<(u16, SocketAddr)>,              // (guest_port, actual bound addr)
    mounts: Vec<MountSpec>,
    single_file_binds: Vec<SingleFileBind>,
    network_mode: String,
    auto_remove: bool,
    status: String, // "created" | "running" | "exited"
    running: bool,
    exit_code: i32,
    created_unix_secs: u64,
    started_at: String,
    finished_at: String,
    buffered_stdout: Vec<u8>,
    buffered_stderr: Vec<u8>,
    exit_notify: Arc<Notify>,
}

#[derive(Clone, Debug)]
struct DockerImageRecord {
    id: String,
    repo_tags: Vec<String>,
    created_unix_secs: u64,
    size_bytes: u64,
    labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
struct DockerExecRecord {
    id: String,
    container_id: String,
    cmd: Vec<String>,
    env: BTreeMap<String, String>,
    working_dir: Option<String>,
    tty: bool,
    running: bool,
    exit_code: i32,
}

/// Shared state for the Docker Engine API Unix-socket shim.
pub(crate) struct DockerShimState {
    control_server: Arc<ControlServer>,
    shards: Arc<Vec<NodeShard>>,
    ingress_manager: Arc<LocalIngressManager>,
    tenant: String,
    node_id: String,
    containers: AsyncMutex<HashMap<String, DockerContainerRecord>>,
    images: AsyncMutex<HashMap<String, DockerImageRecord>>,
    execs: AsyncMutex<HashMap<String, DockerExecRecord>>,
    network_labels: AsyncMutex<HashMap<String, BTreeMap<String, String>>>,
    network_names: AsyncMutex<HashMap<String, String>>,
    volume_labels: AsyncMutex<HashMap<String, BTreeMap<String, String>>>,
    volume_names: AsyncMutex<HashMap<String, String>>,
    events_tx: broadcast::Sender<Value>,
}

impl DockerShimState {
    #[must_use]
    pub(crate) fn new(
        control_server: Arc<ControlServer>,
        shards: Arc<Vec<NodeShard>>,
        ingress_manager: Arc<LocalIngressManager>,
        node_id: String,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            control_server,
            shards,
            ingress_manager,
            tenant: "default".to_owned(),
            node_id,
            containers: AsyncMutex::new(HashMap::new()),
            images: AsyncMutex::new(HashMap::new()),
            execs: AsyncMutex::new(HashMap::new()),
            network_labels: AsyncMutex::new(HashMap::new()),
            network_names: AsyncMutex::new(HashMap::new()),
            volume_labels: AsyncMutex::new(HashMap::new()),
            volume_names: AsyncMutex::new(HashMap::new()),
            events_tx,
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn emit_event(&self, kind: &str, action: &str, id: &str, attrs: Value) {
        let now = unix_now_secs();
        let _ = self.events_tx.send(json!({
            "Type": kind,
            "Action": action,
            "status": action,
            "id": id,
            "Actor": {
                "ID": id,
                "Attributes": attrs,
            },
            "time": now,
            "timeNano": now.saturating_mul(1_000_000_000),
        }));
    }

    async fn resolve_container_id(&self, id_or_name: &str) -> Option<String> {
        let guard = self.containers.lock().await;
        if guard.contains_key(id_or_name) {
            return Some(id_or_name.to_owned());
        }
        let clean_name = id_or_name.trim_start_matches('/');
        for (cid, rec) in guard.iter() {
            if cid.starts_with(id_or_name)
                || rec.name.trim_start_matches('/') == clean_name
                || rec.sandbox_id == id_or_name
            {
                return Some(cid.clone());
            }
        }
        None
    }
}

/// Handle to a running Docker Engine API Unix-socket shim.
pub(crate) struct DockerShimHandle {
    pub sock_path: PathBuf,
    task: Option<JoinHandle<()>>,
}

impl DockerShimHandle {
    pub(crate) async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

impl Drop for DockerShimHandle {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

/// Spawns the opt-in Docker Engine API HTTP/1.1 Unix-socket server at `sock_path`.
#[cfg(unix)]
pub(crate) fn spawn_docker_shim(
    sock_path: PathBuf,
    state: Arc<DockerShimState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<DockerShimHandle, String> {
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating docker.sock parent dir: {e}"))?;
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(&sock_path);
    }
    let listener = tokio::net::UnixListener::bind(&sock_path).map_err(|e| {
        format!(
            "failed binding Docker API socket {}: {e}",
            sock_path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
    }

    let cleanup_path = sock_path.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        handle_docker_connection(stream, st).await;
                    });
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&cleanup_path);
    });

    Ok(DockerShimHandle {
        sock_path,
        task: Some(task),
    })
}

#[cfg(not(unix))]
pub(crate) fn spawn_docker_shim(
    _sock_path: PathBuf,
    _state: Arc<DockerShimState>,
    _shutdown_rx: watch::Receiver<bool>,
) -> Result<DockerShimHandle, String> {
    Err("Docker Engine API Unix socket shim requires Unix".to_owned())
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct DockerHttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl DockerHttpResponse {
    #[allow(clippy::needless_pass_by_value)]
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: value.to_string().into_bytes(),
        }
    }

    fn error(status: u16, msg: impl Into<String>) -> Self {
        Self::json(status, json!({ "message": msg.into() }))
    }

    fn no_content() -> Self {
        Self {
            status: 204,
            reason: "No Content",
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: Vec::new(),
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        101 => "UPGRADED",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "OK",
    }
}

async fn handle_docker_connection<S>(mut stream: S, state: Arc<DockerShimState>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    loop {
        let Ok(Some(req)) = read_http_request(&mut stream).await else {
            break;
        };
        let keep_alive = !req
            .headers
            .get("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
        let wants_upgrade = req
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("tcp"));
        let normalized_path = strip_docker_api_version(&req.path).to_owned();

        // Streaming / Hijack endpoints that take ownership of the connection:
        if req.method == "POST"
            && normalized_path.starts_with("/exec/")
            && normalized_path.ends_with("/start")
        {
            let exec_id = normalized_path
                .trim_start_matches("/exec/")
                .trim_end_matches("/start");
            handle_exec_start(&mut stream, &state, exec_id, &req.body, wants_upgrade).await;
            if wants_upgrade || !keep_alive {
                break;
            }
            continue;
        }
        if req.method == "POST"
            && normalized_path.starts_with("/containers/")
            && normalized_path.ends_with("/attach")
        {
            let cid = normalized_path
                .trim_start_matches("/containers/")
                .trim_end_matches("/attach");
            handle_container_attach(&mut stream, &state, cid, wants_upgrade).await;
            break;
        }
        if req.method == "GET" && normalized_path == "/events" {
            handle_events_stream(&mut stream, &state).await;
            break;
        }

        let resp =
            dispatch_docker_request(&state, &req.method, &normalized_path, &req.query, &req.body)
                .await;
        if write_http_response(&mut stream, &resp, keep_alive)
            .await
            .is_err()
        {
            break;
        }
        if !keep_alive {
            break;
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn dispatch_docker_request(
    state: &Arc<DockerShimState>,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> DockerHttpResponse {
    // 1. System endpoints
    if path == "/_ping" && (method == "GET" || method == "HEAD") {
        return DockerHttpResponse {
            status: 200,
            reason: "OK",
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![
                ("Api-Version".to_owned(), DOCKER_API_VERSION.to_owned()),
                ("Builder-Version".to_owned(), "2".to_owned()),
                ("Ostype".to_owned(), "linux".to_owned()),
            ],
            body: if method == "HEAD" {
                Vec::new()
            } else {
                b"OK".to_vec()
            },
        };
    }
    if path == "/version" && method == "GET" {
        return DockerHttpResponse::json(
            200,
            json!({
                "Platform": { "Name": "mabox" },
                "Version": DOCKER_SERVER_VERSION,
                "ApiVersion": DOCKER_API_VERSION,
                "MinAPIVersion": DOCKER_MIN_API_VERSION,
                "Os": "linux",
                "Arch": docker_arch(),
                "KernelVersion": "6.12.0-mabox",
            }),
        );
    }
    if path == "/info" && method == "GET" {
        let containers = state.containers.lock().await;
        let total = containers.len();
        let running = containers.values().filter(|c| c.running).count();
        let images = state.images.lock().await.len();
        return DockerHttpResponse::json(
            200,
            json!({
                "ID": format!("mabox-{}", state.node_id),
                "Containers": total,
                "ContainersRunning": running,
                "ContainersPaused": 0,
                "ContainersStopped": total.saturating_sub(running),
                "Images": images,
                "Driver": "mabox-microvm",
                "ServerVersion": DOCKER_SERVER_VERSION,
                "OSType": "linux",
                "Architecture": std::env::consts::ARCH,
                "NCPU": std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get),
                "MemTotal": 8_u64 * 1024 * 1024 * 1024,
                "OperatingSystem": "mabox Linux MicroVM",
                "Name": state.node_id,
            }),
        );
    }

    // Fail-closed explicit rejections for Swarm / Push
    if path.starts_with("/swarm")
        || path.starts_with("/services")
        || path.starts_with("/nodes")
        || path.starts_with("/configs")
        || path.starts_with("/secrets")
    {
        return DockerHttpResponse::error(
            501,
            "Docker Swarm APIs are unsupported on mabox (fail-closed)",
        );
    }
    if method == "POST" && path.starts_with("/images/") && path.ends_with("/push") {
        return DockerHttpResponse::error(
            501,
            "docker push is intentionally unsupported on mabox; built images stay in content-addressed CAS and Golden Snapshots",
        );
    }

    // 2. Images
    if path == "/images/create" && method == "POST" {
        return handle_image_create(state, query).await;
    }
    if path == "/images/json" && method == "GET" {
        let images = state.images.lock().await;
        let list: Vec<Value> = images
            .values()
            .map(|img| {
                json!({
                    "Id": img.id,
                    "ParentId": "",
                    "RepoTags": img.repo_tags,
                    "Created": img.created_unix_secs,
                    "Size": img.size_bytes,
                    "SharedSize": 0,
                    "Labels": img.labels,
                    "Containers": -1,
                })
            })
            .collect();
        return DockerHttpResponse::json(200, Value::Array(list));
    }
    if let Some(rest) = path.strip_prefix("/images/") {
        if let Some(name) = rest.strip_suffix("/json")
            && method == "GET"
        {
            let decoded = percent_decode(name);
            let images = state.images.lock().await;
            if let Some(img) = find_image(&images, &decoded) {
                return DockerHttpResponse::json(
                    200,
                    json!({
                        "Id": img.id,
                        "RepoTags": img.repo_tags,
                        "Created": rfc3339_now(),
                        "Size": img.size_bytes,
                        "Os": "linux",
                        "Architecture": docker_arch(),
                        "Config": {
                            "Image": decoded,
                            "Labels": img.labels,
                        }
                    }),
                );
            }
            return DockerHttpResponse::error(404, format!("No such image: {decoded}"));
        }
        if method == "DELETE" {
            let decoded = percent_decode(rest);
            let mut images = state.images.lock().await;
            let key = find_image(&images, &decoded).map(|i| i.id.clone());
            if let Some(k) = key {
                images.remove(&k);
                return DockerHttpResponse::json(200, json!([{ "Deleted": k }]));
            }
            return DockerHttpResponse::error(404, format!("No such image: {decoded}"));
        }
    }

    // 3. Containers
    if path == "/containers/create" && method == "POST" {
        return handle_container_create(state, query, body).await;
    }
    if path == "/containers/json" && method == "GET" {
        return handle_container_list(state, query).await;
    }
    if let Some(rest) = path.strip_prefix("/containers/") {
        if let Some((cid_raw, action)) = rest.split_once('/') {
            let cid = percent_decode(cid_raw);
            return match (method, action) {
                ("GET", "json") => handle_container_inspect(state, &cid).await,
                ("POST", "start") => handle_container_start(state, &cid).await,
                ("POST", "stop" | "kill") => handle_container_stop(state, &cid).await,
                ("POST", "wait") => handle_container_wait(state, &cid).await,
                ("GET", "logs") => handle_container_logs(state, &cid, query).await,
                ("POST", "exec") => handle_container_exec_create(state, &cid, body).await,
                ("GET" | "HEAD", "archive") => {
                    handle_container_archive_get(state, &cid, query, method == "HEAD").await
                }
                ("PUT", "archive") => handle_container_archive_put(state, &cid, query, body).await,
                ("POST", "resize") => DockerHttpResponse::no_content(),
                _ => DockerHttpResponse::error(
                    404,
                    format!("unsupported container endpoint {method} {path}"),
                ),
            };
        } else if method == "DELETE" {
            let cid = percent_decode(rest);
            return handle_container_delete(state, &cid, query).await;
        }
    }

    // 4. Exec inspect/resize
    if let Some(rest) = path.strip_prefix("/exec/") {
        if let Some(exec_id) = rest.strip_suffix("/json")
            && method == "GET"
        {
            let guard = state.execs.lock().await;
            if let Some(ex) = guard.get(exec_id) {
                return DockerHttpResponse::json(
                    200,
                    json!({
                        "ID": ex.id,
                        "Running": ex.running,
                        "ExitCode": ex.exit_code,
                        "ContainerID": ex.container_id,
                        "ProcessConfig": {
                            "tty": ex.tty,
                            "entrypoint": ex.cmd.first().cloned().unwrap_or_default(),
                            "arguments": ex.cmd.get(1..).unwrap_or_default(),
                        }
                    }),
                );
            }
            return DockerHttpResponse::error(404, format!("No such exec instance: {exec_id}"));
        }
        if rest.ends_with("/resize") && method == "POST" {
            return DockerHttpResponse::no_content();
        }
    }

    // 5. Volumes -> ControlServer /v1/volumes
    if path == "/volumes" && method == "GET" {
        let (_, raw) = state
            .control_server
            .dispatch_json(
                "GET",
                &format!("/v1/volumes?tenant={}", state.tenant),
                None,
                &[],
            )
            .await;
        let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
        let stored_labels = state.volume_labels.lock().await;
        let stored_names = state.volume_names.lock().await;
        let vols: Vec<Value> = parsed["volumes"].as_array().map_or_default(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let mabox_id = v["volume_id"].as_str().unwrap_or_default();
                    let name = stored_names.get(mabox_id).map_or(mabox_id, String::as_str);
                    let mut labels = json_object_to_btreemap(v.get("labels"));
                    if let Some(extra) = stored_labels.get(mabox_id) {
                        for (k, val) in extra {
                            labels.insert(k.clone(), val.clone());
                        }
                    }
                    if !matches_docker_filters(query, name, name, &labels, None) {
                        return None;
                    }
                    Some(json!({
                        "Name": name,
                        "Driver": "mabox-block",
                        "Mountpoint": format!("/volumes/{name}"),
                        "Labels": labels,
                        "Scope": "local",
                    }))
                })
                .collect()
        });
        return DockerHttpResponse::json(200, json!({ "Volumes": vols, "Warnings": null }));
    }
    if path == "/volumes/create" && method == "POST" {
        let req_json: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
        let name = req_json["Name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("vol-{}", next_short_hex()), ToOwned::to_owned);
        let mabox_vol_id = sanitize_mabox_id(&name);
        let labels = json_object_to_btreemap(req_json.get("Labels"));
        state
            .volume_names
            .lock()
            .await
            .insert(mabox_vol_id.clone(), name.clone());
        if !labels.is_empty() {
            state
                .volume_labels
                .lock()
                .await
                .insert(mabox_vol_id.clone(), labels.clone());
        }
        let create_body = json!({
            "tenant": state.tenant,
            "volume_id": mabox_vol_id,
            "labels": labels,
        })
        .to_string()
        .into_bytes();
        let (status, _) = state
            .control_server
            .dispatch_json("POST", "/v1/volumes", None, &create_body)
            .await;
        if status >= 400 && status != 409 {
            return DockerHttpResponse::error(status, "failed to create mabox volume");
        }
        return DockerHttpResponse::json(
            201,
            json!({
                "Name": name,
                "Driver": "mabox-block",
                "Mountpoint": format!("/volumes/{name}"),
                "Labels": labels,
                "Scope": "local",
            }),
        );
    }
    if let Some(vol_name) = path.strip_prefix("/volumes/") {
        let decoded = percent_decode(vol_name);
        let mabox_vol_id = sanitize_mabox_id(&decoded);
        if method == "GET" {
            let (status, raw) = state
                .control_server
                .dispatch_json(
                    "GET",
                    &format!("/v1/volumes/{mabox_vol_id}?tenant={}", state.tenant),
                    None,
                    &[],
                )
                .await;
            if status != 200 {
                return DockerHttpResponse::error(404, format!("no such volume: {decoded}"));
            }
            let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
            return DockerHttpResponse::json(
                200,
                json!({
                    "Name": decoded,
                    "Driver": "mabox-block",
                    "Mountpoint": format!("/volumes/{decoded}"),
                    "Labels": parsed["volume"]["labels"],
                    "Scope": "local",
                }),
            );
        }
        if method == "DELETE" {
            let (status, _) = state
                .control_server
                .dispatch_json(
                    "DELETE",
                    &format!("/v1/volumes/{mabox_vol_id}?tenant={}", state.tenant),
                    None,
                    &[],
                )
                .await;
            if status >= 400 {
                return DockerHttpResponse::error(
                    status,
                    format!("failed deleting volume {decoded}"),
                );
            }
            return DockerHttpResponse::no_content();
        }
    }

    // 6. Networks -> ControlServer /v1/networks (PrivateMesh) + synthetic default "bridge"
    if path == "/networks" && method == "GET" {
        let (_, raw) = state
            .control_server
            .dispatch_json(
                "GET",
                &format!("/v1/networks?tenant={}", state.tenant),
                None,
                &[],
            )
            .await;
        let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
        let stored_labels = state.network_labels.lock().await;
        let stored_names = state.network_names.lock().await;
        let mut nets = Vec::new();
        let empty_labels = BTreeMap::new();
        if matches_docker_filters(query, "mabox-bridge", "bridge", &empty_labels, None) {
            nets.push(json!({
                "Name": "bridge",
                "Id": "mabox-bridge",
                "Driver": "mabox-private-mesh",
                "Scope": "local",
                "Internal": false,
                "Labels": {},
                "IPAM": { "Driver": "default", "Config": [{ "Subnet": "100.64.0.0/16" }] },
            }));
        }
        if let Some(arr) = parsed["networks"].as_array() {
            for net in arr {
                let mabox_id = net["network_id"].as_str().unwrap_or_default();
                let name = stored_names.get(mabox_id).map_or(mabox_id, String::as_str);
                let labels = stored_labels.get(mabox_id).cloned().unwrap_or_default();
                if !matches_docker_filters(query, mabox_id, name, &labels, None) {
                    continue;
                }
                nets.push(json!({
                    "Name": name,
                    "Id": mabox_id,
                    "Driver": "mabox-private-mesh",
                    "Scope": "local",
                    "Labels": labels,
                    "IPAM": { "Driver": "default", "Config": [{ "Subnet": net["ipv4_cidr"] }] },
                }));
            }
        }
        return DockerHttpResponse::json(200, Value::Array(nets));
    }
    if path == "/networks/create" && method == "POST" {
        let req_json: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
        let name = req_json["Name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map_or_else(|| format!("net-{}", next_short_hex()), ToOwned::to_owned);
        let mabox_net_id = sanitize_mabox_id(&name);
        let labels = json_object_to_btreemap(req_json.get("Labels"));
        state
            .network_names
            .lock()
            .await
            .insert(mabox_net_id.clone(), name.clone());
        if !labels.is_empty() {
            state
                .network_labels
                .lock()
                .await
                .insert(mabox_net_id.clone(), labels);
        }
        let create_body = json!({
            "tenant": state.tenant,
            "network_id": mabox_net_id,
        })
        .to_string()
        .into_bytes();
        let _ = state
            .control_server
            .dispatch_json("POST", "/v1/networks", None, &create_body)
            .await;
        return DockerHttpResponse::json(201, json!({ "Id": mabox_net_id, "Warning": "" }));
    }
    if let Some(rest) = path.strip_prefix("/networks/") {
        if let Some((net_id, action)) = rest.split_once('/')
            && method == "POST"
            && (action == "connect" || action == "disconnect")
        {
            let _ = net_id;
            return DockerHttpResponse::no_content();
        }
        let decoded = percent_decode(rest);
        let mabox_net_id = sanitize_mabox_id(&decoded);
        if method == "GET" {
            if decoded == "bridge" || decoded == "mabox-bridge" {
                return DockerHttpResponse::json(
                    200,
                    json!({
                        "Name": "bridge",
                        "Id": "mabox-bridge",
                        "Driver": "mabox-private-mesh",
                        "Scope": "local",
                    }),
                );
            }
            let (status, raw) = state
                .control_server
                .dispatch_json(
                    "GET",
                    &format!("/v1/networks/{mabox_net_id}?tenant={}", state.tenant),
                    None,
                    &[],
                )
                .await;
            if status != 200 {
                return DockerHttpResponse::error(404, format!("network {decoded} not found"));
            }
            let parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
            let orig_name = state
                .network_names
                .lock()
                .await
                .get(&mabox_net_id)
                .cloned()
                .unwrap_or_else(|| decoded.clone());
            let labels = state
                .network_labels
                .lock()
                .await
                .get(&mabox_net_id)
                .cloned()
                .unwrap_or_default();
            return DockerHttpResponse::json(
                200,
                json!({
                    "Name": orig_name,
                    "Id": mabox_net_id,
                    "Driver": "mabox-private-mesh",
                    "Scope": "local",
                    "Labels": labels,
                    "IPAM": { "Config": [{ "Subnet": parsed["network"]["ipv4_cidr"] }] },
                }),
            );
        }
        if method == "DELETE" {
            let _ = state
                .control_server
                .dispatch_json(
                    "DELETE",
                    &format!("/v1/networks/{mabox_net_id}?tenant={}", state.tenant),
                    None,
                    &[],
                )
                .await;
            return DockerHttpResponse::no_content();
        }
    }

    DockerHttpResponse::error(
        404,
        format!("unsupported Docker Engine API route: {method} {path}"),
    )
}

async fn handle_image_create(state: &Arc<DockerShimState>, query: &str) -> DockerHttpResponse {
    let params = parse_query_params(query);
    let from_image = params.get("fromImage").cloned().unwrap_or_default();
    if from_image.is_empty() {
        return DockerHttpResponse::error(400, "missing fromImage query parameter");
    }
    let tag = params
        .get("tag")
        .filter(|t| !t.is_empty())
        .cloned()
        .unwrap_or_else(|| {
            if from_image.contains(':') || from_image.contains('@') {
                String::new()
            } else {
                "latest".to_owned()
            }
        });
    let full_ref = if tag.is_empty() || from_image.contains(':') || from_image.contains('@') {
        from_image.clone()
    } else {
        format!("{from_image}:{tag}")
    };
    let image_id = format!("sha256:{}", sha256_hex(full_ref.as_bytes()));
    {
        let mut guard = state.images.lock().await;
        guard.insert(
            image_id.clone(),
            DockerImageRecord {
                id: image_id.clone(),
                repo_tags: vec![full_ref.clone()],
                created_unix_secs: unix_now_secs(),
                size_bytes: 0,
                labels: BTreeMap::new(),
            },
        );
    }
    let body = format!(
        "{}\r\n{}\r\n",
        json!({ "status": format!("Pulling from {full_ref}") }),
        json!({ "status": format!("Status: Image is up to date for {full_ref}") }),
    );
    DockerHttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/json",
        extra_headers: Vec::new(),
        body: body.into_bytes(),
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_container_create(
    state: &Arc<DockerShimState>,
    query: &str,
    body: &[u8],
) -> DockerHttpResponse {
    let req: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return DockerHttpResponse::error(400, format!("invalid JSON body: {e}")),
    };
    let host_cfg = req.get("HostConfig").cloned().unwrap_or_else(|| json!({}));
    if let Err((status, msg)) = validate_docker_host_config(&host_cfg) {
        return DockerHttpResponse::error(status, msg);
    }

    let image = req["Image"].as_str().unwrap_or_default().trim().to_owned();
    if image.is_empty() {
        return DockerHttpResponse::error(400, "missing Image in container create request");
    }

    let params = parse_query_params(query);
    let seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let container_id = sha256_hex(format!("mabox-dkr-{}-{seq}", unix_now_secs()).as_bytes());
    let short_id = &container_id[..12];
    let name = params.get("name").filter(|n| !n.is_empty()).map_or_else(
        || format!("/mabox-{short_id}"),
        |n| format!("/{}", n.trim_start_matches('/')),
    );
    let sandbox_id = format!("dkr-{short_id}");

    let entrypoint = json_string_array(req.get("Entrypoint"));
    let cmd = json_string_array(req.get("Cmd"));
    let mut env = BTreeMap::new();
    for entry in json_string_array(req.get("Env")) {
        if let Some((k, v)) = entry.split_once('=') {
            env.insert(k.to_owned(), v.to_owned());
        }
    }
    let working_dir = req["WorkingDir"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let tty = req["Tty"].as_bool().unwrap_or(false);
    let mut labels = BTreeMap::new();
    if let Some(obj) = req.get("Labels").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                labels.insert(k.clone(), s.to_owned());
            }
        }
    }

    // Parse ExposedPorts + HostConfig.PortBindings (+ PublishAllPorts)
    let mut exposed_ports = Vec::new();
    if let Some(obj) = req.get("ExposedPorts").and_then(Value::as_object) {
        for key in obj.keys() {
            if let Some(port) = key.split('/').next().and_then(|p| p.parse::<u16>().ok())
                && port > 0
                && !exposed_ports.contains(&port)
            {
                exposed_ports.push(port);
            }
        }
    }
    let mut requested_port_bindings = Vec::new();
    if let Some(pb_obj) = host_cfg.get("PortBindings").and_then(Value::as_object) {
        for (container_port_key, bindings) in pb_obj {
            let Some(guest_port) = container_port_key
                .split('/')
                .next()
                .and_then(|p| p.parse::<u16>().ok())
            else {
                continue;
            };
            if !exposed_ports.contains(&guest_port) {
                exposed_ports.push(guest_port);
            }
            if let Some(arr) = bindings.as_array() {
                if arr.is_empty() {
                    requested_port_bindings.push((guest_port, IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
                }
                for b in arr {
                    let ip = b["HostIp"]
                        .as_str()
                        .filter(|s| !s.is_empty() && *s != "0.0.0.0")
                        .and_then(|s| s.parse::<IpAddr>().ok())
                        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                    let host_port = b["HostPort"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    requested_port_bindings.push((guest_port, ip, host_port));
                }
            }
        }
    }
    if host_cfg["PublishAllPorts"].as_bool() == Some(true) {
        for &gp in &exposed_ports {
            if !requested_port_bindings.iter().any(|(p, _, _)| *p == gp) {
                requested_port_bindings.push((gp, IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            }
        }
    }

    // Parse HostConfig.Binds -> directory HostPath, single-file bind projection, or named Volume
    let mut mounts = Vec::new();
    let mut single_file_binds = Vec::new();
    if let Some(binds) = host_cfg.get("Binds").and_then(Value::as_array) {
        for (idx, raw) in binds.iter().filter_map(Value::as_str).enumerate() {
            let parts: Vec<&str> = raw.split(':').collect();
            if parts.len() < 2 {
                continue;
            }
            let src = parts[0].trim();
            let dst = parts[1].trim();
            let read_only = parts
                .get(2)
                .is_some_and(|opts| opts.split(',').any(|o| o.trim() == "ro"));
            let src_path = Path::new(src);
            if src.starts_with('/') || src.starts_with('.') {
                if src_path.is_file() {
                    // Single-file bind mount: project via guest file upload on start
                    // (works cleanly on macOS VirtioFS which only shares directories).
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::metadata(src_path)
                            .ok()
                            .map_or(0o644, |m| m.permissions().mode() & 0o777)
                    };
                    #[cfg(not(unix))]
                    let mode = 0o644;
                    single_file_binds.push(SingleFileBind {
                        host_path: src_path.to_path_buf(),
                        guest_path: dst.to_owned(),
                        mode,
                    });
                } else {
                    mounts.push(MountSpec {
                        name: format!("dkr-bind-{idx}"),
                        source: src.to_owned(),
                        mount_path: dst.to_owned(),
                        read_only,
                        kind: MountKind::HostPath,
                        write_mode: if read_only {
                            MountWriteMode::ReadOnly
                        } else {
                            MountWriteMode::ReadWrite
                        },
                        ..MountSpec::default()
                    });
                }
            } else {
                let mabox_vol_id = sanitize_mabox_id(src);
                mounts.push(MountSpec {
                    name: format!("dkr-vol-{idx}"),
                    source: mabox_vol_id.clone(),
                    mount_path: dst.to_owned(),
                    read_only,
                    kind: MountKind::Volume,
                    write_mode: if read_only {
                        MountWriteMode::ReadOnly
                    } else {
                        MountWriteMode::ReadWrite
                    },
                    volume: Some(mabox_control::VolumeMountConfig {
                        volume_id: mabox_vol_id,
                        driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
                        size_mib: mabox_control::DEFAULT_VOLUME_SIZE_MIB,
                        epoch: 0,
                        durable_lsn: 0,
                        shared_posix: None,
                    }),
                    ..MountSpec::default()
                });
            }
        }
    }

    let network_mode = host_cfg["NetworkMode"]
        .as_str()
        .filter(|s| !s.is_empty() && *s != "default" && *s != "bridge")
        .unwrap_or("bridge")
        .to_owned();
    let auto_remove = host_cfg["AutoRemove"].as_bool().unwrap_or(false);

    // Ensure image is registered in shim image table.
    {
        let mut images = state.images.lock().await;
        if find_image(&images, &image).is_none() {
            let img_id = format!("sha256:{}", sha256_hex(image.as_bytes()));
            images.insert(
                img_id.clone(),
                DockerImageRecord {
                    id: img_id,
                    repo_tags: vec![image.clone()],
                    created_unix_secs: unix_now_secs(),
                    size_bytes: 0,
                    labels: BTreeMap::new(),
                },
            );
        }
    }

    let rec = DockerContainerRecord {
        id: container_id.clone(),
        name: name.clone(),
        sandbox_id,
        tenant: state.tenant.clone(),
        image: image.clone(),
        entrypoint,
        cmd,
        env,
        working_dir,
        tty,
        labels: labels.clone(),
        exposed_ports,
        requested_port_bindings,
        bound_ports: Vec::new(),
        mounts,
        single_file_binds,
        network_mode,
        auto_remove,
        status: "created".to_owned(),
        running: false,
        exit_code: 0,
        created_unix_secs: unix_now_secs(),
        started_at: "0001-01-01T00:00:00Z".to_owned(),
        finished_at: "0001-01-01T00:00:00Z".to_owned(),
        buffered_stdout: Vec::new(),
        buffered_stderr: Vec::new(),
        exit_notify: Arc::new(Notify::new()),
    };
    state
        .containers
        .lock()
        .await
        .insert(container_id.clone(), rec);
    state.emit_event(
        "container",
        "create",
        &container_id,
        json!({ "image": image, "name": name.trim_start_matches('/') }),
    );
    DockerHttpResponse::json(201, json!({ "Id": container_id, "Warnings": [] }))
}

#[allow(clippy::too_many_lines)]
async fn handle_container_start(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let rec = {
        let guard = state.containers.lock().await;
        guard.get(&cid).cloned()
    };
    let Some(rec) = rec else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    if rec.running {
        return DockerHttpResponse {
            status: 304,
            reason: "Not Modified",
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: Vec::new(),
        };
    }

    // 1. Ensure named volumes exist in ControlServer.
    for mount in &rec.mounts {
        if mount.kind == MountKind::Volume
            && let Some(vol) = &mount.volume
        {
            let vol_body = json!({
                "tenant": rec.tenant,
                "volume_id": vol.volume_id,
                "size_mib": vol.size_mib,
            })
            .to_string()
            .into_bytes();
            let _ = state
                .control_server
                .dispatch_json("POST", "/v1/volumes", None, &vol_body)
                .await;
        }
    }

    // 2. Build sandbox policy with OCI service supervision + mounts + PrivateMesh.
    let mut labels = rec.labels.clone();
    labels.insert("mabox.docker.container_id".to_owned(), rec.id.clone());
    labels.insert("mabox.run_oci_entrypoint".to_owned(), "true".to_owned());
    let mut full_cmd = rec.entrypoint.clone();
    full_cmd.extend(rec.cmd.iter().cloned());
    if !full_cmd.is_empty()
        && let Ok(encoded) = serde_json::to_string(&full_cmd)
    {
        labels.insert("mabox.service_cmd".to_owned(), encoded);
    }
    if let Some(&first_port) = rec.exposed_ports.first() {
        labels.insert("mabox.service_port".to_owned(), first_port.to_string());
    }

    let mut network_policy = mabox_control::NetworkPolicy::default();
    if rec.network_mode != "bridge" && rec.network_mode != "none" {
        network_policy.private_network_id = Some(sanitize_mabox_id(&rec.network_mode));
        network_policy.private_dns_name = Some(sanitize_mabox_id(rec.name.trim_start_matches('/')));
    }
    let policy = mabox_control::SandboxPolicy {
        mounts: rec.mounts.clone(),
        template_env: rec.env.clone(),
        template_workdir: rec.working_dir.clone(),
        network: network_policy,
        labels,
        ..mabox_control::SandboxPolicy::default()
    };

    let now_ms = crate::unix_now_ms();
    let create_body = json!({
        "op": "create",
        "tenant": rec.tenant,
        "sandbox": rec.sandbox_id,
        "spec": {
            "image_ref": rec.image,
            "vcpu_count": 1,
            "memory_mib": 512,
            "renewal_window_ms": 30_000,
        },
        "policy": policy,
        "idempotency_key": format!("dkr-create-{}", &rec.id[..16]),
        "now_unix_ms": now_ms,
    })
    .to_string()
    .into_bytes();
    let (status, raw) = state
        .control_server
        .dispatch_json("POST", "/v1/command", None, &create_body)
        .await;
    if status >= 400 {
        return DockerHttpResponse::error(
            500,
            format!(
                "failed creating mabox sandbox: {}",
                String::from_utf8_lossy(&raw)
            ),
        );
    }
    let created: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
    let rev = created["sandbox"]["revision"].as_u64().unwrap_or(1);

    let assign_body = json!({
        "op": "assign",
        "tenant": rec.tenant,
        "sandbox": rec.sandbox_id,
        "node_id": state.node_id,
        "expected_revision": rev,
        "idempotency_key": format!("dkr-assign-{}", &rec.id[..16]),
    })
    .to_string()
    .into_bytes();
    let (assign_status, assign_raw) = state
        .control_server
        .dispatch_json("POST", "/v1/command?wait_ms=60000", None, &assign_body)
        .await;
    if assign_status >= 400 {
        return DockerHttpResponse::error(
            500,
            format!(
                "failed starting mabox sandbox: {}",
                String::from_utf8_lossy(&assign_raw)
            ),
        );
    }
    let assign_json: Value = serde_json::from_slice(&assign_raw).unwrap_or_else(|_| json!({}));
    if let Some(op_id) = assign_json["operation_id"].as_str() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let (op_st, op_raw) = state
                .control_server
                .dispatch_json(
                    "GET",
                    &format!("/v1/operation/{op_id}?wait_ms=5000"),
                    None,
                    &[],
                )
                .await;
            if op_st == 200
                && let Ok(op_val) = serde_json::from_slice::<Value>(&op_raw)
            {
                let op_obj = op_val.get("operation").unwrap_or(&op_val);
                let phase = op_obj["phase"].as_str().unwrap_or_default();
                if phase == "Succeeded" {
                    break;
                }
                if phase == "Failed" || phase == "Cancelled" {
                    let err = op_obj["error"].as_str().unwrap_or("sandbox start failed");
                    return DockerHttpResponse::error(500, format!("sandbox start failed: {err}"));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return DockerHttpResponse::error(
                    500,
                    format!("timed out waiting for sandbox {} to start", rec.sandbox_id),
                );
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    // 3. Project single-file bind mounts directly into the running sandbox filesystem.
    for sfb in &rec.single_file_binds {
        if let Ok(bytes) = std::fs::read(&sfb.host_path) {
            let fs_path = format!(
                "/v1/sandboxes/{}/fs?tenant={}&path={}&create_parents=true&mode={}",
                rec.sandbox_id,
                rec.tenant,
                percent_encode(&sfb.guest_path),
                sfb.mode
            );
            let _ = state
                .control_server
                .dispatch_json("PUT", &fs_path, None, &bytes)
                .await;
        }
    }

    // 4. Bind all requested Docker PortBindings (including ephemeral HostPort=0) via LocalIngressManager.
    let mut bound_ports = Vec::new();
    for &(guest_port, bind_ip, host_port) in &rec.requested_port_bindings {
        match state
            .ingress_manager
            .bind_port(
                &rec.tenant,
                &rec.sandbox_id,
                PublishedPortSpec {
                    bind_ip,
                    host_port,
                    guest_port,
                },
            )
            .await
        {
            Ok(bound_addr) => bound_ports.push((guest_port, bound_addr)),
            Err(err) => {
                state.ingress_manager.unbind_sandbox(&rec.sandbox_id).await;
                return DockerHttpResponse::error(500, err);
            }
        }
    }

    {
        let mut guard = state.containers.lock().await;
        if let Some(entry) = guard.get_mut(&cid) {
            "running".clone_into(&mut entry.status);
            entry.running = true;
            entry.started_at = rfc3339_now();
            entry.bound_ports = bound_ports;
        }
    }
    state.emit_event(
        "container",
        "start",
        &cid,
        json!({ "image": rec.image, "name": rec.name.trim_start_matches('/') }),
    );
    DockerHttpResponse::no_content()
}

#[allow(clippy::too_many_lines)]
async fn handle_container_stop(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let (tenant, sandbox_id, image, name, mounts, notify) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (
            rec.tenant.clone(),
            rec.sandbox_id.clone(),
            rec.image.clone(),
            rec.name.clone(),
            rec.mounts.clone(),
            Arc::clone(&rec.exit_notify),
        )
    };
    state.ingress_manager.unbind_sandbox(&sandbox_id).await;

    let mut destroy_rev = 0u64;
    let mut destroy_terminal = true;
    if let Ok(sb) = state
        .control_server
        .get_sandbox_typed(&tenant, &sandbox_id)
        .await
    {
        destroy_rev = sb.revision;
        let destroy_body = json!({
            "op": "destroy",
            "tenant": tenant,
            "sandbox": sandbox_id,
            "expected_revision": sb.revision,
            "idempotency_key": format!("dkr-stop-{}-{}", &cid[..12], unix_now_secs()),
        })
        .to_string()
        .into_bytes();
        let (_, destroy_raw) = state
            .control_server
            .dispatch_json("POST", "/v1/command?wait_ms=15000", None, &destroy_body)
            .await;
        if let Ok(dval) = serde_json::from_slice::<Value>(&destroy_raw)
            && let Some(op_id) = dval["operation_id"].as_str()
        {
            destroy_terminal = false;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            while tokio::time::Instant::now() < deadline {
                let (ost, oraw) = state
                    .control_server
                    .dispatch_json(
                        "GET",
                        &format!("/v1/operation/{op_id}?wait_ms=2000"),
                        None,
                        &[],
                    )
                    .await;
                if ost == 200
                    && let Ok(ov) = serde_json::from_slice::<Value>(&oraw)
                {
                    let phase = ov.get("operation").unwrap_or(&ov)["phase"]
                        .as_str()
                        .unwrap_or_default();
                    if matches!(phase, "Succeeded" | "Failed" | "Cancelled") {
                        destroy_terminal = true;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }
    }
    // Explicitly detach any mounted persistent volumes so immediate `docker compose down -v`
    // or immediate recreate (`down` -> `up`) never races async terminal-state detachment.
    let mut all_volumes_detached = true;
    for mount in &mounts {
        if mount.kind == MountKind::Volume
            && let Some(vol) = &mount.volume
        {
            let detach_body = json!({
                "tenant": tenant,
                "sandbox": sandbox_id,
            })
            .to_string()
            .into_bytes();
            let (detach_status, _) = state
                .control_server
                .dispatch_json(
                    "POST",
                    &format!("/v1/volumes/{}/detach", vol.volume_id),
                    None,
                    &detach_body,
                )
                .await;
            if !(detach_status == 200 || detach_status == 404 || detach_status == 409) {
                all_volumes_detached = false;
            }
        }
    }
    if let Err(err) = mabox_core::fsm::local_volume_container::evaluate_stop_ack_barrier(
        destroy_rev,
        destroy_rev,
        destroy_terminal,
        all_volumes_detached,
    ) {
        return DockerHttpResponse::error(500, format!("stop barrier not satisfied: {err}"));
    }

    let auto_remove = {
        let mut guard = state.containers.lock().await;
        if let Some(entry) = guard.get_mut(&cid) {
            "exited".clone_into(&mut entry.status);
            entry.running = false;
            entry.finished_at = rfc3339_now();
            entry.bound_ports.clear();
            entry.auto_remove
        } else {
            false
        }
    };
    notify.notify_waiters();
    state.emit_event(
        "container",
        "die",
        &cid,
        json!({ "image": image, "name": name.trim_start_matches('/'), "exitCode": "0" }),
    );
    state.emit_event(
        "container",
        "stop",
        &cid,
        json!({ "image": image, "name": name.trim_start_matches('/') }),
    );
    if auto_remove {
        state.containers.lock().await.remove(&cid);
    }
    DockerHttpResponse::no_content()
}

async fn handle_container_delete(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    query: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let params = parse_query_params(query);
    let force = params
        .get("force")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let is_running = state
        .containers
        .lock()
        .await
        .get(&cid)
        .is_some_and(|c| c.running);
    if is_running {
        if !force {
            return DockerHttpResponse::error(
                409,
                format!("cannot remove running container {cid}; stop it first or pass force=true"),
            );
        }
        let _ = handle_container_stop(state, &cid).await;
    }
    if let Some(removed) = state.containers.lock().await.remove(&cid) {
        state
            .ingress_manager
            .unbind_sandbox(&removed.sandbox_id)
            .await;
        state.emit_event(
            "container",
            "destroy",
            &cid,
            json!({ "image": removed.image, "name": removed.name.trim_start_matches('/') }),
        );
    }
    DockerHttpResponse::no_content()
}

async fn handle_container_wait(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let (running, exit_code, notify) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (rec.running, rec.exit_code, Arc::clone(&rec.exit_notify))
    };
    if running {
        notify.notified().await;
    }
    let final_code = state
        .containers
        .lock()
        .await
        .get(&cid)
        .map_or(exit_code, |c| c.exit_code);
    DockerHttpResponse::json(200, json!({ "StatusCode": final_code, "Error": null }))
}

async fn handle_container_list(state: &Arc<DockerShimState>, query: &str) -> DockerHttpResponse {
    let params = parse_query_params(query);
    let all = params
        .get("all")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let guard = state.containers.lock().await;
    let mut items = Vec::new();
    for rec in guard.values() {
        if !all && !rec.running {
            continue;
        }
        if !matches_docker_filters(
            query,
            &rec.id,
            rec.name.trim_start_matches('/'),
            &rec.labels,
            Some(&rec.status),
        ) {
            continue;
        }
        let ports: Vec<Value> = rec
            .bound_ports
            .iter()
            .map(|(gp, addr)| {
                json!({
                    "IP": addr.ip().to_string(),
                    "PrivatePort": gp,
                    "PublicPort": addr.port(),
                    "Type": "tcp",
                })
            })
            .collect();
        items.push(json!({
            "Id": rec.id,
            "Names": [rec.name],
            "Image": rec.image,
            "ImageID": format!("sha256:{}", sha256_hex(rec.image.as_bytes())),
            "Command": rec.cmd.join(" "),
            "Created": rec.created_unix_secs,
            "Ports": ports,
            "Labels": rec.labels,
            "State": rec.status,
            "Status": if rec.running { "Up" } else { "Exited (0)" },
            "HostConfig": { "NetworkMode": rec.network_mode },
            "NetworkSettings": {
                "Networks": {
                    rec.network_mode.clone(): {
                        "IPAddress": "127.0.0.1",
                    }
                }
            },
        }));
    }
    DockerHttpResponse::json(200, Value::Array(items))
}

async fn handle_container_inspect(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let guard = state.containers.lock().await;
    let Some(rec) = guard.get(&cid) else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let mut ports_map = serde_json::Map::new();
    for (gp, addr) in &rec.bound_ports {
        let key = format!("{gp}/tcp");
        let entry = ports_map
            .entry(key)
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = entry.as_array_mut() {
            arr.push(json!({
                "HostIp": addr.ip().to_string(),
                "HostPort": addr.port().to_string(),
            }));
        }
    }
    let env_list: Vec<String> = rec.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mounts: Vec<Value> = rec
        .mounts
        .iter()
        .map(|m| {
            json!({
                "Type": if m.kind == MountKind::Volume { "volume" } else { "bind" },
                "Source": m.source,
                "Destination": m.mount_path,
                "RW": !m.read_only,
            })
        })
        .collect();
    DockerHttpResponse::json(
        200,
        json!({
            "Id": rec.id,
            "Created": rfc3339_now(),
            "Path": rec.entrypoint.first().or(rec.cmd.first()).cloned().unwrap_or_default(),
            "Args": rec.cmd,
            "State": {
                "Status": rec.status,
                "Running": rec.running,
                "Paused": false,
                "Restarting": false,
                "OOMKilled": false,
                "Dead": false,
                "Pid": i32::from(rec.running),
                "ExitCode": rec.exit_code,
                "Error": "",
                "StartedAt": rec.started_at,
                "FinishedAt": rec.finished_at,
            },
            "Image": format!("sha256:{}", sha256_hex(rec.image.as_bytes())),
            "Name": rec.name,
            "HostConfig": {
                "NetworkMode": rec.network_mode,
                "PortBindings": ports_map,
                "AutoRemove": rec.auto_remove,
            },
            "Mounts": mounts,
            "Config": {
                "Hostname": &rec.id[..12],
                "Tty": rec.tty,
                "Env": env_list,
                "Cmd": rec.cmd,
                "Image": rec.image,
                "WorkingDir": rec.working_dir.clone().unwrap_or_default(),
                "Entrypoint": rec.entrypoint,
                "Labels": rec.labels,
            },
            "NetworkSettings": {
                "IPAddress": "127.0.0.1",
                "Gateway": "127.0.0.1",
                "Ports": ports_map,
                "Networks": {
                    rec.network_mode.clone(): {
                        "IPAddress": "127.0.0.1",
                    }
                }
            }
        }),
    )
}

async fn handle_container_logs(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    query: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let _params = parse_query_params(query);
    let (sandbox_id, tty, mut stdout_buf, stderr_buf) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (
            rec.sandbox_id.clone(),
            rec.tty,
            rec.buffered_stdout.clone(),
            rec.buffered_stderr.clone(),
        )
    };
    #[cfg(unix)]
    if let Ok(sb_id) = SandboxId::new(sandbox_id.clone()) {
        let shard = &state.shards[worker_shard_index(&sandbox_id, state.shards.len())];
        let guard = shard.lock().await;
        if let Ok(status) = guard
            .agent()
            .runtime()
            .get_service_process_status(&sb_id, 65_536)
            && !status.recent_logs.is_empty()
        {
            stdout_buf = status.recent_logs;
        }
    }

    let body = if tty {
        let mut combined = stdout_buf;
        combined.extend_from_slice(&stderr_buf);
        combined
    } else {
        let mut framed = encode_docker_mux_frame(1, &stdout_buf);
        framed.extend_from_slice(&encode_docker_mux_frame(2, &stderr_buf));
        framed
    };
    DockerHttpResponse {
        status: 200,
        reason: "OK",
        content_type: if tty {
            "application/vnd.docker.raw-stream"
        } else {
            "application/vnd.docker.multiplexed-stream"
        },
        extra_headers: Vec::new(),
        body,
    }
}

async fn handle_container_archive_get(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    query: &str,
    head_only: bool,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let (tenant, sandbox_id) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (rec.tenant.clone(), rec.sandbox_id.clone())
    };
    let params = parse_query_params(query);
    let target_path = params
        .get("path")
        .cloned()
        .unwrap_or_else(|| "/".to_owned());
    let path_stat_json = json!({
        "name": Path::new(&target_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(""),
        "size": 0,
        "mode": 0o755,
        "mtime": rfc3339_now(),
        "linkTarget": "",
    });
    let stat_hdr = crate::base64_encode(path_stat_json.to_string().as_bytes());
    if head_only {
        return DockerHttpResponse {
            status: 200,
            reason: "OK",
            content_type: "application/x-tar",
            extra_headers: vec![("X-Docker-Container-Path-Stat".to_owned(), stat_hdr)],
            body: Vec::new(),
        };
    }
    let (status, raw) = state
        .control_server
        .dispatch_json(
            "GET",
            &format!(
                "/v1/sandboxes/{sandbox_id}/archive?tenant={tenant}&path={}",
                percent_encode(&target_path)
            ),
            None,
            &[],
        )
        .await;
    if status >= 400 {
        return DockerHttpResponse::error(status, String::from_utf8_lossy(&raw).into_owned());
    }
    DockerHttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/x-tar",
        extra_headers: vec![("X-Docker-Container-Path-Stat".to_owned(), stat_hdr)],
        body: raw,
    }
}

async fn handle_container_archive_put(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    query: &str,
    body: &[u8],
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let (tenant, sandbox_id) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (rec.tenant.clone(), rec.sandbox_id.clone())
    };
    let params = parse_query_params(query);
    let target_path = params
        .get("path")
        .cloned()
        .unwrap_or_else(|| "/".to_owned());
    let (status, raw) = state
        .control_server
        .dispatch_json(
            "PUT",
            &format!(
                "/v1/sandboxes/{sandbox_id}/archive?tenant={tenant}&path={}",
                percent_encode(&target_path)
            ),
            None,
            body,
        )
        .await;
    if status >= 400 {
        return DockerHttpResponse::error(status, String::from_utf8_lossy(&raw).into_owned());
    }
    DockerHttpResponse::json(200, json!({}))
}

async fn handle_container_exec_create(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    body: &[u8],
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let req: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return DockerHttpResponse::error(400, format!("invalid exec JSON: {e}")),
    };
    let cmd = json_string_array(req.get("Cmd"));
    if cmd.is_empty() {
        return DockerHttpResponse::error(400, "exec Cmd must not be empty");
    }
    let mut env = BTreeMap::new();
    for entry in json_string_array(req.get("Env")) {
        if let Some((k, v)) = entry.split_once('=') {
            env.insert(k.to_owned(), v.to_owned());
        }
    }
    let working_dir = req["WorkingDir"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let tty = req["Tty"].as_bool().unwrap_or(false);
    let exec_id = sha256_hex(
        format!(
            "mabox-exec-{}-{}-{}",
            cid,
            unix_now_secs(),
            DOCKER_SEQ.fetch_add(1, Ordering::Relaxed)
        )
        .as_bytes(),
    );
    state.execs.lock().await.insert(
        exec_id.clone(),
        DockerExecRecord {
            id: exec_id.clone(),
            container_id: cid,
            cmd,
            env,
            working_dir,
            tty,
            running: false,
            exit_code: 0,
        },
    );
    DockerHttpResponse::json(201, json!({ "Id": exec_id }))
}

#[allow(clippy::too_many_lines)]
async fn handle_exec_start<S>(
    stream: &mut S,
    state: &Arc<DockerShimState>,
    exec_id: &str,
    body: &[u8],
    wants_upgrade: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let exec_rec = {
        let mut guard = state.execs.lock().await;
        if let Some(ex) = guard.get_mut(exec_id) {
            ex.running = true;
            Some(ex.clone())
        } else {
            None
        }
    };
    let Some(ex) = exec_rec else {
        let resp = DockerHttpResponse::error(404, format!("No such exec instance: {exec_id}"));
        let _ = write_http_response(stream, &resp, false).await;
        return;
    };
    let req_json: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
    let detach = req_json["Detach"].as_bool().unwrap_or(false);
    let tty = req_json["Tty"].as_bool().unwrap_or(ex.tty);

    let container = {
        let guard = state.containers.lock().await;
        guard.get(&ex.container_id).cloned()
    };
    let Some(container) = container else {
        let resp = DockerHttpResponse::error(404, "container not found");
        let _ = write_http_response(stream, &resp, false).await;
        return;
    };

    let program = ex.cmd[0].clone();
    let args = ex.cmd[1..].to_vec();
    let req_seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let exec_payload = json!({
        "tenant": container.tenant,
        "sandbox": container.sandbox_id,
        "idempotency_key": format!("dkr-exec-{}-{req_seq}", &ex.id[..12]),
        "request_id": req_seq,
        "program": program,
        "args": args,
        "cwd": ex.working_dir.or(container.working_dir),
        "env": ex.env,
        "timeout_ms": 60_000,
        "wait_ms": 30_000,
    })
    .to_string()
    .into_bytes();

    if detach {
        let srv = Arc::clone(&state.control_server);
        let st = Arc::clone(state);
        let eid = exec_id.to_owned();
        tokio::spawn(async move {
            let (_, raw) = srv
                .dispatch_json("POST", "/v1/exec?wait_ms=60000", None, &exec_payload)
                .await;
            let code = serde_json::from_slice::<Value>(&raw)
                .ok()
                .and_then(|v| v["exit_code"].as_i64())
                .and_then(|c| i32::try_from(c).ok())
                .unwrap_or(0);
            if let Some(rec) = st.execs.lock().await.get_mut(&eid) {
                rec.running = false;
                rec.exit_code = code;
            }
        });
        let resp = DockerHttpResponse::json(200, json!({}));
        let _ = write_http_response(stream, &resp, true).await;
        return;
    }

    let (_, raw) = state
        .control_server
        .dispatch_json("POST", "/v1/exec?wait_ms=60000", None, &exec_payload)
        .await;
    let mut parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
    if parsed.get("result").is_none()
        && let Some(op_id) = parsed["operation_id"].as_str().map(ToOwned::to_owned)
    {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
        while tokio::time::Instant::now() < deadline {
            let (st, poll_raw) = state
                .control_server
                .dispatch_json("GET", &format!("/v1/exec/{op_id}?wait_ms=5000"), None, &[])
                .await;
            if st == 200
                && let Ok(val) = serde_json::from_slice::<Value>(&poll_raw)
            {
                let phase = val["phase"].as_str().unwrap_or_default();
                if val.get("result").is_some()
                    || matches!(phase, "Succeeded" | "Failed" | "Cancelled")
                {
                    parsed = val;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    }
    let res_obj = parsed.get("result").unwrap_or(&parsed);
    let exit_code = res_obj["exit_code"]
        .as_i64()
        .and_then(|c| i32::try_from(c).ok())
        .unwrap_or(0);
    let stdout_bytes = json_bytes_or_str(res_obj.get("stdout"));
    let stderr_bytes = json_bytes_or_str(res_obj.get("stderr"));

    if let Some(rec) = state.execs.lock().await.get_mut(exec_id) {
        rec.running = false;
        rec.exit_code = exit_code;
    }

    let payload = if tty {
        let mut combined = stdout_bytes;
        combined.extend_from_slice(&stderr_bytes);
        combined
    } else {
        let mut framed = encode_docker_mux_frame(1, &stdout_bytes);
        framed.extend_from_slice(&encode_docker_mux_frame(2, &stderr_bytes));
        framed
    };

    if wants_upgrade {
        let ctype = if tty {
            "application/vnd.docker.raw-stream"
        } else {
            "application/vnd.docker.multiplexed-stream"
        };
        let header = format!(
            "HTTP/1.1 101 UPGRADED\r\nContent-Type: {ctype}\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nApi-Version: {DOCKER_API_VERSION}\r\n\r\n"
        );
        if stream.write_all(header.as_bytes()).await.is_ok() {
            let _ = stream.write_all(&payload).await;
            let _ = stream.flush().await;
        }
    } else {
        let resp = DockerHttpResponse {
            status: 200,
            reason: "OK",
            content_type: if tty {
                "application/vnd.docker.raw-stream"
            } else {
                "application/vnd.docker.multiplexed-stream"
            },
            extra_headers: Vec::new(),
            body: payload,
        };
        let _ = write_http_response(stream, &resp, false).await;
    }
}

async fn handle_container_attach<S>(
    stream: &mut S,
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    wants_upgrade: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let logs_resp = handle_container_logs(state, id_or_name, "stdout=1&stderr=1").await;
    if wants_upgrade && logs_resp.status == 200 {
        let header = format!(
            "HTTP/1.1 101 UPGRADED\r\nContent-Type: {}\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nApi-Version: {DOCKER_API_VERSION}\r\n\r\n",
            logs_resp.content_type
        );
        if stream.write_all(header.as_bytes()).await.is_ok() {
            let _ = stream.write_all(&logs_resp.body).await;
            let _ = stream.flush().await;
        }
    } else {
        let _ = write_http_response(stream, &logs_resp, false).await;
    }
}

async fn handle_events_stream<S>(stream: &mut S, state: &Arc<DockerShimState>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nApi-Version: {DOCKER_API_VERSION}\r\n\r\n"
    );
    if stream.write_all(header.as_bytes()).await.is_err() {
        return;
    }
    let _ = stream.flush().await;
    let mut rx = state.events_tx.subscribe();
    while let Ok(ev) = rx.recv().await {
        let line = format!("{ev}\n");
        let chunk = format!("{:x}\r\n{}\r\n", line.len(), line);
        if stream.write_all(chunk.as_bytes()).await.is_err() {
            break;
        }
        let _ = stream.flush().await;
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dep HTTP/1.1 parser & writer for Unix domain socket
// ---------------------------------------------------------------------------

async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<ParsedHttpRequest>> {
    let mut header_buf = Vec::with_capacity(1024);
    let mut byte = [0_u8; 1];
    loop {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Ok(None);
        }
        header_buf.push(byte[0]);
        if header_buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP headers exceed limit",
            ));
        }
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&header_buf);
    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Ok(None);
    };
    let mut parts = req_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(None);
    };
    let Some(raw_target) = parts.next() else {
        return Ok(None);
    };
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_owned(), q.to_owned()),
        None => (raw_target.to_owned(), String::new()),
    };

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        read_chunked_body(reader).await?
    } else if let Some(len_str) = headers.get("content-length") {
        let len: usize = len_str.parse().unwrap_or(0);
        if len > MAX_HTTP_BODY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP body exceeds limit",
            ));
        }
        let mut buf = vec![0_u8; len];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    Ok(Some(ParsedHttpRequest {
        method: method.to_owned(),
        path,
        query,
        headers,
        body,
    }))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut line = Vec::new();
        let mut b = [0_u8; 1];
        loop {
            reader.read_exact(&mut b).await?;
            line.push(b[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
            if line.len() > 128 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk header too long",
                ));
            }
        }
        let size_str = String::from_utf8_lossy(&line);
        let size_hex = size_str.trim().split(';').next().unwrap_or("0");
        let chunk_size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
        if chunk_size == 0 {
            let mut crlf = [0_u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_HTTP_BODY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunked body exceeds limit",
            ));
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader.read_exact(&mut out[start..]).await?;
        let mut crlf = [0_u8; 2];
        reader.read_exact(&mut crlf).await?;
    }
    Ok(out)
}

async fn write_http_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &DockerHttpResponse,
    keep_alive: bool,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nApi-Version: {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        DOCKER_API_VERSION,
        resp.body.len(),
        if keep_alive { "keep-alive" } else { "close" },
    );
    for (k, v) in &resp.extra_headers {
        use std::fmt::Write as _;
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes()).await?;
    if !resp.body.is_empty() {
        writer.write_all(&resp.body).await?;
    }
    writer.flush().await
}

fn sanitize_mabox_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "mabox".to_owned()
    } else {
        trimmed.chars().take(63).collect()
    }
}

fn normalize_docker_image_ref(raw: &str) -> String {
    let mut s = raw.trim();
    for prefix in [
        "docker.io/library/",
        "index.docker.io/library/",
        "registry-1.docker.io/library/",
        "docker.io/",
        "index.docker.io/",
        "library/",
    ] {
        if let Some(stripped) = s.strip_prefix(prefix) {
            s = stripped;
            break;
        }
    }
    if s.contains(':') || s.contains('@') {
        s.to_owned()
    } else {
        format!("{s}:latest")
    }
}

fn find_image<'a>(
    images: &'a HashMap<String, DockerImageRecord>,
    name: &str,
) -> Option<&'a DockerImageRecord> {
    if let Some(img) = images.get(name) {
        return Some(img);
    }
    let norm_query = normalize_docker_image_ref(name);
    images.values().find(|img| {
        img.id.starts_with(name)
            || img
                .repo_tags
                .iter()
                .any(|t| t == name || normalize_docker_image_ref(t) == norm_query)
    })
}

fn json_object_to_btreemap(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(obj) = val.and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_owned());
            }
        }
    }
    map
}

fn extract_filter_values(val: &Value) -> Vec<String> {
    match val {
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        Value::Object(obj) => obj
            .iter()
            .filter(|(_, v)| v.as_bool() != Some(false))
            .map(|(k, _)| k.clone())
            .collect(),
        Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn matches_docker_filters(
    query: &str,
    id: &str,
    name: &str,
    labels: &BTreeMap<String, String>,
    status: Option<&str>,
) -> bool {
    let params = parse_query_params(query);
    let Some(raw_filters) = params.get("filters").filter(|s| !s.is_empty()) else {
        return true;
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_filters) else {
        return true;
    };
    for (filter_key, filter_val) in map {
        let wanted = extract_filter_values(&filter_val);
        if wanted.is_empty() {
            continue;
        }
        match filter_key.as_str() {
            "label" => {
                // Docker requires ALL label filter entries to match.
                for rule in &wanted {
                    let ok = if let Some((k, v)) = rule.split_once('=') {
                        labels.get(k).is_some_and(|actual| actual == v)
                    } else {
                        labels.contains_key(rule)
                    };
                    if !ok {
                        return false;
                    }
                }
            }
            "name" => {
                if !wanted.iter().any(|w| {
                    let clean = w.trim_start_matches('^').trim_end_matches('$');
                    name == clean || name.contains(clean)
                }) {
                    return false;
                }
            }
            "id" => {
                if !wanted.iter().any(|w| id.starts_with(w)) {
                    return false;
                }
            }
            "status" => {
                if let Some(st) = status
                    && !wanted.iter().any(|w| w.eq_ignore_ascii_case(st))
                {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn json_bytes_or_str(val: Option<&Value>) -> Vec<u8> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok()))
            .collect(),
        Some(Value::String(s)) => s.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

fn json_string_array(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToOwned::to_owned)
            .collect(),
        Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn parse_query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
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

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn next_short_hex() -> String {
    let n = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{n:08x}")
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn rfc3339_now() -> String {
    format!("2026-01-01T00:00:{:02}Z", unix_now_secs() % 60)
}

fn docker_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_host_config_rejects_privileged_and_host_ns() {
        assert!(validate_docker_host_config(&json!({ "Privileged": true })).is_err());
        assert!(validate_docker_host_config(&json!({ "NetworkMode": "host" })).is_err());
        assert!(validate_docker_host_config(&json!({ "PidMode": "host" })).is_err());
        assert!(validate_docker_host_config(&json!({ "CapAdd": ["SYS_ADMIN"] })).is_err());
        assert!(
            validate_docker_host_config(&json!({
                "Binds": ["/var/run/docker.sock:/var/run/docker.sock"]
            }))
            .is_err()
        );
        assert!(
            validate_docker_host_config(&json!({
                "Binds": ["pgdata:/var/lib/postgresql/data"]
            }))
            .is_ok()
        );
    }

    #[test]
    fn strips_version_prefix_and_encodes_mux_frames() {
        assert_eq!(
            strip_docker_api_version("/v1.45/containers/json"),
            "/containers/json"
        );
        assert_eq!(strip_docker_api_version("/_ping"), "/_ping");
        let frame = encode_docker_mux_frame(1, b"hello");
        assert_eq!(frame.len(), 13);
        assert_eq!(&frame[..8], &[1, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(&frame[8..], b"hello");
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_lines, clippy::items_after_statements)]
    #[tokio::test]
    async fn docker_sock_testcontainers_flow_e2e() {
        use crate::dev_server::{DevServerOptions, LocalStoreKind, start_dev_server};
        use mabox_node::RuntimeSelection;

        let dir = std::env::temp_dir().join(format!(
            "mabox-docker-shim-e2e-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let sock_path = dir.join("docker.sock");
        let single_cfg = dir.join("redis.conf");
        std::fs::write(&single_cfg, "maxmemory 64mb\n").expect("write single file bind");

        let mut opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.join("state"),
            "docker-shim-test".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Sqlite,
        );
        opts.golden_snapshots = false;
        opts.quiet = true;
        opts.docker_sock = Some(sock_path.clone());

        let running = start_dev_server(opts).await.expect("start dev server");

        async fn uds_req(
            sock: &Path,
            method: &str,
            path: &str,
            body: Option<&str>,
            upgrade: bool,
        ) -> (u16, String) {
            let mut s = tokio::net::UnixStream::connect(sock)
                .await
                .expect("connect sock");
            let body_bytes = body.map_or(&[][..], str::as_bytes);
            let mut raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n",
                body_bytes.len()
            );
            if upgrade {
                raw.push_str("Connection: Upgrade\r\nUpgrade: tcp\r\n");
            } else {
                raw.push_str("Connection: close\r\n");
            }
            if body.is_some() {
                raw.push_str("Content-Type: application/json\r\n");
            }
            raw.push_str("\r\n");
            s.write_all(raw.as_bytes()).await.expect("write head");
            if !body_bytes.is_empty() {
                s.write_all(body_bytes).await.expect("write body");
            }
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.expect("read resp");
            let text = String::from_utf8_lossy(&resp).into_owned();
            let status = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            let body_out = text
                .split_once("\r\n\r\n")
                .map_or_else(String::new, |(_, b)| b.to_owned());
            (status, body_out)
        }

        // 1. /_ping & /version
        let (st, ping) = uds_req(&sock_path, "GET", "/_ping", None, false).await;
        assert_eq!(st, 200);
        assert_eq!(ping, "OK");

        // 2. Fail-closed privileged container -> 501
        let (st, _) = uds_req(
            &sock_path,
            "POST",
            "/v1.45/containers/create",
            Some(r#"{"Image":"redis:7-alpine","HostConfig":{"Privileged":true}}"#),
            false,
        )
        .await;
        assert_eq!(st, 501);

        // 3. Pull image (Testcontainers step 1)
        let (st, pull_out) = uds_req(
            &sock_path,
            "POST",
            "/v1.45/images/create?fromImage=redis&tag=7-alpine",
            None,
            false,
        )
        .await;
        assert_eq!(st, 200);
        assert!(pull_out.contains("redis:7-alpine"));

        // 4. Create container with ephemeral port binding + single-file bind + named volume (Testcontainers step 2)
        let create_body = json!({
            "Image": "redis:7-alpine",
            "ExposedPorts": { "6379/tcp": {} },
            "HostConfig": {
                "PortBindings": { "6379/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "" }] },
                "Binds": [
                    format!("{}:/usr/local/etc/redis/redis.conf:ro", single_cfg.display()),
                    "tc_redis_data:/data"
                ]
            }
        })
        .to_string();
        let (st, create_out) = uds_req(
            &sock_path,
            "POST",
            "/v1.45/containers/create?name=tc-redis",
            Some(&create_body),
            false,
        )
        .await;
        assert_eq!(st, 201, "create failed: {create_out}");
        let created: Value = serde_json::from_str(&create_out).expect("parse create");
        let cid = created["Id"].as_str().expect("container id").to_owned();

        // 5. Start container (Testcontainers step 3)
        let (st, start_out) = uds_req(
            &sock_path,
            "POST",
            &format!("/v1.45/containers/{cid}/start"),
            None,
            false,
        )
        .await;
        assert_eq!(st, 204, "start failed: {start_out}");

        // 6. Inspect container -> verifies real ephemeral HostPort bound by LocalIngressManager!
        let (st, inspect_out) = uds_req(
            &sock_path,
            "GET",
            &format!("/v1.45/containers/{cid}/json"),
            None,
            false,
        )
        .await;
        assert_eq!(st, 200);
        let inspected: Value = serde_json::from_str(&inspect_out).expect("parse inspect");
        assert_eq!(inspected["State"]["Running"], json!(true));
        let host_port: u16 = inspected["NetworkSettings"]["Ports"]["6379/tcp"][0]["HostPort"]
            .as_str()
            .expect("mapped host port")
            .parse()
            .expect("numeric host port");
        assert!(host_port > 0, "must allocate real ephemeral port");

        // 7. Exec with HTTP Upgrade: tcp hijack (docker exec)
        let (st, exec_create_out) = uds_req(
            &sock_path,
            "POST",
            &format!("/v1.45/containers/{cid}/exec"),
            Some(r#"{"Cmd":["echo","pong"],"AttachStdout":true,"AttachStderr":true}"#),
            false,
        )
        .await;
        assert_eq!(st, 201);
        let exec_id = serde_json::from_str::<Value>(&exec_create_out).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st, _) = uds_req(
            &sock_path,
            "POST",
            &format!("/v1.45/exec/{exec_id}/start"),
            Some(r#"{"Detach":false,"Tty":false}"#),
            true,
        )
        .await;
        assert_eq!(st, 101);

        // 8. Stop + Remove container (Testcontainers teardown)
        let (st, _) = uds_req(
            &sock_path,
            "POST",
            &format!("/v1.45/containers/{cid}/stop"),
            None,
            false,
        )
        .await;
        assert_eq!(st, 204);
        let (st, _) = uds_req(
            &sock_path,
            "DELETE",
            &format!("/v1.45/containers/{cid}"),
            None,
            false,
        )
        .await;
        assert_eq!(st, 204);

        running.shutdown().await;
        assert!(
            !sock_path.exists(),
            "docker.sock must be cleaned up on shutdown"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
