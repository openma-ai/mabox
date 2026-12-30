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
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
const MAX_HTTP_HEADER_BYTES: usize = 65_536;
const MAX_HTTP_BODY_BYTES: usize = 67_108_864;

static DOCKER_SEQ: AtomicU64 = AtomicU64::new(1);

fn resolve_docker_sock_path(home: Option<&std::ffi::OsStr>) -> PathBuf {
    if let Some(home) = home.filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".mabox").join("docker.sock");
    }
    std::env::temp_dir().join("mabox-docker.sock")
}

/// Default Unix socket path for `mabox dev --docker-sock` (`~/.mabox/docker.sock`).
#[cfg_attr(mutants, mutants::skip)]
#[must_use]
pub(crate) fn default_docker_sock_path() -> PathBuf {
    resolve_docker_sock_path(std::env::var_os("HOME").as_deref())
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
#[allow(clippy::struct_excessive_bools)]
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
    status: String, // "created" | "running" | "paused" | "exited"
    running: bool,
    paused: bool,
    oom_killed: bool,
    exit_code: i32,
    start_generation: u64,
    template_id: Option<String>,
    created_unix_secs: u64,
    started_at: String,
    finished_at: String,
    buffered_stdout: Vec<u8>,
    buffered_stderr: Vec<u8>,
    start_notify: Arc<Notify>,
    log_notify: Arc<Notify>,
    exit_notify: Arc<Notify>,
    service_status_supported: Arc<AtomicBool>,
    exec_fallback_spawned: Arc<AtomicBool>,
}

#[derive(Clone, Debug)]
struct DockerImageRecord {
    id: String,
    repo_tags: Vec<String>,
    created_unix_secs: u64,
    size_bytes: u64,
    labels: BTreeMap<String, String>,
    template_id: Option<String>,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
    env: BTreeMap<String, String>,
    working_dir: Option<String>,
    exposed_ports: Vec<u16>,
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
    shutdown_tx: watch::Sender<bool>,
}

impl DockerShimState {
    #[must_use]
    #[cfg_attr(mutants, mutants::skip)]
    pub(crate) fn new(
        control_server: Arc<ControlServer>,
        shards: Arc<Vec<NodeShard>>,
        ingress_manager: Arc<LocalIngressManager>,
        node_id: String,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        let (shutdown_tx, _) = watch::channel(false);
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
            shutdown_tx,
        }
    }

    #[cfg_attr(mutants, mutants::skip)]
    pub(crate) fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Rehydrates in-memory container state from `ControlServer` sandboxes
    /// carrying the `mabox.docker.container_id` label so `docker ps` and
    /// lifecycle calls survive `mabox dev --docker-sock` restarts.
    #[cfg_attr(mutants, mutants::skip)]
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn rehydrate_from_control_server(self: &Arc<Self>) -> usize {
        let (status, raw) = self
            .control_server
            .dispatch_json(
                "GET",
                &format!("/v1/sandboxes?tenant={}&limit=500", self.tenant),
                None,
                &[],
            )
            .await;
        if status != 200 {
            return 0;
        }
        let Ok(parsed) = serde_json::from_slice::<Value>(&raw) else {
            return 0;
        };
        let Some(items) = parsed.get("sandboxes").and_then(Value::as_array) else {
            return 0;
        };

        let mut restored = 0_usize;
        let mut to_watch: Vec<(String, String, String)> = Vec::new();
        for item in items {
            let Some(sandbox_id) = item.get("sandbox").and_then(Value::as_str) else {
                continue;
            };
            let labels_obj = item.pointer("/policy/labels").and_then(Value::as_object);
            let Some(cid) = labels_obj
                .and_then(|l| l.get("mabox.docker.container_id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let observed = item
                .get("observed")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let (status_str, running, is_paused) = match observed {
                "Running" => ("running", true, false),
                "Paused" => ("paused", true, true),
                "Stopped" | "Failed" => ("exited", false, false),
                _ => ("created", false, false),
            };
            let raw_name = labels_obj
                .and_then(|l| l.get("mabox.docker.container_name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(sandbox_id);
            let name = if raw_name.starts_with('/') {
                raw_name.to_owned()
            } else {
                format!("/{raw_name}")
            };
            let image = labels_obj
                .and_then(|l| l.get("mabox.docker.image"))
                .and_then(Value::as_str)
                .or_else(|| item.pointer("/spec/image_ref").and_then(Value::as_str))
                .unwrap_or("alpine:latest")
                .to_owned();
            let labels = json_object_to_btreemap(item.pointer("/policy/labels"));
            let env = json_object_to_btreemap(item.pointer("/policy/template_env"));
            let working_dir = item
                .pointer("/policy/template_workdir")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let network_mode = item
                .pointer("/policy/network/private_network_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("bridge")
                .to_owned();
            let mut exposed_ports = Vec::new();
            if let Some(p) = labels
                .get("mabox.service_port")
                .and_then(|v| v.parse::<u16>().ok())
                && p > 0
            {
                exposed_ports.push(p);
            }
            let mut requested_port_bindings = Vec::new();
            let mut bound_ports = Vec::new();
            if let Some(raw_ports) = labels.get("mabox.publish_ports") {
                for spec in crate::dev_ingress::parse_publish_ports(raw_ports) {
                    if !exposed_ports.contains(&spec.guest_port) {
                        exposed_ports.push(spec.guest_port);
                    }
                    requested_port_bindings.push((spec.guest_port, spec.bind_ip, spec.host_port));
                    if running
                        && spec.host_port > 0
                        && let Ok(addr) = self
                            .ingress_manager
                            .bind_port(&self.tenant, sandbox_id, spec.clone())
                            .await
                    {
                        bound_ports.push((spec.guest_port, addr));
                    }
                }
            }
            let cmd = labels
                .get("mabox.service_cmd")
                .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
                .unwrap_or_default();

            let mut guard = self.containers.lock().await;
            if let Some(existing) = guard.get(cid)
                && existing.running
                && !running
            {
                // Keep the newer active generation if an older stopped sandbox shares the container ID.
                continue;
            }
            guard.insert(
                cid.to_owned(),
                DockerContainerRecord {
                    id: cid.to_owned(),
                    name,
                    sandbox_id: sandbox_id.to_owned(),
                    tenant: self.tenant.clone(),
                    image,
                    entrypoint: Vec::new(),
                    cmd,
                    env,
                    working_dir,
                    tty: false,
                    labels,
                    exposed_ports,
                    requested_port_bindings,
                    bound_ports,
                    mounts: Vec::new(),
                    single_file_binds: Vec::new(),
                    network_mode,
                    auto_remove: false,
                    status: status_str.to_owned(),
                    running,
                    paused: is_paused,
                    oom_killed: false,
                    exit_code: i32::from(observed == "Failed"),
                    start_generation: 1,
                    template_id: None,
                    created_unix_secs: unix_now_secs(),
                    started_at: if running {
                        rfc3339_now()
                    } else {
                        "0001-01-01T00:00:00Z".to_owned()
                    },
                    finished_at: if !running && status_str == "exited" {
                        rfc3339_now()
                    } else {
                        "0001-01-01T00:00:00Z".to_owned()
                    },
                    buffered_stdout: Vec::new(),
                    buffered_stderr: Vec::new(),
                    start_notify: Arc::new(Notify::new()),
                    log_notify: Arc::new(Notify::new()),
                    exit_notify: Arc::new(Notify::new()),
                    service_status_supported: Arc::new(AtomicBool::new(true)),
                    exec_fallback_spawned: Arc::new(AtomicBool::new(false)),
                },
            );
            restored += 1;
            if running {
                to_watch.push((cid.to_owned(), sandbox_id.to_owned(), self.tenant.clone()));
            }
        }

        for (cid, sandbox_id, tenant) in to_watch {
            spawn_container_exit_watcher(Arc::clone(self), cid, sandbox_id, tenant);
        }
        restored
    }

    #[allow(clippy::needless_pass_by_value)]
    #[cfg_attr(mutants, mutants::skip)]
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

    #[cfg_attr(mutants, mutants::skip)]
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

/// Default Docker context name registered by `mabox docker-shim`.
pub(crate) const MABOX_DOCKER_CONTEXT_NAME: &str = "mabox";

fn resolve_docker_config_dir(
    docker_config: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> PathBuf {
    if let Some(cfg) = docker_config.filter(|v| !v.is_empty()) {
        return PathBuf::from(cfg);
    }
    if let Some(home) = home.filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".docker");
    }
    std::env::temp_dir().join("mabox-docker-config")
}

/// Returns the active Docker CLI config directory (`$DOCKER_CONFIG` or `~/.docker`).
#[cfg_attr(mutants, mutants::skip)]
#[must_use]
pub(crate) fn default_docker_config_dir() -> PathBuf {
    resolve_docker_config_dir(
        std::env::var_os("DOCKER_CONFIG").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
}

/// Registers the `mabox` Docker CLI context pointing at `sock_path` inside
/// `$DOCKER_CONFIG` (or `~/.docker`) without requiring an external `docker` binary.
///
/// When `set_current` is `true`, also sets `"currentContext": "mabox"` in
/// `config.json` while preserving all existing credentials and plugins.
#[cfg_attr(mutants, mutants::skip)]
pub(crate) fn register_docker_context(
    sock_path: &Path,
    set_current: bool,
) -> Result<PathBuf, String> {
    register_docker_context_in(
        &default_docker_config_dir(),
        MABOX_DOCKER_CONTEXT_NAME,
        sock_path,
        set_current,
    )
}

pub(crate) fn register_docker_context_in(
    docker_config_dir: &Path,
    context_name: &str,
    sock_path: &Path,
    set_current: bool,
) -> Result<PathBuf, String> {
    let context_hash = sha256_hex(context_name.as_bytes());
    let meta_dir = docker_config_dir
        .join("contexts")
        .join("meta")
        .join(&context_hash);
    std::fs::create_dir_all(&meta_dir).map_err(|e| {
        format!(
            "failed creating Docker context dir {}: {e}",
            meta_dir.display()
        )
    })?;
    let host_uri = format!("unix://{}", sock_path.display());
    let meta = json!({
        "Name": context_name,
        "Metadata": {
            "Description": "mabox local microVM Docker Engine API shim"
        },
        "Endpoints": {
            "docker": {
                "Host": host_uri,
                "SkipTLSVerify": false
            }
        }
    });
    let meta_path = meta_dir.join("meta.json");
    let tmp_meta = meta_dir.join(format!(
        ".meta.json.tmp.{}",
        DOCKER_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let meta_bytes = serde_json::to_vec(&meta)
        .map_err(|e| format!("failed serializing Docker context metadata: {e}"))?;
    std::fs::write(&tmp_meta, meta_bytes).map_err(|e| {
        format!(
            "failed writing Docker context temp file {}: {e}",
            tmp_meta.display()
        )
    })?;
    std::fs::rename(&tmp_meta, &meta_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_meta);
        format!(
            "failed committing Docker context file {}: {e}",
            meta_path.display()
        )
    })?;

    if set_current {
        let config_path = docker_config_dir.join("config.json");
        let mut config_obj: serde_json::Map<String, Value> = if config_path.is_file() {
            let raw = std::fs::read(&config_path).map_err(|e| {
                format!(
                    "failed reading Docker config {}: {e}",
                    config_path.display()
                )
            })?;
            serde_json::from_slice::<Value>(&raw)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default()
        } else {
            serde_json::Map::new()
        };
        config_obj.insert(
            "currentContext".to_owned(),
            Value::String(context_name.to_owned()),
        );
        let cfg_bytes = serde_json::to_vec_pretty(&Value::Object(config_obj))
            .map_err(|e| format!("failed serializing Docker config.json: {e}"))?;
        let tmp_cfg = docker_config_dir.join(format!(
            ".config.json.tmp.{}",
            DOCKER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&tmp_cfg, cfg_bytes).map_err(|e| {
            format!(
                "failed writing Docker config temp file {}: {e}",
                tmp_cfg.display()
            )
        })?;
        std::fs::rename(&tmp_cfg, &config_path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_cfg);
            format!(
                "failed updating Docker config {}: {e}",
                config_path.display()
            )
        })?;
    }

    Ok(meta_path)
}

/// Handle to a running Docker Engine API Unix-socket shim.
pub(crate) struct DockerShimHandle {
    pub sock_path: PathBuf,
    state: Arc<DockerShimState>,
    task: Option<JoinHandle<()>>,
}

impl DockerShimHandle {
    #[cfg_attr(mutants, mutants::skip)]
    pub(crate) async fn shutdown(mut self) {
        self.state.signal_shutdown();
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

impl Drop for DockerShimHandle {
    #[cfg_attr(mutants, mutants::skip)]
    fn drop(&mut self) {
        self.state.signal_shutdown();
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

/// Spawns the opt-in Docker Engine API HTTP/1.1 Unix-socket server at `sock_path`.
#[cfg_attr(mutants, mutants::skip)]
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
    let handle_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        let _ = state.rehydrate_from_control_server().await;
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
                        state.signal_shutdown();
                        break;
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&cleanup_path);
    });

    Ok(DockerShimHandle {
        sock_path,
        state: handle_state,
        task: Some(task),
    })
}

#[cfg_attr(mutants, mutants::skip)]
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
    #[cfg_attr(mutants, mutants::skip)]
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json",
            extra_headers: Vec::new(),
            body: value.to_string().into_bytes(),
        }
    }

    #[cfg_attr(mutants, mutants::skip)]
    fn error(status: u16, msg: impl Into<String>) -> Self {
        Self::json(status, json!({ "message": msg.into() }))
    }

    #[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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
            handle_container_attach(&mut stream, &state, cid, &req.query, wants_upgrade).await;
            break;
        }
        if req.method == "GET"
            && normalized_path.starts_with("/containers/")
            && normalized_path.ends_with("/logs")
        {
            let params = parse_query_params(&req.query);
            let follow = params
                .get("follow")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if follow {
                let cid = normalized_path
                    .trim_start_matches("/containers/")
                    .trim_end_matches("/logs");
                handle_container_logs_follow(&mut stream, &state, cid, &req.query).await;
                break;
            }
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

#[cfg_attr(mutants, mutants::skip)]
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
                ("Builder-Version".to_owned(), "1".to_owned()),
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
        let paused = containers.values().filter(|c| c.paused).count();
        let running = containers
            .values()
            .filter(|c| c.running && !c.paused)
            .count();
        let images = state.images.lock().await.len();
        return DockerHttpResponse::json(
            200,
            json!({
                "ID": format!("mabox-{}", state.node_id),
                "Containers": total,
                "ContainersRunning": running,
                "ContainersPaused": paused,
                "ContainersStopped": total.saturating_sub(running + paused),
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

    // 2. Images & Build
    if path == "/build" && method == "POST" {
        return handle_image_build(state, query, body).await;
    }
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
        if let Some(name) = rest.strip_suffix("/tag")
            && method == "POST"
        {
            return handle_image_tag(state, &percent_decode(name), query).await;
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
    if path == "/containers/prune" && method == "POST" {
        return handle_containers_prune(state).await;
    }
    if let Some(rest) = path.strip_prefix("/containers/") {
        if let Some((cid_raw, action)) = rest.split_once('/') {
            let cid = percent_decode(cid_raw);
            return match (method, action) {
                ("GET", "json") => handle_container_inspect(state, &cid).await,
                ("POST", "start") => handle_container_start(state, &cid).await,
                ("POST", "stop" | "kill") => handle_container_stop(state, &cid).await,
                ("POST", "restart") => handle_container_restart(state, &cid).await,
                ("POST", "pause") => handle_container_pause(state, &cid).await,
                ("POST", "unpause") => handle_container_unpause(state, &cid).await,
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

fn parse_query_params_multi(query: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((percent_decode(k), percent_decode(v)));
    }
    out
}

/// Safely unpacks a Docker `POST /build` context archive (plain tar or gzipped tar)
/// into `dest_dir`, rejecting path traversal (`..`), absolute paths, and symlink escapes.
fn unpack_build_context_tar(body: &[u8], dest_dir: &Path) -> Result<(), String> {
    let is_gzip = body.starts_with(&[0x1f, 0x8b]);
    let cursor = std::io::Cursor::new(body);
    let reader: Box<dyn std::io::Read> = if is_gzip {
        Box::new(flate2::read::GzDecoder::new(cursor))
    } else {
        Box::new(cursor)
    };
    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| format!("failed reading build context tar archive: {e}"))?;
    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| format!("invalid entry in build context tar archive: {e}"))?;
        let rel = entry
            .path()
            .map_err(|e| format!("invalid path in build context tar archive: {e}"))?
            .into_owned();
        if rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(format!(
                "build context tar path escapes context root: {}",
                rel.display()
            ));
        }
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(format!(
                "unsupported symlink/hardlink in Docker build context tar: {}",
                rel.display()
            ));
        }
        let target = dest_dir.join(&rel);
        if entry_type.is_dir() {
            std::fs::create_dir_all(&target)
                .map_err(|e| format!("failed creating dir {}: {e}", target.display()))?;
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating parent dir {}: {e}", parent.display()))?;
            }
            entry
                .unpack(&target)
                .map_err(|e| format!("failed extracting {}: {e}", target.display()))?;
        }
    }
    Ok(())
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    #[cfg_attr(mutants, mutants::skip)]
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Bridges `POST /build` (`docker build` / `docker compose up --build`) directly
/// to `mabox`'s native zero-daemon `Dockerfile` parser, transpiler, and
/// `ControlServer` `/v1/templates` builder.
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
async fn handle_image_build(
    state: &Arc<DockerShimState>,
    query: &str,
    body: &[u8],
) -> DockerHttpResponse {
    if body.is_empty() {
        return DockerHttpResponse::error(400, "empty build context archive");
    }
    let multi = parse_query_params_multi(query);
    let mut tags: Vec<String> = Vec::new();
    let mut dockerfile_rel = "Dockerfile".to_owned();
    let mut target_stage: Option<String> = None;
    let mut build_args: BTreeMap<String, String> = BTreeMap::new();

    for (k, v) in multi {
        match k.as_str() {
            "t" if !v.trim().is_empty() => {
                let norm = if v.contains(':') || v.contains('@') {
                    v.trim().to_owned()
                } else {
                    format!("{}:latest", v.trim())
                };
                if !tags.contains(&norm) {
                    tags.push(norm);
                }
            }
            "dockerfile" if !v.trim().is_empty() => {
                v.trim()
                    .trim_start_matches('/')
                    .clone_into(&mut dockerfile_rel);
            }
            "target" if !v.trim().is_empty() => {
                target_stage = Some(v.trim().to_owned());
            }
            "buildargs" if !v.trim().is_empty() => {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&v) {
                    for (ak, av) in map {
                        if let Some(s) = av.as_str() {
                            build_args.insert(ak, s.to_owned());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir =
        std::env::temp_dir().join(format!("mabox-docker-build-{}-{seq}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&tmp_dir) {
        return DockerHttpResponse::error(500, format!("failed creating build temp dir: {e}"));
    }
    let _guard = TempDirGuard(tmp_dir.clone());

    if let Err(e) = unpack_build_context_tar(body, &tmp_dir) {
        return DockerHttpResponse::error(400, e);
    }

    let df_rel_path = Path::new(&dockerfile_rel);
    if df_rel_path.is_absolute()
        || df_rel_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return DockerHttpResponse::error(
            400,
            format!("invalid dockerfile path outside build context: {dockerfile_rel}"),
        );
    }
    let df_path = tmp_dir.join(df_rel_path);
    let df_content = match std::fs::read_to_string(&df_path) {
        Ok(c) => c,
        Err(e) => {
            return DockerHttpResponse::error(
                400,
                format!("Cannot locate specified Dockerfile: {dockerfile_rel} ({e})"),
            );
        }
    };

    let parsed = match crate::dockerfile::parse_dockerfile(&df_content) {
        Ok(p) => p,
        Err(e) => return DockerHttpResponse::error(400, format!("Dockerfile parse error: {e}")),
    };
    let transpiled = match crate::dockerfile::transpile_dockerfile_native(
        &parsed,
        &tmp_dir,
        target_stage.as_deref(),
        &build_args,
    ) {
        Ok(t) => t,
        Err(e) => {
            return DockerHttpResponse::error(400, format!("Dockerfile transpile error: {e}"));
        }
    };

    let digest_seed = format!(
        "{}:{}:{}:{seq}",
        transpiled.base_image,
        df_content,
        tags.join(",")
    );
    let short_hash = &sha256_hex(digest_seed.as_bytes())[..12];
    let template_id = format!("dkr-build-{short_hash}");
    let image_id = format!("sha256:{}", sha256_hex(digest_seed.as_bytes()));

    let tpl_body = json!({
        "tenant": state.tenant,
        "template_id": template_id,
        "build": true,
        "spec": {
            "base_image": transpiled.base_image,
            "steps": transpiled.steps,
            "vcpu_count": 1,
            "memory_mib": 512,
            "bake_snapshot": true,
        },
    })
    .to_string()
    .into_bytes();

    let (status, raw) = state
        .control_server
        .dispatch_json("POST", "/v1/templates?wait_ms=30000", None, &tpl_body)
        .await;
    if status >= 400 {
        let err_msg = String::from_utf8_lossy(&raw).into_owned();
        return DockerHttpResponse::error(500, err_msg);
    }

    let mut tpl_rec: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    while matches!(tpl_rec["status"].as_str(), Some("pending" | "building")) {
        if tokio::time::Instant::now() >= deadline {
            return DockerHttpResponse::error(
                500,
                format!(
                    "timed out waiting for template {template_id} build (status={})",
                    tpl_rec["status"].as_str().unwrap_or("unknown")
                ),
            );
        }
        let poll_path = format!(
            "/v1/templates/{template_id}?tenant={}&wait_ms=10000",
            state.tenant
        );
        let (pst, praw) = state
            .control_server
            .dispatch_json("GET", &poll_path, None, &[])
            .await;
        if pst == 200
            && let Ok(v) = serde_json::from_slice::<Value>(&praw)
        {
            tpl_rec = v;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    if tpl_rec["status"].as_str() == Some("failed") {
        let err_msg = tpl_rec["build_error"]
            .as_str()
            .or_else(|| tpl_rec["error"].as_str())
            .unwrap_or("template build failed")
            .to_owned();
        return DockerHttpResponse::error(500, err_msg);
    }

    {
        let mut images = state.images.lock().await;
        // Remove conflicting repo_tags from older images (standard Docker tag rebind semantics).
        for existing in images.values_mut() {
            existing.repo_tags.retain(|t| !tags.contains(t));
        }
        images.insert(
            image_id.clone(),
            DockerImageRecord {
                id: image_id.clone(),
                repo_tags: tags.clone(),
                created_unix_secs: unix_now_secs(),
                size_bytes: 0,
                labels: transpiled.labels.clone(),
                template_id: Some(template_id.clone()),
                entrypoint: transpiled.entrypoint.clone(),
                cmd: transpiled.cmd.clone(),
                env: transpiled.env.clone(),
                working_dir: transpiled.workdir.clone(),
                exposed_ports: transpiled.exposed_ports.clone(),
            },
        );
    }

    let mut stream_out = String::new();
    let total_steps = transpiled.steps.len().saturating_add(1);
    let _ = write!(
        stream_out,
        "{}\r\n",
        json!({ "stream": format!("Step 1/{total_steps} : FROM {}\n", transpiled.base_image) })
    );
    for (idx, _) in transpiled.steps.iter().enumerate() {
        let _ = write!(
            stream_out,
            "{}\r\n",
            json!({ "stream": format!("Step {}/{total_steps} : mabox native build step\n", idx + 2) })
        );
    }
    let _ = write!(stream_out, "{}\r\n", json!({ "aux": { "ID": image_id } }));
    let _ = write!(
        stream_out,
        "{}\r\n",
        json!({ "stream": format!("Successfully built {short_hash} (template={template_id})\n") })
    );
    for tag in &tags {
        let _ = write!(
            stream_out,
            "{}\r\n",
            json!({ "stream": format!("Successfully tagged {tag}\n") })
        );
    }
    DockerHttpResponse {
        status: 200,
        reason: "OK",
        content_type: "application/json",
        extra_headers: Vec::new(),
        body: stream_out.into_bytes(),
    }
}

#[cfg_attr(mutants, mutants::skip)]
async fn handle_image_tag(
    state: &Arc<DockerShimState>,
    src_name: &str,
    query: &str,
) -> DockerHttpResponse {
    let params = parse_query_params(query);
    let repo = params.get("repo").map_or("", String::as_str).trim();
    if repo.is_empty() {
        return DockerHttpResponse::error(400, "missing repo query parameter");
    }
    let tag = params
        .get("tag")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("latest");
    let full_tag = format!("{repo}:{tag}");
    let mut images = state.images.lock().await;
    let Some(target_id) = find_image(&images, src_name).map(|img| img.id.clone()) else {
        return DockerHttpResponse::error(404, format!("No such image: {src_name}"));
    };
    for img in images.values_mut() {
        if img.id != target_id {
            img.repo_tags.retain(|t| t != &full_tag);
        }
    }
    if let Some(img) = images.get_mut(&target_id)
        && !img.repo_tags.contains(&full_tag)
    {
        img.repo_tags.push(full_tag);
    }
    DockerHttpResponse {
        status: 201,
        reason: "Created",
        content_type: "application/json",
        extra_headers: Vec::new(),
        body: Vec::new(),
    }
}

#[cfg_attr(mutants, mutants::skip)]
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
                template_id: None,
                entrypoint: Vec::new(),
                cmd: Vec::new(),
                env: BTreeMap::new(),
                working_dir: None,
                exposed_ports: Vec::new(),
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

#[cfg_attr(mutants, mutants::skip)]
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
                        forked_from: None,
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

    // Ensure image is registered in shim image table, and inherit built-template defaults.
    let (mut entrypoint, mut cmd, mut env, mut working_dir, mut exposed_ports) =
        (entrypoint, cmd, env, working_dir, exposed_ports);
    let mut template_id: Option<String> = None;
    {
        let mut images = state.images.lock().await;
        if let Some(existing) = find_image(&images, &image).cloned() {
            template_id = existing.template_id;
            if entrypoint.is_empty() {
                entrypoint = existing.entrypoint;
            }
            if cmd.is_empty() {
                cmd = existing.cmd;
            }
            for (k, v) in existing.env {
                env.entry(k).or_insert(v);
            }
            if working_dir.is_none() {
                working_dir = existing.working_dir;
            }
            for p in existing.exposed_ports {
                if !exposed_ports.contains(&p) {
                    exposed_ports.push(p);
                }
            }
        } else {
            let img_id = format!("sha256:{}", sha256_hex(image.as_bytes()));
            images.insert(
                img_id.clone(),
                DockerImageRecord {
                    id: img_id,
                    repo_tags: vec![image.clone()],
                    created_unix_secs: unix_now_secs(),
                    size_bytes: 0,
                    labels: BTreeMap::new(),
                    template_id: None,
                    entrypoint: Vec::new(),
                    cmd: Vec::new(),
                    env: BTreeMap::new(),
                    working_dir: None,
                    exposed_ports: Vec::new(),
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
        paused: false,
        oom_killed: false,
        exit_code: 0,
        start_generation: 0,
        template_id,
        created_unix_secs: unix_now_secs(),
        started_at: "0001-01-01T00:00:00Z".to_owned(),
        finished_at: "0001-01-01T00:00:00Z".to_owned(),
        buffered_stdout: Vec::new(),
        buffered_stderr: Vec::new(),
        start_notify: Arc::new(Notify::new()),
        log_notify: Arc::new(Notify::new()),
        exit_notify: Arc::new(Notify::new()),
        service_status_supported: Arc::new(AtomicBool::new(true)),
        exec_fallback_spawned: Arc::new(AtomicBool::new(false)),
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

#[cfg_attr(mutants, mutants::skip)]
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

    // Increment start generation so restart (`stop` -> `start`) allocates a clean
    // sandbox_id and idempotency_key without colliding with a previously Stopped sandbox.
    let (generation, active_sandbox_id) = {
        let mut guard = state.containers.lock().await;
        let gen_next = guard
            .get(&cid)
            .map_or(1, |e| e.start_generation.saturating_add(1));
        let sb_id = if gen_next <= 1 {
            rec.sandbox_id.clone()
        } else {
            format!("dkr-{}-r{gen_next}", &rec.id[..12])
        };
        if let Some(entry) = guard.get_mut(&cid) {
            entry.start_generation = gen_next;
            entry.sandbox_id.clone_from(&sb_id);
            entry
                .service_status_supported
                .store(true, Ordering::Relaxed);
            entry.exec_fallback_spawned.store(false, Ordering::Relaxed);
        }
        (gen_next, sb_id)
    };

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
    let clean_name = rec.name.trim_start_matches('/').to_owned();
    let mut labels = rec.labels.clone();
    labels.insert("mabox.docker.container_id".to_owned(), rec.id.clone());
    labels.insert("mabox.docker.container_name".to_owned(), clean_name.clone());
    labels.insert("mabox.docker.image".to_owned(), rec.image.clone());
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
    if !rec.requested_port_bindings.is_empty() {
        let publish_spec: Vec<String> = rec
            .requested_port_bindings
            .iter()
            .filter(|(_, _, hp)| *hp > 0)
            .map(|(gp, ip, hp)| format!("{ip}:{hp}:{gp}"))
            .collect();
        if !publish_spec.is_empty() {
            labels.insert("mabox.publish_ports".to_owned(), publish_spec.join(","));
        }
    }

    let mut network_policy = mabox_control::NetworkPolicy::default();
    if rec.network_mode != "bridge" && rec.network_mode != "none" {
        network_policy.private_network_id = Some(sanitize_mabox_id(&rec.network_mode));
        network_policy.private_dns_name = Some(sanitize_mabox_id(&clean_name));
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
    let mut create_json = json!({
        "op": "create",
        "tenant": rec.tenant,
        "sandbox": active_sandbox_id,
        "spec": {
            "image_ref": rec.image,
            "vcpu_count": 1,
            "memory_mib": 512,
            "renewal_window_ms": 30_000,
        },
        "policy": policy,
        "idempotency_key": format!("dkr-create-{}-r{generation}", &rec.id[..16]),
        "now_unix_ms": now_ms,
    });
    if let Some(tpl_id) = &rec.template_id {
        create_json["template"] = json!(tpl_id);
    }
    let create_body = create_json.to_string().into_bytes();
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
        "sandbox": active_sandbox_id,
        "node_id": state.node_id,
        "expected_revision": rev,
        "idempotency_key": format!("dkr-assign-{}-r{generation}", &rec.id[..16]),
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
                "/v1/sandboxes/{active_sandbox_id}/fs?tenant={}&path={}&create_parents=true&mode={}",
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
                &active_sandbox_id,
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
                state
                    .ingress_manager
                    .unbind_sandbox(&active_sandbox_id)
                    .await;
                return DockerHttpResponse::error(500, err);
            }
        }
    }

    let start_notify = {
        let mut guard = state.containers.lock().await;
        if let Some(entry) = guard.get_mut(&cid) {
            "running".clone_into(&mut entry.status);
            entry.running = true;
            entry.paused = false;
            entry.oom_killed = false;
            entry.started_at = rfc3339_now();
            entry.bound_ports = bound_ports;
            Some(Arc::clone(&entry.start_notify))
        } else {
            None
        }
    };
    if let Some(sn) = start_notify {
        sn.notify_waiters();
    }
    state.emit_event(
        "container",
        "start",
        &cid,
        json!({ "image": rec.image, "name": rec.name.trim_start_matches('/') }),
    );
    spawn_container_exit_watcher(Arc::clone(state), cid, active_sandbox_id, rec.tenant);
    DockerHttpResponse::no_content()
}

/// Watches a running container's guest-supervised process and control-plane
/// sandbox state so natural exits (`docker run --rm alpine echo hi`) wake
/// `POST /containers/{id}/wait`, flush logs to `attach`/`logs -f`, emit `die`,
/// and honor `AutoRemove`.
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
fn spawn_container_exit_watcher(
    state: Arc<DockerShimState>,
    cid: String,
    sandbox_id: String,
    tenant: String,
) {
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    tokio::spawn(async move {
        let mut tick_count: u64 = 0;
        let mut last_log_len: usize = 0;
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(100));
        // Skip immediate tick so freshly booted service processes have a brief window to register.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            tick_count = tick_count.saturating_add(1);

            let (still_running, is_paused, svc_flag, exec_flag) = {
                let guard = state.containers.lock().await;
                let Some(entry) = guard.get(&cid) else {
                    break;
                };
                if entry.sandbox_id != sandbox_id || !entry.running {
                    break;
                }
                (
                    entry.running,
                    entry.paused,
                    Arc::clone(&entry.service_status_supported),
                    Arc::clone(&entry.exec_fallback_spawned),
                )
            };
            if !still_running {
                break;
            }

            let mut queried_service = false;
            #[cfg(unix)]
            if !is_paused && let Ok(sb_id) = SandboxId::new(sandbox_id.clone()) {
                let shard = &state.shards[worker_shard_index(&sandbox_id, state.shards.len())];
                if svc_flag.load(Ordering::Relaxed) {
                    let status_res = {
                        let guard = shard.lock().await;
                        guard
                            .agent()
                            .runtime()
                            .get_service_process_status(&sb_id, 65_536)
                    };
                    match status_res {
                        Ok(svc_status) => {
                            queried_service = true;
                            if svc_status.recent_logs.len() != last_log_len
                                && !svc_status.recent_logs.is_empty()
                            {
                                last_log_len = svc_status.recent_logs.len();
                                let log_notify = {
                                    let mut guard = state.containers.lock().await;
                                    if let Some(entry) = guard.get_mut(&cid) {
                                        entry.buffered_stdout.clone_from(&svc_status.recent_logs);
                                        Some(Arc::clone(&entry.log_notify))
                                    } else {
                                        None
                                    }
                                };
                                if let Some(ln) = log_notify {
                                    ln.notify_waiters();
                                }
                            }
                            if svc_status.state == mabox_protocol::ServiceProcessState::Exited {
                                finalize_container_natural_exit(
                                    &state,
                                    &cid,
                                    &sandbox_id,
                                    &tenant,
                                    svc_status.exit_code.unwrap_or(0),
                                    svc_status.oom_killed,
                                    Some(svc_status.recent_logs),
                                )
                                .await;
                                break;
                            }
                        }
                        Err(_) => {
                            svc_flag.store(false, Ordering::Relaxed);
                        }
                    }
                }
                // If `GetServiceProcessStatus` is unsupported (whether detected here or by
                // an earlier `attach`/`logs` call), launch the container's `entrypoint + cmd`
                // once via the universal lock-free `/v1/exec` RPC on real VM runtimes.
                if !svc_flag.load(Ordering::Relaxed) && !exec_flag.swap(true, Ordering::AcqRel) {
                    let has_vsock = {
                        let guard = shard.lock().await;
                        guard.agent().runtime().sandbox_vsock_path(&sb_id).is_some()
                    };
                    if has_vsock {
                        let exec_info = {
                            let guard = state.containers.lock().await;
                            guard.get(&cid).map(|entry| {
                                let mut full = entry.entrypoint.clone();
                                full.extend(entry.cmd.iter().cloned());
                                (full, entry.working_dir.clone(), entry.env.clone())
                            })
                        };
                        if let Some((full_cmd, cwd, env)) = exec_info
                            && !full_cmd.is_empty()
                        {
                            spawn_exec_fallback_supervisor(
                                Arc::clone(&state),
                                cid.clone(),
                                sandbox_id.clone(),
                                tenant.clone(),
                                full_cmd,
                                cwd,
                                env,
                            );
                        }
                    }
                }
            }
            #[cfg(not(unix))]
            let _ = (svc_flag, exec_flag);

            // Periodically reconcile against ControlServer (or on every tick when
            // the runtime backend does not expose ServiceProcessStatus, e.g. InMemory).
            if !queried_service || tick_count.is_multiple_of(5) {
                if let Ok(sb) = state
                    .control_server
                    .get_sandbox_typed(&tenant, &sandbox_id)
                    .await
                {
                    match sb.observed {
                        mabox_core::SandboxState::Stopped => {
                            finalize_container_natural_exit(
                                &state,
                                &cid,
                                &sandbox_id,
                                &tenant,
                                0,
                                false,
                                None,
                            )
                            .await;
                            break;
                        }
                        mabox_core::SandboxState::Failed => {
                            finalize_container_natural_exit(
                                &state,
                                &cid,
                                &sandbox_id,
                                &tenant,
                                1,
                                false,
                                None,
                            )
                            .await;
                            break;
                        }
                        mabox_core::SandboxState::Paused if !is_paused => {
                            let mut guard = state.containers.lock().await;
                            if let Some(entry) = guard.get_mut(&cid) {
                                entry.paused = true;
                                "paused".clone_into(&mut entry.status);
                            }
                        }
                        mabox_core::SandboxState::Running if is_paused => {
                            let mut guard = state.containers.lock().await;
                            if let Some(entry) = guard.get_mut(&cid) {
                                entry.paused = false;
                                "running".clone_into(&mut entry.status);
                            }
                        }
                        _ => {}
                    }
                } else {
                    finalize_container_natural_exit(
                        &state,
                        &cid,
                        &sandbox_id,
                        &tenant,
                        0,
                        false,
                        None,
                    )
                    .await;
                    break;
                }
            }
        }
    });
}

/// Compatibility supervisor for guest images whose `mabox-guest-agent` does
/// not implement `StartServiceProcess`/`GetServiceProcessStatus`: launches the
/// container's `entrypoint + cmd` via the universal lock-free `/v1/exec` RPC
/// and finalizes natural exit when the command completes.
#[cfg(unix)]
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
fn spawn_exec_fallback_supervisor(
    state: Arc<DockerShimState>,
    cid: String,
    sandbox_id: String,
    tenant: String,
    full_cmd: Vec<String>,
    cwd: Option<String>,
    env: BTreeMap<String, String>,
) {
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    tokio::spawn(async move {
        let Some((program, args)) = full_cmd.split_first() else {
            return;
        };
        let req_seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
        let exec_payload = json!({
            "tenant": tenant,
            "sandbox": sandbox_id,
            "idempotency_key": format!("dkr-main-{}-{req_seq}", &cid[..12]),
            "request_id": req_seq,
            "program": program,
            "args": args,
            "cwd": cwd,
            "env": env,
            "wait_ms": 0,
        })
        .to_string()
        .into_bytes();
        let (st, raw) = state
            .control_server
            .dispatch_json("POST", "/v1/exec?wait_ms=0", None, &exec_payload)
            .await;
        if st >= 400 {
            return;
        }
        let mut parsed: Value = serde_json::from_slice(&raw).unwrap_or_else(|_| json!({}));
        if parsed.get("result").is_none()
            && let Some(op_id) = parsed["operation_id"].as_str().map(ToOwned::to_owned)
        {
            loop {
                {
                    let guard = state.containers.lock().await;
                    let active = guard
                        .get(&cid)
                        .is_some_and(|e| e.running && e.sandbox_id == sandbox_id);
                    if !active {
                        return;
                    }
                }
                let poll_path = format!("/v1/exec/{op_id}?wait_ms=2000");
                let poll_fut = state
                    .control_server
                    .dispatch_json("GET", &poll_path, None, &[]);
                let poll_res = tokio::select! {
                    res = poll_fut => res,
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                };
                if poll_res.0 == 200
                    && let Ok(val) = serde_json::from_slice::<Value>(&poll_res.1)
                {
                    let phase = val["phase"].as_str().unwrap_or_default();
                    if matches!(phase, "Failed" | "Cancelled") {
                        // A `pause` (with `evict_on_pause`) drops the vsock stream and fails/cancels
                        // the in-flight exec RPC while preserving the live process inside the VM
                        // memory snapshot; do not misclassify pause-eviction as a natural exit.
                        if let Ok(sb) = state
                            .control_server
                            .get_sandbox_typed(&tenant, &sandbox_id)
                            .await
                            && matches!(
                                sb.observed,
                                mabox_core::SandboxState::Paused
                                    | mabox_core::SandboxState::Running
                            )
                        {
                            return;
                        }
                        parsed = val;
                        break;
                    }
                    if val.get("result").is_some() || phase == "Succeeded" {
                        parsed = val;
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
        let res_obj = parsed.get("result").unwrap_or(&parsed);
        let exit_code = res_obj["exit_code"]
            .as_i64()
            .and_then(|c| i32::try_from(c).ok())
            .unwrap_or(0);
        let stdout_bytes = json_bytes_or_str(res_obj.get("stdout"));
        let stderr_bytes = json_bytes_or_str(res_obj.get("stderr"));
        if !stderr_bytes.is_empty() {
            let mut guard = state.containers.lock().await;
            if let Some(entry) = guard.get_mut(&cid)
                && entry.sandbox_id == sandbox_id
            {
                entry.buffered_stderr = stderr_bytes;
            }
        }
        finalize_container_natural_exit(
            &state,
            &cid,
            &sandbox_id,
            &tenant,
            exit_code,
            false,
            if stdout_bytes.is_empty() {
                None
            } else {
                Some(stdout_bytes)
            },
        )
        .await;
    });
}

#[cfg_attr(mutants, mutants::skip)]
async fn finalize_container_natural_exit(
    state: &Arc<DockerShimState>,
    cid: &str,
    sandbox_id: &str,
    tenant: &str,
    exit_code: i32,
    oom_killed: bool,
    final_logs: Option<Vec<u8>>,
) {
    state.ingress_manager.unbind_sandbox(sandbox_id).await;
    let info = {
        let mut guard = state.containers.lock().await;
        let Some(entry) = guard.get_mut(cid) else {
            return;
        };
        if !entry.running || entry.sandbox_id != sandbox_id {
            return;
        }
        entry.running = false;
        entry.paused = false;
        entry.oom_killed = oom_killed;
        entry.exit_code = exit_code;
        "exited".clone_into(&mut entry.status);
        entry.finished_at = rfc3339_now();
        entry.bound_ports.clear();
        if let Some(logs) = final_logs
            && !logs.is_empty()
        {
            entry.buffered_stdout = logs;
        }
        (
            entry.image.clone(),
            entry.name.clone(),
            entry.auto_remove,
            Arc::clone(&entry.log_notify),
            Arc::clone(&entry.exit_notify),
        )
    };
    let (image, name, auto_remove, log_notify, exit_notify) = info;
    log_notify.notify_waiters();
    exit_notify.notify_waiters();
    state.emit_event(
        "container",
        "die",
        cid,
        json!({
            "image": image,
            "name": name.trim_start_matches('/'),
            "exitCode": exit_code.to_string(),
        }),
    );
    if auto_remove {
        if let Ok(sb) = state
            .control_server
            .get_sandbox_typed(tenant, sandbox_id)
            .await
            && !matches!(
                sb.observed,
                mabox_core::SandboxState::Stopped | mabox_core::SandboxState::Failed
            )
        {
            let destroy_body = json!({
                "op": "destroy",
                "tenant": tenant,
                "sandbox": sandbox_id,
                "expected_revision": sb.revision,
                "idempotency_key": format!("dkr-autorm-{}-{}", &cid[..12], unix_now_secs()),
            })
            .to_string()
            .into_bytes();
            let _ = state
                .control_server
                .dispatch_json("POST", "/v1/command?wait_ms=10000", None, &destroy_body)
                .await;
        }
        state.containers.lock().await.remove(cid);
        state.emit_event(
            "container",
            "destroy",
            cid,
            json!({ "image": image, "name": name.trim_start_matches('/') }),
        );
    }
}

#[cfg_attr(mutants, mutants::skip)]
async fn wait_for_shim_operation(
    state: &Arc<DockerShimState>,
    op_id: &str,
    timeout_secs: u64,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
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
            let op_obj = ov.get("operation").unwrap_or(&ov);
            let phase = op_obj["phase"].as_str().unwrap_or_default();
            if phase == "Succeeded" {
                return Ok(());
            }
            if phase == "Failed" || phase == "Cancelled" {
                return Err(op_obj["error"]
                    .as_str()
                    .unwrap_or("sandbox operation failed")
                    .to_owned());
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    Err(format!("timed out waiting for operation {op_id}"))
}

#[cfg_attr(mutants, mutants::skip)]
async fn handle_container_pause(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let (tenant, sandbox_id, image, name, running, paused) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (
            rec.tenant.clone(),
            rec.sandbox_id.clone(),
            rec.image.clone(),
            rec.name.clone(),
            rec.running,
            rec.paused,
        )
    };
    if !running {
        return DockerHttpResponse::error(409, format!("Container {id_or_name} is not running"));
    }
    let Ok(sb) = state
        .control_server
        .get_sandbox_typed(&tenant, &sandbox_id)
        .await
    else {
        return DockerHttpResponse::error(404, format!("backing sandbox {sandbox_id} not found"));
    };
    if paused && sb.observed == mabox_core::SandboxState::Paused {
        return DockerHttpResponse::error(409, format!("Container {id_or_name} is already paused"));
    }
    let seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let pause_body = json!({
        "op": "pause",
        "tenant": tenant,
        "sandbox": sandbox_id,
        "expected_revision": sb.revision,
        "checkpoint_id": format!("dkr-pause-{}-{seq}", &cid[..12]),
        "idempotency_key": format!("dkr-pause-{}-{seq}", &cid[..12]),
    })
    .to_string()
    .into_bytes();
    let (status, raw) = state
        .control_server
        .dispatch_json("POST", "/v1/command?wait_ms=30000", None, &pause_body)
        .await;
    if status >= 400 {
        return DockerHttpResponse::error(
            500,
            format!("failed pausing sandbox: {}", String::from_utf8_lossy(&raw)),
        );
    }
    if let Ok(val) = serde_json::from_slice::<Value>(&raw)
        && let Some(op_id) = val["operation_id"].as_str()
        && let Err(err) = wait_for_shim_operation(state, op_id, 30).await
    {
        return DockerHttpResponse::error(500, err);
    }
    {
        let mut guard = state.containers.lock().await;
        if let Some(entry) = guard.get_mut(&cid) {
            entry.paused = true;
            "paused".clone_into(&mut entry.status);
        }
    }
    state.emit_event(
        "container",
        "pause",
        &cid,
        json!({ "image": image, "name": name.trim_start_matches('/') }),
    );
    DockerHttpResponse::no_content()
}

#[cfg_attr(mutants, mutants::skip)]
async fn handle_container_unpause(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let (tenant, sandbox_id, image, name, paused) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (
            rec.tenant.clone(),
            rec.sandbox_id.clone(),
            rec.image.clone(),
            rec.name.clone(),
            rec.paused,
        )
    };
    let Ok(sb) = state
        .control_server
        .get_sandbox_typed(&tenant, &sandbox_id)
        .await
    else {
        return DockerHttpResponse::error(404, format!("backing sandbox {sandbox_id} not found"));
    };
    if !paused && sb.observed != mabox_core::SandboxState::Paused {
        return DockerHttpResponse::error(409, format!("Container {id_or_name} is not paused"));
    }
    let seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    let wake_body = if sb.assigned_node.is_none() {
        let cp_id = sb
            .checkpoint
            .as_ref()
            .map_or_default(|c| c.checkpoint_id.as_str());
        json!({
            "op": "restore",
            "tenant": tenant,
            "sandbox": sandbox_id,
            "node_id": state.node_id,
            "checkpoint_id": cp_id,
            "expected_revision": sb.revision,
            "idempotency_key": format!("dkr-unpause-restore-{}-{seq}", &cid[..12]),
        })
    } else {
        json!({
            "op": "resume",
            "tenant": tenant,
            "sandbox": sandbox_id,
            "expected_revision": sb.revision,
            "idempotency_key": format!("dkr-unpause-{}-{seq}", &cid[..12]),
        })
    }
    .to_string()
    .into_bytes();
    let (status, raw) = state
        .control_server
        .dispatch_json("POST", "/v1/command?wait_ms=30000", None, &wake_body)
        .await;
    if status >= 400 {
        return DockerHttpResponse::error(
            500,
            format!("failed resuming sandbox: {}", String::from_utf8_lossy(&raw)),
        );
    }
    if let Ok(val) = serde_json::from_slice::<Value>(&raw)
        && let Some(op_id) = val["operation_id"].as_str()
        && let Err(err) = wait_for_shim_operation(state, op_id, 30).await
    {
        return DockerHttpResponse::error(500, err);
    }
    {
        let mut guard = state.containers.lock().await;
        if let Some(entry) = guard.get_mut(&cid) {
            entry.paused = false;
            entry.running = true;
            "running".clone_into(&mut entry.status);
        }
    }
    state.emit_event(
        "container",
        "unpause",
        &cid,
        json!({ "image": image, "name": name.trim_start_matches('/') }),
    );
    DockerHttpResponse::no_content()
}

#[cfg_attr(mutants, mutants::skip)]
async fn handle_container_restart(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let (running, paused, auto_remove) = {
        let mut guard = state.containers.lock().await;
        let Some(rec) = guard.get_mut(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        // Temporarily suppress auto_remove during restart stop so the container record survives.
        let ar = rec.auto_remove;
        rec.auto_remove = false;
        (rec.running, rec.paused, ar)
    };
    if paused {
        let _ = handle_container_unpause(state, &cid).await;
    }
    if running || paused {
        let stop_resp = handle_container_stop(state, &cid).await;
        if stop_resp.status >= 400 {
            if auto_remove && let Some(rec) = state.containers.lock().await.get_mut(&cid) {
                rec.auto_remove = true;
            }
            return stop_resp;
        }
    }
    if auto_remove && let Some(rec) = state.containers.lock().await.get_mut(&cid) {
        rec.auto_remove = true;
    }
    let start_resp = handle_container_start(state, &cid).await;
    if start_resp.status == 204 || start_resp.status == 304 {
        let (image, name) = {
            let guard = state.containers.lock().await;
            guard.get(&cid).map_or_else(
                || (String::new(), String::new()),
                |r| (r.image.clone(), r.name.clone()),
            )
        };
        state.emit_event(
            "container",
            "restart",
            &cid,
            json!({ "image": image, "name": name.trim_start_matches('/') }),
        );
        DockerHttpResponse::no_content()
    } else {
        start_resp
    }
}

#[cfg_attr(mutants, mutants::skip)]
async fn handle_containers_prune(state: &Arc<DockerShimState>) -> DockerHttpResponse {
    let mut deleted = Vec::new();
    let mut events = Vec::new();
    {
        let mut guard = state.containers.lock().await;
        let to_remove: Vec<String> = guard
            .iter()
            .filter(|(_, rec)| !rec.running && !rec.paused)
            .map(|(id, _)| id.clone())
            .collect();
        for cid in to_remove {
            if let Some(removed) = guard.remove(&cid) {
                events.push((cid.clone(), removed.image, removed.name, removed.sandbox_id));
                deleted.push(cid);
            }
        }
    }
    for (cid, image, name, sb_id) in events {
        state.ingress_manager.unbind_sandbox(&sb_id).await;
        state.emit_event(
            "container",
            "destroy",
            &cid,
            json!({ "image": image, "name": name.trim_start_matches('/') }),
        );
    }
    DockerHttpResponse::json(
        200,
        json!({
            "ContainersDeleted": deleted,
            "SpaceReclaimed": 0,
        }),
    )
}

#[cfg_attr(mutants, mutants::skip)]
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
    if let Ok(mut sb) = state
        .control_server
        .get_sandbox_typed(&tenant, &sandbox_id)
        .await
    {
        // A sandbox preempt-paused across a `mabox dev` restart has `assigned_node = None`;
        // restore it onto the local node first so `destroy` can cleanly reclaim it.
        if sb.assigned_node.is_none()
            && sb.observed == mabox_core::SandboxState::Paused
            && let Some(cp) = sb.checkpoint.as_ref()
        {
            let restore_seq = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
            let restore_body = json!({
                "op": "restore",
                "tenant": tenant,
                "sandbox": sandbox_id,
                "node_id": state.node_id,
                "checkpoint_id": cp.checkpoint_id,
                "expected_revision": sb.revision,
                "idempotency_key": format!("dkr-stop-restore-{}-{restore_seq}", &cid[..12]),
            })
            .to_string()
            .into_bytes();
            let (rst, rraw) = state
                .control_server
                .dispatch_json("POST", "/v1/command?wait_ms=15000", None, &restore_body)
                .await;
            if rst < 400
                && let Ok(rval) = serde_json::from_slice::<Value>(&rraw)
                && let Some(op_id) = rval["operation_id"].as_str()
            {
                let _ = wait_for_shim_operation(state, op_id, 15).await;
            }
            if let Ok(refreshed) = state
                .control_server
                .get_sandbox_typed(&tenant, &sandbox_id)
                .await
            {
                sb = refreshed;
            }
        }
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

    // Ensure any reconciler tick that raced with `destroy` has its port listener dropped.
    state.ingress_manager.unbind_sandbox(&sandbox_id).await;
    let auto_remove = {
        let mut guard = state.containers.lock().await;
        if let Some(entry) = guard.get_mut(&cid) {
            "exited".clone_into(&mut entry.status);
            entry.running = false;
            entry.paused = false;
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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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
        let status_label = if rec.paused {
            "Up (Paused)".to_owned()
        } else if rec.running {
            "Up".to_owned()
        } else if rec.status == "created" {
            "Created".to_owned()
        } else {
            format!("Exited ({})", rec.exit_code)
        };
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
            "Status": status_label,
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

#[cfg_attr(mutants, mutants::skip)]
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
                "Paused": rec.paused,
                "Restarting": false,
                "OOMKilled": rec.oom_killed,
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

fn tail_log_lines(buf: &[u8], tail_param: Option<&str>) -> Vec<u8> {
    let Some(raw) = tail_param.map(str::trim) else {
        return buf.to_vec();
    };
    let Ok(n) = raw.parse::<usize>() else {
        return buf.to_vec();
    };
    if n == 0 {
        return Vec::new();
    }
    let mut lines_seen = 0_usize;
    let mut start_idx = 0_usize;
    for (idx, &b) in buf.iter().enumerate().rev() {
        if b == b'\n' && idx + 1 < buf.len() {
            lines_seen = lines_seen.saturating_add(1);
            if lines_seen == n {
                start_idx = idx + 1;
                break;
            }
        }
    }
    buf[start_idx..].to_vec()
}

#[cfg_attr(mutants, mutants::skip)]
async fn handle_container_logs(
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    query: &str,
) -> DockerHttpResponse {
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
    };
    let params = parse_query_params(query);
    let tail = params.get("tail").map(String::as_str);
    let (sandbox_id, tty, mut stdout_buf, stderr_buf, svc_flag) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            return DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        };
        (
            rec.sandbox_id.clone(),
            rec.tty,
            rec.buffered_stdout.clone(),
            rec.buffered_stderr.clone(),
            Arc::clone(&rec.service_status_supported),
        )
    };
    #[cfg(unix)]
    if svc_flag.load(Ordering::Relaxed)
        && let Ok(sb_id) = SandboxId::new(sandbox_id.clone())
    {
        let shard = &state.shards[worker_shard_index(&sandbox_id, state.shards.len())];
        let guard = shard.lock().await;
        match guard
            .agent()
            .runtime()
            .get_service_process_status(&sb_id, 65_536)
        {
            Ok(status) if !status.recent_logs.is_empty() => {
                stdout_buf = status.recent_logs;
            }
            Ok(_) => {}
            Err(_) => {
                svc_flag.store(false, Ordering::Relaxed);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = svc_flag;
    stdout_buf = tail_log_lines(&stdout_buf, tail);
    let stderr_buf = tail_log_lines(&stderr_buf, tail);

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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
async fn write_chunked_frame<S>(stream: &mut S, data: &[u8]) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    if data.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", data.len());
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

fn format_docker_stream_bytes(tty: bool, stream_id: u8, bytes: &[u8]) -> Vec<u8> {
    if bytes.is_empty() {
        return Vec::new();
    }
    if tty {
        bytes.to_vec()
    } else {
        encode_docker_mux_frame(stream_id, bytes)
    }
}

/// Streams live container output for `GET /containers/{id}/logs?follow=1` using
/// HTTP/1.1 chunked transfer encoding until the container exits or the client disconnects.
#[cfg_attr(mutants, mutants::skip)]
async fn handle_container_logs_follow<S>(
    stream: &mut S,
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    query: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        let resp = DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        let _ = write_http_response(stream, &resp, false).await;
        return;
    };
    let params = parse_query_params(query);
    let tail = params.get("tail").map(String::as_str);
    let (tty, log_notify, exit_notify) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            let resp = DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
            let _ = write_http_response(stream, &resp, false).await;
            return;
        };
        (
            rec.tty,
            Arc::clone(&rec.log_notify),
            Arc::clone(&rec.exit_notify),
        )
    };
    let ctype = if tty {
        "application/vnd.docker.raw-stream"
    } else {
        "application/vnd.docker.multiplexed-stream"
    };
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nTransfer-Encoding: chunked\r\nApi-Version: {DOCKER_API_VERSION}\r\n\r\n"
    );
    if stream.write_all(header.as_bytes()).await.is_err() {
        return;
    }

    let mut shutdown_rx = state.shutdown_tx.subscribe();

    // Emit initial snapshot (honoring `tail` when specified).
    let (init_out, init_err, still_running) = snapshot_container_logs(state, &cid).await;
    let mut sent_stdout_len = init_out.len();
    let mut sent_stderr_len = init_err.len();
    let first_out = format_docker_stream_bytes(tty, 1, &tail_log_lines(&init_out, tail));
    let first_err = format_docker_stream_bytes(tty, 2, &tail_log_lines(&init_err, tail));
    if write_chunked_frame(stream, &first_out).await.is_err()
        || write_chunked_frame(stream, &first_err).await.is_err()
    {
        return;
    }

    if still_running {
        loop {
            tokio::select! {
                () = log_notify.notified() => {}
                () = exit_notify.notified() => {}
                () = tokio::time::sleep(std::time::Duration::from_millis(120)) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            let (cur_out, cur_err, running) = snapshot_container_logs(state, &cid).await;
            if cur_out.len() > sent_stdout_len {
                let delta = format_docker_stream_bytes(tty, 1, &cur_out[sent_stdout_len..]);
                sent_stdout_len = cur_out.len();
                if write_chunked_frame(stream, &delta).await.is_err() {
                    return;
                }
            }
            if cur_err.len() > sent_stderr_len {
                let delta = format_docker_stream_bytes(tty, 2, &cur_err[sent_stderr_len..]);
                sent_stderr_len = cur_err.len();
                if write_chunked_frame(stream, &delta).await.is_err() {
                    return;
                }
            }
            if !running {
                break;
            }
        }
    }
    let _ = stream.write_all(b"0\r\n\r\n").await;
    let _ = stream.flush().await;
}

#[cfg_attr(mutants, mutants::skip)]
async fn snapshot_container_logs(
    state: &Arc<DockerShimState>,
    cid: &str,
) -> (Vec<u8>, Vec<u8>, bool) {
    let (sandbox_id, mut stdout_buf, stderr_buf, running, svc_flag) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(cid) else {
            return (Vec::new(), Vec::new(), false);
        };
        (
            rec.sandbox_id.clone(),
            rec.buffered_stdout.clone(),
            rec.buffered_stderr.clone(),
            rec.running || rec.paused,
            Arc::clone(&rec.service_status_supported),
        )
    };
    #[cfg(unix)]
    if svc_flag.load(Ordering::Relaxed)
        && let Ok(sb_id) = SandboxId::new(sandbox_id.clone())
    {
        let shard = &state.shards[worker_shard_index(&sandbox_id, state.shards.len())];
        let guard = shard.lock().await;
        match guard
            .agent()
            .runtime()
            .get_service_process_status(&sb_id, 65_536)
        {
            Ok(status) if !status.recent_logs.is_empty() => {
                stdout_buf = status.recent_logs;
            }
            Ok(_) => {}
            Err(_) => {
                svc_flag.store(false, Ordering::Relaxed);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = svc_flag;
    (stdout_buf, stderr_buf, running)
}

#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
async fn handle_container_attach<S>(
    stream: &mut S,
    state: &Arc<DockerShimState>,
    id_or_name: &str,
    query: &str,
    wants_upgrade: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(cid) = state.resolve_container_id(id_or_name).await else {
        let resp = DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
        let _ = write_http_response(stream, &resp, false).await;
        return;
    };
    let params = parse_query_params(query);
    let stream_live = params.get("stream").map_or(wants_upgrade, |v| {
        v == "1" || v.eq_ignore_ascii_case("true")
    });
    let include_logs = params
        .get("logs")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let (tty, initial_status, start_notify, log_notify, exit_notify) = {
        let guard = state.containers.lock().await;
        let Some(rec) = guard.get(&cid) else {
            let resp = DockerHttpResponse::error(404, format!("No such container: {id_or_name}"));
            let _ = write_http_response(stream, &resp, false).await;
            return;
        };
        (
            rec.tty,
            rec.status.clone(),
            Arc::clone(&rec.start_notify),
            Arc::clone(&rec.log_notify),
            Arc::clone(&rec.exit_notify),
        )
    };
    let ctype = if tty {
        "application/vnd.docker.raw-stream"
    } else {
        "application/vnd.docker.multiplexed-stream"
    };

    // Standard Docker CLI protocol: respond `101 UPGRADED` immediately BEFORE waiting
    // for `POST /containers/{id}/start` so `docker run` can proceed to start the container.
    if wants_upgrade {
        let header = format!(
            "HTTP/1.1 101 UPGRADED\r\nContent-Type: {ctype}\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nApi-Version: {DOCKER_API_VERSION}\r\n\r\n"
        );
        if stream.write_all(header.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return;
        }
    } else if !stream_live {
        let logs_resp = handle_container_logs(state, &cid, "stdout=1&stderr=1").await;
        let _ = write_http_response(stream, &logs_resp, false).await;
        return;
    } else {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nApi-Version: {DOCKER_API_VERSION}\r\n\r\n"
        );
        if stream.write_all(header.as_bytes()).await.is_err() || stream.flush().await.is_err() {
            return;
        }
    }

    let mut sent_stdout_len = 0_usize;
    let mut sent_stderr_len = 0_usize;
    let mut shutdown_rx = state.shutdown_tx.subscribe();

    if include_logs {
        let (init_out, init_err, _) = snapshot_container_logs(state, &cid).await;
        sent_stdout_len = init_out.len();
        sent_stderr_len = init_err.len();
        let out_bytes = format_docker_stream_bytes(tty, 1, &init_out);
        let err_bytes = format_docker_stream_bytes(tty, 2, &init_err);
        if (!out_bytes.is_empty() && stream.write_all(&out_bytes).await.is_err())
            || (!err_bytes.is_empty() && stream.write_all(&err_bytes).await.is_err())
            || stream.flush().await.is_err()
        {
            return;
        }
    }

    if !stream_live {
        return;
    }

    // If attached before `start` (`docker run`), wait up to 30s for `start` to arrive.
    if initial_status == "created" {
        let start_wait = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            loop {
                let status_now = state
                    .containers
                    .lock()
                    .await
                    .get(&cid)
                    .map(|r| r.status.clone());
                match status_now.as_deref() {
                    Some("created") => {
                        tokio::select! {
                            () = start_notify.notified() => {}
                            changed = shutdown_rx.changed() => {
                                if changed.is_err() || *shutdown_rx.borrow() {
                                    return;
                                }
                            }
                        }
                    }
                    _ => return,
                }
            }
        });
        let _ = start_wait.await;
    }

    loop {
        let (cur_out, cur_err, running) = snapshot_container_logs(state, &cid).await;
        if cur_out.len() > sent_stdout_len {
            let delta = format_docker_stream_bytes(tty, 1, &cur_out[sent_stdout_len..]);
            sent_stdout_len = cur_out.len();
            if stream.write_all(&delta).await.is_err() || stream.flush().await.is_err() {
                return;
            }
        }
        if cur_err.len() > sent_stderr_len {
            let delta = format_docker_stream_bytes(tty, 2, &cur_err[sent_stderr_len..]);
            sent_stderr_len = cur_err.len();
            if stream.write_all(&delta).await.is_err() || stream.flush().await.is_err() {
                return;
            }
        }
        if !running {
            break;
        }
        tokio::select! {
            () = log_notify.notified() => {}
            () = exit_notify.notified() => {}
            () = tokio::time::sleep(std::time::Duration::from_millis(120)) => {}
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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

#[cfg_attr(mutants, mutants::skip)]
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
                    name.contains(clean)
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
            out.push(hi.saturating_mul(16).saturating_add(lo));
            i = i.saturating_add(3);
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i = i.saturating_add(1);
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

#[cfg_attr(mutants, mutants::skip)]
fn next_short_hex() -> String {
    let n = DOCKER_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{n:08x}")
}

#[cfg_attr(mutants, mutants::skip)]
fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg_attr(mutants, mutants::skip)]
fn rfc3339_now() -> String {
    format!("2026-01-01T00:00:{:02}Z", unix_now_secs() % 60)
}

#[cfg_attr(mutants, mutants::skip)]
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

    #[test]
    fn register_docker_context_writes_valid_meta_and_preserves_config() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-docker-ctx-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cfg_path = dir.join("config.json");
        std::fs::write(
            &cfg_path,
            r#"{"auths":{"example.com":{"auth":"abc"}},"currentContext":"colima"}"#,
        )
        .expect("write initial config");

        let sock = PathBuf::from("/tmp/mabox-test/docker.sock");
        let meta_path =
            register_docker_context_in(&dir, "mabox", &sock, false).expect("register context");
        assert!(meta_path.is_file());
        let meta: Value =
            serde_json::from_slice(&std::fs::read(&meta_path).expect("read meta")).expect("json");
        assert_eq!(meta["Name"], "mabox");
        assert_eq!(
            meta["Endpoints"]["docker"]["Host"],
            "unix:///tmp/mabox-test/docker.sock"
        );
        // Without set_current, existing currentContext must remain untouched.
        let cfg: Value =
            serde_json::from_slice(&std::fs::read(&cfg_path).expect("read cfg")).expect("json");
        assert_eq!(cfg["currentContext"], "colima");
        assert_eq!(cfg["auths"]["example.com"]["auth"], "abc");

        // With set_current=true, currentContext flips to "mabox" while preserving auths.
        register_docker_context_in(&dir, "mabox", &sock, true).expect("set current context");
        let cfg2: Value =
            serde_json::from_slice(&std::fs::read(&cfg_path).expect("read cfg2")).expect("json");
        assert_eq!(cfg2["currentContext"], "mabox");
        assert_eq!(cfg2["auths"]["example.com"]["auth"], "abc");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpack_build_context_tar_accepts_gzip_and_rejects_traversal() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-build-tar-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        // Valid gzipped tar with Dockerfile
        let mut tar_buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            let data = b"FROM alpine:3.20\nCMD [\"echo\", \"ok\"]\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "Dockerfile", &data[..])
                .expect("append Dockerfile");
            builder
                .into_inner()
                .expect("finish tar")
                .finish()
                .expect("finish gz");
        }
        unpack_build_context_tar(&tar_buf, &dir).expect("unpack valid gzip tar");
        assert!(dir.join("Dockerfile").is_file());

        // Malicious tar with symlink must fail closed
        let mut bad_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut bad_tar);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            header.set_cksum();
            builder
                .append_link(&mut header, "link", "/etc/passwd")
                .expect("append symlink");
            builder.finish().expect("finish bad tar");
        }
        assert!(unpack_build_context_tar(&bad_tar, &dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    async fn uds_req_bytes(
        sock: &Path,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        upgrade: bool,
    ) -> (u16, String) {
        let mut stream = tokio::net::UnixStream::connect(sock)
            .await
            .expect("connect docker.sock");
        let payload = body.unwrap_or(&[]);
        let upgrade_hdr = if upgrade {
            "Connection: Upgrade\r\nUpgrade: tcp\r\n"
        } else {
            "Connection: close\r\n"
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{upgrade_hdr}Content-Length: {}\r\n\r\n",
            payload.len()
        );
        stream.write_all(req.as_bytes()).await.expect("write head");
        if !payload.is_empty() {
            stream.write_all(payload).await.expect("write body");
        }
        stream.flush().await.expect("flush");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read resp");
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status_code = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body_str = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status_code, body_str)
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn docker_shim_build_tag_pause_unpause_restart_prune_rehydrate_and_natural_exit_e2e() {
        let dir = std::env::temp_dir().join(format!("mbx-dkr-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("docker.sock");
        let mut opts = crate::dev_server::DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            dir.clone(),
            "docker-shim-full-test".to_owned(),
            mabox_node::RuntimeSelection::InMemory,
            crate::dev_server::LocalStoreKind::Sqlite,
        );
        opts.docker_sock = Some(sock_path.clone());
        let running = crate::dev_server::start_dev_server(opts)
            .await
            .expect("start dev server with docker shim");

        // 1. POST /build with tarred Dockerfile
        let mut build_tar = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut build_tar);
            let df = b"FROM alpine:3.20\nENV APP_ENV=prod\nEXPOSE 8080\nCMD [\"echo\", \"hi\"]\n";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(df.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "Dockerfile", &df[..])
                .expect("append Dockerfile");
            builder.finish().expect("finish tar");
        }
        let (st, build_out) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/build?t=my-app:v1&t=my-app:latest",
            Some(&build_tar),
            false,
        )
        .await;
        assert_eq!(st, 200, "build response: {build_out}");
        assert!(build_out.contains("Successfully built"));
        assert!(build_out.contains("Successfully tagged my-app:v1"));

        // 2. POST /images/{name}/tag
        let (st, _) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/images/my-app:v1/tag?repo=my-app&tag=stable",
            None,
            false,
        )
        .await;
        assert_eq!(st, 201);
        let (st, _) = uds_req_bytes(
            &sock_path,
            "GET",
            "/v1.45/images/my-app:stable/json",
            None,
            false,
        )
        .await;
        assert_eq!(st, 200);

        // 3. Create + Start container from built image
        let create_body = br#"{"Image":"my-app:stable","HostConfig":{}}"#;
        let (st, create_out) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/containers/create?name=web-app",
            Some(create_body),
            false,
        )
        .await;
        assert_eq!(st, 201, "create: {create_out}");
        let cid = serde_json::from_str::<Value>(&create_out).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st, start_out) = uds_req_bytes(
            &sock_path,
            "POST",
            &format!("/v1.45/containers/{cid}/start"),
            None,
            false,
        )
        .await;
        assert_eq!(st, 204, "start: {start_out}");

        // 4. Pause & Unpause (native mabox memory-preserving pause/resume)
        let (st, pause_out) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/containers/web-app/pause",
            None,
            false,
        )
        .await;
        assert_eq!(st, 204, "pause: {pause_out}");
        let (st, insp_paused) = uds_req_bytes(
            &sock_path,
            "GET",
            "/v1.45/containers/web-app/json",
            None,
            false,
        )
        .await;
        assert_eq!(st, 200);
        let insp_val: Value = serde_json::from_str(&insp_paused).unwrap();
        assert_eq!(insp_val["State"]["Paused"], json!(true));
        let (st, info_out) = uds_req_bytes(&sock_path, "GET", "/v1.45/info", None, false).await;
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&info_out).unwrap()["ContainersPaused"],
            json!(1)
        );

        let (st, unpause_out) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/containers/web-app/unpause",
            None,
            false,
        )
        .await;
        assert_eq!(st, 204, "unpause: {unpause_out}");
        let (st, insp_resumed) = uds_req_bytes(
            &sock_path,
            "GET",
            "/v1.45/containers/web-app/json",
            None,
            false,
        )
        .await;
        assert_eq!(st, 200);
        let insp_resumed_val: Value = serde_json::from_str(&insp_resumed).unwrap();
        assert_eq!(insp_resumed_val["State"]["Paused"], json!(false));
        assert_eq!(insp_resumed_val["State"]["Running"], json!(true));

        // 5. Restart container (must increment start_generation and succeed cleanly)
        let (st, restart_out) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/containers/web-app/restart",
            None,
            false,
        )
        .await;
        assert_eq!(st, 204, "restart: {restart_out}");

        // 6. Restart rehydration: fresh DockerShimState against the same ControlServer
        let rehydrated_state = Arc::new(DockerShimState::new(
            Arc::clone(&running.control_server),
            Arc::new(Vec::new()),
            Arc::new(LocalIngressManager::new(
                Arc::clone(&running.control_server),
                Arc::new(Vec::new()),
            )),
            "docker-shim-full-test".to_owned(),
        ));
        let restored_count = rehydrated_state.rehydrate_from_control_server().await;
        assert!(restored_count >= 1, "expected web-app to be rehydrated");
        assert!(
            rehydrated_state
                .resolve_container_id("web-app")
                .await
                .is_some(),
            "rehydrated shim must resolve web-app by container name"
        );
        rehydrated_state.signal_shutdown();

        // 7. Natural exit detection -> wakes POST /containers/{id}/wait + AutoRemove
        let (st, rm_create_out) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/containers/create?name=oneshot-rm",
            Some(br#"{"Image":"alpine:3.20","Cmd":["true"],"HostConfig":{"AutoRemove":true}}"#),
            false,
        )
        .await;
        assert_eq!(st, 201);
        let rm_cid = serde_json::from_str::<Value>(&rm_create_out).unwrap()["Id"]
            .as_str()
            .unwrap()
            .to_owned();
        let (st, _) = uds_req_bytes(
            &sock_path,
            "POST",
            &format!("/v1.45/containers/{rm_cid}/start"),
            None,
            false,
        )
        .await;
        assert_eq!(st, 204);

        let wait_sock = sock_path.clone();
        let wait_cid = rm_cid.clone();
        let wait_task = tokio::spawn(async move {
            uds_req_bytes(
                &wait_sock,
                "POST",
                &format!("/v1.45/containers/{wait_cid}/wait"),
                None,
                false,
            )
            .await
        });

        // Simulate external/natural sandbox exit in ControlServer
        let sb_id = format!("dkr-{}", &rm_cid[..12]);
        let sb = running
            .control_server
            .get_sandbox_typed("default", &sb_id)
            .await
            .expect("get backing sandbox");
        let destroy_body = json!({
            "op": "destroy",
            "tenant": "default",
            "sandbox": sb_id,
            "expected_revision": sb.revision,
            "idempotency_key": "test-natural-exit",
        })
        .to_string()
        .into_bytes();
        let _ = running
            .control_server
            .dispatch_json("POST", "/v1/command?wait_ms=5000", None, &destroy_body)
            .await;

        let (wait_st, wait_body) =
            tokio::time::timeout(std::time::Duration::from_secs(5), wait_task)
                .await
                .expect("wait must unblock on natural exit")
                .expect("wait task join");
        assert_eq!(wait_st, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&wait_body).unwrap()["StatusCode"],
            json!(0)
        );
        // AutoRemove should remove the container automatically.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let (st_gone, _) = uds_req_bytes(
            &sock_path,
            "GET",
            &format!("/v1.45/containers/{rm_cid}/json"),
            None,
            false,
        )
        .await;
        assert_eq!(
            st_gone, 404,
            "AutoRemove container should be deleted on exit"
        );

        // 8. Stop web-app then POST /containers/prune
        let (st, _) = uds_req_bytes(
            &sock_path,
            "POST",
            "/v1.45/containers/web-app/stop",
            None,
            false,
        )
        .await;
        assert_eq!(st, 204);
        let (st, prune_out) =
            uds_req_bytes(&sock_path, "POST", "/v1.45/containers/prune", None, false).await;
        assert_eq!(st, 200, "prune: {prune_out}");
        let prune_val: Value = serde_json::from_str(&prune_out).unwrap();
        let deleted = prune_val["ContainersDeleted"].as_array().unwrap();
        assert!(deleted.iter().any(|v| v.as_str() == Some(cid.as_str())));

        running.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn docker_api_pure_helpers_and_guards_cover_all_edges() {
        use std::ffi::OsStr;

        // Path resolution helpers
        assert_eq!(
            resolve_docker_sock_path(Some(OsStr::new("/home/alice"))),
            PathBuf::from("/home/alice")
                .join(".mabox")
                .join("docker.sock")
        );
        assert_eq!(
            resolve_docker_sock_path(Some(OsStr::new(""))),
            std::env::temp_dir().join("mabox-docker.sock")
        );
        assert_eq!(
            resolve_docker_sock_path(None),
            std::env::temp_dir().join("mabox-docker.sock")
        );
        assert_eq!(
            resolve_docker_config_dir(Some(OsStr::new("/custom/dc")), Some(OsStr::new("/home/a"))),
            PathBuf::from("/custom/dc")
        );
        assert_eq!(
            resolve_docker_config_dir(Some(OsStr::new("")), Some(OsStr::new("/home/a"))),
            PathBuf::from("/home/a").join(".docker")
        );
        assert_eq!(
            resolve_docker_config_dir(None, Some(OsStr::new(""))),
            std::env::temp_dir().join("mabox-docker-config")
        );

        // validate_docker_host_config exhaustive security arms
        assert!(validate_docker_host_config(&json!({ "IpcMode": "host" })).is_err());
        assert!(validate_docker_host_config(&json!({ "UTSMode": "host" })).is_err());
        assert!(
            validate_docker_host_config(&json!({ "Devices": [{"PathOnHost": "/dev/kvm"}] }))
                .is_err()
        );
        assert!(
            validate_docker_host_config(&json!({ "CapAdd": ["SYS_ADMIN"] }))
                .expect_err("SYS_ADMIN")
                .1
                .contains("CAP_SYS_ADMIN")
        );
        assert!(
            validate_docker_host_config(&json!({ "CapAdd": ["CAP_SYS_ADMIN"] }))
                .expect_err("CAP_SYS_ADMIN")
                .1
                .contains("CAP_SYS_ADMIN")
        );
        assert!(
            validate_docker_host_config(&json!({ "CapAdd": ["ALL"] }))
                .expect_err("ALL")
                .1
                .contains("CAP_SYS_ADMIN")
        );
        assert!(
            validate_docker_host_config(&json!({ "CapAdd": ["NET_ADMIN"] }))
                .expect_err("NET_ADMIN")
                .1
                .contains("--cap-add")
        );
        assert!(validate_docker_host_config(&json!({ "Binds": ["docker.sock:/x"] })).is_err());
        assert!(
            validate_docker_host_config(&json!({ "Binds": ["/run/docker.sock/sub:/x"] })).is_err()
        );
        assert!(
            validate_docker_host_config(
                &json!({ "Devices": [], "CapAdd": [], "Binds": ["no_colon"] })
            )
            .is_ok()
        );

        // strip_docker_api_version & encode_docker_mux_frame & format_docker_stream_bytes
        assert_eq!(strip_docker_api_version("/v/containers"), "/v/containers");
        assert_eq!(
            strip_docker_api_version("/v1x/containers"),
            "/v1x/containers"
        );
        assert_eq!(strip_docker_api_version("/v1.45"), "/v1.45");
        assert_eq!(encode_docker_mux_frame(1, b""), Vec::<u8>::new());
        assert_eq!(format_docker_stream_bytes(true, 1, b"hi"), b"hi");
        assert_eq!(
            format_docker_stream_bytes(false, 2, b"hi"),
            encode_docker_mux_frame(2, b"hi")
        );

        // status_reason
        assert_eq!(status_reason(101), "UPGRADED");
        assert_eq!(status_reason(200), "OK");
        assert_eq!(status_reason(201), "Created");
        assert_eq!(status_reason(204), "No Content");
        assert_eq!(status_reason(304), "Not Modified");
        assert_eq!(status_reason(400), "Bad Request");
        assert_eq!(status_reason(404), "Not Found");
        assert_eq!(status_reason(405), "Method Not Allowed");
        assert_eq!(status_reason(409), "Conflict");
        assert_eq!(status_reason(500), "Internal Server Error");
        assert_eq!(status_reason(501), "Not Implemented");
        assert_eq!(status_reason(418), "OK");

        // Query & percent encoding/decoding & hex_val & sha256
        assert_eq!(
            parse_query_params_multi("a=1&&flag&b=hello+world%21%2F%3a"),
            vec![
                ("a".to_owned(), "1".to_owned()),
                ("flag".to_owned(), String::new()),
                ("b".to_owned(), "hello world!/:".to_owned()),
            ]
        );
        let qmap = parse_query_params("k=v&&solo");
        assert_eq!(qmap.get("k").map(String::as_str), Some("v"));
        assert_eq!(qmap.get("solo").map(String::as_str), Some(""));
        assert_eq!(percent_decode("abc%2"), "abc%2");
        assert_eq!(percent_decode("%ZZ%09%4a%4F%6a%6f"), "%ZZ\tJOjo");
        assert_eq!(percent_encode("a-b_c.d~e/f g?h"), "a-b_c.d~e/f%20g%3Fh");
        assert_eq!(hex_val(b'0'), Some(0));
        assert_eq!(hex_val(b'9'), Some(9));
        assert_eq!(hex_val(b'a'), Some(10));
        assert_eq!(hex_val(b'f'), Some(15));
        assert_eq!(hex_val(b'A'), Some(10));
        assert_eq!(hex_val(b'F'), Some(15));
        assert_eq!(hex_val(b'g'), None);
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // tail_log_lines
        let logs = b"l1\nl2\nl3\n";
        assert_eq!(tail_log_lines(logs, None), logs);
        assert_eq!(tail_log_lines(logs, Some("all")), logs);
        assert_eq!(tail_log_lines(logs, Some("")), logs);
        assert_eq!(tail_log_lines(logs, Some("bad")), logs);
        assert_eq!(tail_log_lines(logs, Some("0")), b"");
        assert_eq!(tail_log_lines(logs, Some("1")), b"l3\n");
        assert_eq!(tail_log_lines(logs, Some("2")), b"l2\nl3\n");
        assert_eq!(tail_log_lines(logs, Some("10")), logs);

        // sanitize_mabox_id, normalize_docker_image_ref, find_image
        assert_eq!(sanitize_mabox_id("My__App!!01"), "my-app-01");
        assert_eq!(sanitize_mabox_id("---"), "mabox");
        assert_eq!(sanitize_mabox_id(&"a".repeat(80)).len(), 63);
        assert_eq!(
            normalize_docker_image_ref("docker.io/library/redis"),
            "redis:latest"
        );
        assert_eq!(normalize_docker_image_ref("alpine:3.20"), "alpine:3.20");
        assert_eq!(
            normalize_docker_image_ref("img@sha256:abc"),
            "img@sha256:abc"
        );

        let mut imgs = HashMap::new();
        let rec = DockerImageRecord {
            id: "sha256:deadbeef1234".to_owned(),
            repo_tags: vec!["docker.io/library/redis:latest".to_owned()],
            created_unix_secs: 1,
            size_bytes: 10,
            labels: BTreeMap::new(),
            template_id: None,
            entrypoint: Vec::new(),
            cmd: Vec::new(),
            env: BTreeMap::new(),
            working_dir: None,
            exposed_ports: Vec::new(),
        };
        imgs.insert(rec.id.clone(), rec);
        assert!(find_image(&imgs, "sha256:deadbeef1234").is_some());
        assert!(find_image(&imgs, "sha256:dead").is_some());
        assert!(find_image(&imgs, "redis").is_some());
        assert!(find_image(&imgs, "docker.io/library/redis:latest").is_some());
        assert!(find_image(&imgs, "missing").is_none());

        // JSON & Docker filters
        let btm = json_object_to_btreemap(Some(&json!({"a": "1", "b": 2})));
        assert_eq!(btm.len(), 1);
        assert_eq!(btm.get("a").map(String::as_str), Some("1"));
        assert_eq!(extract_filter_values(&json!(["x", 1])), vec!["x"]);
        assert_eq!(
            extract_filter_values(&json!({"keep": true, "drop": false})),
            vec!["keep"]
        );
        assert_eq!(extract_filter_values(&json!("solo")), vec!["solo"]);
        assert_eq!(extract_filter_values(&json!(42)), Vec::<String>::new());

        let mut labels = BTreeMap::new();
        labels.insert("env".to_owned(), "prod".to_owned());
        labels.insert("team".to_owned(), "core".to_owned());
        assert!(matches_docker_filters(
            "",
            "abc123",
            "web",
            &labels,
            Some("running")
        ));
        assert!(matches_docker_filters(
            "filters=notjson",
            "abc123",
            "web",
            &labels,
            Some("running")
        ));
        let f_ok = format!(
            "filters={}",
            percent_encode(
                &json!({
                    "label": ["env=prod", "team"],
                    "name": ["^web$"],
                    "id": ["abc"],
                    "status": ["RUNNING"],
                    "empty": []
                })
                .to_string()
            )
        );
        assert!(matches_docker_filters(
            &f_ok,
            "abc123",
            "web",
            &labels,
            Some("running")
        ));
        let f_bad_lbl = format!(
            "filters={}",
            percent_encode(&json!({"label": ["env=dev"]}).to_string())
        );
        assert!(!matches_docker_filters(
            &f_bad_lbl,
            "abc123",
            "web",
            &labels,
            Some("running")
        ));
        let f_bad_name = format!(
            "filters={}",
            percent_encode(&json!({"name": ["other"]}).to_string())
        );
        assert!(!matches_docker_filters(
            &f_bad_name,
            "abc123",
            "web",
            &labels,
            Some("running")
        ));
        let f_bad_id = format!(
            "filters={}",
            percent_encode(&json!({"id": ["zzz"]}).to_string())
        );
        assert!(!matches_docker_filters(
            &f_bad_id,
            "abc123",
            "web",
            &labels,
            Some("running")
        ));
        let f_bad_st = format!(
            "filters={}",
            percent_encode(&json!({"status": ["exited"]}).to_string())
        );
        assert!(!matches_docker_filters(
            &f_bad_st,
            "abc123",
            "web",
            &labels,
            Some("running")
        ));

        assert_eq!(json_bytes_or_str(Some(&json!([65, 66]))), b"AB");
        assert_eq!(json_bytes_or_str(Some(&json!("hi"))), b"hi");
        assert_eq!(json_bytes_or_str(None), b"");
        assert_eq!(json_string_array(Some(&json!(["a", "b"]))), vec!["a", "b"]);
        assert_eq!(json_string_array(Some(&json!("one"))), vec!["one"]);
        assert_eq!(json_string_array(Some(&json!(""))), Vec::<String>::new());
        assert_eq!(json_string_array(None), Vec::<String>::new());

        // Plain (non-gzip) tar with directory entry + symlink rejection in unpack_build_context_tar
        let dir = std::env::temp_dir().join(format!("mabox-dkr-tar-edges-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut plain_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut plain_buf);
            let mut dh = tar::Header::new_gnu();
            dh.set_entry_type(tar::EntryType::Directory);
            dh.set_size(0);
            dh.set_mode(0o755);
            dh.set_cksum();
            builder
                .append_data(&mut dh, "sub", std::io::empty())
                .expect("dir");
            let mut fh = tar::Header::new_gnu();
            fh.set_size(2);
            fh.set_mode(0o644);
            fh.set_cksum();
            builder
                .append_data(&mut fh, "sub/a.txt", &b"ok"[..])
                .expect("file");
            builder.finish().expect("finish");
        }
        unpack_build_context_tar(&plain_buf, &dir).expect("plain tar ok");
        assert_eq!(std::fs::read(dir.join("sub/a.txt")).expect("read"), b"ok");

        let mut sym_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut sym_buf);
            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(tar::EntryType::Symlink);
            sh.set_size(0);
            sh.set_cksum();
            builder
                .append_link(&mut sh, "lnk", "/etc/passwd")
                .expect("sym");
            builder.finish().expect("finish");
        }
        assert!(unpack_build_context_tar(&sym_buf, &dir).is_err());

        // register_docker_context_in with set_current=true when config.json does not yet exist
        let fresh_cfg = dir.join("fresh-docker-cfg");
        let meta_path =
            register_docker_context_in(&fresh_cfg, "mabox", Path::new("/tmp/mabox.sock"), true)
                .expect("fresh register");
        assert!(meta_path.is_file());
        let cfg: Value =
            serde_json::from_slice(&std::fs::read(fresh_cfg.join("config.json")).expect("cfg"))
                .expect("json");
        assert_eq!(cfg["currentContext"], json!("mabox"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
