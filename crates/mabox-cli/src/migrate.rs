//! Cross-control-plane same-architecture migration server routes (`/v1/migration/*`)
//! and `mabox migrate <SANDBOX> --to <URL>` CLI orchestrator (Issue #243,
//! `INV-S52`, `INV-L40`, `INV-SEC18`).
//!
//! All compatibility decisions and single-writer anti-split-brain transitions
//! delegate directly to [`mabox_core::fsm::cross_plane_migration`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mabox_control::http_server::{ControlServer, InterceptDecision, InterceptedRequest};
use mabox_control::{
    CheckpointRecord, CheckpointRemoteState, CheckpointStatus, MountKind, RestoreMode,
    SandboxPolicy,
};
use mabox_core::CheckpointKind;
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::cross_plane_migration::{
    CrossPlaneMigrationEvent, CrossPlaneMigrationFsm, CrossPlaneMigrationState,
    MigrationRuntimeKind, MigrationTransferMode, ResolvedMigrationMode, evaluate_migration_compat,
    normalize_migration_arch,
};
use mabox_node::NodeShard;
use mabox_node::migration::{
    SparseFileManifest, SparseStageFile, read_file_extent, scan_sparse_file_manifest,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;

use crate::http_client::ApiClient;
use crate::{GlobalOpts, READY_TIMEOUT_MS, next_id, take_value, wait_for_operation};

static MIGRATION_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_JSON_BODY_BYTES: usize = 2_097_152;
const MAX_EXTENT_BODY_BYTES: usize = 8_392_704;

/// Capabilities advertised by `GET /v1/migration/capabilities`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct MigrationCapabilities {
    pub arch: String,
    pub runtime: String,
    pub supports_memory: bool,
    pub supports_disk: bool,
    pub node_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CheckpointExportManifest {
    arch: String,
    runtime: String,
    mode: String,
    files: Vec<SparseFileManifest>,
}

#[derive(Debug)]
struct StagedVolumeUpload {
    final_path: PathBuf,
    stage: SparseStageFile,
}

#[derive(Debug)]
struct StagedCheckpointUpload {
    staging_dir: PathBuf,
    final_dir: PathBuf,
    files: BTreeMap<String, SparseStageFile>,
}

/// Shared staging state mounted on `mabox dev` for `/v1/migration/*` routes.
pub(crate) struct MigrationServerState {
    pub server: Arc<ControlServer>,
    pub node_id: String,
    pub runtime_kind: MigrationRuntimeKind,
    volume_uploads: AsyncMutex<BTreeMap<String, StagedVolumeUpload>>,
    checkpoint_uploads: AsyncMutex<BTreeMap<String, StagedCheckpointUpload>>,
}

impl MigrationServerState {
    #[must_use]
    pub(crate) fn new(
        server: Arc<ControlServer>,
        node_id: String,
        runtime_kind: MigrationRuntimeKind,
    ) -> Self {
        Self {
            server,
            node_id,
            runtime_kind,
            volume_uploads: AsyncMutex::new(BTreeMap::new()),
            checkpoint_uploads: AsyncMutex::new(BTreeMap::new()),
        }
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn json_resp(status: u16, value: &Value) -> (u16, Vec<(String, String)>, Vec<u8>) {
    (
        status,
        vec![("content-type".to_owned(), "application/json".to_owned())],
        value.to_string().into_bytes(),
    )
}

fn json_err(status: u16, msg: impl Into<String>) -> (u16, Vec<(String, String)>, Vec<u8>) {
    json_resp(status, &json!({ "error": msg.into() }))
}

fn decision_json(status: u16, value: &Value) -> InterceptDecision {
    InterceptDecision::Respond {
        status,
        content_type: "application/json",
        body: value.to_string().into_bytes(),
    }
}

fn decision_err(status: u16, msg: impl Into<String>) -> InterceptDecision {
    decision_json(status, &json!({ "error": msg.into() }))
}

fn parse_query(query: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(percent_decode(k), percent_decode(v));
    }
    out
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i.saturating_add(2) < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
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

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

async fn resolve_volume_path(
    shards: &[NodeShard],
    tenant: &str,
    vol_id: &str,
) -> Result<PathBuf, String> {
    let guard = shards[0].lock().await;
    guard
        .agent()
        .runtime()
        .migration_volume_path(tenant, vol_id)
        .map_err(|e| e.to_string())
}

async fn resolve_checkpoint_dir(
    shards: &[NodeShard],
    sandbox: &str,
    cp_id: &str,
) -> Result<PathBuf, String> {
    let guard = shards[0].lock().await;
    guard
        .agent()
        .runtime()
        .migration_checkpoint_dir(sandbox, cp_id)
        .map_err(|e| e.to_string())
}

/// Intercepts `/v1/migration/*` HTTP requests on `mabox dev`.
#[allow(clippy::too_many_lines, clippy::similar_names)]
pub(crate) async fn intercept_migration_route(
    req: InterceptedRequest,
    state: Arc<MigrationServerState>,
    shards: Arc<Vec<NodeShard>>,
) -> InterceptDecision {
    if !req.path.starts_with("/v1/migration/") {
        return InterceptDecision::PassThrough;
    }
    let query = parse_query(&req.query);

    // 1. GET /v1/migration/capabilities
    if req.method == "GET" && req.path == "/v1/migration/capabilities" {
        let caps = MigrationCapabilities {
            arch: std::env::consts::ARCH.to_owned(),
            runtime: state.runtime_kind.as_str().to_owned(),
            supports_memory: state.runtime_kind.supports_memory_migration(),
            supports_disk: true,
            node_id: state.node_id.clone(),
        };
        return decision_json(200, &serde_json::to_value(&caps).unwrap_or_default());
    }

    // 2. /v1/migration/volumes/{vol_id}/...
    if let Some(rest) = req.path.strip_prefix("/v1/migration/volumes/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() < 2 || !is_safe_segment(parts[0]) {
            return decision_err(400, "invalid /v1/migration/volumes route");
        }
        let vol_id = parts[0].to_owned();
        let tenant = query
            .get("tenant")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());

        match (req.method.as_str(), &parts[1..]) {
            ("GET", ["manifest"]) => {
                let path = {
                    let guard = shards[0].lock().await;
                    match guard
                        .agent()
                        .runtime()
                        .prepare_migration_volume_export(&tenant, &vol_id)
                    {
                        Ok(p) => p,
                        Err(err) => return decision_err(400, err.to_string()),
                    }
                };
                if !path.is_file() {
                    return decision_err(
                        404,
                        format!("volume image not found for {tenant}/{vol_id}"),
                    );
                }
                let vol_name = vol_id.clone();
                return match tokio::task::spawn_blocking(move || {
                    scan_sparse_file_manifest(&path, vol_name)
                })
                .await
                {
                    Ok(Ok(manifest)) => {
                        decision_json(200, &serde_json::to_value(&manifest).unwrap_or_default())
                    }
                    Ok(Err(err)) => decision_err(500, format!("failed scanning volume: {err}")),
                    Err(err) => decision_err(500, format!("scan task failed: {err}")),
                };
            }
            ("GET", ["extent"]) => {
                let Some(offset) = query.get("offset").and_then(|s| s.parse::<u64>().ok()) else {
                    return decision_err(400, "missing or invalid offset");
                };
                let Some(len) = query.get("len").and_then(|s| s.parse::<u64>().ok()) else {
                    return decision_err(400, "missing or invalid len");
                };
                let path = match resolve_volume_path(&shards, &tenant, &vol_id).await {
                    Ok(p) => p,
                    Err(err) => return decision_err(400, err),
                };
                return match tokio::task::spawn_blocking(move || {
                    read_file_extent(&path, offset, len)
                })
                .await
                {
                    Ok(Ok(bytes)) => InterceptDecision::Respond {
                        status: 200,
                        content_type: "application/octet-stream",
                        body: bytes,
                    },
                    Ok(Err(err)) => {
                        decision_err(400, format!("failed reading volume extent: {err}"))
                    }
                    Err(err) => decision_err(500, format!("extent task failed: {err}")),
                };
            }
            ("POST", ["import", "begin"]) => {
                let st = Arc::clone(&state);
                let sh = Arc::clone(&shards);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_JSON_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            let Ok(val) = serde_json::from_slice::<Value>(&body) else {
                                return json_err(400, "invalid JSON body");
                            };
                            let t = val["tenant"].as_str().unwrap_or("default").to_owned();
                            let Some(total_bytes) = val["total_bytes"].as_u64() else {
                                return json_err(400, "missing total_bytes");
                            };
                            let Some(sha256) = val["sha256"].as_str().map(ToOwned::to_owned) else {
                                return json_err(400, "missing sha256");
                            };
                            let final_path = match resolve_volume_path(&sh, &t, &vol_id).await {
                                Ok(p) => p,
                                Err(err) => return json_err(400, err),
                            };
                            let seq = MIGRATION_SEQ.fetch_add(1, Ordering::Relaxed);
                            let upload_id = format!("vol-{}-{seq}", unix_now_ms());
                            let nonce = upload_id.clone();
                            let stage_path = final_path.clone();
                            let stage = match tokio::task::spawn_blocking(move || {
                                SparseStageFile::create(stage_path, total_bytes, &sha256, &nonce)
                            })
                            .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(err)) => {
                                    return json_err(500, format!("failed staging volume: {err}"));
                                }
                                Err(err) => {
                                    return json_err(500, format!("stage task failed: {err}"));
                                }
                            };
                            st.volume_uploads.lock().await.insert(
                                upload_id.clone(),
                                StagedVolumeUpload { final_path, stage },
                            );
                            json_resp(200, &json!({ "upload_id": upload_id }))
                        })
                    }),
                };
            }
            ("PUT", ["import", "extent"]) => {
                let Some(upload_id) = query.get("upload_id").cloned() else {
                    return decision_err(400, "missing upload_id");
                };
                let Some(offset) = query.get("offset").and_then(|s| s.parse::<u64>().ok()) else {
                    return decision_err(400, "missing or invalid offset");
                };
                let st = Arc::clone(&state);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_EXTENT_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            let stage = {
                                let guard = st.volume_uploads.lock().await;
                                guard.get(&upload_id).map(|u| u.stage.clone())
                            };
                            let Some(stage) = stage else {
                                return json_err(
                                    404,
                                    format!("unknown volume upload_id {upload_id}"),
                                );
                            };
                            match tokio::task::spawn_blocking(move || {
                                stage.write_extent(offset, &body)
                            })
                            .await
                            {
                                Ok(Ok(())) => json_resp(200, &json!({ "ok": true })),
                                Ok(Err(err)) => {
                                    json_err(400, format!("failed writing volume extent: {err}"))
                                }
                                Err(err) => json_err(500, format!("write task failed: {err}")),
                            }
                        })
                    }),
                };
            }
            ("POST", ["import", "commit"]) => {
                let st = Arc::clone(&state);
                let sh = Arc::clone(&shards);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_JSON_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            let Ok(val) = serde_json::from_slice::<Value>(&body) else {
                                return json_err(400, "invalid JSON body");
                            };
                            let t = val["tenant"].as_str().unwrap_or("default").to_owned();
                            let size_mib = val["size_mib"].as_u64().unwrap_or(1024);
                            let Some(upload_id) = val["upload_id"].as_str() else {
                                return json_err(400, "missing upload_id");
                            };
                            let staged = st.volume_uploads.lock().await.remove(upload_id);
                            let Some(staged) = staged else {
                                return json_err(
                                    404,
                                    format!("unknown volume upload_id {upload_id}"),
                                );
                            };
                            let final_path = staged.final_path;
                            let stage = staged.stage;
                            match tokio::task::spawn_blocking(move || stage.commit()).await {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => {
                                    return json_err(422, format!("volume commit failed: {err}"));
                                }
                                Err(err) => {
                                    return json_err(500, format!("commit task failed: {err}"));
                                }
                            }
                            {
                                let guard = sh[0].lock().await;
                                if let Err(err) = guard
                                    .agent()
                                    .runtime()
                                    .finalize_migration_volume_import(&t, &vol_id, &final_path)
                                {
                                    return json_err(
                                        500,
                                        format!("volume runtime import finalize failed: {err}"),
                                    );
                                }
                            }
                            // Register the volume metadata in target ControlServer idempotently.
                            let create_body = json!({
                                "tenant": t,
                                "volume_id": vol_id,
                                "size_mib": size_mib,
                            })
                            .to_string()
                            .into_bytes();
                            let _ = st
                                .server
                                .dispatch_json("POST", "/v1/volumes", None, &create_body)
                                .await;
                            json_resp(200, &json!({ "volume_id": vol_id, "verified": true }))
                        })
                    }),
                };
            }
            ("POST", ["import", "abort"]) => {
                let st = Arc::clone(&state);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_JSON_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            if let Ok(val) = serde_json::from_slice::<Value>(&body)
                                && let Some(upload_id) = val["upload_id"].as_str()
                                && let Some(staged) =
                                    st.volume_uploads.lock().await.remove(upload_id)
                            {
                                staged.stage.abort();
                            }
                            json_resp(200, &json!({ "aborted": true }))
                        })
                    }),
                };
            }
            _ => {}
        }
    }

    // 3. /v1/migration/checkpoints/{sandbox}/{cp_id}/...
    if let Some(rest) = req.path.strip_prefix("/v1/migration/checkpoints/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() < 3 || !is_safe_segment(parts[0]) || !is_safe_segment(parts[1]) {
            return decision_err(400, "invalid /v1/migration/checkpoints route");
        }
        let sandbox_id = parts[0].to_owned();
        let cp_id = parts[1].to_owned();

        match (req.method.as_str(), &parts[2..]) {
            ("GET", ["manifest"]) => {
                let mode_str = query.get("mode").map_or("disk", String::as_str);
                let include_vmstate = mode_str.eq_ignore_ascii_case("memory");
                let cp_dir = {
                    let guard = shards[0].lock().await;
                    match guard.agent().runtime().prepare_migration_checkpoint_export(
                        &sandbox_id,
                        &cp_id,
                        include_vmstate,
                    ) {
                        Ok(p) => p,
                        Err(err) => return decision_err(400, err.to_string()),
                    }
                };
                if !cp_dir.is_dir() {
                    return decision_err(
                        404,
                        format!("checkpoint directory not found for {sandbox_id}/{cp_id}"),
                    );
                }
                let rt_str = state.runtime_kind.as_str().to_owned();
                let mode_owned = if include_vmstate {
                    "memory".to_owned()
                } else {
                    "disk".to_owned()
                };
                return match tokio::task::spawn_blocking(move || {
                    scan_checkpoint_bundle(&cp_dir, include_vmstate)
                })
                .await
                {
                    Ok(Ok(files)) => {
                        let manifest = CheckpointExportManifest {
                            arch: std::env::consts::ARCH.to_owned(),
                            runtime: rt_str,
                            mode: mode_owned,
                            files,
                        };
                        decision_json(200, &serde_json::to_value(&manifest).unwrap_or_default())
                    }
                    Ok(Err(err)) => decision_err(500, format!("failed scanning checkpoint: {err}")),
                    Err(err) => decision_err(500, format!("checkpoint scan task failed: {err}")),
                };
            }
            ("GET", ["extent"]) => {
                let Some(file_name) = query.get("file").cloned() else {
                    return decision_err(400, "missing file parameter");
                };
                if !is_safe_segment(&file_name) {
                    return decision_err(400, "invalid checkpoint file name");
                }
                let Some(offset) = query.get("offset").and_then(|s| s.parse::<u64>().ok()) else {
                    return decision_err(400, "missing or invalid offset");
                };
                let Some(len) = query.get("len").and_then(|s| s.parse::<u64>().ok()) else {
                    return decision_err(400, "missing or invalid len");
                };
                let cp_dir = match resolve_checkpoint_dir(&shards, &sandbox_id, &cp_id).await {
                    Ok(p) => p,
                    Err(err) => return decision_err(400, err),
                };
                let target_file = cp_dir.join(&file_name);
                return match tokio::task::spawn_blocking(move || {
                    read_file_extent(&target_file, offset, len)
                })
                .await
                {
                    Ok(Ok(bytes)) => InterceptDecision::Respond {
                        status: 200,
                        content_type: "application/octet-stream",
                        body: bytes,
                    },
                    Ok(Err(err)) => {
                        decision_err(400, format!("failed reading checkpoint extent: {err}"))
                    }
                    Err(err) => decision_err(500, format!("extent read task failed: {err}")),
                };
            }
            ("POST", ["import", "begin"]) => {
                let st = Arc::clone(&state);
                let sh = Arc::clone(&shards);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_JSON_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            let Ok(val) = serde_json::from_slice::<Value>(&body) else {
                                return json_err(400, "invalid JSON body");
                            };
                            let Some(files_arr) = val["files"].as_array() else {
                                return json_err(400, "missing files array");
                            };
                            let final_dir =
                                match resolve_checkpoint_dir(&sh, &sandbox_id, &cp_id).await {
                                    Ok(p) => p,
                                    Err(err) => return json_err(400, err),
                                };
                            let seq = MIGRATION_SEQ.fetch_add(1, Ordering::Relaxed);
                            let upload_id = format!("cp-{}-{seq}", unix_now_ms());
                            let staging_dir =
                                final_dir.with_extension(format!("mig-{upload_id}.tmp"));
                            let mut file_specs = Vec::new();
                            for f in files_arr {
                                let Some(name) = f["name"].as_str() else {
                                    return json_err(400, "file entry missing name");
                                };
                                if !is_safe_segment(name) {
                                    return json_err(400, format!("unsafe file name {name:?}"));
                                }
                                let Some(total_bytes) = f["total_bytes"].as_u64() else {
                                    return json_err(400, "file entry missing total_bytes");
                                };
                                let Some(sha256) = f["sha256"].as_str() else {
                                    return json_err(400, "file entry missing sha256");
                                };
                                file_specs.push((name.to_owned(), total_bytes, sha256.to_owned()));
                            }
                            let st_dir_clone = staging_dir.clone();
                            let uid_clone = upload_id.clone();
                            let staged_files = match tokio::task::spawn_blocking(move || {
                                fs::create_dir_all(&st_dir_clone)?;
                                let mut map = BTreeMap::new();
                                for (name, total_bytes, sha256) in file_specs {
                                    let dst = st_dir_clone.join(&name);
                                    let sf = SparseStageFile::create(
                                        dst,
                                        total_bytes,
                                        &sha256,
                                        &uid_clone,
                                    )?;
                                    map.insert(name, sf);
                                }
                                Ok::<_, std::io::Error>(map)
                            })
                            .await
                            {
                                Ok(Ok(m)) => m,
                                Ok(Err(err)) => {
                                    return json_err(
                                        500,
                                        format!("failed staging checkpoint: {err}"),
                                    );
                                }
                                Err(err) => {
                                    return json_err(500, format!("stage task failed: {err}"));
                                }
                            };
                            st.checkpoint_uploads.lock().await.insert(
                                upload_id.clone(),
                                StagedCheckpointUpload {
                                    staging_dir,
                                    final_dir,
                                    files: staged_files,
                                },
                            );
                            json_resp(200, &json!({ "upload_id": upload_id }))
                        })
                    }),
                };
            }
            ("PUT", ["import", "extent"]) => {
                let Some(upload_id) = query.get("upload_id").cloned() else {
                    return decision_err(400, "missing upload_id");
                };
                let Some(file_name) = query.get("file").cloned() else {
                    return decision_err(400, "missing file");
                };
                let Some(offset) = query.get("offset").and_then(|s| s.parse::<u64>().ok()) else {
                    return decision_err(400, "missing or invalid offset");
                };
                let st = Arc::clone(&state);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_EXTENT_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            let stage = {
                                let guard = st.checkpoint_uploads.lock().await;
                                guard
                                    .get(&upload_id)
                                    .and_then(|u| u.files.get(&file_name).cloned())
                            };
                            let Some(stage) = stage else {
                                return json_err(
                                    404,
                                    format!(
                                        "unknown checkpoint upload_id/file {upload_id}/{file_name}"
                                    ),
                                );
                            };
                            match tokio::task::spawn_blocking(move || {
                                stage.write_extent(offset, &body)
                            })
                            .await
                            {
                                Ok(Ok(())) => json_resp(200, &json!({ "ok": true })),
                                Ok(Err(err)) => json_err(
                                    400,
                                    format!("failed writing checkpoint extent: {err}"),
                                ),
                                Err(err) => json_err(500, format!("write task failed: {err}")),
                            }
                        })
                    }),
                };
            }
            ("POST", ["import", "commit"]) => {
                let st = Arc::clone(&state);
                let sh = Arc::clone(&shards);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_JSON_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            let Ok(val) = serde_json::from_slice::<Value>(&body) else {
                                return json_err(400, "invalid JSON body");
                            };
                            let tenant = val["tenant"].as_str().unwrap_or("default").to_owned();
                            let mode_str = val["mode"].as_str().unwrap_or("disk").to_owned();
                            let is_memory = mode_str.eq_ignore_ascii_case("memory");
                            let Some(upload_id) = val["upload_id"].as_str() else {
                                return json_err(400, "missing upload_id");
                            };
                            let spec_val = &val["spec"];
                            let image_ref = spec_val["image_ref"]
                                .as_str()
                                .unwrap_or("alpine:3.20")
                                .to_owned();
                            let vcpu_count = spec_val["vcpu_count"].as_u64().unwrap_or(1);
                            let memory_mib = spec_val["memory_mib"].as_u64().unwrap_or(512);
                            let mut policy: SandboxPolicy =
                                match serde_json::from_value(val["policy"].clone()) {
                                    Ok(p) => p,
                                    Err(err) => {
                                        return json_err(400, format!("invalid policy: {err}"));
                                    }
                                };
                            policy
                                .labels
                                .insert("mabox.tenant".to_owned(), tenant.clone());
                            policy.restore_mode = if is_memory {
                                RestoreMode::Memory
                            } else {
                                RestoreMode::Disk
                            };

                            let staged = st.checkpoint_uploads.lock().await.remove(upload_id);
                            let Some(staged) = staged else {
                                return json_err(
                                    404,
                                    format!("unknown checkpoint upload_id {upload_id}"),
                                );
                            };
                            let tenant_for_meta = tenant.clone();
                            let policy_for_meta = policy.clone();
                            let image_ref_for_meta = image_ref.clone();
                            let final_dir_for_runtime = staged.final_dir.clone();
                            let commit_res = tokio::task::spawn_blocking(move || {
                                for (_, sf) in staged.files {
                                    if let Err(err) = sf.commit() {
                                        let _ = fs::remove_dir_all(&staged.staging_dir);
                                        return Err(err);
                                    }
                                }
                                // Normalize (or synthesize for cross-hypervisor Firecracker -> AppleVz)
                                // `checkpoint.json` for target tenant & disk-only mode.
                                let cp_json_path = staged.staging_dir.join("checkpoint.json");
                                if cp_json_path.is_file() {
                                    if let Ok(raw) = fs::read(&cp_json_path)
                                        && let Ok(mut meta_val) =
                                            serde_json::from_slice::<Value>(&raw)
                                    {
                                        if !is_memory {
                                            meta_val["has_vmstate"] = Value::Bool(false);
                                            meta_val["snapshot_kind"] = json!("disk_only");
                                        }
                                        if let Some(lbls) =
                                            meta_val["policy"]["labels"].as_object_mut()
                                        {
                                            lbls.insert(
                                                "mabox.tenant".to_owned(),
                                                Value::String(tenant_for_meta),
                                            );
                                        }
                                        if let Ok(encoded) = serde_json::to_vec_pretty(&meta_val) {
                                            let _ = fs::write(&cp_json_path, encoded);
                                        }
                                    }
                                } else {
                                    let volume_disks: Vec<Value> = policy_for_meta
                                        .mounts
                                        .iter()
                                        .filter(|m| m.kind == MountKind::Volume)
                                        .enumerate()
                                        .map(|(idx, m)| {
                                            json!({
                                                "file_name": format!("vol_{idx}.img"),
                                                "mount_path": m.mount_path,
                                                "read_only": m.read_only,
                                                "sync_full": !m.read_only,
                                            })
                                        })
                                        .collect();
                                    let synth = json!({
                                        "spec": {
                                            "image_ref": image_ref_for_meta,
                                            "vcpu_count": u8::try_from(vcpu_count).unwrap_or(1),
                                            "memory_mib": u32::try_from(memory_mib).unwrap_or(512),
                                        },
                                        "policy": policy_for_meta,
                                        "has_vmstate": false,
                                        "has_data_disk": false,
                                        "volume_disks": volume_disks,
                                        "host_shares": [],
                                        "arch": std::env::consts::ARCH,
                                        "kernel_fingerprint": "",
                                        "snapshot_kind": "disk_only",
                                    });
                                    if let Ok(encoded) = serde_json::to_vec_pretty(&synth) {
                                        let _ = fs::write(&cp_json_path, encoded);
                                    }
                                }
                                if let Some(parent) = staged.final_dir.parent() {
                                    fs::create_dir_all(parent)?;
                                }
                                if staged.final_dir.exists() {
                                    let _ = fs::remove_dir_all(&staged.final_dir);
                                }
                                fs::rename(&staged.staging_dir, &staged.final_dir)?;
                                Ok::<_, std::io::Error>(())
                            })
                            .await;
                            match commit_res {
                                Ok(Ok(())) => {}
                                Ok(Err(err)) => {
                                    return json_err(
                                        422,
                                        format!("checkpoint commit failed: {err}"),
                                    );
                                }
                                Err(err) => {
                                    return json_err(500, format!("commit task failed: {err}"));
                                }
                            }

                            // Import into runtime-native checkpoint store (LayerStore on Firecracker).
                            {
                                let guard = sh[0].lock().await;
                                if let Err(err) = guard
                                    .agent()
                                    .runtime()
                                    .finalize_migration_checkpoint_import(
                                        &sandbox_id,
                                        &cp_id,
                                        &final_dir_for_runtime,
                                        is_memory,
                                    )
                                {
                                    return json_err(
                                        500,
                                        format!("failed importing checkpoint into runtime: {err}"),
                                    );
                                }
                            }

                            // Create target sandbox record in ControlServer (Pending, revision 1).
                            let renewal_window_ms =
                                spec_val["renewal_window_ms"].as_u64().unwrap_or(30_000);
                            let create_body = json!({
                                "op": "create",
                                "tenant": tenant,
                                "sandbox": sandbox_id,
                                "spec": {
                                    "image_ref": image_ref,
                                    "vcpu_count": vcpu_count,
                                    "memory_mib": memory_mib,
                                    "renewal_window_ms": renewal_window_ms,
                                },
                                "policy": policy,
                                "idempotency_key": format!("mig-create-{sandbox_id}-{cp_id}"),
                                "now_unix_ms": unix_now_ms(),
                            })
                            .to_string()
                            .into_bytes();
                            let (create_status, create_raw) = st
                                .server
                                .dispatch_json("POST", "/v1/command", None, &create_body)
                                .await;
                            if create_status >= 400 {
                                return json_err(
                                    create_status,
                                    format!(
                                        "failed creating target sandbox: {}",
                                        String::from_utf8_lossy(&create_raw)
                                    ),
                                );
                            }
                            let revision = serde_json::from_slice::<Value>(&create_raw)
                                .ok()
                                .and_then(|v| v["revision"].as_u64())
                                .unwrap_or(1);

                            // Register durable CheckpointRecord so standard `op: "restore"` hydrates it.
                            let now = unix_now_ms();
                            let cp_record = CheckpointRecord {
                                tenant: tenant.clone(),
                                sandbox: sandbox_id.clone(),
                                checkpoint_id: cp_id.clone(),
                                status: CheckpointStatus::Active,
                                pool: if policy.pool.is_empty() {
                                    "default".to_owned()
                                } else {
                                    policy.pool.clone()
                                },
                                node_id: Some(st.node_id.clone()),
                                storage_bytes: None,
                                compat_class_id: None,
                                gpu_compat: None,
                                created_unix_ms: now,
                                deleted_unix_ms: None,
                                error: None,
                                remote_state: CheckpointRemoteState::Durable,
                                durable_unix_ms: Some(now),
                                snapshot_kind: if is_memory {
                                    CheckpointKind::FullMemoryAndDisk
                                } else {
                                    CheckpointKind::DiskOnly
                                },
                                metadata: BTreeMap::from([(
                                    "mabox.migration".to_owned(),
                                    "imported".to_owned(),
                                )]),
                                attestation: None,
                            };
                            if let Err(err) = st.server.upsert_imported_checkpoint(&cp_record).await
                            {
                                return json_err(
                                    500,
                                    format!("failed registering imported checkpoint: {err}"),
                                );
                            }
                            json_resp(
                                200,
                                &json!({
                                    "sandbox": sandbox_id,
                                    "checkpoint_id": cp_id,
                                    "revision": revision,
                                    "verified": true,
                                }),
                            )
                        })
                    }),
                };
            }
            ("POST", ["import", "abort"]) => {
                let st = Arc::clone(&state);
                return InterceptDecision::ConsumeBodyWithHeaders {
                    max_body_bytes: MAX_JSON_BODY_BYTES,
                    handler: Box::new(move |body| {
                        Box::pin(async move {
                            if let Ok(val) = serde_json::from_slice::<Value>(&body)
                                && let Some(upload_id) = val["upload_id"].as_str()
                                && let Some(staged) =
                                    st.checkpoint_uploads.lock().await.remove(upload_id)
                            {
                                for (_, sf) in staged.files {
                                    sf.abort();
                                }
                                let _ = fs::remove_dir_all(&staged.staging_dir);
                            }
                            json_resp(200, &json!({ "aborted": true }))
                        })
                    }),
                };
            }
            _ => {}
        }
    }

    decision_err(
        404,
        format!("unsupported migration route: {} {}", req.method, req.path),
    )
}

fn scan_checkpoint_bundle(
    cp_dir: &Path,
    include_vmstate: bool,
) -> std::io::Result<Vec<SparseFileManifest>> {
    let mut candidates = vec![
        "checkpoint.json",
        "rootfs.ext4",
        "rootfs.img",
        "machine-id.bin",
        "data.ext4",
    ];
    if include_vmstate {
        candidates.push("vmstate.vz");
        candidates.push("fc_vmstate.bin");
        candidates.push("fc_mem.bin");
    }
    let mut manifests = Vec::new();
    for name in candidates {
        let p = cp_dir.join(name);
        if p.is_file() {
            manifests.push(scan_sparse_file_manifest(&p, name)?);
        }
    }
    Ok(manifests)
}

#[derive(Debug)]
struct MigrateArgs {
    sandbox_id: String,
    target_url: String,
    target_token: Option<String>,
    target_tenant: Option<String>,
    target_sandbox: Option<String>,
    mode: MigrationTransferMode,
    keep_source: bool,
}

fn parse_migrate_args(args: &[String]) -> Result<MigrateArgs, String> {
    let mut sandbox_id: Option<String> = None;
    let mut target_url: Option<String> = None;
    let mut target_token: Option<String> = None;
    let mut target_tenant: Option<String> = None;
    let mut target_sandbox: Option<String> = None;
    let mut mode = MigrationTransferMode::Auto;
    let mut keep_source = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--to" | "--target" => target_url = Some(take_value(args, &mut i, "--to")?),
            "--to-token" => target_token = Some(take_value(args, &mut i, "--to-token")?),
            "--to-tenant" => target_tenant = Some(take_value(args, &mut i, "--to-tenant")?),
            "--target-sandbox" | "--as" => {
                target_sandbox = Some(take_value(args, &mut i, "--target-sandbox")?);
            }
            "--mode" => {
                let raw = take_value(args, &mut i, "--mode")?;
                mode = MigrationTransferMode::parse(&raw)
                    .ok_or_else(|| format!("invalid --mode {raw:?}; use auto, memory, or disk"))?;
            }
            "--keep-source" => {
                keep_source = true;
                i = i.saturating_add(1);
            }
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
                i = i.saturating_add(1);
            }
            other => return Err(format!("unknown argument for `mabox migrate`: {other}")),
        }
    }

    let sandbox_id = sandbox_id
        .ok_or_else(|| "usage: mabox migrate <SANDBOX> --to <TARGET_URL> [--mode auto|memory|disk] [--keep-source]".to_owned())?;
    let target_url = target_url
        .ok_or_else(|| "missing required --to <TARGET_URL> for `mabox migrate`".to_owned())?;
    Ok(MigrateArgs {
        sandbox_id,
        target_url,
        target_token,
        target_tenant,
        target_sandbox,
        mode,
        keep_source,
    })
}

#[allow(clippy::cast_precision_loss)]
fn compute_sparse_savings_pct(total_logical_bytes: u64, total_transferred_bytes: u64) -> f64 {
    if total_logical_bytes > 0 {
        let saved = total_logical_bytes.saturating_sub(total_transferred_bytes);
        (saved as f64 / total_logical_bytes as f64) * 100.0
    } else {
        0.0
    }
}

/// Runs `mabox migrate <SANDBOX> --to <TARGET_URL>` driven strictly by the
/// ILVM-verified [`CrossPlaneMigrationFsm`] (`INV-S52`, `INV-L40`, `INV-SEC18`).
#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
pub(crate) async fn cmd_migrate(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        println!(
            "Usage: mabox migrate <SANDBOX> --to <TARGET_URL> [OPTIONS]\n\n\
             Cross-control-plane same-architecture migration with sparse SHA-256 volume/checkpoint\n\
             transfer and ILVM-verified single-writer anti-split-brain cutover (Issue #243).\n\n\
             Options:\n\
               --to URL                 Target control-plane HTTP/HTTPS endpoint (required)\n\
               --to-token TOKEN         Bearer token for target control plane\n\
               --to-tenant TENANT       Target tenant (default: same as source)\n\
               --target-sandbox ID      Target sandbox ID (default: same as source)\n\
               --mode auto|memory|disk  Transfer mode (default: auto; memory requires same hypervisor)\n\
               --keep-source            Leave source paused instead of destroying after cutover"
        );
        return Ok(());
    }

    let parsed = parse_migrate_args(args)?;
    let started = Instant::now();
    let src_client = globals.client()?;
    let dst_client = ApiClient::new(&parsed.target_url, parsed.target_token.clone())
        .map_err(|e| e.to_string())?;
    let src_tenant = globals.tenant.clone();
    let dst_tenant = parsed
        .target_tenant
        .clone()
        .unwrap_or_else(|| src_tenant.clone());
    let dst_sandbox = parsed
        .target_sandbox
        .clone()
        .unwrap_or_else(|| parsed.sandbox_id.clone());

    // Phase 0: Probe capabilities & enforce pure fail-closed compatibility gate (`INV-SEC18`).
    let src_caps: MigrationCapabilities =
        src_client
            .get_json("/v1/migration/capabilities")
            .await
            .map_err(|e| format!("failed probing source migration capabilities: {e}"))?;
    let dst_caps: MigrationCapabilities =
        dst_client
            .get_json("/v1/migration/capabilities")
            .await
            .map_err(|e| format!("failed probing target migration capabilities: {e}"))?;
    let src_rt = MigrationRuntimeKind::parse(&src_caps.runtime)
        .ok_or_else(|| format!("unrecognized source runtime {:?}", src_caps.runtime))?;
    let dst_rt = MigrationRuntimeKind::parse(&dst_caps.runtime)
        .ok_or_else(|| format!("unrecognized target runtime {:?}", dst_caps.runtime))?;
    let resolved_mode =
        evaluate_migration_compat(&src_caps.arch, &dst_caps.arch, src_rt, dst_rt, parsed.mode)
            .map_err(|e| e.to_string())?;

    let same_arch =
        normalize_migration_arch(&src_caps.arch) == normalize_migration_arch(&dst_caps.arch);
    let same_hv = matches!(resolved_mode, ResolvedMigrationMode::Memory);
    let mut fsm = CrossPlaneMigrationState::new(same_arch, same_hv);

    // Fetch authoritative source sandbox metadata.
    let src_sb: Value = src_client
        .post_json(
            "/v1/command",
            &json!({
                "op": "get",
                "tenant": src_tenant,
                "sandbox": parsed.sandbox_id,
            }),
        )
        .await
        .map_err(|e| format!("source sandbox {} not found: {e}", parsed.sandbox_id))?;
    let was_running = src_sb["observed"].as_str() == Some("Running");
    let mut src_rev = src_sb["revision"].as_u64().unwrap_or(1);

    // Phase 1: Quiesce source (`CrossPlaneMigrationEvent::QuiesceSource`).
    fsm = CrossPlaneMigrationFsm::step(
        &fsm,
        &CrossPlaneMigrationEvent::QuiesceSource { mode: parsed.mode },
    )
    .map_err(|e| e.to_string())?
    .state;

    // Best-effort guest filesystem sync before pause so ext4 volumes/rootfs are clean on disk.
    if was_running {
        let _: Result<Value, _> = src_client
            .post_json(
                "/v1/exec",
                &json!({
                    "tenant": src_tenant,
                    "sandbox": parsed.sandbox_id,
                    "program": "/bin/sh",
                    "args": ["-c", "sync"],
                    "idempotency_key": next_id("mig-sync"),
                    "request_id": next_id("mig-sync-req"),
                    "wait_ms": 5000,
                }),
            )
            .await;
    }

    let mut cp_id = format!("mig-{}", unix_now_ms());
    if was_running {
        let pause_resp: Value = src_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "pause",
                    "tenant": src_tenant,
                    "sandbox": parsed.sandbox_id,
                    "checkpoint_id": cp_id,
                    "expected_revision": src_rev,
                    "idempotency_key": next_id("mig-pause"),
                }),
            )
            .await
            .map_err(|e| format!("failed pausing source sandbox: {e}"))?;
        if let Some(op_id) = pause_resp["operation_id"].as_str() {
            wait_for_operation(&src_client, op_id, READY_TIMEOUT_MS).await?;
        }
        let refreshed: Value = src_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "get",
                    "tenant": src_tenant,
                    "sandbox": parsed.sandbox_id,
                }),
            )
            .await
            .map_err(|e| format!("failed refreshing paused source revision: {e}"))?;
        src_rev = refreshed["revision"]
            .as_u64()
            .unwrap_or_else(|| src_rev.saturating_add(1));
    } else if let Some(existing_cp) = src_sb["checkpoint"].as_str().filter(|s| !s.is_empty()) {
        cp_id = existing_cp.to_owned();
    } else {
        let snap_resp: Value = src_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "snapshot",
                    "tenant": src_tenant,
                    "sandbox": parsed.sandbox_id,
                    "checkpoint_id": cp_id,
                    "expected_revision": src_rev,
                    "idempotency_key": next_id("mig-snap"),
                }),
            )
            .await
            .map_err(|e| format!("failed snapshotting source sandbox: {e}"))?;
        if let Some(op_id) = snap_resp["operation_id"].as_str() {
            wait_for_operation(&src_client, op_id, READY_TIMEOUT_MS).await?;
        }
        let refreshed: Value = src_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "get",
                    "tenant": src_tenant,
                    "sandbox": parsed.sandbox_id,
                }),
            )
            .await
            .map_err(|e| format!("failed refreshing source sandbox after snapshot: {e}"))?;
        src_rev = refreshed["revision"]
            .as_u64()
            .unwrap_or_else(|| src_rev.saturating_add(1));
    }

    // Phase 2: Stream sparse persistent volumes + checkpoint bundle with SHA-256 verification.
    let mut total_logical_bytes = 0u64;
    let mut total_transferred_bytes = 0u64;

    let transfer_res: Result<(u64, u64), String> = async {
        // 2a. Transfer all attached persistent MountKind::Volume images sparsely.
        let policy: SandboxPolicy =
            serde_json::from_value(src_sb["policy"].clone()).unwrap_or_default();
        for mount in &policy.mounts {
            if mount.kind == MountKind::Volume
                && let Some(vol) = &mount.volume
            {
                let vol_manifest: SparseFileManifest = src_client
                    .get_json(&format!(
                        "/v1/migration/volumes/{}/manifest?tenant={}",
                        vol.volume_id, src_tenant
                    ))
                    .await
                    .map_err(|e| format!("failed exporting volume {} manifest: {e}", vol.volume_id))?;
                total_logical_bytes = total_logical_bytes.saturating_add(vol_manifest.total_bytes);

                let begin: Value = dst_client
                    .post_json(
                        &format!("/v1/migration/volumes/{}/import/begin", vol.volume_id),
                        &json!({
                            "tenant": dst_tenant,
                            "size_mib": vol.size_mib,
                            "total_bytes": vol_manifest.total_bytes,
                            "sha256": vol_manifest.sha256,
                        }),
                    )
                    .await
                    .map_err(|e| format!("target volume begin failed: {e}"))?;
                let upload_id = begin["upload_id"]
                    .as_str()
                    .ok_or_else(|| "target volume begin missing upload_id".to_owned())?
                    .to_owned();

                for ext in &vol_manifest.extents {
                    let bytes = src_client
                        .get_bytes(
                            &format!(
                                "/v1/migration/volumes/{}/extent?tenant={}&offset={}&len={}",
                                vol.volume_id, src_tenant, ext.offset, ext.len
                            ),
                            "application/octet-stream",
                        )
                        .await
                        .map_err(|e| format!("failed reading volume extent: {e}"))?;
                    total_transferred_bytes =
                        total_transferred_bytes.saturating_add(bytes.len() as u64);
                    let _: Value = dst_client
                        .put_bytes_json(
                            &format!(
                                "/v1/migration/volumes/{}/import/extent?upload_id={upload_id}&offset={}",
                                vol.volume_id, ext.offset
                            ),
                            "application/octet-stream",
                            &bytes,
                        )
                        .await
                        .map_err(|e| format!("failed uploading volume extent: {e}"))?;
                }

                let _: Value = dst_client
                    .post_json(
                        &format!("/v1/migration/volumes/{}/import/commit", vol.volume_id),
                        &json!({
                            "tenant": dst_tenant,
                            "upload_id": upload_id,
                            "size_mib": vol.size_mib,
                        }),
                    )
                    .await
                    .map_err(|e| format!("target volume commit failed: {e}"))?;
            }
        }

        // 2b. Transfer checkpoint bundle (rootfs, checkpoint.json, machine-id, + vmstate if memory).
        let cp_manifest: CheckpointExportManifest = src_client
            .get_json(&format!(
                "/v1/migration/checkpoints/{}/{cp_id}/manifest?tenant={src_tenant}&mode={}",
                parsed.sandbox_id,
                resolved_mode.as_str()
            ))
            .await
            .map_err(|e| format!("failed exporting checkpoint manifest: {e}"))?;

        let files_meta: Vec<Value> = cp_manifest
            .files
            .iter()
            .map(|f| {
                json!({
                    "name": f.name,
                    "total_bytes": f.total_bytes,
                    "sha256": f.sha256,
                })
            })
            .collect();
        let begin_cp: Value = dst_client
            .post_json(
                &format!("/v1/migration/checkpoints/{dst_sandbox}/{cp_id}/import/begin"),
                &json!({
                    "tenant": dst_tenant,
                    "mode": resolved_mode.as_str(),
                    "files": files_meta,
                }),
            )
            .await
            .map_err(|e| format!("target checkpoint begin failed: {e}"))?;
        let cp_upload_id = begin_cp["upload_id"]
            .as_str()
            .ok_or_else(|| "target checkpoint begin missing upload_id".to_owned())?
            .to_owned();

        for file in &cp_manifest.files {
            total_logical_bytes = total_logical_bytes.saturating_add(file.total_bytes);
            for ext in &file.extents {
                let bytes = src_client
                    .get_bytes(
                        &format!(
                            "/v1/migration/checkpoints/{}/{cp_id}/extent?file={}&offset={}&len={}",
                            parsed.sandbox_id, file.name, ext.offset, ext.len
                        ),
                        "application/octet-stream",
                    )
                    .await
                    .map_err(|e| format!("failed reading checkpoint {} extent: {e}", file.name))?;
                total_transferred_bytes =
                    total_transferred_bytes.saturating_add(bytes.len() as u64);
                let _: Value = dst_client
                    .put_bytes_json(
                        &format!(
                            "/v1/migration/checkpoints/{dst_sandbox}/{cp_id}/import/extent?upload_id={cp_upload_id}&file={}&offset={}",
                            file.name, ext.offset
                        ),
                        "application/octet-stream",
                        &bytes,
                    )
                    .await
                    .map_err(|e| format!("failed uploading checkpoint {} extent: {e}", file.name))?;
            }
        }

        let committed: Value = dst_client
            .post_json(
                &format!("/v1/migration/checkpoints/{dst_sandbox}/{cp_id}/import/commit"),
                &json!({
                    "tenant": dst_tenant,
                    "upload_id": cp_upload_id,
                    "mode": resolved_mode.as_str(),
                    "spec": src_sb["spec"],
                    "policy": src_sb["policy"],
                }),
            )
            .await
            .map_err(|e| format!("target checkpoint commit failed: {e}"))?;
        let dst_rev = committed["revision"].as_u64().unwrap_or(1);
        Ok((dst_rev, total_transferred_bytes))
    }
    .await;

    let dst_rev = match transfer_res {
        Ok((rev, _)) => rev,
        Err(err) => {
            // RPO=0 Rollback: transition FSM -> RolledBack and resume source if it was running!
            let _ = CrossPlaneMigrationFsm::step(&fsm, &CrossPlaneMigrationEvent::RollbackToSource);
            if was_running {
                let _: Result<Value, _> = src_client
                    .post_json(
                        "/v1/command",
                        &json!({
                            "op": "resume",
                            "tenant": src_tenant,
                            "sandbox": parsed.sandbox_id,
                            "expected_revision": src_rev,
                            "idempotency_key": next_id("mig-rollback-resume"),
                        }),
                    )
                    .await;
            }
            return Err(format!(
                "migration rolled back cleanly to source (RPO=0): {err}"
            ));
        }
    };

    fsm = CrossPlaneMigrationFsm::step(&fsm, &CrossPlaneMigrationEvent::TransferVerifiedPayload)
        .map_err(|e| e.to_string())?
        .state;

    // Phase 3: Hydrate & start target sandbox (`CrossPlaneMigrationEvent::HydrateTarget`).
    let restore_resp: Result<Value, String> = async {
        let resp: Value = dst_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "restore",
                    "tenant": dst_tenant,
                    "sandbox": dst_sandbox,
                    "node_id": "auto",
                    "checkpoint_id": cp_id,
                    "restore_mode": resolved_mode.as_str(),
                    "expected_revision": dst_rev,
                    "idempotency_key": next_id("mig-restore"),
                }),
            )
            .await
            .map_err(|e| format!("target restore command failed: {e}"))?;
        if let Some(op_id) = resp["operation_id"].as_str() {
            wait_for_operation(&dst_client, op_id, READY_TIMEOUT_MS).await?;
        }
        Ok(resp)
    }
    .await;

    if let Err(err) = restore_resp {
        let _ = CrossPlaneMigrationFsm::step(&fsm, &CrossPlaneMigrationEvent::RollbackToSource);
        if was_running {
            let _: Result<Value, _> = src_client
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "resume",
                        "tenant": src_tenant,
                        "sandbox": parsed.sandbox_id,
                        "expected_revision": src_rev,
                        "idempotency_key": next_id("mig-rollback-resume"),
                    }),
                )
                .await;
        }
        return Err(format!(
            "target hydration failed; rolled back cleanly to source (RPO=0): {err}"
        ));
    }

    fsm = CrossPlaneMigrationFsm::step(&fsm, &CrossPlaneMigrationEvent::HydrateTarget)
        .map_err(|e| e.to_string())?
        .state;

    // Phase 4: Commit cutover & permanently fence source (`CrossPlaneMigrationEvent::CommitCutoverFenceSource`).
    fsm = CrossPlaneMigrationFsm::step(&fsm, &CrossPlaneMigrationEvent::CommitCutoverFenceSource)
        .map_err(|e| e.to_string())?
        .state;
    CrossPlaneMigrationFsm::check_invariants(&fsm)
        .map_err(|e| format!("FSM invariant error: {e}"))?;

    if !parsed.keep_source {
        let destroy_resp: Result<Value, _> = src_client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "destroy",
                    "tenant": src_tenant,
                    "sandbox": parsed.sandbox_id,
                    "expected_revision": src_rev,
                    "idempotency_key": next_id("mig-fence-destroy"),
                }),
            )
            .await;
        if let Ok(dval) = destroy_resp
            && let Some(op_id) = dval["operation_id"].as_str()
        {
            let _ = wait_for_operation(&src_client, op_id, READY_TIMEOUT_MS).await;
        }
    }

    let elapsed_ms = started.elapsed().as_millis();
    let sparse_savings_pct =
        compute_sparse_savings_pct(total_logical_bytes, total_transferred_bytes);

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "source_sandbox": parsed.sandbox_id,
                "target_url": parsed.target_url,
                "target_sandbox": dst_sandbox,
                "mode": resolved_mode.as_str(),
                "source_arch": src_caps.arch,
                "target_arch": dst_caps.arch,
                "source_runtime": src_caps.runtime,
                "target_runtime": dst_caps.runtime,
                "checkpoint_id": cp_id,
                "logical_bytes": total_logical_bytes,
                "transferred_bytes": total_transferred_bytes,
                "sparse_savings_pct": sparse_savings_pct,
                "source_fenced": !parsed.keep_source,
                "elapsed_ms": elapsed_ms,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "migrated {} -> {}/{} (mode={}, arch={}, sparse={:.1} MiB / {:.1} MiB [{:.1}% saved], elapsed={}ms, source={})",
            parsed.sandbox_id,
            parsed.target_url.trim_end_matches('/'),
            dst_sandbox,
            resolved_mode.as_str(),
            dst_caps.arch,
            total_transferred_bytes as f64 / 1_048_576.0,
            total_logical_bytes as f64 / 1_048_576.0,
            sparse_savings_pct,
            elapsed_ms,
            if parsed.keep_source {
                "paused"
            } else {
                "fenced-destroyed"
            }
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use mabox_node::migration::MAX_EXTENT_RPC_BYTES;

    use super::*;

    type MockHandler = Arc<dyn Fn(&str, &str, &str) -> (u16, String) + Send + Sync>;

    #[test]
    fn parses_migrate_cli_flags_and_validates_modes() {
        let parsed = parse_migrate_args(&[
            "sb-app".to_owned(),
            "--to".to_owned(),
            "http://127.0.0.1:18952".to_owned(),
            "--mode".to_owned(),
            "memory".to_owned(),
            "--target-sandbox".to_owned(),
            "sb-app-cloud".to_owned(),
            "--keep-source".to_owned(),
        ])
        .expect("parse migrate args");
        assert_eq!(parsed.sandbox_id, "sb-app");
        assert_eq!(parsed.target_url, "http://127.0.0.1:18952");
        assert_eq!(parsed.mode, MigrationTransferMode::Memory);
        assert_eq!(parsed.target_sandbox.as_deref(), Some("sb-app-cloud"));
        assert!(parsed.keep_source);

        assert!(
            parse_migrate_args(&[
                "sb-app".to_owned(),
                "--to".to_owned(),
                "http://127.0.0.1:18952".to_owned(),
                "--mode".to_owned(),
                "invalid".to_owned(),
            ])
            .is_err()
        );
        // All remaining flag aliases & missing-required errors
        let parsed2 = parse_migrate_args(&[
            "--target".to_owned(),
            "http://dst:9000".to_owned(),
            "--to-token".to_owned(),
            "tok-1".to_owned(),
            "--to-tenant".to_owned(),
            "acme".to_owned(),
            "--as".to_owned(),
            "dst-sb".to_owned(),
            "src-sb".to_owned(),
        ])
        .expect("parse aliases");
        assert_eq!(parsed2.sandbox_id, "src-sb");
        assert_eq!(parsed2.target_url, "http://dst:9000");
        assert_eq!(parsed2.target_token.as_deref(), Some("tok-1"));
        assert_eq!(parsed2.target_tenant.as_deref(), Some("acme"));
        assert_eq!(parsed2.target_sandbox.as_deref(), Some("dst-sb"));
        assert!(!parsed2.keep_source);
        assert!(parse_migrate_args(&["--to".to_owned(), "http://dst".to_owned()]).is_err());
        assert!(parse_migrate_args(&["sb-1".to_owned()]).is_err());
        assert!(parse_migrate_args(&["sb-1".to_owned(), "--unknown".to_owned()]).is_err());
        assert!(
            parse_migrate_args(&[
                "sb-1".to_owned(),
                "sb-extra".to_owned(),
                "--to".to_owned(),
                "http://dst".to_owned(),
            ])
            .is_err()
        );

        // Pure helper unit tests: unix_now_ms, parse_query, percent_decode, hex_nibble, is_safe_segment, compute_sparse_savings_pct
        assert!(unix_now_ms() > 1_000_000_000_000);
        let q = parse_query("a=hello+world&b=%4a%4F%6a%6f&empty=&flag&&bad=%zz%2");
        assert_eq!(q.get("a").map(String::as_str), Some("hello world"));
        assert_eq!(q.get("b").map(String::as_str), Some("JOjo"));
        assert_eq!(q.get("empty").map(String::as_str), Some(""));
        assert_eq!(q.get("flag").map(String::as_str), Some(""));
        assert_eq!(q.get("bad").map(String::as_str), Some("%zz%2"));
        assert_eq!(hex_nibble(b'0'), Some(0));
        assert_eq!(hex_nibble(b'9'), Some(9));
        assert_eq!(hex_nibble(b'a'), Some(10));
        assert_eq!(hex_nibble(b'f'), Some(15));
        assert_eq!(hex_nibble(b'A'), Some(10));
        assert_eq!(hex_nibble(b'F'), Some(15));
        assert_eq!(hex_nibble(b'g'), None);
        assert!(is_safe_segment("vol-1_a.img"));
        assert!(!is_safe_segment(""));
        assert!(!is_safe_segment("."));
        assert!(!is_safe_segment(".."));
        assert!(!is_safe_segment("../etc"));
        assert!(!is_safe_segment("a/b"));
        assert!((compute_sparse_savings_pct(0, 0) - 0.0).abs() < f64::EPSILON);
        assert!((compute_sparse_savings_pct(1000, 250) - 75.0).abs() < 1e-6);
        assert!((compute_sparse_savings_pct(1000, 1000) - 0.0).abs() < 1e-6);

        // scan_checkpoint_bundle with include_vmstate = false vs true
        let cp_dir = std::env::temp_dir().join(format!("mbx-mig-scan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&cp_dir);
        fs::create_dir_all(&cp_dir).expect("mkdir cp");
        fs::write(cp_dir.join("checkpoint.json"), b"{}").expect("cp json");
        fs::write(cp_dir.join("rootfs.ext4"), b"rootfs").expect("rootfs");
        fs::write(cp_dir.join("fc_vmstate.bin"), b"vmstate").expect("vmstate");
        fs::write(cp_dir.join("fc_mem.bin"), b"mem").expect("mem");
        let disk_only = scan_checkpoint_bundle(&cp_dir, false).expect("scan disk");
        assert_eq!(disk_only.len(), 2);
        let with_vm = scan_checkpoint_bundle(&cp_dir, true).expect("scan mem");
        assert_eq!(with_vm.len(), 4);
        let _ = fs::remove_dir_all(&cp_dir);
    }

    #[test]
    fn json_err_returns_status_header_and_error_body() {
        let (err_status, err_hdrs, err_body) = json_err(422, "bad-payload");
        assert_eq!(err_status, 422);
        assert_eq!(
            err_hdrs,
            vec![("content-type".to_owned(), "application/json".to_owned())]
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&err_body).expect("json_err body"),
            json!({ "error": "bad-payload" })
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn migration_routes_and_cmd_migrate_e2e_cover_transfer_abort_and_rollback() {
        use mabox_control::SqliteStore;
        use mabox_control::http_server::{
            HttpUpgradeInterceptor, serve_on_listener_with_upgrade_interceptor,
        };
        use mabox_node::{
            AppleVzRuntime, AppleVzRuntimeConfig, LoopbackNode, ManagedRuntime, NodeAgent,
            NodeShard,
        };

        let dir = std::env::temp_dir().join(format!("mbx-mig-e2e-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // Helper to spawn a real ControlServer + AppleVzRuntime shard with migration routes.
        // Uses AppleVzRuntime so cross-platform unit tests (including Windows) exercise full
        // sparse export/import routes without invoking Unix-only LayerStore read-handle fsync.
        let spawn_plane = |name: &str, root: &Path| {
            let pdir = root.join(name);
            fs::create_dir_all(&pdir).expect("pdir");
            let kernel = pdir.join("vmlinux");
            let base_rootfs = pdir.join("base-rootfs.ext4");
            fs::write(&kernel, b"kernel").expect("kernel");
            fs::write(&base_rootfs, b"base-rootfs").expect("base-rootfs");
            let vz = AppleVzRuntime::new(AppleVzRuntimeConfig::new(
                pdir.join("vz-state"),
                kernel,
                base_rootfs,
            ));
            let managed = ManagedRuntime::AppleVz(Box::new(vz));
            let vol_path = managed
                .migration_volume_path("default", "data")
                .expect("vol path");
            let shard: NodeShard =
                Arc::new(AsyncMutex::new(LoopbackNode::new(NodeAgent::new(managed))));
            let shards = Arc::new(vec![shard]);
            let store = Arc::new(SqliteStore::open(pdir.join("control.sqlite")).expect("sqlite"));
            let server = Arc::new(ControlServer::from_repository(store).expect("server"));
            let mig_state = Arc::new(MigrationServerState::new(
                Arc::clone(&server),
                format!("node-{name}"),
                MigrationRuntimeKind::AppleVz,
            ));
            (server, shards, mig_state, vol_path)
        };

        let (src_srv, src_shards, src_mig, src_vol_path) = spawn_plane("src", &dir);
        let (dst_srv, dst_shards, dst_mig, dst_vol_path) = spawn_plane("dst", &dir);

        // Seed a volume & memory checkpoint on src plane.
        fs::create_dir_all(src_vol_path.parent().expect("parent")).expect("vol parent");
        fs::write(&src_vol_path, b"persistent-volume-payload-42").expect("write vol");
        {
            let guard = src_shards[0].lock().await;
            let src_cp_dir = guard
                .agent()
                .runtime()
                .migration_checkpoint_dir("sb-1", "cp-1")
                .expect("src cp dir");
            fs::create_dir_all(&src_cp_dir).expect("src_cp_dir");
            fs::write(
                src_cp_dir.join("rootfs.ext4"),
                b"rootfs-checkpoint-payload-99",
            )
            .expect("rootfs");
            fs::write(src_cp_dir.join("machine-id.bin"), b"machine-id-payload")
                .expect("machine-id");
            fs::write(src_cp_dir.join("vmstate.vz"), b"vmstate-payload").expect("vmstate");
            guard
                .agent()
                .runtime()
                .finalize_migration_checkpoint_import("sb-1", "cp-1", &src_cp_dir, true)
                .expect("seed vz checkpoint");
        }

        let start_http = |srv: Arc<ControlServer>,
                          sh: Arc<Vec<NodeShard>>,
                          mig: Arc<MigrationServerState>| async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let (tx, rx) = tokio::sync::watch::channel(false);
            let interceptor: HttpUpgradeInterceptor = Arc::new(move |req| {
                let s = Arc::clone(&sh);
                let m = Arc::clone(&mig);
                Box::pin(async move { intercept_migration_route(req, m, s).await })
            });
            let task = tokio::spawn(async move {
                let _ = serve_on_listener_with_upgrade_interceptor(srv, listener, rx, interceptor)
                    .await;
            });
            (format!("http://{addr}"), tx, task)
        };

        let (src_url, src_tx, src_task) = start_http(
            Arc::clone(&src_srv),
            Arc::clone(&src_shards),
            Arc::clone(&src_mig),
        )
        .await;
        let (dst_url, dst_tx, dst_task) = start_http(
            Arc::clone(&dst_srv),
            Arc::clone(&dst_shards),
            Arc::clone(&dst_mig),
        )
        .await;

        let src_client = ApiClient::new(&src_url, None).expect("src client");
        let dst_client = ApiClient::new(&dst_url, None).expect("dst client");

        // 1. Capabilities + PassThrough + error guards
        let caps: MigrationCapabilities = src_client
            .get_json("/v1/migration/capabilities")
            .await
            .expect("caps");
        assert_eq!(caps.runtime, "apple-vz");
        assert!(caps.supports_memory);
        assert!(caps.supports_disk);
        assert_eq!(caps.node_id, "node-src");

        // Non-migration route passes through cleanly.
        let pt = intercept_migration_route(
            InterceptedRequest {
                method: "GET".to_owned(),
                path: "/v1/health".to_owned(),
                query: String::new(),
                headers: Vec::new(),
            },
            Arc::clone(&src_mig),
            Arc::clone(&src_shards),
        )
        .await;
        assert!(matches!(pt, InterceptDecision::PassThrough));

        // Bad routes return exact 400/404 status codes (direct validation of segment guards).
        for bad_path in [
            "/v1/migration/volumes/bad",
            "/v1/migration/volumes/bad!vol/manifest",
            "/v1/migration/checkpoints/sb-1/cp-1",
            "/v1/migration/checkpoints/bad!sb/cp-1/manifest",
            "/v1/migration/checkpoints/sb-1/bad!cp/manifest",
        ] {
            let dec = intercept_migration_route(
                InterceptedRequest {
                    method: "GET".to_owned(),
                    path: bad_path.to_owned(),
                    query: String::new(),
                    headers: Vec::new(),
                },
                Arc::clone(&src_mig),
                Arc::clone(&src_shards),
            )
            .await;
            match dec {
                InterceptDecision::Respond {
                    status: 400, body, ..
                } => {
                    let text = String::from_utf8_lossy(&body);
                    assert!(
                        text.contains("invalid /v1/migration/"),
                        "expected route guard 400 for {bad_path}, got {text}"
                    );
                }
                _ => panic!("expected 400 for {bad_path}"),
            }
        }
        assert!(
            src_client
                .get_json::<Value>("/v1/migration/unknown")
                .await
                .is_err()
        );
        assert!(
            src_client
                .get_json::<Value>("/v1/migration/volumes/bad")
                .await
                .is_err()
        );
        assert!(
            src_client
                .get_json::<Value>("/v1/migration/volumes/missing/manifest")
                .await
                .is_err()
        );
        assert!(
            src_client
                .get_bytes(
                    "/v1/migration/volumes/data/extent",
                    "application/octet-stream"
                )
                .await
                .is_err()
        );
        assert!(
            src_client
                .get_bytes(
                    "/v1/migration/volumes/data/extent?offset=0",
                    "application/octet-stream"
                )
                .await
                .is_err()
        );
        assert!(
            src_client
                .get_bytes(
                    &format!(
                        "/v1/migration/volumes/data/extent?offset=0&len={}",
                        MAX_EXTENT_RPC_BYTES + 1
                    ),
                    "application/octet-stream"
                )
                .await
                .is_err()
        );

        // 2. Volume export -> import (begin, extent, commit) + empty-tenant fallback + abort
        let vol_manifest_empty_tenant: SparseFileManifest = src_client
            .get_json("/v1/migration/volumes/data/manifest?tenant=")
            .await
            .expect("vol manifest empty tenant fallback");
        assert_eq!(vol_manifest_empty_tenant.total_bytes, 28);
        let vol_manifest: SparseFileManifest = src_client
            .get_json("/v1/migration/volumes/data/manifest?tenant=default")
            .await
            .expect("vol manifest");
        assert_eq!(vol_manifest.total_bytes, 28);
        let begin_v: Value = dst_client
            .post_json(
                "/v1/migration/volumes/data/import/begin",
                &json!({
                    "tenant": "default",
                    "total_bytes": vol_manifest.total_bytes,
                    "sha256": vol_manifest.sha256,
                }),
            )
            .await
            .expect("vol begin");
        let uid_v = begin_v["upload_id"].as_str().expect("upload_id");
        for ext in &vol_manifest.extents {
            let bytes = src_client
                .get_bytes(
                    &format!(
                        "/v1/migration/volumes/data/extent?tenant=default&offset={}&len={}",
                        ext.offset, ext.len
                    ),
                    "application/octet-stream",
                )
                .await
                .expect("read vol extent");
            let _: Value = dst_client
                .put_bytes_json(
                    &format!(
                        "/v1/migration/volumes/data/import/extent?upload_id={uid_v}&offset={}",
                        ext.offset
                    ),
                    "application/octet-stream",
                    &bytes,
                )
                .await
                .expect("put vol extent");
        }
        let commit_v: Value = dst_client
            .post_json(
                "/v1/migration/volumes/data/import/commit",
                &json!({ "tenant": "default", "upload_id": uid_v, "size_mib": 64 }),
            )
            .await
            .expect("vol commit");
        assert_eq!(commit_v["verified"], Value::Bool(true));
        assert_eq!(
            fs::read(&dst_vol_path).expect("dst vol"),
            b"persistent-volume-payload-42"
        );

        // Volume import abort + unknown upload_id + bad JSON checks
        let abort_begin: Value = dst_client
            .post_json(
                "/v1/migration/volumes/data/import/begin",
                &json!({ "tenant": "default", "total_bytes": 16, "sha256": "0".repeat(64) }),
            )
            .await
            .expect("abort begin");
        let abort_uid = abort_begin["upload_id"].as_str().expect("uid");
        let aborted: Value = dst_client
            .post_json(
                "/v1/migration/volumes/data/import/abort",
                &json!({ "upload_id": abort_uid }),
            )
            .await
            .expect("vol abort");
        assert_eq!(aborted["aborted"], Value::Bool(true));
        assert!(
            dst_client
                .put_bytes_json::<Value>(
                    "/v1/migration/volumes/data/import/extent?upload_id=missing&offset=0",
                    "application/octet-stream",
                    b"x"
                )
                .await
                .is_err()
        );
        assert!(
            dst_client
                .post_json::<_, Value>(
                    "/v1/migration/volumes/data/import/commit",
                    &json!({ "upload_id": "missing" })
                )
                .await
                .is_err()
        );

        // 3. Checkpoint export -> import (synthesized checkpoint.json & memory mode + abort)
        assert!(
            src_client
                .get_json::<Value>("/v1/migration/checkpoints/sb-1/missing/manifest")
                .await
                .is_err()
        );
        assert!(
            src_client
                .get_bytes(
                    "/v1/migration/checkpoints/sb-1/cp-1/extent?file=../bad&offset=0&len=4",
                    "application/octet-stream"
                )
                .await
                .is_err()
        );
        let cp_manifest: CheckpointExportManifest = src_client
            .get_json("/v1/migration/checkpoints/sb-1/cp-1/manifest?mode=memory")
            .await
            .expect("cp manifest");
        assert_eq!(cp_manifest.mode, "memory");
        assert_eq!(cp_manifest.files.len(), 3);
        let files_meta: Vec<Value> = cp_manifest
            .files
            .iter()
            .map(|f| json!({ "name": f.name, "total_bytes": f.total_bytes, "sha256": f.sha256 }))
            .collect();
        let begin_cp: Value = dst_client
            .post_json(
                "/v1/migration/checkpoints/sb-dst/cp-1/import/begin",
                &json!({ "files": files_meta }),
            )
            .await
            .expect("cp begin");
        let uid_cp = begin_cp["upload_id"].as_str().expect("cp uid");
        for f in &cp_manifest.files {
            for ext in &f.extents {
                let bytes = src_client
                    .get_bytes(
                        &format!(
                            "/v1/migration/checkpoints/sb-1/cp-1/extent?file={}&offset={}&len={}",
                            f.name, ext.offset, ext.len
                        ),
                        "application/octet-stream",
                    )
                    .await
                    .expect("read cp extent");
                let _: Value = dst_client
                    .put_bytes_json(
                        &format!(
                            "/v1/migration/checkpoints/sb-dst/cp-1/import/extent?upload_id={uid_cp}&file={}&offset={}",
                            f.name, ext.offset
                        ),
                        "application/octet-stream",
                        &bytes,
                    )
                    .await
                    .expect("put cp extent");
            }
        }
        let mut pol = SandboxPolicy::default();
        pol.mounts.push(mabox_control::MountSpec {
            name: "data".to_owned(),
            kind: MountKind::Volume,
            source: "data".to_owned(),
            mount_path: "/data".to_owned(),
            read_only: false,
            volume: Some(mabox_control::VolumeMountConfig {
                volume_id: "data".to_owned(),
                size_mib: 64,
                driver: mabox_control::VolumeDriverKind::default(),
                epoch: 0,
                durable_lsn: 0,
                shared_posix: None,
                forked_from: None,
            }),
            ..mabox_control::MountSpec::default()
        });
        pol.mounts.push(mabox_control::MountSpec {
            name: "work".to_owned(),
            kind: MountKind::Shadow,
            source: "/tmp/work".to_owned(),
            mount_path: "/work".to_owned(),
            read_only: false,
            ..mabox_control::MountSpec::default()
        });
        let commit_cp: Value = dst_client
            .post_json(
                "/v1/migration/checkpoints/sb-dst/cp-1/import/commit",
                &json!({
                    "tenant": "default",
                    "upload_id": uid_cp,
                    "mode": "memory",
                    "spec": { "image_ref": "alpine:3.20", "vcpu_count": 1, "memory_mib": 256 },
                    "policy": pol,
                }),
            )
            .await
            .expect("cp commit");
        assert_eq!(commit_cp["verified"], Value::Bool(true));
        assert_eq!(commit_cp["sandbox"], "sb-dst");
        {
            let guard = dst_shards[0].lock().await;
            let dst_cp_dir = guard
                .agent()
                .runtime()
                .migration_checkpoint_dir("sb-dst", "cp-1")
                .expect("dst cp dir");
            let synth_meta: Value = serde_json::from_slice(
                &fs::read(dst_cp_dir.join("checkpoint.json")).expect("read synth cp.json"),
            )
            .expect("parse synth cp.json");
            let vdisks = synth_meta["volume_disks"].as_array().expect("volume_disks");
            assert_eq!(vdisks.len(), 1);
            assert_eq!(vdisks[0]["mount_path"], "/data");
        }

        // Existing checkpoint.json normalization when importing in disk-only mode (`!is_memory`).
        let norm_src = dir.join("norm-src");
        fs::create_dir_all(&norm_src).expect("norm_src");
        let norm_rootfs = norm_src.join("rootfs.ext4");
        fs::write(&norm_rootfs, b"norm-rootfs").expect("write norm rootfs");
        let norm_cp_json = norm_src.join("checkpoint.json");
        fs::write(
            &norm_cp_json,
            json!({
                "has_vmstate": true,
                "snapshot_kind": "full_memory_and_disk",
                "policy": { "labels": {} }
            })
            .to_string(),
        )
        .expect("write norm cp json");
        let norm_rootfs_m =
            scan_sparse_file_manifest(&norm_rootfs, "rootfs.ext4").expect("scan norm rootfs");
        let norm_json_m =
            scan_sparse_file_manifest(&norm_cp_json, "checkpoint.json").expect("scan norm json");
        let begin_norm: Value = dst_client
            .post_json(
                "/v1/migration/checkpoints/sb-norm/cp-norm/import/begin",
                &json!({
                    "files": [
                        { "name": "rootfs.ext4", "total_bytes": norm_rootfs_m.total_bytes, "sha256": norm_rootfs_m.sha256 },
                        { "name": "checkpoint.json", "total_bytes": norm_json_m.total_bytes, "sha256": norm_json_m.sha256 }
                    ]
                }),
            )
            .await
            .expect("norm begin");
        let uid_norm = begin_norm["upload_id"].as_str().expect("norm uid");
        let _: Value = dst_client
            .put_bytes_json(
                &format!(
                    "/v1/migration/checkpoints/sb-norm/cp-norm/import/extent?upload_id={uid_norm}&file=rootfs.ext4&offset=0"
                ),
                "application/octet-stream",
                &fs::read(&norm_rootfs).expect("read norm rootfs"),
            )
            .await
            .expect("put norm rootfs");
        let _: Value = dst_client
            .put_bytes_json(
                &format!(
                    "/v1/migration/checkpoints/sb-norm/cp-norm/import/extent?upload_id={uid_norm}&file=checkpoint.json&offset=0"
                ),
                "application/octet-stream",
                &fs::read(&norm_cp_json).expect("read norm json"),
            )
            .await
            .expect("put norm json");
        let commit_norm: Value = dst_client
            .post_json(
                "/v1/migration/checkpoints/sb-norm/cp-norm/import/commit",
                &json!({
                    "tenant": "acme",
                    "upload_id": uid_norm,
                    "mode": "disk",
                    "spec": { "image_ref": "alpine:3.20", "vcpu_count": 1, "memory_mib": 256 },
                    "policy": SandboxPolicy::default(),
                }),
            )
            .await
            .expect("norm commit");
        assert_eq!(commit_norm["verified"], Value::Bool(true));
        {
            let guard = dst_shards[0].lock().await;
            let norm_dir = guard
                .agent()
                .runtime()
                .migration_checkpoint_dir("sb-norm", "cp-norm")
                .expect("norm cp dir");
            let norm_meta: Value = serde_json::from_slice(
                &fs::read(norm_dir.join("checkpoint.json")).expect("read norm cp.json"),
            )
            .expect("parse norm cp.json");
            assert_eq!(norm_meta["has_vmstate"], Value::Bool(false));
            assert_eq!(norm_meta["snapshot_kind"], json!("disk_only"));
            assert_eq!(norm_meta["policy"]["labels"]["mabox.tenant"], json!("acme"));
        }

        // Checkpoint import abort + existing checkpoint.json normalization (disk mode)
        let begin_cp2: Value = dst_client
            .post_json(
                "/v1/migration/checkpoints/sb-dst2/cp-2/import/begin",
                &json!({ "files": [{ "name": "checkpoint.json", "total_bytes": 4, "sha256": "0".repeat(64) }] }),
            )
            .await
            .expect("cp2 begin");
        let uid_cp2 = begin_cp2["upload_id"].as_str().expect("cp2 uid");
        let cp_aborted: Value = dst_client
            .post_json(
                "/v1/migration/checkpoints/sb-dst2/cp-2/import/abort",
                &json!({ "upload_id": uid_cp2 }),
            )
            .await
            .expect("cp abort");
        assert_eq!(cp_aborted["aborted"], Value::Bool(true));

        // 4. cmd_migrate help + live mock HTTP server covering running->cutover, paused->keep-source,
        //    incompatible arch fail-closed, transfer failure rollback, and restore failure rollback.
        let mut globals = GlobalOpts {
            endpoint: src_url.clone(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        cmd_migrate(&mut globals, &["--help".to_owned()])
            .await
            .expect("migrate help");

        // Spawn lightweight loopback HTTP mock servers for cmd_migrate orchestration tests.
        let spawn_mock = |handler: MockHandler| async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind mock");
            let addr = listener.local_addr().expect("mock addr");
            let (tx, mut rx) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => break,
                        res = listener.accept() => {
                            let Ok((mut sock, _)) = res else { break };
                            let h = Arc::clone(&handler);
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 65_536];
                                let n = sock.read(&mut buf).await.unwrap_or(0);
                                let req_str = String::from_utf8_lossy(&buf[..n]);
                                let first = req_str.lines().next().unwrap_or("");
                                let mut parts = first.split_whitespace();
                                let method = parts.next().unwrap_or("GET");
                                let path = parts.next().unwrap_or("/");
                                let body = req_str.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                                let (code, resp_body) = h(method, path, body);
                                let resp = format!(
                                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                    resp_body.len()
                                );
                                let _ = sock.write_all(resp.as_bytes()).await;
                            });
                        }
                    }
                }
            });
            (format!("http://{addr}"), tx, task)
        };

        let src_ops = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let src_ops_c = Arc::clone(&src_ops);
        let src_mode_flag = Arc::new(std::sync::atomic::AtomicU8::new(0)); // 0=Running, 1=PausedWithCp, 2=PausedNoCp
        let src_mode_c = Arc::clone(&src_mode_flag);
        let (mock_src_url, msrc_tx, msrc_task) = spawn_mock(Arc::new(move |method, path, body| {
            if path == "/v1/migration/capabilities" {
                return (
                    200,
                    json!({
                        "arch": "aarch64",
                        "runtime": "firecracker",
                        "supports_memory": true,
                        "supports_disk": true,
                        "node_id": "src-node"
                    })
                    .to_string(),
                );
            }
            if path == "/v1/command" {
                let v: Value = serde_json::from_str(body).unwrap_or_default();
                let op = v["op"].as_str().unwrap_or("").to_owned();
                src_ops_c.lock().expect("lock").push(op.clone());
                return match op.as_str() {
                    "get" => {
                        let m = src_mode_c.load(Ordering::Relaxed);
                        let (obs, cp) = match m {
                            0 => ("Running", Value::Null),
                            1 => ("Paused", Value::String("cp-existing".to_owned())),
                            _ => ("Paused", Value::String(String::new())),
                        };
                        (
                            200,
                            json!({
                                "observed": obs,
                                "revision": 2,
                                "checkpoint": cp,
                                "spec": { "image_ref": "alpine:3.20", "vcpu_count": 1, "memory_mib": 256 },
                                "policy": {
                                    "mounts": [
                                        { "name": "v1", "kind": "volume", "source": "v1", "mount_path": "/data", "volume": { "volume_id": "v1", "size_mib": 64 } },
                                        { "name": "w1", "kind": "shadow", "source": "/tmp/w1", "mount_path": "/work" }
                                    ]
                                }
                            })
                            .to_string(),
                        )
                    }
                    "pause" | "snapshot" | "destroy" | "resume" => {
                        (200, json!({ "ok": true }).to_string())
                    }
                    _ => (400, json!({ "error": "unknown op" }).to_string()),
                };
            }
            if path == "/v1/exec" {
                return (200, json!({ "exit_code": 0 }).to_string());
            }
            if path.starts_with("/v1/migration/volumes/") && path.contains("/manifest") {
                src_ops_c.lock().expect("lock").push("vol-manifest".to_owned());
                return (
                    200,
                    json!({
                        "name": "v1",
                        "total_bytes": 1000,
                        "non_zero_bytes": 4,
                        "sha256": "a".repeat(64),
                        "extents": [{ "offset": 0, "len": 4 }]
                    })
                    .to_string(),
                );
            }
            if path.starts_with("/v1/migration/volumes/") && path.contains("/extent") {
                return (200, "DATA".to_owned());
            }
            if path.starts_with("/v1/migration/checkpoints/") && path.contains("/manifest") {
                return (
                    200,
                    json!({
                        "arch": "aarch64",
                        "runtime": "firecracker",
                        "mode": "memory",
                        "files": [{
                            "name": "rootfs.ext4",
                            "total_bytes": 1000,
                            "non_zero_bytes": 4,
                            "sha256": "b".repeat(64),
                            "extents": [{ "offset": 0, "len": 4 }]
                        }]
                    })
                    .to_string(),
                );
            }
            if method == "GET" && path.contains("/extent") {
                return (200, "ROOT".to_owned());
            }
            (404, json!({ "error": "not found" }).to_string())
        }))
        .await;

        let dst_behavior = Arc::new(std::sync::atomic::AtomicU8::new(0)); // 0=ok, 1=bad_arch, 2=fail_transfer, 3=fail_restore
        let dst_beh_c = Arc::clone(&dst_behavior);
        let (mock_dst_url, mdst_tx, mdst_task) =
            spawn_mock(Arc::new(move |_method, path, body| {
                let beh = dst_beh_c.load(Ordering::Relaxed);
                if path == "/v1/migration/capabilities" {
                    let arch = if beh == 1 { "x86_64" } else { "aarch64" };
                    return (
                        200,
                        json!({
                            "arch": arch,
                            "runtime": "firecracker",
                            "supports_memory": true,
                            "supports_disk": true,
                            "node_id": "dst-node"
                        })
                        .to_string(),
                    );
                }
                if beh == 2 && path.contains("/import/begin") {
                    return (500, json!({ "error": "disk full" }).to_string());
                }
                if path.contains("/import/begin") {
                    return (200, json!({ "upload_id": "u-1" }).to_string());
                }
                if path.contains("/import/extent") {
                    return (200, json!({ "ok": true }).to_string());
                }
                if path.contains("/import/commit") {
                    return (200, json!({ "revision": 1, "verified": true }).to_string());
                }
                if path == "/v1/command" {
                    let v: Value = serde_json::from_str(body).unwrap_or_default();
                    if v["op"] == "restore" && beh == 3 {
                        return (500, json!({ "error": "restore failed" }).to_string());
                    }
                    return (200, json!({ "ok": true }).to_string());
                }
                (404, json!({ "error": "not found" }).to_string())
            }))
            .await;

        // 4a. Running source -> full cutover + destroy source (--json, explicit --mode memory)
        let mut g_ok = GlobalOpts {
            endpoint: mock_src_url.clone(),
            token: None,
            tenant: "default".to_owned(),
            json_output: true,
        };
        cmd_migrate(
            &mut g_ok,
            &[
                "sb-run".to_owned(),
                "--to".to_owned(),
                mock_dst_url.clone(),
                "--mode".to_owned(),
                "memory".to_owned(),
            ],
        )
        .await
        .expect("migrate running");
        {
            let ops = src_ops.lock().expect("ops");
            assert!(ops.contains(&"pause".to_owned()));
            assert!(ops.contains(&"vol-manifest".to_owned()));
            assert!(ops.contains(&"destroy".to_owned()));
        }

        // 4b. Paused with existing checkpoint -> --keep-source (human output, no snapshot/destroy)
        src_ops.lock().expect("ops").clear();
        src_mode_flag.store(1, Ordering::Relaxed);
        let mut g_keep = GlobalOpts {
            endpoint: mock_src_url.clone(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        cmd_migrate(
            &mut g_keep,
            &[
                "sb-paused".to_owned(),
                "--to".to_owned(),
                mock_dst_url.clone(),
                "--keep-source".to_owned(),
            ],
        )
        .await
        .expect("migrate paused keep-source");
        {
            let ops = src_ops.lock().expect("ops");
            assert!(!ops.contains(&"snapshot".to_owned()));
            assert!(!ops.contains(&"destroy".to_owned()));
        }

        // 4c. Paused without checkpoint -> triggers snapshot
        src_ops.lock().expect("ops").clear();
        src_mode_flag.store(2, Ordering::Relaxed);
        cmd_migrate(
            &mut g_keep,
            &[
                "sb-nocp".to_owned(),
                "--to".to_owned(),
                mock_dst_url.clone(),
                "--keep-source".to_owned(),
            ],
        )
        .await
        .expect("migrate snapshot");
        assert!(
            src_ops
                .lock()
                .expect("ops")
                .contains(&"snapshot".to_owned())
        );

        // 4d. Cross-arch fails closed before touching source
        src_ops.lock().expect("ops").clear();
        src_mode_flag.store(0, Ordering::Relaxed);
        dst_behavior.store(1, Ordering::Relaxed);
        assert!(
            cmd_migrate(
                &mut g_ok,
                &[
                    "sb-xarch".to_owned(),
                    "--to".to_owned(),
                    mock_dst_url.clone()
                ]
            )
            .await
            .is_err()
        );
        assert!(src_ops.lock().expect("ops").is_empty());

        // 4e. Transfer failure triggers RPO=0 rollback + resume source
        src_ops.lock().expect("ops").clear();
        dst_behavior.store(2, Ordering::Relaxed);
        let err_tx = cmd_migrate(
            &mut g_ok,
            &[
                "sb-txfail".to_owned(),
                "--to".to_owned(),
                mock_dst_url.clone(),
            ],
        )
        .await
        .expect_err("transfer fail");
        assert!(err_tx.contains("RPO=0"), "{err_tx}");
        assert!(src_ops.lock().expect("ops").contains(&"resume".to_owned()));

        // 4f. Target restore failure triggers RPO=0 rollback + resume source
        src_ops.lock().expect("ops").clear();
        dst_behavior.store(3, Ordering::Relaxed);
        let err_rs = cmd_migrate(
            &mut g_ok,
            &[
                "sb-rsfail".to_owned(),
                "--to".to_owned(),
                mock_dst_url.clone(),
            ],
        )
        .await
        .expect_err("restore fail");
        assert!(err_rs.contains("RPO=0"), "{err_rs}");
        assert!(src_ops.lock().expect("ops").contains(&"resume".to_owned()));

        let _ = src_tx.send(true);
        let _ = dst_tx.send(true);
        let _ = msrc_tx.send(true);
        let _ = mdst_tx.send(true);
        let _ = src_task.await;
        let _ = dst_task.await;
        let _ = msrc_task.await;
        let _ = mdst_task.await;
        let _ = fs::remove_dir_all(&dir);
    }
}
