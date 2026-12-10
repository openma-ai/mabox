//! Strict public HTTP/Edge API client boundary to `mabox` (RFC-0003 §3).
//!
//! `mabox-git-server` NEVER imports or modifies `mabox-core`, `mabox-control`,
//! `mabox-node`, `mabox-storage`, `mabox-proxy`, or `mabox-vfs`. Every interaction
//! crosses this [`MaboxPublicApiClient`] trait targeting `mabox`'s documented
//! public endpoints:
//! - `POST /v1/templates` (including `base_template_id` incremental baking, #123)
//! - `GET /v1/templates/{id}`
//! - `POST /v1/command` (sandbox create / checkpoint / pause / resume)
//! - `POST /v1/exec` (command execution + signed execution attestation, #125)
//! - `POST /v1/sandboxes/{id}/promote` (L3->L0 distill & same-tier service promote, #124)
//! - `POST /v1/services` (Scale-to-Zero PR preview `ServiceRevision`, `min_replicas = 0`)
//! - `GET /v1/attestations/public-keys`
//! - `/_mabox/agent/{sandbox}/stdio` (3-pipe ACP takeover WebSocket)

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{IsolationFloor, SecretSpec};
use crate::distill::OutputManifest;
use crate::domain::ExecutionAttestation;

static API_REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);
const SANDBOX_STATE_WAIT_TIMEOUT_MS: u64 = 60_000;
const DORMANT_LIST_MAX_ENTRIES: usize = 16_384;
const DORMANT_LIST_MAX_DEPTH: usize = 64;

/// Boxed `Send` future alias used on async client traits (avoids adding proc-macro crates).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error returned when calling the `mabox` public HTTP/Edge API.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaboxApiError {
    pub status: Option<u16>,
    pub message: String,
}

impl MaboxApiError {
    #[must_use]
    pub fn new(status: Option<u16>, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl fmt::Display for MaboxApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(code) => write!(f, "mabox public API ({code}): {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for MaboxApiError {}

/// Single declarative build step sent to `POST /v1/templates`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TemplateBuildStep {
    Run {
        cmd: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    Workdir {
        path: String,
    },
    StartCmd {
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
    },
    ReadyCmd {
        cmd: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
}

/// Request payload for `POST /v1/templates` (supports incremental `base_template_id`, #123).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateTemplateRequest {
    pub template_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_template_id: Option<String>,
    pub isolation_class: IsolationFloor,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<TemplateBuildStep>,
    /// Build-time-only egress allowlist (ADR-011). Never inherited by runtime sandboxes!
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_network_allowed_hosts: Vec<String>,
    pub bake_snapshot: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Response returned from `POST /v1/templates` or `GET /v1/templates/{id}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateResponse {
    pub template_id: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_template_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot_cas: Option<String>,
}

/// Strictly runtime-only sandbox security policy (ADR-011: NEVER includes `build_allow_hosts`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxRuntimePolicy {
    pub min_isolation: IsolationFloor,
    pub allow_hosts: Vec<String>,
    pub hide_paths: Vec<String>,
    pub secrets: BTreeMap<String, SecretSpec>,
}

/// Request to create & start a sandbox from a Golden Snapshot with an orthogonal harness.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    pub sandbox_id: String,
    pub template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub policy: SandboxRuntimePolicy,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Response from sandbox creation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxResponse {
    pub sandbox_id: String,
    pub template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    pub isolation_class: IsolationFloor,
    pub status: String,
}

/// Request to execute a command inside a sandbox (`POST /v1/exec`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecCommandRequest {
    pub sandbox_id: String,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Response from `POST /v1/exec`, including optional signed execution attestation (#125).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecCommandResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
}

/// Response from checkpointing a verified sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckpointResponse {
    pub checkpoint_id: String,
    pub sandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_digest: Option<String>,
}

/// Promotion mode for `POST /v1/sandboxes/{id}/promote` (#124).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromoteMode {
    Isolate,
    Service,
}

/// Request payload for `POST /v1/sandboxes/{id}/promote`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromoteSandboxRequest {
    pub mode: PromoteMode,
    pub service_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub min_isolation: IsolationFloor,
    /// Traffic weight for the newly promoted revision (`1..=100`, e.g. `10` for `--canary 10%`).
    pub canary_weight_pct: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<OutputManifest>,
    #[serde(default)]
    pub static_assets_only: bool,
}

/// Response payload from `POST /v1/sandboxes/{id}/promote`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromoteSandboxResponse {
    pub service_id: String,
    pub revision_id: String,
    pub mode: PromoteMode,
    pub url: String,
    pub traffic_weight_pct: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_cas_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
}

/// Request payload for `POST /v1/services` (Scale-to-Zero PR preview service, `min_replicas = 0`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpsertServiceRequest {
    pub service_id: String,
    pub revision_id: String,
    pub template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    pub domain: String,
    pub port: u16,
    pub min_isolation: IsolationFloor,
    /// Always `0` for Scale-to-Zero PR previews (RFC-0003 §6.4).
    pub min_replicas: u32,
    pub max_replicas: u32,
    pub scale_to_zero_mode: String,
    pub policy: SandboxRuntimePolicy,
}

/// Response from `POST /v1/services`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceResponse {
    pub service_id: String,
    pub revision_id: String,
    pub url: String,
    pub min_replicas: u32,
    pub isolation_class: IsolationFloor,
}

/// Public verification key returned by `GET /v1/attestations/public-keys` (#125).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttestationPublicKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key_hex: String,
}

/// Entry kind returned by Dormant zero-VM-boot filesystem inspection
/// (`GET /v1/sandboxes/{id}/fs/list`, ADR-020 Stage C).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DormantEntryKind {
    File,
    Dir,
    Symlink,
}

/// Single file/directory/symlink entry inside a `Dormant` sandbox's `dormant_upper/`
/// diff layer, read with 0 VM boot via `mabox` public data-plane APIs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DormantFileEntry {
    pub path: String,
    pub kind: DormantEntryKind,
    #[serde(default)]
    pub size_bytes: u64,
    #[serde(default = "default_file_mode")]
    pub mode: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink_target: Option<String>,
}

const fn default_file_mode() -> u32 {
    0o100_644
}

/// Non-invasive public API client trait for communicating with `mabox`.
pub trait MaboxPublicApiClient: Send + Sync {
    /// Returns the base HTTP endpoint URL (e.g. `http://127.0.0.1:8080`).
    fn endpoint(&self) -> &str;

    /// Returns the `/_mabox/agent/{sandbox}/stdio` WebSocket URL for `mabox acp`.
    fn agent_stdio_ws_url(&self, sandbox_id: &str) -> String {
        let base = self.endpoint().trim_end_matches('/');
        let ws_base = if let Some(rest) = base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            base.to_owned()
        };
        format!("{ws_base}/_mabox/agent/{sandbox_id}/stdio")
    }

    fn create_template(
        &self,
        req: CreateTemplateRequest,
    ) -> BoxFuture<'_, Result<TemplateResponse, MaboxApiError>>;

    fn get_template(
        &self,
        template_id: &str,
    ) -> BoxFuture<'_, Result<TemplateResponse, MaboxApiError>>;

    fn create_sandbox(
        &self,
        req: CreateSandboxRequest,
    ) -> BoxFuture<'_, Result<SandboxResponse, MaboxApiError>>;

    fn exec_command(
        &self,
        req: ExecCommandRequest,
    ) -> BoxFuture<'_, Result<ExecCommandResponse, MaboxApiError>>;

    fn checkpoint_sandbox(
        &self,
        sandbox_id: &str,
        label: &str,
    ) -> BoxFuture<'_, Result<CheckpointResponse, MaboxApiError>>;

    fn promote_sandbox(
        &self,
        sandbox_id: &str,
        req: PromoteSandboxRequest,
    ) -> BoxFuture<'_, Result<PromoteSandboxResponse, MaboxApiError>>;

    fn upsert_service(
        &self,
        req: UpsertServiceRequest,
    ) -> BoxFuture<'_, Result<ServiceResponse, MaboxApiError>>;

    fn get_attestation_public_keys(
        &self,
    ) -> BoxFuture<'_, Result<Vec<AttestationPublicKey>, MaboxApiError>>;

    /// Lists entries under `prefix` in a `Dormant` sandbox's `dormant_upper/`
    /// with **0 VM boot** (`GET /v1/sandboxes/{id}/fs/list`).
    fn list_dormant_upper(
        &self,
        _sandbox_id: &str,
        _prefix: &str,
    ) -> BoxFuture<'_, Result<Vec<DormantFileEntry>, MaboxApiError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Reads raw file bytes from a `Dormant` or `Running` sandbox
    /// (`GET /v1/sandboxes/{id}/fs`).
    fn read_dormant_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> BoxFuture<'_, Result<Vec<u8>, MaboxApiError>> {
        let msg = format!("dormant file read not supported for {sandbox_id}:{path}");
        Box::pin(async move { Err(MaboxApiError::new(Some(501), msg)) })
    }

    /// Writes raw file bytes into a sandbox (`PUT /v1/sandboxes/{id}/fs`),
    /// creating parent directories automatically.
    fn write_sandbox_file(
        &self,
        sandbox_id: &str,
        path: &str,
        _content: &[u8],
    ) -> BoxFuture<'_, Result<(), MaboxApiError>> {
        let msg = format!("sandbox file write not supported for {sandbox_id}:{path}");
        Box::pin(async move { Err(MaboxApiError::new(Some(501), msg)) })
    }

    /// Resolves a harness command (`acp_command`) from `GET /v1/harnesses/{ref}`.
    /// Returns `Ok(None)` when the harness is not registered in `HarnessCatalog`.
    fn resolve_harness_command(
        &self,
        _harness_ref: &str,
    ) -> BoxFuture<'_, Result<Option<Vec<String>>, MaboxApiError>> {
        Box::pin(async { Ok(None) })
    }
}

/// Real HTTP/HTTPS client targeting local `mabox dev` (`http://127.0.0.1:8080`)
/// or cloud `mabox-control-server`.
#[derive(Clone, Debug)]
pub struct HttpMaboxPublicApiClient {
    endpoint: String,
    tenant: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl HttpMaboxPublicApiClient {
    /// Creates a new public API client for `endpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`MaboxApiError`] if the HTTP client fails to initialize.
    pub fn new(
        endpoint: impl Into<String>,
        tenant: impl Into<String>,
        token: Option<String>,
    ) -> Result<Self, MaboxApiError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|err| MaboxApiError::new(None, format!("reqwest init failed: {err}")))?;
        Ok(Self {
            endpoint: endpoint.into().trim_end_matches('/').to_owned(),
            tenant: tenant.into(),
            token: token.filter(|t| !t.trim().is_empty()),
            http,
        })
    }

    async fn send_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, MaboxApiError> {
        let url = format!("{}{path}", self.endpoint);
        let mut req = self
            .http
            .request(method, &url)
            .header("accept", "application/json")
            .header("x-mabox-tenant", &self.tenant);
        if let Some(tok) = &self.token {
            req = req.header("authorization", format!("Bearer {tok}"));
        }
        if let Some(payload) = body {
            let bytes = serde_json::to_vec(payload)
                .map_err(|e| MaboxApiError::new(None, format!("serialize {path}: {e}")))?;
            req = req.header("content-type", "application/json").body(bytes);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| MaboxApiError::new(None, format!("HTTP {url} failed: {e}")))?;
        let status = resp.status().as_u16();
        let resp_bytes = resp
            .bytes()
            .await
            .map_err(|e| MaboxApiError::new(Some(status), format!("read body {url}: {e}")))?;
        if !(200..300).contains(&status) {
            let msg = String::from_utf8_lossy(&resp_bytes).trim().to_owned();
            return Err(MaboxApiError::new(
                Some(status),
                if msg.is_empty() {
                    format!("HTTP {status}")
                } else {
                    msg
                },
            ));
        }
        serde_json::from_slice(&resp_bytes)
            .map_err(|e| MaboxApiError::new(Some(status), format!("decode JSON {url}: {e}")))
    }

    async fn get_sandbox_record(&self, sandbox_id: &str) -> Result<Value, MaboxApiError> {
        let payload = json!({
            "op": "get",
            "tenant": self.tenant,
            "sandbox": sandbox_id,
        });
        self.send_json(reqwest::Method::POST, "/v1/command", Some(&payload))
            .await
    }

    async fn wait_for_sandbox_observed(
        &self,
        sandbox_id: &str,
        expected: &str,
    ) -> Result<Value, MaboxApiError> {
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(SANDBOX_STATE_WAIT_TIMEOUT_MS);
        loop {
            let record = self.get_sandbox_record(sandbox_id).await?;
            let observed = record["observed"].as_str().unwrap_or("Unknown");
            if observed == expected {
                return Ok(record);
            }
            if observed == "Failed" {
                return Err(MaboxApiError::new(
                    Some(500),
                    format!("sandbox {sandbox_id} entered Failed while waiting for {expected}"),
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(MaboxApiError::new(
                    Some(504),
                    format!(
                        "timed out waiting for sandbox {sandbox_id} to reach {expected} (observed={observed})"
                    ),
                ));
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }
}

impl MaboxPublicApiClient for HttpMaboxPublicApiClient {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn create_template(
        &self,
        req: CreateTemplateRequest,
    ) -> BoxFuture<'_, Result<TemplateResponse, MaboxApiError>> {
        Box::pin(async move {
            let payload = json!({
                "tenant": self.tenant,
                "template_id": req.template_id,
                "spec": {
                    "base_image": req.base_image,
                    "base_template_id": req.base_template_id,
                    "isolation_class": req.isolation_class,
                    "steps": req.steps,
                    "build_network_allowed_hosts": req.build_network_allowed_hosts,
                    "bake_snapshot": req.bake_snapshot,
                    "labels": req.labels,
                }
            });
            let raw: Value = self
                .send_json(reqwest::Method::POST, "/v1/templates", Some(&payload))
                .await?;
            let tmpl = raw.get("template").unwrap_or(&raw);
            Ok(TemplateResponse {
                template_id: tmpl["template_id"]
                    .as_str()
                    .unwrap_or(&req.template_id)
                    .to_owned(),
                status: tmpl["status"].as_str().unwrap_or("ready").to_owned(),
                base_template_id: tmpl["base_template_id"]
                    .as_str()
                    .map(str::to_owned)
                    .or(req.base_template_id),
                rootfs_digest: tmpl["rootfs_digest"].as_str().map(str::to_owned),
                golden_snapshot_cas: extract_golden_snapshot_ref(tmpl),
            })
        })
    }

    fn get_template(
        &self,
        template_id: &str,
    ) -> BoxFuture<'_, Result<TemplateResponse, MaboxApiError>> {
        let tid = template_id.to_owned();
        Box::pin(async move {
            let path = format!("/v1/templates/{tid}?tenant={}", self.tenant);
            let raw: Value = self
                .send_json::<Value, Value>(reqwest::Method::GET, &path, None)
                .await?;
            let tmpl = raw.get("template").unwrap_or(&raw);
            Ok(TemplateResponse {
                template_id: tmpl["template_id"].as_str().unwrap_or(&tid).to_owned(),
                status: tmpl["status"].as_str().unwrap_or("ready").to_owned(),
                base_template_id: tmpl["base_template_id"].as_str().map(str::to_owned),
                rootfs_digest: tmpl["rootfs_digest"].as_str().map(str::to_owned),
                golden_snapshot_cas: extract_golden_snapshot_ref(tmpl),
            })
        })
    }

    #[allow(clippy::too_many_lines)]
    fn create_sandbox(
        &self,
        req: CreateSandboxRequest,
    ) -> BoxFuture<'_, Result<SandboxResponse, MaboxApiError>> {
        Box::pin(async move {
            let secrets: Vec<Value> = req
                .policy
                .secrets
                .iter()
                .map(|(env_name, spec)| {
                    json!({
                        "env_name": env_name,
                        "secret_ref": spec.secret_ref,
                        "allowed_hosts": spec.hosts,
                    })
                })
                .collect();

            let template_trimmed = req.template_id.trim();
            let use_registered_template = !template_trimmed.is_empty()
                && !template_trimmed.starts_with('/')
                && !template_trimmed.starts_with("cas://")
                && !template_trimmed.starts_with("local://");
            let image_ref = if template_trimmed.is_empty() || use_registered_template {
                "/rootfs.ext4".to_owned()
            } else {
                template_trimmed.to_owned()
            };

            let mut policy_obj = serde_json::Map::new();
            if let Some(harness) = req.harness.as_deref().filter(|s| !s.trim().is_empty()) {
                policy_obj.insert("harness".to_owned(), json!(harness));
            }
            if use_registered_template {
                policy_obj.insert("template".to_owned(), json!(template_trimmed));
            }
            policy_obj.insert(
                "isolation".to_owned(),
                json!({ "min_class": req.policy.min_isolation }),
            );
            policy_obj.insert(
                "network".to_owned(),
                json!({
                    "default_ingress": "Deny",
                    "default_egress": "Deny",
                    "allowed_hosts": req.policy.allow_hosts,
                }),
            );
            if !secrets.is_empty() {
                policy_obj.insert("secrets".to_owned(), Value::Array(secrets));
            }
            if !req.labels.is_empty() {
                policy_obj.insert("labels".to_owned(), json!(req.labels));
            }

            let mut create_obj = serde_json::Map::new();
            create_obj.insert("op".to_owned(), json!("create"));
            create_obj.insert("tenant".to_owned(), json!(self.tenant));
            create_obj.insert("sandbox".to_owned(), json!(req.sandbox_id));
            create_obj.insert(
                "spec".to_owned(),
                json!({
                    "image_ref": image_ref,
                    "vcpu_count": 1,
                    "memory_mib": 512,
                    "renewal_window_ms": 30_000,
                }),
            );
            create_obj.insert("policy".to_owned(), Value::Object(policy_obj));
            create_obj.insert(
                "idempotency_key".to_owned(),
                json!(next_idempotency_key("create", &req.sandbox_id)),
            );
            create_obj.insert("now_unix_ms".to_owned(), json!(unix_now_ms()));
            if use_registered_template {
                create_obj.insert("template".to_owned(), json!(template_trimmed));
            }
            if !req.labels.is_empty() {
                create_obj.insert("labels".to_owned(), json!(req.labels));
            }

            let created: Value = self
                .send_json(
                    reqwest::Method::POST,
                    "/v1/command",
                    Some(&Value::Object(create_obj)),
                )
                .await?;
            let rev = created
                .pointer("/sandbox/revision")
                .and_then(Value::as_u64)
                .unwrap_or(1);

            let assign_payload = json!({
                "op": "assign",
                "tenant": self.tenant,
                "sandbox": req.sandbox_id,
                "node_id": "auto",
                "expected_revision": rev,
                "idempotency_key": next_idempotency_key("assign", &req.sandbox_id),
            });
            let _assigned: Value = self
                .send_json(reqwest::Method::POST, "/v1/command", Some(&assign_payload))
                .await?;

            let running = self
                .wait_for_sandbox_observed(&req.sandbox_id, "Running")
                .await?;
            let status = running["observed"]
                .as_str()
                .unwrap_or("Running")
                .to_ascii_lowercase();
            Ok(SandboxResponse {
                sandbox_id: req.sandbox_id,
                template_id: req.template_id,
                harness: req.harness,
                isolation_class: req.policy.min_isolation,
                status,
            })
        })
    }

    fn exec_command(
        &self,
        req: ExecCommandRequest,
    ) -> BoxFuture<'_, Result<ExecCommandResponse, MaboxApiError>> {
        Box::pin(async move {
            let Some((program, args)) = req.command.split_first() else {
                return Err(MaboxApiError::new(
                    Some(400),
                    "exec command must specify a non-empty program",
                ));
            };
            let wait_ms = req.timeout_ms.unwrap_or(60_000).clamp(1_000, 120_000);
            let request_id = next_request_seq();
            let mut body_obj = serde_json::Map::new();
            body_obj.insert("tenant".to_owned(), json!(self.tenant));
            body_obj.insert("sandbox".to_owned(), json!(req.sandbox_id));
            body_obj.insert(
                "idempotency_key".to_owned(),
                json!(next_idempotency_key("exec", &req.sandbox_id)),
            );
            body_obj.insert("request_id".to_owned(), json!(request_id));
            body_obj.insert("program".to_owned(), json!(program));
            body_obj.insert("args".to_owned(), json!(args));
            if let Some(cwd) = req.cwd {
                body_obj.insert("cwd".to_owned(), json!(cwd));
            }
            if let Some(timeout_ms) = req.timeout_ms {
                body_obj.insert("timeout_ms".to_owned(), json!(timeout_ms));
            }

            let path = format!("/v1/exec?wait_ms={wait_ms}");
            let raw: Value = self
                .send_json(reqwest::Method::POST, &path, Some(&Value::Object(body_obj)))
                .await?;
            parse_exec_response(&raw)
        })
    }

    fn checkpoint_sandbox(
        &self,
        sandbox_id: &str,
        label: &str,
    ) -> BoxFuture<'_, Result<CheckpointResponse, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let lbl = label.to_owned();
        Box::pin(async move {
            let latest = self.get_sandbox_record(&sb).await?;
            if latest["observed"].as_str() == Some("Paused")
                && let Some(existing_cp) = latest
                    .pointer("/checkpoint/checkpoint_id")
                    .and_then(Value::as_str)
            {
                return Ok(CheckpointResponse {
                    checkpoint_id: existing_cp.to_owned(),
                    sandbox_id: sb,
                    cas_digest: latest
                        .pointer("/checkpoint/cas_digest")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                });
            }

            let rev = latest["revision"].as_u64().ok_or_else(|| {
                MaboxApiError::new(
                    Some(502),
                    format!("sandbox {sb} record missing revision before pause"),
                )
            })?;
            let cp_id = sanitize_checkpoint_id(&lbl, &sb);
            let payload = json!({
                "op": "pause",
                "tenant": self.tenant,
                "sandbox": sb,
                "expected_revision": rev,
                "idempotency_key": next_idempotency_key("pause", &sb),
                "checkpoint_id": cp_id,
            });
            let _pause_resp: Value = self
                .send_json(reqwest::Method::POST, "/v1/command", Some(&payload))
                .await?;
            let updated = self.wait_for_sandbox_observed(&sb, "Paused").await?;
            let actual_cp_id = updated
                .pointer("/checkpoint/checkpoint_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    MaboxApiError::new(
                        Some(502),
                        format!("sandbox {sb} paused without checkpoint_id"),
                    )
                })?
                .to_owned();
            Ok(CheckpointResponse {
                checkpoint_id: actual_cp_id,
                sandbox_id: sb,
                cas_digest: updated
                    .pointer("/checkpoint/cas_digest")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        })
    }

    fn promote_sandbox(
        &self,
        sandbox_id: &str,
        req: PromoteSandboxRequest,
    ) -> BoxFuture<'_, Result<PromoteSandboxResponse, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        Box::pin(async move {
            let mut body_obj = serde_json::Map::new();
            body_obj.insert("tenant".to_owned(), json!(self.tenant));
            body_obj.insert("service_id".to_owned(), json!(req.service_id));
            body_obj.insert("mode".to_owned(), json!(req.mode));
            if req.canary_weight_pct < 100 {
                body_obj.insert("canary_percent".to_owned(), json!(req.canary_weight_pct));
            }
            if let Some(domain) = req.domain.as_deref().filter(|d| !d.trim().is_empty()) {
                body_obj.insert("domains".to_owned(), json!([domain]));
            }
            body_obj.insert("min_isolation".to_owned(), json!(req.min_isolation));

            let path = format!(
                "/v1/sandboxes/{sb}/promote?tenant={}",
                encode_query_component(&self.tenant)
            );
            let raw: Value = self
                .send_json(reqwest::Method::POST, &path, Some(&Value::Object(body_obj)))
                .await?;
            parse_promote_response(&raw, &req)
        })
    }

    fn upsert_service(
        &self,
        req: UpsertServiceRequest,
    ) -> BoxFuture<'_, Result<ServiceResponse, MaboxApiError>> {
        Box::pin(async move {
            let payload = json!({
                "tenant": self.tenant,
                "service_id": req.service_id,
                "domains": [req.domain],
                "default_isolation": {
                    "min_class": req.min_isolation,
                },
                "revision": {
                    "revision_id": req.revision_id,
                    "template_id": req.template_id,
                    "port": req.port,
                    "health_check": {
                        "kind": "tcp",
                        "port": req.port,
                    },
                    "scaling": {
                        "min_replicas": req.min_replicas,
                        "max_replicas": req.max_replicas,
                        "scale_to_zero_mode": req.scale_to_zero_mode,
                    },
                    "policy": {
                        "template": req.template_id,
                        "isolation": {
                            "min_class": req.min_isolation,
                        },
                        "network": {
                            "default_ingress": "Deny",
                            "default_egress": "Deny",
                            "allowed_hosts": req.policy.allow_hosts,
                        }
                    }
                }
            });
            let raw: Value = self
                .send_json(reqwest::Method::POST, "/v1/services", Some(&payload))
                .await?;
            let service_id = raw
                .pointer("/service/service_id")
                .and_then(Value::as_str)
                .unwrap_or(&req.service_id)
                .to_owned();
            let revision_id = raw
                .pointer("/revision/revision_id")
                .and_then(Value::as_str)
                .unwrap_or(&req.revision_id)
                .to_owned();
            let url = raw
                .pointer("/service/domains/0")
                .and_then(Value::as_str)
                .map(|d| {
                    if d.contains("://") {
                        d.to_owned()
                    } else {
                        format!("https://{d}")
                    }
                })
                .or_else(|| raw["url"].as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("https://{}", req.domain));
            let min_replicas = raw
                .pointer("/revision/scaling/min_replicas")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(req.min_replicas);
            Ok(ServiceResponse {
                service_id,
                revision_id,
                url,
                min_replicas,
                isolation_class: req.min_isolation,
            })
        })
    }

    fn get_attestation_public_keys(
        &self,
    ) -> BoxFuture<'_, Result<Vec<AttestationPublicKey>, MaboxApiError>> {
        Box::pin(async move {
            let raw: Value = self
                .send_json::<Value, Value>(
                    reqwest::Method::GET,
                    "/v1/attestations/public-keys",
                    None,
                )
                .await?;
            parse_attestation_public_keys(&raw)
        })
    }

    fn list_dormant_upper(
        &self,
        sandbox_id: &str,
        prefix: &str,
    ) -> BoxFuture<'_, Result<Vec<DormantFileEntry>, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let root_prefix = normalize_abs_prefix(prefix);
        Box::pin(async move {
            let mut out = Vec::new();
            let mut queue: VecDeque<(String, String, usize)> = VecDeque::new();
            queue.push_back((root_prefix, String::new(), 0));

            while let Some((abs_dir, rel_dir, depth)) = queue.pop_front() {
                if depth > DORMANT_LIST_MAX_DEPTH {
                    return Err(MaboxApiError::new(
                        Some(400),
                        format!("dormant fs traversal exceeded max depth {DORMANT_LIST_MAX_DEPTH}"),
                    ));
                }
                let path = format!(
                    "/v1/sandboxes/{sb}/fs/list?tenant={}&path={}",
                    encode_query_component(&self.tenant),
                    encode_query_component(&abs_dir),
                );
                let raw: Value = self
                    .send_json::<Value, Value>(reqwest::Method::GET, &path, None)
                    .await?;
                let entries_val = raw.get("entries").unwrap_or(&raw);
                let arr = entries_val.as_array().ok_or_else(|| {
                    MaboxApiError::new(
                        Some(502),
                        "decode dormant fs list: expected JSON array in `entries`",
                    )
                })?;

                for item in arr {
                    if let Some(entry) = parse_fs_list_item(item, &rel_dir)? {
                        let is_control_dir =
                            item.get("name").is_some() && entry.kind == DormantEntryKind::Dir;
                        if is_control_dir {
                            let child_abs = if abs_dir == "/" {
                                format!("/{}", entry.path)
                            } else {
                                format!(
                                    "{}/{}",
                                    abs_dir.trim_end_matches('/'),
                                    item["name"].as_str().unwrap_or_default()
                                )
                            };
                            queue.push_back((child_abs, entry.path.clone(), depth + 1));
                        }
                        out.push(entry);
                        if out.len() > DORMANT_LIST_MAX_ENTRIES {
                            return Err(MaboxApiError::new(
                                Some(400),
                                format!(
                                    "dormant fs listing exceeded max entries {DORMANT_LIST_MAX_ENTRIES}"
                                ),
                            ));
                        }
                    }
                }
            }
            Ok(out)
        })
    }

    fn read_dormant_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> BoxFuture<'_, Result<Vec<u8>, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let file_path = path.to_owned();
        Box::pin(async move {
            let url = format!(
                "{}/v1/sandboxes/{sb}/fs?tenant={}&path={}",
                self.endpoint,
                encode_query_component(&self.tenant),
                encode_query_component(&file_path),
            );
            let mut req = self
                .http
                .get(&url)
                .header("accept", "application/octet-stream")
                .header("x-mabox-tenant", &self.tenant);
            if let Some(tok) = &self.token {
                req = req.header("authorization", format!("Bearer {tok}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| MaboxApiError::new(None, format!("HTTP {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| MaboxApiError::new(Some(status), format!("read body {url}: {e}")))?;
            if !(200..300).contains(&status) {
                let msg = String::from_utf8_lossy(&bytes).trim().to_owned();
                return Err(MaboxApiError::new(
                    Some(status),
                    if msg.is_empty() {
                        format!("HTTP {status}")
                    } else {
                        msg
                    },
                ));
            }
            Ok(bytes.to_vec())
        })
    }

    fn write_sandbox_file(
        &self,
        sandbox_id: &str,
        path: &str,
        content: &[u8],
    ) -> BoxFuture<'_, Result<(), MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let file_path = path.to_owned();
        let body = content.to_vec();
        Box::pin(async move {
            let url = format!(
                "{}/v1/sandboxes/{sb}/fs?tenant={}&path={}&create_parents=true",
                self.endpoint,
                encode_query_component(&self.tenant),
                encode_query_component(&file_path),
            );
            let mut req = self
                .http
                .put(&url)
                .header("content-type", "application/octet-stream")
                .header("x-mabox-tenant", &self.tenant)
                .body(body);
            if let Some(tok) = &self.token {
                req = req.header("authorization", format!("Bearer {tok}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| MaboxApiError::new(None, format!("HTTP {url} failed: {e}")))?;
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                let bytes = resp.bytes().await.unwrap_or_default();
                let msg = String::from_utf8_lossy(&bytes).trim().to_owned();
                return Err(MaboxApiError::new(
                    Some(status),
                    if msg.is_empty() {
                        format!("HTTP {status}")
                    } else {
                        msg
                    },
                ));
            }
            Ok(())
        })
    }

    fn resolve_harness_command(
        &self,
        harness_ref: &str,
    ) -> BoxFuture<'_, Result<Option<Vec<String>>, MaboxApiError>> {
        let href = harness_ref.to_owned();
        Box::pin(async move {
            let path = format!("/v1/harnesses/{}", encode_query_component(&href));
            match self
                .send_json::<Value, Value>(reqwest::Method::GET, &path, None)
                .await
            {
                Ok(raw) => {
                    let harness = raw.get("harness").unwrap_or(&raw);
                    let cmd: Vec<String> = harness
                        .get("acp_command")
                        .and_then(Value::as_array)
                        .map_or_default(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .collect()
                        });
                    Ok((!cmd.is_empty()).then_some(cmd))
                }
                Err(err) if err.status == Some(404) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }
}

fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn unix_now_ms() -> u64 {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(ms).unwrap_or(u64::MAX)
}

fn next_request_seq() -> u64 {
    API_REQUEST_SEQ.fetch_add(1, Ordering::Relaxed)
}

fn next_idempotency_key(prefix: &str, sandbox_id: &str) -> String {
    let seq = next_request_seq();
    let now = unix_now_ms();
    format!("{prefix}-{sandbox_id}-{now}-{seq}")
}

fn sanitize_checkpoint_id(label: &str, sandbox_id: &str) -> String {
    let clean: String = label
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                char::from(b)
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    let seq = next_request_seq();
    if trimmed.is_empty() {
        format!("cp-{sandbox_id}-{seq}")
    } else {
        format!("cp-{trimmed}-{seq}")
    }
}

fn normalize_abs_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        "/".to_owned()
    } else if trimmed.starts_with('/') {
        trimmed.trim_end_matches('/').to_owned()
    } else {
        format!("/{}", trimmed.trim_end_matches('/'))
    }
}

fn extract_golden_snapshot_ref(tmpl: &Value) -> Option<String> {
    if let Some(s) = tmpl["golden_snapshot_digest"]
        .as_str()
        .or_else(|| tmpl["golden_snapshot_cas"].as_str())
        .filter(|s| !s.is_empty())
    {
        return Some(s.to_owned());
    }
    let gs = tmpl.get("golden_snapshot")?;
    let source = gs["source_sandbox"].as_str()?;
    let cp = gs["checkpoint_id"].as_str()?;
    if source.is_empty() || cp.is_empty() {
        None
    } else {
        Some(format!("{source}/{cp}"))
    }
}

fn decode_output_stream(val: Option<&Value>) -> String {
    let Some(v) = val else {
        return String::new();
    };
    if let Some(s) = v.as_str() {
        return s.to_owned();
    }
    if let Some(arr) = v.as_array() {
        let mut bytes = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(n) = item.as_u64().and_then(|n| u8::try_from(n).ok()) {
                bytes.push(n);
            }
        }
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    String::new()
}

fn parse_control_attestation(val: &Value) -> Option<ExecutionAttestation> {
    if let Some(payload) = val.get("payload").and_then(Value::as_object) {
        let key_id = val["key_id"].as_str()?.to_owned();
        let algorithm = val["algorithm"].as_str().unwrap_or("ed25519").to_owned();
        let payload_sha256 = val["payload_sha256"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let signature_hex = if let Some(b64) = val["signature_base64"].as_str() {
            base64_decode(b64).ok().map(|bytes| hex_encode(&bytes))?
        } else {
            val["signature_hex"].as_str()?.to_owned()
        };
        let template_digest = payload
            .get("template_digest")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let harness_digest = payload
            .get("harness_digest")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let input_checkpoint = payload
            .get("input_checkpoint_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let output_checkpoint = payload
            .get("output_checkpoint_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let egress_hosts = payload
            .get("egress_hosts_observed")
            .and_then(Value::as_array)
            .map_or_default(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            });
        let exit_code = payload
            .get("exit_code")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok())
            .unwrap_or(0);
        let issued_at_ms = payload
            .get("finished_at_unix_ms")
            .and_then(Value::as_u64)
            .or_else(|| payload.get("started_at_unix_ms").and_then(Value::as_u64))
            .unwrap_or(0);
        return Some(ExecutionAttestation {
            attestation_id: payload_sha256,
            key_id,
            algorithm,
            template_digest,
            harness_digest,
            input_checkpoint,
            output_checkpoint,
            egress_hosts,
            exit_code,
            signature_hex,
            issued_at_ms,
        });
    }
    serde_json::from_value::<ExecutionAttestation>(val.clone()).ok()
}

fn parse_exec_response(raw: &Value) -> Result<ExecCommandResponse, MaboxApiError> {
    let result_obj = raw.get("result").filter(|v| !v.is_null());
    let phase = raw.get("phase").and_then(Value::as_str);
    if result_obj.is_none()
        && let Some(p) = phase
        && !matches!(p, "Succeeded" | "succeeded")
    {
        return Err(MaboxApiError::new(
            Some(502),
            format!("exec operation did not complete with result (phase={p})"),
        ));
    }
    let container = result_obj.unwrap_or(raw);
    if let Some(err_msg) = container.get("error").and_then(Value::as_str)
        && !err_msg.is_empty()
        && container.get("exit_code").and_then(Value::as_i64).is_none()
    {
        return Err(MaboxApiError::new(Some(502), err_msg));
    }
    let exit_code_i64 = container
        .get("exit_code")
        .and_then(Value::as_i64)
        .ok_or_else(|| {
            MaboxApiError::new(
                Some(502),
                "exec response missing `exit_code` (nested `result.exit_code` or top-level)",
            )
        })?;
    let exit_code = i32::try_from(exit_code_i64).unwrap_or(1);
    let stdout = decode_output_stream(container.get("stdout"));
    let stderr = decode_output_stream(container.get("stderr"));
    let attestation = container
        .get("attestation")
        .filter(|v| !v.is_null())
        .and_then(parse_control_attestation);

    Ok(ExecCommandResponse {
        exit_code,
        stdout,
        stderr,
        attestation,
    })
}

fn parse_promote_response(
    raw: &Value,
    req: &PromoteSandboxRequest,
) -> Result<PromoteSandboxResponse, MaboxApiError> {
    let service_id = raw
        .pointer("/service/service_id")
        .and_then(Value::as_str)
        .or_else(|| raw["service_id"].as_str())
        .unwrap_or(&req.service_id)
        .to_owned();
    let revision_id = raw
        .pointer("/revision/revision_id")
        .and_then(Value::as_str)
        .or_else(|| raw["revision_id"].as_str())
        .ok_or_else(|| {
            MaboxApiError::new(Some(502), "promote response missing `revision.revision_id`")
        })?
        .to_owned();
    let url = raw
        .pointer("/service/domains/0")
        .and_then(Value::as_str)
        .map(|d| {
            if d.contains("://") {
                d.to_owned()
            } else {
                format!("https://{d}")
            }
        })
        .or_else(|| raw["url"].as_str().map(str::to_owned))
        .unwrap_or_else(|| {
            req.domain.as_ref().map_or_else(
                || format!("https://{service_id}.mabox.local"),
                |d| format!("https://{d}"),
            )
        });
    let traffic_weight_pct = raw
        .pointer("/service/traffic")
        .and_then(Value::as_array)
        .and_then(|entries| {
            entries.iter().find_map(|entry| {
                let rev = entry.get("revision_id").and_then(Value::as_str)?;
                if rev == revision_id {
                    entry
                        .get("weight")
                        .and_then(Value::as_u64)
                        .and_then(|w| u8::try_from(w).ok())
                } else {
                    None
                }
            })
        })
        .or_else(|| {
            raw.get("traffic_weight_pct")
                .and_then(Value::as_u64)
                .and_then(|w| u8::try_from(w).ok())
        })
        .unwrap_or(req.canary_weight_pct);
    let artifact_cas_digest = raw
        .pointer("/distill/bundle_cas_digest")
        .and_then(Value::as_str)
        .or_else(|| raw["artifact_cas_digest"].as_str())
        .map(str::to_owned);
    let checkpoint_id = raw
        .pointer("/checkpoint/checkpoint_id")
        .and_then(Value::as_str)
        .or_else(|| raw["checkpoint_id"].as_str())
        .map(str::to_owned);
    let mode = raw
        .get("mode")
        .and_then(|v| serde_json::from_value::<PromoteMode>(v.clone()).ok())
        .unwrap_or(req.mode);

    Ok(PromoteSandboxResponse {
        service_id,
        revision_id,
        mode,
        url,
        traffic_weight_pct,
        artifact_cas_digest,
        checkpoint_id,
    })
}

fn parse_attestation_public_keys(raw: &Value) -> Result<Vec<AttestationPublicKey>, MaboxApiError> {
    let keys_val = raw.get("keys").unwrap_or(raw);
    let arr = keys_val.as_array().ok_or_else(|| {
        MaboxApiError::new(
            Some(502),
            "decode attestation public keys: expected JSON array",
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let key_id = item
            .get("key_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                MaboxApiError::new(Some(502), "decode attestation public key: missing `key_id`")
            })?
            .to_owned();
        let algorithm = item
            .get("algorithm")
            .and_then(Value::as_str)
            .unwrap_or("ed25519")
            .to_owned();
        let public_key_hex = if let Some(b64) =
            item.get("public_key_base64").and_then(Value::as_str)
        {
            let bytes = base64_decode(b64).map_err(|e| {
                MaboxApiError::new(
                    Some(502),
                    format!("decode attestation public key base64 for {key_id}: {e}"),
                )
            })?;
            hex_encode(&bytes)
        } else if let Some(hex) = item.get("public_key_hex").and_then(Value::as_str) {
            hex.to_owned()
        } else {
            return Err(MaboxApiError::new(
                Some(502),
                format!(
                    "decode attestation public key {key_id}: missing `public_key_base64` or `public_key_hex`"
                ),
            ));
        };
        out.push(AttestationPublicKey {
            key_id,
            algorithm,
            public_key_hex,
        });
    }
    Ok(out)
}

fn parse_fs_list_item(
    item: &Value,
    rel_dir: &str,
) -> Result<Option<DormantFileEntry>, MaboxApiError> {
    if let Some(name) = item.get("name").and_then(Value::as_str) {
        if name.is_empty() || name == "." || name == ".." {
            return Ok(None);
        }
        let is_dir = item.get("is_dir").and_then(Value::as_bool).unwrap_or(false);
        let size_bytes = item.get("size_bytes").and_then(Value::as_u64).unwrap_or(0);
        let mode = item
            .get("mode")
            .and_then(Value::as_u64)
            .and_then(|m| u32::try_from(m).ok())
            .unwrap_or_else(|| {
                if is_dir {
                    0o040_755
                } else {
                    default_file_mode()
                }
            });
        let rel_path = if rel_dir.is_empty() {
            name.to_owned()
        } else {
            format!("{rel_dir}/{name}")
        };
        return Ok(Some(DormantFileEntry {
            path: rel_path,
            kind: if is_dir {
                DormantEntryKind::Dir
            } else {
                DormantEntryKind::File
            },
            size_bytes,
            mode,
            symlink_target: None,
        }));
    }
    let legacy: DormantFileEntry = serde_json::from_value(item.clone())
        .map_err(|e| MaboxApiError::new(Some(502), format!("decode dormant fs entry: {e}")))?;
    Ok(Some(legacy))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let mut vals = [0_u8; 4];
        let mut pad = 0_usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(format!("invalid base64 byte: {b}")),
                };
            }
        }
        if pad > 2 {
            return Err("invalid base64 padding".to_owned());
        }
        let n = (u32::from(vals[0]) << 18)
            | (u32::from(vals[1]) << 12)
            | (u32::from(vals[2]) << 6)
            | u32::from(vals[3]);
        out.push(((n >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if pad == 0 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        PromoteMode, PromoteSandboxRequest, parse_attestation_public_keys, parse_exec_response,
        parse_fs_list_item, parse_promote_response,
    };
    use crate::config::IsolationFloor;
    use crate::mabox_api::DormantEntryKind;

    #[test]
    fn parses_real_control_server_exec_and_attestation_response() {
        let raw = json!({
            "operation_id": "dexec-9",
            "phase": "Succeeded",
            "result": {
                "operation_id": "dexec-9",
                "request_id": 2,
                "stdout": [80, 65, 83, 83, 10],
                "stderr": [],
                "exit_code": 0,
                "error": null,
                "attestation": {
                    "key_id": "ed25519-k1",
                    "algorithm": "ed25519",
                    "payload": {
                        "schema_version": 1,
                        "kind": "exec",
                        "template_digest": "/rootfs.ext4",
                        "harness_digest": null,
                        "input_checkpoint_id": "cp-in",
                        "output_checkpoint_id": null,
                        "egress_hosts_observed": ["api.example.com"],
                        "exit_code": 0,
                        "started_at_unix_ms": 1000,
                        "finished_at_unix_ms": 1007
                    },
                    "payload_sha256": "deadbeef",
                    "signature_base64": "AQIDBA=="
                }
            }
        });
        let resp = parse_exec_response(&raw).expect("parse exec");
        assert_eq!(resp.exit_code, 0);
        assert_eq!(resp.stdout, "PASS\n");
        let att = resp.attestation.expect("attestation parsed");
        assert_eq!(att.attestation_id, "deadbeef");
        assert_eq!(att.key_id, "ed25519-k1");
        assert_eq!(att.signature_hex, "01020304");
        assert_eq!(att.egress_hosts, vec!["api.example.com"]);
        assert_eq!(att.issued_at_ms, 1007);
    }

    #[test]
    fn parses_real_control_server_promote_canary_and_isolate_response() {
        let req = PromoteSandboxRequest {
            mode: PromoteMode::Service,
            service_id: "toy-svc".to_owned(),
            domain: Some("toy-svc.preview.mabox.local".to_owned()),
            min_isolation: IsolationFloor::MicroVm,
            canary_weight_pct: 10,
            manifest: None,
            static_assets_only: false,
        };
        let raw = json!({
            "mode": "service",
            "service": {
                "service_id": "toy-svc",
                "domains": ["toy-svc.default.preview.mabox.local"],
                "traffic": [
                    {"revision_id": "rev-1", "weight": 90},
                    {"revision_id": "rev-2", "weight": 10}
                ]
            },
            "revision": { "revision_id": "rev-2" },
            "checkpoint": { "checkpoint_id": "promote-rev-2" }
        });
        let parsed = parse_promote_response(&raw, &req).expect("parse promote");
        assert_eq!(parsed.revision_id, "rev-2");
        assert_eq!(parsed.traffic_weight_pct, 10);
        assert_eq!(parsed.url, "https://toy-svc.default.preview.mabox.local");
        assert_eq!(parsed.checkpoint_id.as_deref(), Some("promote-rev-2"));
    }

    #[test]
    fn parses_real_control_server_attestation_public_keys_base64() {
        let raw = json!({
            "keys": [{
                "key_id": "ed25519-abc",
                "algorithm": "ed25519",
                "public_key_base64": "AQIDBA=="
            }]
        });
        let keys = parse_attestation_public_keys(&raw).expect("parse keys");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id, "ed25519-abc");
        assert_eq!(keys[0].public_key_hex, "01020304");
    }

    #[test]
    fn parses_real_control_server_fs_list_items() {
        let file = json!({"name": "calc.sh", "is_dir": false, "is_file": true, "size_bytes": 42, "mode": 33261});
        let parsed = parse_fs_list_item(&file, "src")
            .expect("parse")
            .expect("entry");
        assert_eq!(parsed.path, "src/calc.sh");
        assert_eq!(parsed.kind, DormantEntryKind::File);
        assert_eq!(parsed.size_bytes, 42);
        assert_eq!(parsed.mode, 33261);
    }
}
