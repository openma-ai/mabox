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

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{IsolationFloor, SecretSpec};
use crate::distill::OutputManifest;
use crate::domain::ExecutionAttestation;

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

    /// Reads raw file bytes from a `Dormant` sandbox with **0 VM boot**
    /// (`GET /v1/sandboxes/{id}/fs`).
    fn read_dormant_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> BoxFuture<'_, Result<Vec<u8>, MaboxApiError>> {
        let msg = format!("dormant file read not supported for {sandbox_id}:{path}");
        Box::pin(async move { Err(MaboxApiError::new(Some(501), msg)) })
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
                golden_snapshot_cas: tmpl["golden_snapshot_digest"]
                    .as_str()
                    .or_else(|| tmpl["golden_snapshot_cas"].as_str())
                    .map(str::to_owned),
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
                golden_snapshot_cas: tmpl["golden_snapshot_digest"]
                    .as_str()
                    .or_else(|| tmpl["golden_snapshot_cas"].as_str())
                    .map(str::to_owned),
            })
        })
    }

    fn create_sandbox(
        &self,
        req: CreateSandboxRequest,
    ) -> BoxFuture<'_, Result<SandboxResponse, MaboxApiError>> {
        Box::pin(async move {
            let secrets: Vec<Value> = req
                .policy
                .secrets
                .iter()
                .map(|(name, spec)| {
                    json!({
                        "name": name,
                        "source_ref": spec.secret_ref,
                        "allowed_hosts": spec.hosts,
                    })
                })
                .collect();
            let payload = json!({
                "op": "create",
                "tenant": self.tenant,
                "sandbox": req.sandbox_id,
                "template": req.template_id,
                "policy": {
                    "harness": req.harness,
                    "min_isolation": req.policy.min_isolation,
                    "network": {
                        "default_ingress": "deny",
                        "default_egress": "deny",
                        "allowed_hosts": req.policy.allow_hosts,
                    },
                    "secrets": secrets,
                    "labels": req.labels,
                }
            });
            let _resp: Value = self
                .send_json(reqwest::Method::POST, "/v1/command", Some(&payload))
                .await?;
            Ok(SandboxResponse {
                sandbox_id: req.sandbox_id,
                template_id: req.template_id,
                harness: req.harness,
                isolation_class: req.policy.min_isolation,
                status: "running".to_owned(),
            })
        })
    }

    fn exec_command(
        &self,
        req: ExecCommandRequest,
    ) -> BoxFuture<'_, Result<ExecCommandResponse, MaboxApiError>> {
        Box::pin(async move {
            let payload = json!({
                "tenant": self.tenant,
                "sandbox": req.sandbox_id,
                "command": req.command,
                "cwd": req.cwd,
                "timeout_ms": req.timeout_ms,
                "wait_ms": req.timeout_ms.unwrap_or(60_000),
            });
            let raw: Value = self
                .send_json(reqwest::Method::POST, "/v1/exec", Some(&payload))
                .await?;
            let exit_code = i32::try_from(raw["exit_code"].as_i64().unwrap_or(0)).unwrap_or(1);
            let stdout = raw["stdout"].as_str().unwrap_or_default().to_owned();
            let stderr = raw["stderr"].as_str().unwrap_or_default().to_owned();
            let attestation = raw
                .get("attestation")
                .and_then(|v| serde_json::from_value::<ExecutionAttestation>(v.clone()).ok());
            Ok(ExecCommandResponse {
                exit_code,
                stdout,
                stderr,
                attestation,
            })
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
            let payload = json!({
                "op": "pause",
                "tenant": self.tenant,
                "sandbox": sb,
                "label": lbl,
            });
            let raw: Value = self
                .send_json(reqwest::Method::POST, "/v1/command", Some(&payload))
                .await?;
            let cp_id = raw["checkpoint_id"]
                .as_str()
                .map_or_else(|| format!("cp-{sb}"), str::to_owned);
            Ok(CheckpointResponse {
                checkpoint_id: cp_id,
                sandbox_id: sb,
                cas_digest: raw["cas_digest"].as_str().map(str::to_owned),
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
            let path = format!("/v1/sandboxes/{sb}/promote?tenant={}", self.tenant);
            let raw: Value = self
                .send_json(reqwest::Method::POST, &path, Some(&req))
                .await?;
            let revision_id = raw["revision_id"]
                .as_str()
                .map_or_else(|| format!("rev-{sb}"), str::to_owned);
            let url = raw["url"].as_str().map_or_else(
                || {
                    req.domain.clone().map_or_else(
                        || format!("https://{}.mabox.local", req.service_id),
                        |d| format!("https://{d}"),
                    )
                },
                str::to_owned,
            );
            Ok(PromoteSandboxResponse {
                service_id: raw["service_id"]
                    .as_str()
                    .unwrap_or(&req.service_id)
                    .to_owned(),
                revision_id,
                mode: req.mode,
                url,
                traffic_weight_pct: req.canary_weight_pct,
                artifact_cas_digest: raw["artifact_cas_digest"].as_str().map(str::to_owned),
                checkpoint_id: raw["checkpoint_id"].as_str().map(str::to_owned),
            })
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
                "revision": {
                    "revision_id": req.revision_id,
                    "template_id": req.template_id,
                    "checkpoint_id": req.checkpoint_id,
                    "port": req.port,
                    "min_isolation": req.min_isolation,
                    "scaling": {
                        "min_replicas": req.min_replicas,
                        "max_replicas": req.max_replicas,
                        "scale_to_zero_mode": req.scale_to_zero_mode,
                    },
                    "policy": {
                        "network": {
                            "default_ingress": "deny",
                            "default_egress": "deny",
                            "allowed_hosts": req.policy.allow_hosts,
                        }
                    }
                }
            });
            let raw: Value = self
                .send_json(reqwest::Method::POST, "/v1/services", Some(&payload))
                .await?;
            let url = raw["url"]
                .as_str()
                .map_or_else(|| format!("https://{}", req.domain), str::to_owned);
            Ok(ServiceResponse {
                service_id: req.service_id,
                revision_id: req.revision_id,
                url,
                min_replicas: req.min_replicas,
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
            let keys_val = raw.get("keys").unwrap_or(&raw);
            serde_json::from_value(keys_val.clone()).map_err(|e| {
                MaboxApiError::new(None, format!("decode attestation public keys: {e}"))
            })
        })
    }

    fn list_dormant_upper(
        &self,
        sandbox_id: &str,
        prefix: &str,
    ) -> BoxFuture<'_, Result<Vec<DormantFileEntry>, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let pref = prefix.to_owned();
        Box::pin(async move {
            let path = format!(
                "/v1/sandboxes/{sb}/fs/list?tenant={}&path={}",
                encode_query_component(&self.tenant),
                encode_query_component(&pref),
            );
            let raw: Value = self
                .send_json::<Value, Value>(reqwest::Method::GET, &path, None)
                .await?;
            let entries_val = raw.get("entries").unwrap_or(&raw);
            serde_json::from_value(entries_val.clone())
                .map_err(|e| MaboxApiError::new(None, format!("decode dormant fs list: {e}")))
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
