//! Strict public HTTP API client boundary to `mabox-control` (RFC-0005 §3).
//!
//! `mabox-duck` NEVER imports or modifies `mabox-core`, `mabox-control`,
//! `mabox-node`, `mabox-storage`, `mabox-proxy`, or `mabox-vfs`. All sandbox
//! lifecycle and execution calls cross [`MaboxControlClient`] against the real
//! documented `mabox-control` HTTP routes:
//! - `POST /v1/command` (`op`: `"create"` | `"pause"` | `"resume"` | `"fork"` | `"destroy"`)
//! - `GET /v1/sandboxes/{sandbox_id}?tenant={tenant}`
//! - `GET /v1/operation/{operation_id}`
//! - `POST /v1/exec`

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::MaboxDuckConfig;
use crate::mount_plan::{SandboxMountPlan, build_create_sandbox_command};

/// Boxed `Send` future alias used on async traits (avoids proc-macro crate deps).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Error returned when calling `mabox-control`'s public HTTP API.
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
            Some(code) => write!(f, "mabox-control API ({code}): {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for MaboxApiError {}

/// Observed sandbox status returned by `GET /v1/sandboxes/{id}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub sandbox_id: String,
    pub tenant: String,
    pub observed_state: String,
    pub revision: u64,
}

/// Result returned by `POST /v1/exec`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Public HTTP API contract between `mabox-duck` and `mabox-control`.
pub trait MaboxControlClient: Send + Sync {
    /// Ensures a tenant lake/branch sandbox exists and is `Running` (creating or resuming it).
    fn ensure_sandbox_running<'a>(
        &'a self,
        sandbox_id: &'a str,
        cfg: &'a MaboxDuckConfig,
        plan: &'a SandboxMountPlan,
    ) -> BoxFuture<'a, Result<SandboxInfo, MaboxApiError>>;

    /// Pauses an idle tenant sandbox to release 100% of vCPU and RAM.
    fn pause_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, Result<(), MaboxApiError>>;

    /// Forks a child branch sandbox from `source_sandbox_id` via `POST /v1/command`
    /// (`op: "fork"`). Returns `Ok(None)` if the source sandbox has not been
    /// materialized yet (lazy scale-to-zero branch creation).
    fn fork_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        source_sandbox_id: &'a str,
        child_sandbox_id: &'a str,
        now_unix_ms: u64,
    ) -> BoxFuture<'a, Result<Option<SandboxInfo>, MaboxApiError>>;

    /// Executes a command inside a running tenant sandbox via `POST /v1/exec`.
    fn exec_in_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        program: &'a str,
        args: Vec<String>,
        timeout_ms: u64,
    ) -> BoxFuture<'a, Result<SandboxExecOutput, MaboxApiError>>;
}

/// Production HTTP client targeting `mabox-control` (or local `mabox dev`).
#[derive(Clone)]
pub struct HttpMaboxControlClient {
    base_url: String,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

impl HttpMaboxControlClient {
    /// Creates an HTTP client for `base_url` (e.g. `http://127.0.0.1:8080`).
    ///
    /// # Errors
    ///
    /// Returns [`MaboxApiError`] if TLS/HTTP client initialization fails or `base_url` is blank.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, MaboxApiError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_owned();
        if trimmed.is_empty() {
            return Err(MaboxApiError::new(
                None,
                "mabox control base_url must not be empty",
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| MaboxApiError::new(None, format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            base_url: trimmed,
            bearer_token,
            http,
        })
    }

    async fn get_json(&self, path: &str) -> Result<(u16, Value), MaboxApiError> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self.http.get(&url);
        if let Some(tok) = &self.bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| MaboxApiError::new(None, format!("GET {path} failed: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| MaboxApiError::new(Some(status), format!("read body failed: {e}")))?;
        let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
        Ok((status, body))
    }

    async fn post_json(&self, path: &str, payload: &Value) -> Result<(u16, Value), MaboxApiError> {
        let url = format!("{}{path}", self.base_url);
        let mut req = self
            .http
            .post(&url)
            .header("content-type", "application/json")
            .body(payload.to_string());
        if let Some(tok) = &self.bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| MaboxApiError::new(None, format!("POST {path} failed: {e}")))?;
        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| MaboxApiError::new(Some(status), format!("read body failed: {e}")))?;
        let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
        Ok((status, body))
    }

    async fn fetch_sandbox(
        &self,
        tenant: &str,
        sandbox_id: &str,
    ) -> Result<Option<SandboxInfo>, MaboxApiError> {
        let path = format!("/v1/sandboxes/{sandbox_id}?tenant={tenant}");
        let (status, body) = self.get_json(&path).await?;
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(MaboxApiError::new(Some(status), body.to_string()));
        }
        Ok(Some(SandboxInfo {
            sandbox_id: sandbox_id.to_owned(),
            tenant: tenant.to_owned(),
            observed_state: body["observed"]
                .as_str()
                .or_else(|| body["status"].as_str())
                .unwrap_or("Unknown")
                .to_owned(),
            revision: body["revision"].as_u64().unwrap_or(0),
        }))
    }

    async fn wait_operation(&self, op_id: &str) -> Result<(), MaboxApiError> {
        let path = format!("/v1/operation/{op_id}");
        for _ in 0..120 {
            let (status, body) = self.get_json(&path).await?;
            if !(200..300).contains(&status) {
                return Err(MaboxApiError::new(Some(status), body.to_string()));
            }
            match body["status"].as_str().unwrap_or("") {
                "Succeeded" | "succeeded" | "Completed" | "completed" => return Ok(()),
                "Failed" | "failed" | "Cancelled" | "cancelled" => {
                    return Err(MaboxApiError::new(
                        Some(500),
                        format!("mabox operation {op_id} failed: {body}"),
                    ));
                }
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        Err(MaboxApiError::new(
            Some(504),
            format!("timed out waiting for mabox operation {op_id}"),
        ))
    }
}

impl MaboxControlClient for HttpMaboxControlClient {
    fn ensure_sandbox_running<'a>(
        &'a self,
        sandbox_id: &'a str,
        cfg: &'a MaboxDuckConfig,
        plan: &'a SandboxMountPlan,
    ) -> BoxFuture<'a, Result<SandboxInfo, MaboxApiError>> {
        Box::pin(async move {
            if let Some(existing) = self.fetch_sandbox(&plan.tenant, sandbox_id).await? {
                if existing.observed_state.eq_ignore_ascii_case("running") {
                    return Ok(existing);
                }
                if existing.observed_state.eq_ignore_ascii_case("paused") {
                    let payload = json!({
                        "op": "resume",
                        "tenant": plan.tenant,
                        "sandbox": sandbox_id,
                        "expected_revision": existing.revision,
                        "idempotency_key": format!("duck-resume-{sandbox_id}-{}", existing.revision),
                    });
                    let (status, body) = self.post_json("/v1/command", &payload).await?;
                    if !(200..300).contains(&status) {
                        return Err(MaboxApiError::new(Some(status), body.to_string()));
                    }
                    if let Some(op_id) = body["operation_id"].as_str() {
                        self.wait_operation(op_id).await?;
                    }
                    return self
                        .fetch_sandbox(&plan.tenant, sandbox_id)
                        .await?
                        .ok_or_else(|| {
                            MaboxApiError::new(
                                Some(500),
                                format!("sandbox {sandbox_id} missing after resume"),
                            )
                        });
                }
            }

            let idem_key = format!("duck-create-{}-{sandbox_id}", plan.tenant);
            let cmd = build_create_sandbox_command(sandbox_id, &idem_key, 0, cfg, plan);
            let (status, body) = self.post_json("/v1/command", &cmd).await?;
            if !(200..300).contains(&status) {
                return Err(MaboxApiError::new(Some(status), body.to_string()));
            }
            if let Some(op_id) = body["operation_id"].as_str() {
                self.wait_operation(op_id).await?;
            }
            self.fetch_sandbox(&plan.tenant, sandbox_id)
                .await?
                .ok_or_else(|| {
                    MaboxApiError::new(
                        Some(500),
                        format!("sandbox {sandbox_id} missing after create"),
                    )
                })
        })
    }

    fn pause_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, Result<(), MaboxApiError>> {
        Box::pin(async move {
            let Some(existing) = self.fetch_sandbox(tenant, sandbox_id).await? else {
                return Ok(());
            };
            if existing.observed_state.eq_ignore_ascii_case("paused") {
                return Ok(());
            }
            let payload = json!({
                "op": "pause",
                "tenant": tenant,
                "sandbox": sandbox_id,
                "expected_revision": existing.revision,
                "idempotency_key": format!("duck-pause-{sandbox_id}-{checkpoint_id}"),
                "checkpoint_id": checkpoint_id,
            });
            let (status, body) = self.post_json("/v1/command", &payload).await?;
            if !(200..300).contains(&status) {
                return Err(MaboxApiError::new(Some(status), body.to_string()));
            }
            if let Some(op_id) = body["operation_id"].as_str() {
                self.wait_operation(op_id).await?;
            }
            Ok(())
        })
    }

    fn fork_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        source_sandbox_id: &'a str,
        child_sandbox_id: &'a str,
        now_unix_ms: u64,
    ) -> BoxFuture<'a, Result<Option<SandboxInfo>, MaboxApiError>> {
        Box::pin(async move {
            let Some(_source) = self.fetch_sandbox(tenant, source_sandbox_id).await? else {
                return Ok(None);
            };
            let payload = json!({
                "op": "fork",
                "source_tenant": tenant,
                "source_sandbox": source_sandbox_id,
                "child_tenant": tenant,
                "child_sandbox": child_sandbox_id,
                "idempotency_key": format!("duck-fork-{source_sandbox_id}-{child_sandbox_id}"),
                "now_unix_ms": now_unix_ms,
            });
            let (status, body) = self.post_json("/v1/command", &payload).await?;
            if !(200..300).contains(&status) {
                return Err(MaboxApiError::new(Some(status), body.to_string()));
            }
            if let Some(op_id) = body["operation_id"].as_str() {
                self.wait_operation(op_id).await?;
            }
            self.fetch_sandbox(tenant, child_sandbox_id).await
        })
    }

    fn exec_in_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        program: &'a str,
        args: Vec<String>,
        timeout_ms: u64,
    ) -> BoxFuture<'a, Result<SandboxExecOutput, MaboxApiError>> {
        Box::pin(async move {
            let payload = json!({
                "tenant": tenant,
                "sandbox": sandbox_id,
                "program": program,
                "args": args,
                "wait_ms": timeout_ms,
                "timeout_ms": timeout_ms,
            });
            let (status, body) = self.post_json("/v1/exec", &payload).await?;
            if !(200..300).contains(&status) {
                return Err(MaboxApiError::new(Some(status), body.to_string()));
            }
            Ok(SandboxExecOutput {
                exit_code: i32::try_from(body["exit_code"].as_i64().unwrap_or(0)).unwrap_or(1),
                stdout: body["stdout"].as_str().unwrap_or_default().to_owned(),
                stderr: body["stderr"].as_str().unwrap_or_default().to_owned(),
            })
        })
    }
}

/// Deterministic in-memory control client for unit/integration tests and
/// local embedded mode (`mabox-duck-server --mode embedded`).
#[derive(Clone, Default)]
pub struct InMemoryMaboxControlClient {
    inner: Arc<Mutex<InMemoryControlState>>,
}

#[derive(Default)]
struct InMemoryControlState {
    sandboxes: BTreeMap<(String, String), SandboxInfo>,
    wake_calls: u64,
    pause_calls: u64,
    fork_calls: u64,
    fail_next_wake: bool,
}

impl InMemoryMaboxControlClient {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Injects a single simulated wake failure for chaos/liveness testing.
    pub fn set_fail_next_wake(&self, fail: bool) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.fail_next_wake = fail;
        }
    }

    /// Returns total wake/create invocations observed across tests.
    #[must_use]
    pub fn wake_calls(&self) -> u64 {
        self.inner.lock().map_or(0, |g| g.wake_calls)
    }

    /// Returns total pause invocations observed across tests.
    #[must_use]
    pub fn pause_calls(&self) -> u64 {
        self.inner.lock().map_or(0, |g| g.pause_calls)
    }

    /// Returns total `CoW` sandbox fork invocations observed across tests.
    #[must_use]
    pub fn fork_calls(&self) -> u64 {
        self.inner.lock().map_or(0, |g| g.fork_calls)
    }

    /// Returns the observed state of `(tenant, sandbox_id)` if registered.
    #[must_use]
    pub fn sandbox_state(&self, tenant: &str, sandbox_id: &str) -> Option<String> {
        self.inner.lock().ok().and_then(|g| {
            g.sandboxes
                .get(&(tenant.to_owned(), sandbox_id.to_owned()))
                .map(|s| s.observed_state.clone())
        })
    }
}

impl MaboxControlClient for InMemoryMaboxControlClient {
    fn ensure_sandbox_running<'a>(
        &'a self,
        sandbox_id: &'a str,
        _cfg: &'a MaboxDuckConfig,
        plan: &'a SandboxMountPlan,
    ) -> BoxFuture<'a, Result<SandboxInfo, MaboxApiError>> {
        let tenant = plan.tenant.clone();
        let sbx = sandbox_id.to_owned();
        let state_arc = Arc::clone(&self.inner);
        Box::pin(async move {
            let mut guard = state_arc
                .lock()
                .map_err(|_| MaboxApiError::new(Some(500), "in-memory control lock poisoned"))?;
            if guard.fail_next_wake {
                guard.fail_next_wake = false;
                return Err(MaboxApiError::new(
                    Some(503),
                    "injected sandbox wake failure",
                ));
            }
            guard.wake_calls = guard.wake_calls.saturating_add(1);
            let entry = guard
                .sandboxes
                .entry((tenant.clone(), sbx.clone()))
                .or_insert_with(|| SandboxInfo {
                    sandbox_id: sbx,
                    tenant,
                    observed_state: "Paused".to_owned(),
                    revision: 0,
                });
            "Running".clone_into(&mut entry.observed_state);
            entry.revision = entry.revision.saturating_add(1);
            Ok(entry.clone())
        })
    }

    fn pause_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        _checkpoint_id: &'a str,
    ) -> BoxFuture<'a, Result<(), MaboxApiError>> {
        let key = (tenant.to_owned(), sandbox_id.to_owned());
        let state_arc = Arc::clone(&self.inner);
        Box::pin(async move {
            let mut guard = state_arc
                .lock()
                .map_err(|_| MaboxApiError::new(Some(500), "in-memory control lock poisoned"))?;
            guard.pause_calls = guard.pause_calls.saturating_add(1);
            if let Some(entry) = guard.sandboxes.get_mut(&key) {
                "Paused".clone_into(&mut entry.observed_state);
                entry.revision = entry.revision.saturating_add(1);
            }
            Ok(())
        })
    }

    fn fork_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        source_sandbox_id: &'a str,
        child_sandbox_id: &'a str,
        _now_unix_ms: u64,
    ) -> BoxFuture<'a, Result<Option<SandboxInfo>, MaboxApiError>> {
        let src_key = (tenant.to_owned(), source_sandbox_id.to_owned());
        let child_key = (tenant.to_owned(), child_sandbox_id.to_owned());
        let tenant_owned = tenant.to_owned();
        let child_owned = child_sandbox_id.to_owned();
        let state_arc = Arc::clone(&self.inner);
        Box::pin(async move {
            let mut guard = state_arc
                .lock()
                .map_err(|_| MaboxApiError::new(Some(500), "in-memory control lock poisoned"))?;
            if !guard.sandboxes.contains_key(&src_key) {
                return Ok(None);
            }
            guard.fork_calls = guard.fork_calls.saturating_add(1);
            let child = SandboxInfo {
                sandbox_id: child_owned,
                tenant: tenant_owned,
                observed_state: "Paused".to_owned(),
                revision: 1,
            };
            guard.sandboxes.insert(child_key, child.clone());
            Ok(Some(child))
        })
    }

    fn exec_in_sandbox<'a>(
        &'a self,
        _tenant: &'a str,
        _sandbox_id: &'a str,
        _program: &'a str,
        _args: Vec<String>,
        _timeout_ms: u64,
    ) -> BoxFuture<'a, Result<SandboxExecOutput, MaboxApiError>> {
        Box::pin(async {
            Err(MaboxApiError::new(
                Some(501),
                "in-memory control client does not execute remote guest binaries; use HttpMaboxControlClient for SandboxDuckExecutor",
            ))
        })
    }
}
