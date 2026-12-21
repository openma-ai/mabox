//! Public control-plane client trait and pure wire DTOs for `mabox-workspace`.
//!
//! `crates/mabox-workspace` NEVER depends on `mabox-control`, `mabox-node`,
//! `mabox-storage`, or `mabox-firecracker`. All communication flows through
//! [`WorkspaceControlClient`], backed by `mabox`'s public HTTP API in
//! production and an in-process mock in unit tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::WorkspaceError;

/// Boxed future helper keeping [`WorkspaceControlClient`] dyn-safe with zero
/// proc-macro dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, WorkspaceError>> + Send + 'a>>;

/// Summary of a sandbox returned by the control plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub tenant: String,
    pub sandbox: String,
    pub observed: String,
    pub revision: u64,
    #[serde(default)]
    pub assigned_node: Option<String>,
    #[serde(default)]
    pub checkpoint_id: Option<String>,
}

/// Declarative mount attached to a workspace sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceMountSpec {
    pub name: String,
    pub source: String,
    pub mount_path: String,
    pub read_only: bool,
    pub kind: String,
    pub write_mode: String,
    pub hide_paths: Vec<String>,
}

/// Secret binding passed to `mabox-proxy` for placeholder injection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceSecretBinding {
    pub env_name: String,
    pub secret_ref: String,
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
}

/// Specification for launching a new workspace sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    pub tenant: String,
    pub sandbox_id: String,
    pub template: Option<String>,
    pub image_ref: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub mounts: Vec<WorkspaceMountSpec>,
    pub allowed_hosts: Vec<String>,
    pub allow_private_ips: bool,
    pub secrets: Vec<WorkspaceSecretBinding>,
    pub idle_evict_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation_class: Option<String>,
}

/// Specification for forking a sandbox from an existing checkpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForkSandboxRequest {
    pub tenant: String,
    pub source_sandbox: String,
    pub child_sandbox: String,
    pub checkpoint_id: String,
    pub policy_override: Option<Value>,
}

/// Execution request inside a running sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub tenant: String,
    pub sandbox_id: String,
    pub command: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub timeout_ms: Option<u64>,
}

/// Execution output returned from a sandbox.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecOutput {
    /// Returns stdout decoded as lossy UTF-8.
    #[must_use]
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Returns stderr decoded as lossy UTF-8.
    #[must_use]
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// Minimal template metadata returned by `GET /v1/templates/{id}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TemplateInfo {
    pub template_id: String,
    pub version: u64,
    pub status: String,
    #[serde(default)]
    pub has_start_cmd: bool,
    #[serde(default)]
    pub spec: Value,
}

/// Abstract public control-plane interface consumed by [`crate::WorkspaceEngine`].
pub trait WorkspaceControlClient: Send + Sync {
    /// Returns true if the control plane `/healthz` endpoint is reachable.
    fn healthz(&self) -> BoxFuture<'_, bool>;

    /// Lists all sandboxes visible to `tenant`.
    fn list_sandboxes<'a>(&'a self, tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>>;

    /// Fetches one sandbox record by ID (`None` if 404).
    fn get_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, Option<SandboxInfo>>;

    /// Creates, assigns, and waits for a sandbox to reach `Running`.
    fn create_and_start_sandbox(&self, request: CreateSandboxRequest)
    -> BoxFuture<'_, SandboxInfo>;

    /// Executes a command inside a running sandbox.
    fn exec(&self, request: ExecRequest) -> BoxFuture<'_, ExecOutput>;

    /// Pauses a running sandbox and commits a durable checkpoint.
    fn pause_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo>;

    /// Resumes a paused sandbox back to `Running`.
    fn resume_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo>;

    /// Forks a child sandbox from a parent's committed checkpoint and waits
    /// until the child reaches `Running`.
    fn fork_sandbox(&self, request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo>;

    /// Restores/rolls back a sandbox to a specific checkpoint ID.
    fn restore_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo>;

    /// Destroys a sandbox and waits until it reaches `Stopped`.
    fn destroy_sandbox<'a>(&'a self, tenant: &'a str, sandbox_id: &'a str) -> BoxFuture<'a, ()>;

    /// Writes raw bytes to a file path inside a running sandbox.
    fn write_guest_file<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, ()>;

    /// Reads raw bytes from a file path inside a running sandbox.
    fn read_guest_file<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
    ) -> BoxFuture<'a, Vec<u8>>;

    /// Inspects a dynamic OCI template (`None` if not found).
    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
    ) -> BoxFuture<'a, Option<TemplateInfo>>;

    /// Re-triggers a template build (refreshing its warm Golden Snapshot).
    fn rebuild_template<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        spec: Value,
    ) -> BoxFuture<'a, TemplateInfo>;
}
