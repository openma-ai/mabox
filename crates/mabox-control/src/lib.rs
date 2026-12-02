//! Native durable control-plane primitives.
//!
//! The control plane owns intent, fencing, idempotency, and durable metadata.
//! Node agents execute [`NodeCommand`] values and report [`NodeEvent`] values.
//! This crate deliberately has no dependency on Firecracker, Kubernetes, or a
//! particular transport so the same state machine can run in a cloud service
//! or in the single-node mode.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_core::{SandboxId, SandboxSpec, SandboxState};
use serde::{Deserialize, Serialize};
use serde_json::json;

mod lsm_store;
mod normalized_ops;
mod normalized_postgres;
pub use lsm_store::{LsmDurability, LsmStore};
pub use normalized_postgres::NormalizedPostgresStore;

const STATE_VERSION: u32 = 1;

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Tenant-scoped sandbox identity.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SandboxKey {
    pub tenant: String,
    pub sandbox: SandboxId,
}

impl SandboxKey {
    /// Creates a tenant-scoped key.
    ///
    /// # Errors
    ///
    /// Returns an error when the tenant is empty.
    pub fn new(tenant: impl Into<String>, sandbox: SandboxId) -> Result<Self, ControlError> {
        let tenant = tenant.into();
        if tenant.trim().is_empty() {
            return Err(ControlError::InvalidIdentity(
                "tenant must not be empty".into(),
            ));
        }
        Ok(Self { tenant, sandbox })
    }
}

/// Opaque node identity.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NodeId(String);

impl NodeId {
    /// Creates a node identity.
    ///
    /// # Errors
    ///
    /// Returns an error when the node id is empty.
    pub fn new(value: impl Into<String>) -> Result<Self, ControlError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(ControlError::InvalidIdentity(
                "node id must not be empty".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Returns the node identifier as a string slice without allocating.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Client-generated key used to make mutations safe to retry.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    /// Creates an idempotency key.
    ///
    /// # Errors
    ///
    /// Returns an error when the key is empty.
    pub fn new(value: impl Into<String>) -> Result<Self, ControlError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(ControlError::InvalidIdentity(
                "idempotency key must not be empty".into(),
            ));
        }
        Ok(Self(value))
    }

    /// Returns the idempotency key as a string slice without allocating.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Durable reference to a checkpoint manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CheckpointRef {
    pub source_sandbox: String,
    pub checkpoint_id: String,
}

/// State desired by a caller. Observed state is reported by a node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DesiredState {
    Running,
    Paused,
    Stopped,
}

/// Durable operation phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OperationPhase {
    Pending,
    Running,
    Succeeded,
    Failed,
}

/// Native operation kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OperationKind {
    Create,
    Start,
    Pause,
    Resume,
    Snapshot,
    Restore,
    Fork,
    Destroy,
    RenewLease,
    Exec,
}

/// Control-to-node command kind.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NodeCommandKind {
    Start,
    Pause,
    Resume,
    Snapshot { checkpoint_id: String },
    Restore { checkpoint: CheckpointRef },
    Destroy,
}

/// A command carries both runtime generation and assignment fencing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeCommand {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub kind: NodeCommandKind,
}

/// A guest command requested through the native control API.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecRequest {
    pub request_id: u64,
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// A fenced guest command delivered to a node agent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeExecRequest {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub request: ExecRequest,
}

/// Result returned by a node after executing a guest command.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeExecResult {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub request_id: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub error: Option<String>,
}

/// Durable result view returned by the control API.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecRecord {
    pub operation_id: String,
    pub request_id: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
}

/// Runtime specification carried with a node command.
///
/// Durations are represented in milliseconds so this wire type remains
/// stable across JSONL, framed streams, and future RPC adapters.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeSpec {
    pub image_ref: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub hard_ttl_ms: Option<u64>,
    pub lease_ttl_ms: Option<u64>,
    pub renewal_window_ms: u64,
    #[serde(default)]
    pub policy: SandboxPolicy,
}

impl NodeSpec {
    /// Converts a public sandbox specification to the node wire form.
    #[must_use]
    pub fn from_spec(spec: &SandboxSpec) -> Self {
        Self::from_spec_and_policy(spec, SandboxPolicy::default())
    }

    /// Converts a public sandbox specification and policy to node wire form.
    #[must_use]
    pub fn from_spec_and_policy(spec: &SandboxSpec, policy: SandboxPolicy) -> Self {
        Self {
            image_ref: spec.image_ref.clone(),
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            hard_ttl_ms: spec.hard_ttl.map(duration_ms),
            lease_ttl_ms: spec.lease_ttl.map(duration_ms),
            renewal_window_ms: duration_ms(spec.renewal_window),
            policy,
        }
    }

    /// Converts and validates a node wire specification.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the specification is invalid.
    pub fn to_spec(&self) -> Result<SandboxSpec, ControlError> {
        let spec = SandboxSpec {
            image_ref: self.image_ref.clone(),
            vcpu_count: self.vcpu_count,
            memory_mib: self.memory_mib,
            hard_ttl: self.hard_ttl_ms.map(std::time::Duration::from_millis),
            lease_ttl: self.lease_ttl_ms.map(std::time::Duration::from_millis),
            renewal_window: std::time::Duration::from_millis(self.renewal_window_ms),
        };
        spec.validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        Ok(spec)
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// Host-side secret binding injected into guest env as a non-secret placeholder
/// and substituted only by the egress proxy on allowlisted hosts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretBinding {
    pub env_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub placeholder: String,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    pub secret_ref: String,
}

/// Controller-owned semantic policy attached to a sandbox.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// Optional named workload trimming profile resolved against the active
    /// [`ProfileCatalog`] (e.g. `micro-tool`, `coding-agent`, `browser-agent`,
    /// `data-sandbox`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default)]
    pub autopause: AutopausePolicy,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub vaults: Vec<VaultRef>,
    #[serde(default)]
    pub mounts: Vec<MountSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretBinding>,
}

/// Validates a workload runtime profile name (`[a-z0-9_-]`, 1..=64 ASCII chars).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the profile name is empty,
/// too long, or contains disallowed characters.
pub fn validate_profile_name(name: &str) -> Result<(), ControlError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ControlError::InvalidSpec(format!(
            "invalid runtime profile name {name:?}: expected 1..=64 ASCII [a-z0-9_-]"
        )));
    }
    Ok(())
}

fn is_valid_host_pattern(pattern: &str) -> bool {
    if pattern.is_empty()
        || pattern.len() > 253
        || pattern.contains("://")
        || pattern.contains('/')
        || pattern
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return false;
    }
    let host = pattern.strip_prefix("*.").unwrap_or(pattern);
    if host.is_empty() || host.contains('*') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn validate_host_pattern(field: &str, pattern: &str) -> Result<(), ControlError> {
    if !is_valid_host_pattern(pattern) {
        return Err(ControlError::InvalidSpec(format!(
            "invalid {field} host pattern {pattern:?}: expected hostname or *.domain"
        )));
    }
    Ok(())
}

fn is_valid_posix_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn sha256_hex(input: &[u8]) -> String {
    use std::fmt::Write as _;
    let digest = openssl::sha::sha256(input);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn deterministic_secret_placeholder(env_name: &str, secret_ref: &str) -> String {
    let mut material = Vec::with_capacity(32 + env_name.len() + secret_ref.len());
    material.extend_from_slice(b"mabox-secret-placeholder-v1\0");
    material.extend_from_slice(env_name.as_bytes());
    material.push(0);
    material.extend_from_slice(secret_ref.as_bytes());
    let digest = sha256_hex(&material);
    format!("mabox_secret_{}", &digest[..24])
}

impl SandboxPolicy {
    /// Fills any empty [`SecretBinding::placeholder`] fields with deterministic,
    /// non-secret tokens so guests never receive empty placeholders or raw secrets.
    pub fn ensure_secret_placeholders(&mut self) {
        for secret in &mut self.secrets {
            if secret.placeholder.is_empty() {
                secret.placeholder =
                    deterministic_secret_placeholder(&secret.env_name, &secret.secret_ref);
            }
        }
    }

    /// Validates controller-owned policy fields before persistence.
    ///
    /// # Errors
    ///
    /// Returns an error when a policy field is invalid.
    pub fn validate(&self) -> Result<(), ControlError> {
        if let Some(profile) = &self.profile {
            validate_profile_name(profile)?;
        }
        if self.autopause.enabled && self.autopause.idle_ttl_ms == 0 {
            return Err(ControlError::InvalidSpec(
                "autopause idle_ttl_ms must be greater than zero".into(),
            ));
        }
        for rule in &self.network.rules {
            if rule.cidr.trim().is_empty() {
                return Err(ControlError::InvalidSpec(
                    "network rule cidr must not be empty".into(),
                ));
            }
            if rule.port_start > rule.port_end {
                return Err(ControlError::InvalidSpec(
                    "network rule port_start must not exceed port_end".into(),
                ));
            }
        }
        for host in &self.network.allowed_hosts {
            validate_host_pattern("network.allowed_hosts", host)?;
        }
        for host in &self.network.blocked_hosts {
            validate_host_pattern("network.blocked_hosts", host)?;
        }
        validate_secret_bindings(&self.secrets)?;
        validate_mount_specs(&self.mounts)?;
        for vault in &self.vaults {
            if vault.name.trim().is_empty() || !vault.mount_path.starts_with('/') {
                return Err(ControlError::InvalidSpec(
                    "vault name must be set and mount_path must be absolute".into(),
                ));
            }
            if vault.secret_ref.trim().is_empty() {
                return Err(ControlError::InvalidSpec(
                    "vault secret_ref must not be empty".into(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_secret_bindings(secrets: &[SecretBinding]) -> Result<(), ControlError> {
    let mut seen_secret_envs = HashSet::with_capacity(secrets.len());
    for secret in secrets {
        if !is_valid_posix_env_name(&secret.env_name) {
            return Err(ControlError::InvalidSpec(format!(
                "invalid secret env_name {:?}: expected POSIX [A-Za-z_][A-Za-z0-9_]*",
                secret.env_name
            )));
        }
        if !seen_secret_envs.insert(secret.env_name.as_str()) {
            return Err(ControlError::InvalidSpec(format!(
                "duplicate secret env_name {:?}",
                secret.env_name
            )));
        }
        if secret.secret_ref.trim().is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "secret {} secret_ref must not be empty",
                secret.env_name
            )));
        }
        if secret.allowed_hosts.is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "secret {} allowed_hosts must not be empty",
                secret.env_name
            )));
        }
        for host in &secret.allowed_hosts {
            validate_host_pattern("secret.allowed_hosts", host)?;
        }
        if secret
            .placeholder
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(ControlError::InvalidSpec(format!(
                "secret {} placeholder must not contain control characters or whitespace",
                secret.env_name
            )));
        }
    }
    Ok(())
}

fn validate_mount_specs(mounts: &[MountSpec]) -> Result<(), ControlError> {
    for mount in mounts {
        if mount.name.trim().is_empty() || !mount.mount_path.starts_with('/') {
            return Err(ControlError::InvalidSpec(
                "mount name must be set and mount_path must be absolute".into(),
            ));
        }
        if mount.kind != MountKind::Memory && mount.source.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "mount source must not be empty".into(),
            ));
        }
        for hidden in &mount.hide_paths {
            if hidden.trim().is_empty()
                || hidden.chars().any(char::is_control)
                || hidden.split('/').any(|part| part == "..")
            {
                return Err(ControlError::InvalidSpec(format!(
                    "invalid mount hide_path {hidden:?}"
                )));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutopausePolicy {
    pub enabled: bool,
    pub idle_ttl_ms: u64,
    pub grace_period_ms: u64,
}

impl Default for AutopausePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            idle_ttl_ms: 0,
            grace_period_ms: 30_000,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub default_ingress: NetworkAction,
    pub default_egress: NetworkAction,
    #[serde(default)]
    pub rules: Vec<NetworkRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private_ips: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            default_ingress: NetworkAction::Deny,
            default_egress: NetworkAction::Allow,
            rules: Vec::new(),
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            allow_private_ips: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkAction {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkRule {
    pub direction: NetworkDirection,
    pub action: NetworkAction,
    pub cidr: String,
    pub port_start: u16,
    pub port_end: u16,
    pub protocol: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkDirection {
    Ingress,
    Egress,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VaultRef {
    pub name: String,
    pub secret_ref: String,
    pub mount_path: String,
    pub read_only: bool,
}

/// Backing storage type for a sandbox mount.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountKind {
    #[default]
    HostPath,
    Memory,
    Shadow,
}

/// Write semantics enforced for a sandbox mount.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountWriteMode {
    #[default]
    ReadWrite,
    ReadOnly,
    Ephemeral,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MountSpec {
    pub name: String,
    #[serde(default)]
    pub source: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub kind: MountKind,
    #[serde(default)]
    pub write_mode: MountWriteMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hide_paths: Vec<String>,
}

/// Checkpoint reference identifying a pre-warmed Golden Snapshot template
/// stored in the node/remote CAS for sub-50ms clone launches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GoldenSnapshotRef {
    pub source_sandbox: String,
    pub checkpoint_id: String,
}

const fn default_profile_vcpu() -> u8 {
    1
}

const fn default_profile_memory_mib() -> u32 {
    256
}

const fn default_profile_true() -> bool {
    true
}

/// Workload-aware microVM trimming profile describing kernel/rootfs artifacts,
/// optional Golden Snapshot template, VMM feature flags, resource guardrails,
/// and required guest kernel capabilities for contract verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct RuntimeProfile {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Optional allowlisted rootfs path for this profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_ref: Option<String>,
    /// Optional allowlisted guest kernel (`vmlinux`) path on the worker node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_ref: Option<String>,
    /// Optional pre-warmed Golden Snapshot checkpoint to clone on `launch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub golden_snapshot: Option<GoldenSnapshotRef>,
    /// Optional trimmed kernel boot arguments for this workload class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_args: Option<String>,
    #[serde(default = "default_profile_vcpu")]
    pub default_vcpu_count: u8,
    #[serde(default = "default_profile_memory_mib")]
    pub default_memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vcpu_count: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_hard_ttl_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_autopause_idle_ttl_ms: Option<u64>,
    /// Enables KVM dirty-page logging for incremental Diff snapshots.
    #[serde(default = "default_profile_true")]
    pub track_dirty_pages: bool,
    /// Evicts Firecracker process & local ephemeral files after durable pause.
    #[serde(default = "default_profile_true")]
    pub evict_on_pause: bool,
    /// Prefers `userfaultfd` lazy-memory restore when the worker supports it.
    #[serde(default = "default_profile_true")]
    pub prefer_uffd: bool,
    /// Optional virtio-balloon target in MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub balloon_mib: Option<u32>,
    /// Enables virtio-balloon free-page reporting when `balloon_mib` is set.
    #[serde(default)]
    pub free_page_reporting: bool,
    /// Optional default egress action applied when caller leaves default policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_network_egress: Option<NetworkAction>,
    /// Required guest kernel/runtime capabilities verified by profile probes.
    #[serde(default)]
    pub required_capabilities: Vec<String>,
}

impl RuntimeProfile {
    /// Validates every field of a runtime profile definition.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any field violates safety or
    /// path invariants.
    pub fn validate(&self) -> Result<(), ControlError> {
        validate_profile_name(&self.name)?;
        if self.default_vcpu_count == 0 {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_vcpu_count must be > 0",
                self.name
            )));
        }
        if self.default_memory_mib == 0 {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_memory_mib must be > 0",
                self.name
            )));
        }
        if let Some(max_vcpu) = self.max_vcpu_count
            && (max_vcpu == 0 || max_vcpu < self.default_vcpu_count)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} max_vcpu_count must be >= default_vcpu_count",
                self.name
            )));
        }
        if let Some(max_mem) = self.max_memory_mib
            && (max_mem == 0 || max_mem < self.default_memory_mib)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} max_memory_mib must be >= default_memory_mib",
                self.name
            )));
        }
        if let Some(rootfs) = &self.rootfs_ref
            && !is_safe_absolute_artifact_path(rootfs)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} rootfs_ref must be a clean absolute path: {rootfs:?}",
                self.name
            )));
        }
        if let Some(kernel) = &self.kernel_ref
            && !is_safe_absolute_artifact_path(kernel)
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} kernel_ref must be a clean absolute path: {kernel:?}",
                self.name
            )));
        }
        if let Some(golden) = &self.golden_snapshot
            && (golden.source_sandbox.trim().is_empty()
                || golden.checkpoint_id.trim().is_empty()
                || golden.source_sandbox.contains('/')
                || golden.source_sandbox.contains("..")
                || golden.checkpoint_id.contains('/')
                || golden.checkpoint_id.contains(".."))
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} has invalid golden_snapshot reference",
                self.name
            )));
        }
        if let Some(ttl) = self.default_hard_ttl_ms
            && ttl == 0
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_hard_ttl_ms must be > 0",
                self.name
            )));
        }
        if let Some(idle) = self.default_autopause_idle_ttl_ms
            && idle == 0
        {
            return Err(ControlError::InvalidSpec(format!(
                "profile {} default_autopause_idle_ttl_ms must be > 0",
                self.name
            )));
        }
        Ok(())
    }
}

fn is_safe_absolute_artifact_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| part == "..")
}

/// Immutable, lock-free catalog of workload trimming profiles shared by the
/// control server (admission + guardrails + `/v1/profiles`) and node agent
/// (kernel/rootfs/VMM/Golden-Snapshot execution).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileCatalog {
    profiles: BTreeMap<String, RuntimeProfile>,
}

impl Default for ProfileCatalog {
    fn default() -> Self {
        Self::builtin()
    }
}

impl ProfileCatalog {
    /// Returns the 5 built-in workload trimming presets (`default`,
    /// `micro-tool`, `coding-agent`, `browser-agent`, `data-sandbox`).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn builtin() -> Self {
        let presets = [
            RuntimeProfile {
                name: "default".to_owned(),
                description: "Balanced general-purpose microVM with incremental snapshots, pause eviction, and UFFD lazy restore.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 1,
                default_memory_mib: 256,
                max_vcpu_count: None,
                max_memory_mib: None,
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: None,
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                free_page_reporting: false,
                default_network_egress: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "micro-tool".to_owned(),
                description: "Ultra-fast ephemeral tool/code execution profile: dirty-page tracking disabled, tight 5-minute hard TTL, network egress denied by default.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 1,
                default_memory_mib: 256,
                max_vcpu_count: Some(2),
                max_memory_mib: Some(512),
                default_hard_ttl_ms: Some(300_000),
                default_autopause_idle_ttl_ms: None,
                track_dirty_pages: false,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                free_page_reporting: false,
                default_network_egress: Some(NetworkAction::Deny),
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "posix_signals".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "coding-agent".to_owned(),
                description: "Long-lived coding/SWE agent profile: incremental Diff snapshots, pause eviction, UFFD lazy restore, virtio-balloon memory reclamation, and 10-minute idle autopause.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 2,
                default_memory_mib: 2048,
                max_vcpu_count: Some(8),
                max_memory_mib: Some(16_384),
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: Some(600_000),
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: Some(512),
                free_page_reporting: true,
                default_network_egress: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                    "inotify".to_owned(),
                    "loopback_tcp".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "browser-agent".to_owned(),
                description: "Headless browser/automation profile: UFFD lazy restore, pause eviction, virtio-balloon with free-page reporting, and 5-minute idle autopause.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 2,
                default_memory_mib: 2048,
                max_vcpu_count: Some(4),
                max_memory_mib: Some(8192),
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: Some(300_000),
                track_dirty_pages: true,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: Some(512),
                free_page_reporting: true,
                default_network_egress: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                    "shm".to_owned(),
                ],
            },
            RuntimeProfile {
                name: "data-sandbox".to_owned(),
                description: "High-memory batch analytics profile: higher vCPU/RAM ceilings, dirty-page tracking disabled to avoid bulk write-page overhead, and 15-minute idle autopause.".to_owned(),
                rootfs_ref: None,
                kernel_ref: None,
                golden_snapshot: None,
                boot_args: None,
                default_vcpu_count: 4,
                default_memory_mib: 4096,
                max_vcpu_count: Some(16),
                max_memory_mib: Some(32_768),
                default_hard_ttl_ms: None,
                default_autopause_idle_ttl_ms: Some(900_000),
                track_dirty_pages: false,
                evict_on_pause: true,
                prefer_uffd: true,
                balloon_mib: None,
                free_page_reporting: false,
                default_network_egress: None,
                required_capabilities: vec![
                    "vsock".to_owned(),
                    "urandom".to_owned(),
                    "fsync".to_owned(),
                    "posix_signals".to_owned(),
                    "mmap".to_owned(),
                ],
            },
        ];
        let mut profiles = BTreeMap::new();
        for profile in presets {
            profiles.insert(profile.name.clone(), profile);
        }
        Self { profiles }
    }

    /// Parses a JSON array of [`RuntimeProfile`] entries and overlays them on
    /// top of [`ProfileCatalog::builtin`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when JSON parsing or profile
    /// validation fails.
    pub fn from_json_overlay(json: &str) -> Result<Self, ControlError> {
        let trimmed = json.trim();
        if trimmed.is_empty() {
            return Ok(Self::builtin());
        }
        let overrides: Vec<RuntimeProfile> = serde_json::from_str(trimmed).map_err(|error| {
            ControlError::InvalidSpec(format!("invalid MABOX_PROFILES_JSON: {error}"))
        })?;
        let mut catalog = Self::builtin();
        for profile in overrides {
            profile.validate()?;
            catalog.profiles.insert(profile.name.clone(), profile);
        }
        Ok(catalog)
    }

    /// Loads the catalog from `MABOX_PROFILES_JSON` if set, otherwise returns
    /// [`ProfileCatalog::builtin`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `MABOX_PROFILES_JSON` is
    /// malformed or contains an invalid profile.
    pub fn from_env() -> Result<Self, ControlError> {
        match std::env::var("MABOX_PROFILES_JSON") {
            Ok(raw) if !raw.trim().is_empty() => Self::from_json_overlay(&raw),
            _ => Ok(Self::builtin()),
        }
    }

    /// Looks up one profile by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&RuntimeProfile> {
        self.profiles.get(name)
    }

    /// Inserts or replaces one validated profile in the catalog.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when validation fails.
    pub fn upsert(&mut self, profile: RuntimeProfile) -> Result<(), ControlError> {
        profile.validate()?;
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Returns all active profiles sorted by name.
    #[must_use]
    pub fn list(&self) -> Vec<&RuntimeProfile> {
        self.profiles.values().collect()
    }
}

/// One command request sent from a control plane to a node agent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeApplyRequest {
    pub command: NodeCommand,
    pub spec: NodeSpec,
}

/// Transport-neutral node wire message.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum NodeWireMessage {
    Apply(NodeApplyRequest),
    Event(NodeEvent),
    Error { message: String },
}

/// Maximum encoded node message accepted by the framed transport.
pub const MAX_NODE_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Version of the native node wire envelope.
pub const NODE_WIRE_VERSION: u16 = 1;

#[derive(Serialize, Deserialize)]
struct NodeWireEnvelope {
    version: u16,
    message: NodeWireMessage,
}

/// Errors raised by the length-delimited node wire framing.
#[derive(Debug)]
pub enum NodeWireError {
    Io(io::Error),
    Serialization(serde_json::Error),
    FrameTooLarge(usize),
    TruncatedFrame,
    UnsupportedVersion(u16),
}

impl fmt::Display for NodeWireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "node wire I/O failed: {error}"),
            Self::Serialization(error) => {
                write!(formatter, "node wire serialization failed: {error}")
            }
            Self::FrameTooLarge(size) => write!(formatter, "node wire frame is too large: {size}"),
            Self::TruncatedFrame => formatter.write_str("node wire frame is truncated"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported node wire version: {version}")
            }
        }
    }
}

impl std::error::Error for NodeWireError {}

/// Writes one big-endian length-delimited node message.
///
/// # Errors
///
/// Returns [`NodeWireError`] when encoding or writing the frame fails.
pub fn write_node_frame<W: Write>(
    writer: &mut W,
    message: &NodeWireMessage,
) -> Result<(), NodeWireError> {
    let payload = serde_json::to_vec(&NodeWireEnvelope {
        version: NODE_WIRE_VERSION,
        message: message.clone(),
    })
    .map_err(NodeWireError::Serialization)?;
    if payload.len() > MAX_NODE_FRAME_BYTES {
        return Err(NodeWireError::FrameTooLarge(payload.len()));
    }
    let length =
        u32::try_from(payload.len()).map_err(|_| NodeWireError::FrameTooLarge(payload.len()))?;
    writer
        .write_all(&length.to_be_bytes())
        .map_err(NodeWireError::Io)?;
    writer.write_all(&payload).map_err(NodeWireError::Io)
}

/// Reads one big-endian length-delimited node message.
///
/// `Ok(None)` means clean EOF before another frame begins.
///
/// # Errors
///
/// Returns [`NodeWireError`] when the frame is malformed or cannot be read.
pub fn read_node_frame<R: Read>(reader: &mut R) -> Result<Option<NodeWireMessage>, NodeWireError> {
    let mut length_bytes = [0_u8; 4];
    match reader
        .read(&mut length_bytes[..1])
        .map_err(NodeWireError::Io)?
    {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    reader.read_exact(&mut length_bytes[1..]).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            NodeWireError::TruncatedFrame
        } else {
            NodeWireError::Io(error)
        }
    })?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > MAX_NODE_FRAME_BYTES {
        return Err(NodeWireError::FrameTooLarge(length));
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            NodeWireError::TruncatedFrame
        } else {
            NodeWireError::Io(error)
        }
    })?;
    let envelope: NodeWireEnvelope =
        serde_json::from_slice(&payload).map_err(NodeWireError::Serialization)?;
    if envelope.version != NODE_WIRE_VERSION {
        return Err(NodeWireError::UnsupportedVersion(envelope.version));
    }
    Ok(Some(envelope.message))
}

/// Node result or observation sent back to the control plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeEvent {
    pub operation_id: String,
    pub sandbox: String,
    pub generation: u64,
    pub fence_token: u64,
    pub observed: SandboxStateWire,
    pub checkpoint: Option<CheckpointRef>,
    pub error: Option<String>,
}

/// Serializable representation of the core lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SandboxStateWire {
    Creating,
    Running,
    Paused,
    Stopping,
    Stopped,
    Failed,
}

impl From<SandboxState> for SandboxStateWire {
    fn from(value: SandboxState) -> Self {
        match value {
            SandboxState::Creating => Self::Creating,
            SandboxState::Running => Self::Running,
            SandboxState::Paused => Self::Paused,
            SandboxState::Stopping => Self::Stopping,
            SandboxState::Stopped => Self::Stopped,
            SandboxState::Failed => Self::Failed,
        }
    }
}

impl From<SandboxStateWire> for SandboxState {
    fn from(value: SandboxStateWire) -> Self {
        match value {
            SandboxStateWire::Creating => Self::Creating,
            SandboxStateWire::Running => Self::Running,
            SandboxStateWire::Paused => Self::Paused,
            SandboxStateWire::Stopping => Self::Stopping,
            SandboxStateWire::Stopped => Self::Stopped,
            SandboxStateWire::Failed => Self::Failed,
        }
    }
}

/// Lease information persisted by the control plane.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub expires_at_unix_ms: Option<u64>,
    pub hard_deadline_unix_ms: Option<u64>,
    pub renewal_window_ms: u64,
}

impl LeaseRecord {
    fn from_spec(spec: &SandboxSpec, now: u64) -> Self {
        let hard_deadline = spec
            .hard_ttl
            .map(|ttl| now.saturating_add(duration_ms(ttl)));
        let expires = spec
            .lease_ttl
            .or(spec.hard_ttl)
            .map(|ttl| now.saturating_add(duration_ms(ttl)));
        Self {
            expires_at_unix_ms: expires,
            hard_deadline_unix_ms: hard_deadline,
            renewal_window_ms: duration_ms(spec.renewal_window),
        }
    }

    fn renew(&mut self, extension_ms: u64, now: u64) -> Result<(), ControlError> {
        if self
            .hard_deadline_unix_ms
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(ControlError::LeaseHardExpired);
        }
        let current = self.expires_at_unix_ms.unwrap_or(now);
        let requested = current.max(now).saturating_add(extension_ms);
        self.expires_at_unix_ms = Some(match self.hard_deadline_unix_ms {
            Some(deadline) => requested.min(deadline),
            None => requested,
        });
        Ok(())
    }

    /// Returns whether the soft lease is expired at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: u64) -> bool {
        self.expires_at_unix_ms
            .is_some_and(|deadline| now >= deadline)
    }

    /// Returns whether the hard lease is expired at `now`.
    #[must_use]
    pub fn is_hard_expired_at(&self, now: u64) -> bool {
        self.hard_deadline_unix_ms
            .is_some_and(|deadline| now >= deadline)
    }
}

/// Durable public view of a sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SandboxRecord {
    pub key: SandboxKey,
    pub spec: SandboxSpec,
    pub desired: DesiredState,
    pub observed: SandboxState,
    pub runtime_generation: u64,
    pub fence_token: u64,
    pub assigned_node: Option<NodeId>,
    pub checkpoint: Option<CheckpointRef>,
    pub lease: LeaseRecord,
    pub revision: u64,
    pub policy: SandboxPolicy,
    /// Last controller-observed activity timestamp used by autopause.
    pub last_activity_unix_ms: u64,
}

/// Durable operation view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Operation {
    pub id: String,
    pub kind: OperationKind,
    pub sandbox: SandboxKey,
    pub phase: OperationPhase,
    pub generation: u64,
    pub fence_token: u64,
    pub error: Option<String>,
}

/// Result returned by create and other asynchronous mutations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperationRef {
    pub operation_id: String,
    pub sandbox: SandboxRecord,
    pub operation: Operation,
    pub command: Option<NodeCommand>,
    pub replayed: bool,
}

/// A command waiting for delivery to one registered node.
///
/// The control plane keeps the command in the durable operation log until a
/// matching [`NodeEvent`] is applied. A polling transport can therefore retry
/// delivery without creating a second operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeDispatch {
    pub tenant: String,
    pub request: NodeApplyRequest,
}

/// A guest command waiting for delivery to a registered node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeExecDispatch {
    pub tenant: String,
    pub request: NodeExecRequest,
}

/// Result of requesting a guest command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecOperationRef {
    pub operation_id: String,
    pub sandbox: SandboxRecord,
    pub operation: Operation,
    pub request: NodeExecRequest,
    pub replayed: bool,
}

/// Input for creating a sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreateRequest {
    pub key: SandboxKey,
    pub spec: SandboxSpec,
    pub idempotency_key: IdempotencyKey,
    pub now_unix_ms: u64,
}

/// Summary of aged historical rows reclaimed by a bounded retention prune pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PruneStats {
    pub audit_events_deleted: u64,
    pub operations_deleted: u64,
    pub exec_requests_deleted: u64,
    pub exec_results_deleted: u64,
    pub idempotency_keys_deleted: u64,
}

/// Durable metadata store boundary.
pub trait ControlStore {
    /// Loads the latest committed state.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the state cannot be read or decoded.
    fn load(&self) -> Result<ControlState, StoreError>;

    /// Atomically commits a complete new state.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the state cannot be encoded or committed.
    fn save(&mut self, state: &ControlState) -> Result<(), StoreError>;

    /// Atomically commits a state transition from `before` to `after`.
    ///
    /// Relational stores override this method to write only changed rows in a
    /// single optimistic transaction while keeping full compatibility with
    /// document stores that implement [`Self::save`].
    ///
    /// # Errors
    ///
    /// Returns a backend error or [`StoreError::Conflict`] when the transition
    /// cannot be committed.
    fn commit(&mut self, _before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        self.save(after)
    }

    /// Loads one sandbox record by tenant-scoped key.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        Ok(self
            .load()?
            .normalized()
            .sandboxes
            .into_iter()
            .find(|sandbox| {
                sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
            }))
    }

    /// Loads active sandboxes whose hard lease deadline has elapsed.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn expired_leases_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        Ok(self
            .load()?
            .normalized()
            .sandboxes
            .into_iter()
            .filter(|sandbox| {
                !matches!(
                    sandbox.observed,
                    SandboxStateWire::Stopped | SandboxStateWire::Failed
                ) && sandbox.lease.is_hard_expired_at(now_unix_ms)
            })
            .collect())
    }

    /// Loads running sandboxes whose autopause idle deadline has elapsed and
    /// whose hard lease deadline has not passed.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        Ok(self
            .load()?
            .normalized()
            .sandboxes
            .into_iter()
            .filter(|sandbox| {
                sandbox.policy.autopause.enabled
                    && sandbox.observed == SandboxStateWire::Running
                    && now_unix_ms
                        >= sandbox
                            .last_activity_unix_ms
                            .saturating_add(sandbox.policy.autopause.idle_ttl_ms)
                    && !sandbox.lease.is_hard_expired_at(now_unix_ms)
            })
            .collect())
    }

    /// Loads durable audit events in append order.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self.load()?.normalized().audit_events)
    }

    /// Loads running node lifecycle operations joined with their assigned
    /// sandboxes for one node.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        let state = self.load()?.normalized();
        Ok(state
            .operations
            .into_iter()
            .filter(|operation| {
                operation.phase == OperationPhase::Running && operation.command.is_some()
            })
            .filter_map(|operation| {
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == operation.tenant
                            && sandbox.sandbox == operation.sandbox
                            && sandbox.assigned_node.as_deref() == Some(node.0.as_str())
                    })?
                    .clone();
                Some((operation, sandbox))
            })
            .collect())
    }

    /// Loads running guest exec operations joined with their assigned sandboxes
    /// and exec requests for one node.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        let state = self.load()?.normalized();
        Ok(state
            .operations
            .into_iter()
            .filter(|operation| {
                operation.kind == OperationKind::Exec && operation.phase == OperationPhase::Running
            })
            .filter_map(|operation| {
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == operation.tenant
                            && sandbox.sandbox == operation.sandbox
                            && sandbox.assigned_node.as_deref() == Some(node.0.as_str())
                    })?
                    .clone();
                let request = state
                    .exec_requests
                    .iter()
                    .find(|request| request.operation_id == operation.id)?
                    .clone();
                Some((operation, sandbox, request))
            })
            .collect())
    }

    /// Loads one durable operation and its optional exec result by id.
    ///
    /// # Errors
    ///
    /// Returns a backend error when metadata cannot be read.
    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        let state = self.load()?.normalized();
        let Some(operation) = state
            .operations
            .into_iter()
            .find(|operation| operation.id == operation_id)
        else {
            return Ok(None);
        };
        let result = state
            .exec_results
            .into_iter()
            .find(|result| result.operation_id == operation_id);
        Ok(Some((operation, result)))
    }

    /// Checks whether the backing metadata store is reachable and ready.
    ///
    /// # Errors
    ///
    /// Returns a backend error when the store cannot be reached.
    fn check_ready(&self) -> Result<(), StoreError> {
        self.load().map(|_| ())
    }

    /// Returns mutable access to in-memory state when a store can apply
    /// rollback-safe transitions in place without cloning the full state.
    fn state_mut(&mut self) -> Option<&mut ControlState> {
        None
    }

    /// Optional backend-native fast path for [`ControlPlane::record_audit`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    #[allow(clippy::too_many_arguments)]
    fn try_record_audit(
        &mut self,
        _tenant: &str,
        _sandbox: &str,
        _action: &str,
        _actor: &str,
        _at_unix_ms: u64,
        _operation_id: Option<&str>,
        _details: &serde_json::Value,
    ) -> Result<Option<AuditEvent>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::create_with_policy`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_create_with_policy(
        &mut self,
        _request: &CreateRequest,
        _policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::heartbeat`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_heartbeat(
        &mut self,
        _node: &NodeId,
        _capacity_cpu: u32,
        _capacity_memory_mib: u64,
        _now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::exec`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_exec(
        &mut self,
        _key: &SandboxKey,
        _expected_revision: u64,
        _idempotency_key: &IdempotencyKey,
        _request: &ExecRequest,
    ) -> Result<Option<ExecOperationRef>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::apply_node_exec_result`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_apply_node_exec_result(
        &mut self,
        _key: &SandboxKey,
        _result: &NodeExecResult,
    ) -> Result<Option<ExecRecord>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::reconcile_node_restart`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_reconcile_node_restart(&mut self, _node: &NodeId) -> Result<Option<u64>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::assign_node`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_assign_node(
        &mut self,
        _key: &SandboxKey,
        _node: &NodeId,
        _expected_revision: u64,
        _idempotency_key: &IdempotencyKey,
    ) -> Result<Option<NodeCommand>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::apply_node_event`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_apply_node_event(
        &mut self,
        _key: &SandboxKey,
        _event: &NodeEvent,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for lifecycle commands (`pause`,
    /// `resume`, `destroy`).
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_request_node_command(
        &mut self,
        _key: &SandboxKey,
        _expected_revision: u64,
        _idempotency_key: &IdempotencyKey,
        _kind: OperationKind,
        _desired: DesiredState,
        _command_kind: &NodeCommandKind,
    ) -> Result<Option<OperationRef>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::renew_lease`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_renew_lease(
        &mut self,
        _key: &SandboxKey,
        _expected_revision: u64,
        _extension_ms: u64,
        _now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        Ok(None)
    }

    /// Optional backend-native fast path for [`ControlPlane::fork`].
    ///
    /// # Errors
    ///
    /// Returns a control or store error when the fast path fails.
    fn try_fork(
        &mut self,
        _source: &SandboxKey,
        _child: &SandboxKey,
        _idempotency_key: &IdempotencyKey,
        _now_unix_ms: u64,
    ) -> Result<Option<OperationRef>, ControlError> {
        Ok(None)
    }
}

/// PostgreSQL-backed control state for cloud deployments.
///
/// The state machine remains backend-neutral, while `PostgreSQL` provides a
/// single-row JSON document with an optimistic revision. A deployment can
/// later split this document into relational tables without changing the
/// public operation protocol.
#[derive(Clone)]
pub struct PostgresStore {
    dsn: String,
}

impl fmt::Debug for PostgresStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresStore")
            .field("dsn", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PostgresTlsVerify {
    None,
    VerifyCa,
    VerifyFull,
}

fn rewrite_uri_sslmode(dsn: &str) -> (String, Option<String>) {
    let Some((before_query, rest)) = dsn.split_once('?') else {
        return (dsn.to_owned(), None);
    };
    let (query, fragment) = match rest.split_once('#') {
        Some((query, fragment)) => (query, Some(fragment)),
        None => (rest, None),
    };
    let mut sslmode = None;
    let mut rewritten_parts = Vec::new();
    for part in query.split('&') {
        if let Some((key, value)) = part.split_once('=')
            && key.eq_ignore_ascii_case("sslmode")
        {
            let lowered = value.to_ascii_lowercase();
            sslmode = Some(lowered.clone());
            if matches!(lowered.as_str(), "verify-ca" | "verify-full") {
                rewritten_parts.push("sslmode=require".to_owned());
                continue;
            }
        }
        rewritten_parts.push(part.to_owned());
    }
    let mut rewritten = String::with_capacity(dsn.len());
    rewritten.push_str(before_query);
    rewritten.push('?');
    rewritten.push_str(&rewritten_parts.join("&"));
    if let Some(fragment) = fragment {
        rewritten.push('#');
        rewritten.push_str(fragment);
    }
    (rewritten, sslmode)
}

fn rewrite_kv_sslmode(dsn: &str) -> (String, Option<String>) {
    let bytes = dsn.as_bytes();
    let mut out = String::with_capacity(dsn.len());
    let mut sslmode = None;
    let mut index = 0;

    while index < bytes.len() {
        let ws_start = index;
        while index < bytes.len() && bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        out.push_str(&dsn[ws_start..index]);
        if index >= bytes.len() {
            break;
        }

        let key_start = index;
        while index < bytes.len() && bytes[index] != b'=' && !bytes[index].is_ascii_whitespace() {
            index += 1;
        }
        let key = &dsn[key_start..index];
        out.push_str(key);

        if index >= bytes.len() || bytes[index] != b'=' {
            continue;
        }
        out.push('=');
        index += 1;

        let val_start = index;
        let quoted = index < bytes.len() && bytes[index] == b'\'';
        let mut unquoted = String::new();
        if quoted {
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' && index + 1 < bytes.len() {
                    index += 1;
                    unquoted.push(char::from(bytes[index]));
                    index += 1;
                } else if bytes[index] == b'\'' {
                    index += 1;
                    break;
                } else {
                    unquoted.push(char::from(bytes[index]));
                    index += 1;
                }
            }
        } else {
            while index < bytes.len() && !bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            unquoted.push_str(&dsn[val_start..index]);
        }

        if key.eq_ignore_ascii_case("sslmode") {
            let lowered = unquoted.to_ascii_lowercase();
            sslmode = Some(lowered.clone());
            if matches!(lowered.as_str(), "verify-ca" | "verify-full") {
                if quoted {
                    out.push_str("'require'");
                } else {
                    out.push_str("require");
                }
                continue;
            }
        }
        out.push_str(&dsn[val_start..index]);
    }

    (out, sslmode)
}

fn prepare_postgres_connection(
    dsn: &str,
    ca_file: Option<&OsStr>,
) -> Result<(String, PostgresTlsVerify), StoreError> {
    let is_uri = dsn.starts_with("postgres://") || dsn.starts_with("postgresql://");
    let (rewritten, sslmode) = if is_uri {
        rewrite_uri_sslmode(dsn)
    } else {
        rewrite_kv_sslmode(dsn)
    };
    let verify = match sslmode.as_deref() {
        Some("disable") => PostgresTlsVerify::None,
        None | Some("prefer" | "require") => {
            if ca_file.is_some() {
                PostgresTlsVerify::VerifyCa
            } else {
                PostgresTlsVerify::None
            }
        }
        Some("verify-ca") => PostgresTlsVerify::VerifyCa,
        Some("verify-full") => PostgresTlsVerify::VerifyFull,
        Some(other) => {
            return Err(StoreError::Backend(format!(
                "unsupported PostgreSQL sslmode={other}; use disable, prefer, require, verify-ca, or verify-full"
            )));
        }
    };
    Ok((rewritten, verify))
}

pub(crate) fn build_postgres_tls(
    dsn: &str,
) -> Result<(String, postgres_openssl::MakeTlsConnector), StoreError> {
    // `postgres` / `tokio-postgres` only parses `disable`, `prefer`, and
    // `require` in connection strings. Translate `verify-ca` and
    // `verify-full` to `require` for the driver while configuring OpenSSL
    // peer and hostname/IP verification to match libpq semantics.
    let ca_file = env::var_os("MABOX_DATABASE_CA_FILE").filter(|value| !value.is_empty());
    let (driver_dsn, verify) = prepare_postgres_connection(dsn, ca_file.as_deref())?;
    let mut builder = openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls())
        .map_err(|error| StoreError::Backend(format!("PostgreSQL TLS setup failed: {error}")))?;
    if let Some(ca_file) = ca_file.as_deref() {
        builder.set_ca_file(ca_file).map_err(|error| {
            StoreError::Backend(format!(
                "PostgreSQL CA file {} could not be loaded: {error}",
                Path::new(ca_file).display()
            ))
        })?;
    }
    match verify {
        PostgresTlsVerify::None => {
            builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
        }
        PostgresTlsVerify::VerifyCa | PostgresTlsVerify::VerifyFull => {
            builder.set_verify(openssl::ssl::SslVerifyMode::PEER);
        }
    }
    let mut connector = postgres_openssl::MakeTlsConnector::new(builder.build());
    let verify_hostname = matches!(verify, PostgresTlsVerify::VerifyFull);
    connector.set_callback(move |config, _| {
        config.set_verify_hostname(verify_hostname);
        Ok(())
    });
    Ok((driver_dsn, connector))
}

impl PostgresStore {
    /// Creates a store from a `PostgreSQL` connection string.
    #[must_use]
    pub fn new(dsn: impl Into<String>) -> Self {
        Self { dsn: dsn.into() }
    }

    /// Returns the configured connection string.
    #[must_use]
    pub fn dsn(&self) -> &str {
        &self.dsn
    }

    /// Opens a `PostgreSQL` client honoring `sslmode` (`disable`, `prefer`,
    /// `require`, `verify-ca`, `verify-full`) and optional
    /// `MABOX_DATABASE_CA_FILE`.
    ///
    /// # Errors
    ///
    /// Returns an error if the DSN `sslmode` is unsupported, TLS or CA setup
    /// fails, or the `PostgreSQL` connection cannot be established.
    pub fn connect_dsn(dsn: &str) -> Result<postgres::Client, StoreError> {
        let (driver_dsn, connector) = build_postgres_tls(dsn)?;
        postgres::Client::connect(&driver_dsn, connector)
            .map_err(|error| StoreError::Backend(error.to_string()))
    }

    fn connect(&self) -> Result<postgres::Client, StoreError> {
        Self::connect_dsn(&self.dsn)
    }

    fn ensure_schema(client: &mut postgres::Client) -> Result<(), StoreError> {
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS mabox_control_state (\
                    id SMALLINT PRIMARY KEY CHECK (id = 1),\
                    revision BIGINT NOT NULL,\
                    state JSONB NOT NULL,\
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\
                )",
            )
            .map_err(|error| StoreError::Backend(error.to_string()))
    }
}

impl ControlStore for PostgresStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        let mut client = self.connect()?;
        Self::ensure_schema(&mut client)?;
        let row = client
            .query_opt(
                "SELECT revision, state FROM mabox_control_state WHERE id = 1",
                &[],
            )
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let Some(row) = row else {
            return Ok(ControlState::default());
        };
        let revision: i64 = row
            .try_get(0)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let payload: postgres::types::Json<ControlState> = row
            .try_get(1)
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let mut state = payload.0;
        state.store_revision = u64::try_from(revision)
            .map_err(|_| StoreError::Backend("negative control state revision".into()))?;
        Ok(state)
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        let mut client = self.connect()?;
        Self::ensure_schema(&mut client)?;
        let mut transaction = client
            .transaction()
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let expected = state.store_revision.saturating_sub(1);
        let revision = i64::try_from(state.store_revision).map_err(|_| {
            StoreError::Backend("control state revision exceeds PostgreSQL BIGINT".into())
        })?;
        let expected_revision = i64::try_from(expected).unwrap_or(i64::MAX);
        let payload = serde_json::to_value(state).map_err(StoreError::Serialization)?;
        let updated = transaction
            .execute(
                "UPDATE mabox_control_state \
                 SET revision = $1, state = $2, updated_at = NOW() \
                 WHERE id = 1 AND revision = $3",
                &[&revision, &payload, &expected_revision],
            )
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        if updated == 0 {
            let inserted = transaction
                .execute(
                    "INSERT INTO mabox_control_state (id, revision, state) \
                     VALUES (1, $1, $2) \
                     ON CONFLICT (id) DO NOTHING",
                    &[&revision, &payload],
                )
                .map_err(|error| StoreError::Backend(error.to_string()))?;
            if inserted == 0 {
                return Err(StoreError::Conflict);
            }
        }
        transaction
            .commit()
            .map_err(|error| StoreError::Backend(error.to_string()))
    }
}

/// In-memory store for tests and embedded single-process mode.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    state: ControlState,
    indexes: MemoryIndexes,
    indexes_dirty: bool,
}

#[derive(Clone, Debug, Default)]
struct MemoryIndexes {
    sandbox_by_key: HashMap<(String, String), usize>,
    sandbox_by_id: HashMap<String, usize>,
    idempotency_by_key: HashMap<(String, String), usize>,
    operation_by_id: HashMap<String, usize>,
    node_by_id: HashMap<String, usize>,
    exec_result_by_op: HashMap<String, usize>,
}

impl MemoryStore {
    fn ensure_indexes(&mut self) {
        if !self.indexes_dirty {
            return;
        }
        self.rebuild_indexes();
    }

    fn rebuild_indexes(&mut self) {
        self.indexes.sandbox_by_key.clear();
        self.indexes.sandbox_by_id.clear();
        for (index, sandbox) in self.state.sandboxes.iter().enumerate() {
            self.indexes
                .sandbox_by_key
                .insert((sandbox.tenant.clone(), sandbox.sandbox.clone()), index);
            self.indexes
                .sandbox_by_id
                .insert(sandbox.sandbox.clone(), index);
        }
        self.indexes.idempotency_by_key.clear();
        for (index, entry) in self.state.idempotency.iter().enumerate() {
            self.indexes
                .idempotency_by_key
                .insert((entry.tenant.clone(), entry.key.clone()), index);
        }
        self.indexes.operation_by_id.clear();
        for (index, operation) in self.state.operations.iter().enumerate() {
            self.indexes
                .operation_by_id
                .insert(operation.id.clone(), index);
        }
        self.indexes.node_by_id.clear();
        for (index, node) in self.state.nodes.iter().enumerate() {
            self.indexes.node_by_id.insert(node.id.clone(), index);
        }
        self.indexes.exec_result_by_op.clear();
        for (index, result) in self.state.exec_results.iter().enumerate() {
            self.indexes
                .exec_result_by_op
                .insert(result.operation_id.clone(), index);
        }
        self.indexes_dirty = false;
    }

    fn bump_meta(&mut self) {
        self.state.version = STATE_VERSION;
        self.state.store_revision = self.state.store_revision.saturating_add(1);
    }
}

impl ControlStore for MemoryStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        self.state = state.clone();
        self.rebuild_indexes();
        Ok(())
    }

    fn state_mut(&mut self) -> Option<&mut ControlState> {
        self.indexes_dirty = true;
        Some(&mut self.state)
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        if !self.indexes_dirty {
            return Ok(self
                .indexes
                .sandbox_by_key
                .get(&(key.tenant.clone(), key.sandbox.as_str().to_owned()))
                .and_then(|&index| self.state.sandboxes.get(index).cloned()));
        }
        Ok(self
            .state
            .sandboxes
            .iter()
            .find(|sandbox| sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str())
            .cloned())
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self.state.audit_events.clone())
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        if !self.indexes_dirty {
            let Some(&op_index) = self.indexes.operation_by_id.get(operation_id) else {
                return Ok(None);
            };
            let operation = self.state.operations[op_index].clone();
            let result = self
                .indexes
                .exec_result_by_op
                .get(operation_id)
                .and_then(|&index| self.state.exec_results.get(index).cloned());
            return Ok(Some((operation, result)));
        }
        let Some(operation) = self
            .state
            .operations
            .iter()
            .find(|operation| operation.id == operation_id)
            .cloned()
        else {
            return Ok(None);
        };
        let result = self
            .state
            .exec_results
            .iter()
            .find(|result| result.operation_id == operation_id)
            .cloned();
        Ok(Some((operation, result)))
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        Ok(())
    }

    fn try_record_audit(
        &mut self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &serde_json::Value,
    ) -> Result<Option<AuditEvent>, ControlError> {
        self.state.next_sequence = self.state.next_sequence.saturating_add(1);
        let event = AuditEvent {
            event_id: format!("audit-{}", self.state.next_sequence),
            at_unix_ms,
            tenant: tenant.to_owned(),
            sandbox: sandbox.to_owned(),
            action: action.to_owned(),
            actor: actor.to_owned(),
            operation_id: operation_id.map(str::to_owned),
            details: details.clone(),
        };
        self.state.audit_events.push(event.clone());
        self.bump_meta();
        Ok(Some(event))
    }

    fn try_create_with_policy(
        &mut self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.ensure_indexes();
        let idem_key = (
            request.key.tenant.clone(),
            request.idempotency_key.0.clone(),
        );
        if let Some(&idem_idx) = self.indexes.idempotency_by_key.get(&idem_key) {
            let operation_id = &self.state.idempotency[idem_idx].operation_id;
            let &op_idx = self
                .indexes
                .operation_by_id
                .get(operation_id)
                .ok_or_else(|| {
                    ControlError::InvalidNodeState("idempotency record has no operation".into())
                })?;
            let operation = &self.state.operations[op_idx];
            let sb_key = (
                request.key.tenant.clone(),
                request.key.sandbox.as_str().to_owned(),
            );
            let &sb_idx = self.indexes.sandbox_by_key.get(&sb_key).ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no sandbox".into())
            })?;
            let sandbox = &self.state.sandboxes[sb_idx];
            if sandbox.spec != PersistedSpec::from_spec(&request.spec) || sandbox.policy != *policy
            {
                return Err(ControlError::IdempotencyConflict);
            }
            let op_ref = OperationRef {
                operation_id: operation.id.clone(),
                sandbox: sandbox.to_public()?,
                operation: operation.to_public()?,
                command: operation.command.as_ref().map(|kind| NodeCommand {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.sandbox.clone(),
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    kind: kind.clone(),
                }),
                replayed: true,
            };
            self.bump_meta();
            return Ok(Some(op_ref));
        }

        let sandbox_name = request.key.sandbox.as_str();
        if self.indexes.sandbox_by_id.contains_key(sandbox_name) {
            return Err(ControlError::AlreadyExists(request.key.clone()));
        }

        let sandbox = PersistedSandbox::new(
            &request.key,
            &request.spec,
            request.now_unix_ms,
            policy.clone(),
        );
        let public_sandbox = sandbox.to_public()?;
        let operation_id = self.state.next_operation_id();
        let operation = PersistedOperation {
            id: operation_id.clone(),
            kind: OperationKind::Create,
            tenant: request.key.tenant.clone(),
            sandbox: sandbox_name.to_owned(),
            phase: OperationPhase::Pending,
            generation: sandbox.runtime_generation,
            fence_token: sandbox.fence_token,
            command: None,
            error: None,
        };
        let public_operation = operation.to_public()?;
        push_operation_requested_audit(&mut self.state, &operation);

        let sb_idx = self.state.sandboxes.len();
        self.state.sandboxes.push(sandbox);
        self.indexes.sandbox_by_key.insert(
            (request.key.tenant.clone(), sandbox_name.to_owned()),
            sb_idx,
        );
        self.indexes
            .sandbox_by_id
            .insert(sandbox_name.to_owned(), sb_idx);

        let op_idx = self.state.operations.len();
        self.state.operations.push(operation);
        self.indexes
            .operation_by_id
            .insert(operation_id.clone(), op_idx);

        let idem_idx = self.state.idempotency.len();
        self.state.idempotency.push(PersistedIdempotency {
            tenant: request.key.tenant.clone(),
            key: request.idempotency_key.0.clone(),
            operation_id: operation_id.clone(),
        });
        self.indexes.idempotency_by_key.insert(idem_key, idem_idx);

        self.bump_meta();
        Ok(Some(OperationRef {
            operation_id,
            sandbox: public_sandbox,
            operation: public_operation,
            command: None,
            replayed: false,
        }))
    }

    fn try_heartbeat(
        &mut self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        self.ensure_indexes();
        if let Some(&index) = self.indexes.node_by_id.get(&node.0) {
            let existing = &mut self.state.nodes[index];
            existing.last_heartbeat_unix_ms = now_unix_ms;
            existing.capacity_cpu = capacity_cpu;
            existing.capacity_memory_mib = capacity_memory_mib;
        } else {
            let index = self.state.nodes.len();
            self.state.nodes.push(PersistedNode {
                id: node.0.clone(),
                last_heartbeat_unix_ms: now_unix_ms,
                capacity_cpu,
                capacity_memory_mib,
            });
            self.indexes.node_by_id.insert(node.0.clone(), index);
        }
        self.bump_meta();
        Ok(Some(()))
    }

    fn try_renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        self.ensure_indexes();
        let sb_key = (key.tenant.clone(), key.sandbox.as_str().to_owned());
        let &index = self
            .indexes
            .sandbox_by_key
            .get(&sb_key)
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        let sandbox = &mut self.state.sandboxes[index];
        if sandbox.revision != expected_revision {
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual: sandbox.revision,
            });
        }
        sandbox.lease.renew(extension_ms, now_unix_ms)?;
        sandbox.last_activity_unix_ms = now_unix_ms;
        sandbox.revision = sandbox.revision.saturating_add(1);
        let public = sandbox.to_public()?;
        self.bump_meta();
        Ok(Some(public))
    }
}

/// File-backed store for the single-node deployment and local recovery tests.
#[derive(Clone, Debug)]
pub struct FileStore {
    path: PathBuf,
}

impl FileStore {
    /// Creates a store rooted at one JSON state file.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the configured state path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ControlStore for FileStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        if !self.path.exists() {
            return Ok(ControlState::default());
        }
        let mut file = File::open(&self.path).map_err(StoreError::Io)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(StoreError::Io)?;
        serde_json::from_slice(&bytes).map_err(StoreError::Serialization)
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(StoreError::Io)?;
        }
        let temporary = self.path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(state).map_err(StoreError::Serialization)?;
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        let mut file = options.open(&temporary).map_err(StoreError::Io)?;
        file.write_all(&bytes).map_err(StoreError::Io)?;
        file.sync_all().map_err(StoreError::Io)?;
        fs::rename(&temporary, &self.path).map_err(StoreError::Io)?;
        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(StoreError::Io)?;
        }
        Ok(())
    }
}

/// Serializable control-plane state. The representation is intentionally
/// backend-neutral so it can later be mapped to a transactional database.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ControlState {
    version: u32,
    #[serde(default)]
    store_revision: u64,
    pub sandboxes: Vec<PersistedSandbox>,
    pub operations: Vec<PersistedOperation>,
    pub idempotency: Vec<PersistedIdempotency>,
    pub nodes: Vec<PersistedNode>,
    #[serde(default)]
    pub exec_requests: Vec<PersistedExecRequest>,
    #[serde(default)]
    pub exec_results: Vec<PersistedExecResult>,
    #[serde(default)]
    pub audit_events: Vec<AuditEvent>,
    next_sequence: u64,
}

/// Durable audit record for controller and worker actions.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: String,
    pub at_unix_ms: u64,
    pub tenant: String,
    pub sandbox: String,
    pub action: String,
    pub actor: String,
    pub operation_id: Option<String>,
    pub details: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedSandbox {
    pub tenant: String,
    pub sandbox: String,
    pub spec: PersistedSpec,
    pub desired: DesiredState,
    pub observed: SandboxStateWire,
    pub runtime_generation: u64,
    pub fence_token: u64,
    pub assigned_node: Option<String>,
    pub checkpoint: Option<CheckpointRef>,
    pub lease: LeaseRecord,
    pub revision: u64,
    #[serde(default)]
    pub policy: SandboxPolicy,
    #[serde(default)]
    pub last_activity_unix_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedSpec {
    pub image_ref: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub hard_ttl_ms: Option<u64>,
    pub lease_ttl_ms: Option<u64>,
    pub renewal_window_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedOperation {
    pub id: String,
    pub kind: OperationKind,
    pub tenant: String,
    pub sandbox: String,
    pub phase: OperationPhase,
    pub generation: u64,
    pub fence_token: u64,
    pub command: Option<NodeCommandKind>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedIdempotency {
    pub tenant: String,
    pub key: String,
    pub operation_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedNode {
    pub id: String,
    pub last_heartbeat_unix_ms: u64,
    pub capacity_cpu: u32,
    pub capacity_memory_mib: u64,
}

/// Real-time oversubscription-aware scheduling view for one registered worker node.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NodeCapacityView {
    pub id: String,
    pub last_heartbeat_unix_ms: u64,
    /// Effective schedulable vCPU capacity advertised by the node (includes any
    /// host `MABOX_CPU_OVERCOMMIT_RATIO`; `0` indicates soft-cordon).
    pub capacity_cpu: u32,
    /// Effective schedulable memory capacity in MiB advertised by the node
    /// (includes any host `MABOX_MEMORY_OVERCOMMIT_RATIO`; `0` indicates soft-cordon).
    pub capacity_memory_mib: u64,
    /// Sum of vCPUs reserved by `Creating`/`Running` sandboxes assigned to this node.
    pub allocated_cpu: u32,
    /// Sum of guest memory (MiB) reserved by `Creating`/`Running` sandboxes on this node.
    pub allocated_memory_mib: u64,
    /// Remaining schedulable vCPUs (`capacity_cpu.saturating_sub(allocated_cpu)`).
    pub available_cpu: u32,
    /// Remaining schedulable memory in MiB.
    pub available_memory_mib: u64,
    /// Count of active (`Creating` or `Running`) sandboxes assigned to this node.
    pub active_sandboxes: u64,
    /// Whether the node is accepting new placements (`capacity_cpu > 0 && capacity_memory_mib > 0`).
    pub schedulable: bool,
}

impl ControlState {
    /// Computes oversubscription-aware allocated and remaining capacity for every
    /// registered node. Paused, stopped, and failed sandboxes do not consume active
    /// runtime slots (especially with `evict_on_pause`).
    #[must_use]
    pub fn node_capacities(&self) -> Vec<NodeCapacityView> {
        let mut usage: HashMap<&str, (u32, u64, u64)> = HashMap::new();
        for sandbox in &self.sandboxes {
            if !matches!(
                sandbox.observed,
                SandboxStateWire::Creating | SandboxStateWire::Running
            ) {
                continue;
            }
            if let Some(node_id) = sandbox.assigned_node.as_deref() {
                let entry = usage.entry(node_id).or_insert((0, 0, 0));
                entry.0 = entry.0.saturating_add(u32::from(sandbox.spec.vcpu_count));
                entry.1 = entry.1.saturating_add(u64::from(sandbox.spec.memory_mib));
                entry.2 = entry.2.saturating_add(1);
            }
        }
        self.nodes
            .iter()
            .map(|node| {
                let (allocated_cpu, allocated_memory_mib, active_sandboxes) =
                    usage.get(node.id.as_str()).copied().unwrap_or((0, 0, 0));
                NodeCapacityView {
                    id: node.id.clone(),
                    last_heartbeat_unix_ms: node.last_heartbeat_unix_ms,
                    capacity_cpu: node.capacity_cpu,
                    capacity_memory_mib: node.capacity_memory_mib,
                    allocated_cpu,
                    allocated_memory_mib,
                    available_cpu: node.capacity_cpu.saturating_sub(allocated_cpu),
                    available_memory_mib: node
                        .capacity_memory_mib
                        .saturating_sub(allocated_memory_mib),
                    active_sandboxes,
                    schedulable: node.capacity_cpu > 0 && node.capacity_memory_mib > 0,
                }
            })
            .collect()
    }

    /// Selects the least-loaded schedulable node able to fit `(vcpu_count, memory_mib)`.
    ///
    /// Soft-cordoned nodes (`capacity == 0`, e.g., under host physical RAM pressure)
    /// and nodes whose last heartbeat is older than `max_heartbeat_age_ms` (when non-zero)
    /// are excluded. Ties break by remaining CPU headroom, then lexicographical node ID.
    #[must_use]
    pub fn select_node_for_spec(
        &self,
        vcpu_count: u32,
        memory_mib: u64,
        now_unix_ms: u64,
        max_heartbeat_age_ms: u64,
    ) -> Option<NodeCapacityView> {
        self.node_capacities()
            .into_iter()
            .filter(|node| {
                if !node.schedulable {
                    return false;
                }
                if max_heartbeat_age_ms > 0
                    && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms)
                        > max_heartbeat_age_ms
                {
                    return false;
                }
                node.available_cpu >= vcpu_count && node.available_memory_mib >= memory_mib
            })
            .max_by(|left, right| {
                left.available_memory_mib
                    .cmp(&right.available_memory_mib)
                    .then_with(|| left.available_cpu.cmp(&right.available_cpu))
                    .then_with(|| right.id.cmp(&left.id))
            })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedExecRequest {
    pub operation_id: String,
    pub tenant: String,
    pub sandbox: String,
    pub request: ExecRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersistedExecResult {
    pub operation_id: String,
    pub request_id: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
}

impl ControlState {
    fn normalized(mut self) -> Self {
        if self.version == 0 {
            self.version = STATE_VERSION;
        }
        self
    }
}

/// Errors returned by durable metadata backends.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Serialization(serde_json::Error),
    Backend(String),
    Conflict,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "control store I/O failed: {error}"),
            Self::Serialization(error) => {
                write!(formatter, "control store serialization failed: {error}")
            }
            Self::Backend(message) => write!(formatter, "control store backend failed: {message}"),
            Self::Conflict => formatter.write_str("control store optimistic revision conflict"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Control-plane errors, including stale-fence rejection.
#[derive(Debug)]
pub enum ControlError {
    Store(StoreError),
    InvalidIdentity(String),
    InvalidSpec(String),
    AlreadyExists(SandboxKey),
    NotFound(SandboxKey),
    NodeNotFound(NodeId),
    IdempotencyConflict,
    RevisionConflict {
        expected: u64,
        actual: u64,
    },
    StaleFence {
        expected_generation: u64,
        expected_fence: u64,
    },
    LeaseExpired,
    LeaseHardExpired,
    MissingCheckpoint(SandboxKey),
    InvalidNodeState(String),
}

impl fmt::Display for ControlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(formatter),
            Self::InvalidIdentity(message) | Self::InvalidSpec(message) => {
                formatter.write_str(message)
            }
            Self::AlreadyExists(key) => write!(formatter, "sandbox {} already exists", key.sandbox),
            Self::NotFound(key) => write!(formatter, "sandbox {} was not found", key.sandbox),
            Self::NodeNotFound(node) => write!(formatter, "node {node} was not found"),
            Self::IdempotencyConflict => {
                formatter.write_str("idempotency key was reused with different input")
            }
            Self::RevisionConflict { expected, actual } => write!(
                formatter,
                "revision conflict: expected {expected}, actual {actual}"
            ),
            Self::StaleFence {
                expected_generation,
                expected_fence,
            } => write!(
                formatter,
                "stale node fence, expected generation {expected_generation} and fence {expected_fence}"
            ),
            Self::LeaseExpired => formatter.write_str("sandbox lease has expired"),
            Self::LeaseHardExpired => formatter.write_str("sandbox hard lease has expired"),
            Self::MissingCheckpoint(key) => {
                write!(formatter, "sandbox {} has no checkpoint", key.sandbox)
            }
            Self::InvalidNodeState(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for ControlError {}

impl From<StoreError> for ControlError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Native control-plane state machine.
#[derive(Debug)]
pub struct ControlPlane<S> {
    store: S,
}

impl<S: ControlStore> ControlPlane<S> {
    /// Creates a control plane over a durable metadata store.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Returns a copy of the underlying state for inspection or recovery.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be loaded.
    pub fn state(&self) -> Result<ControlState, ControlError> {
        Ok(self.store.load()?.normalized())
    }

    /// Verifies that the backing metadata store is reachable and initialized.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be accessed.
    pub fn check_ready(&self) -> Result<(), ControlError> {
        Ok(self.store.check_ready()?)
    }

    /// Loads one durable operation and its optional exec result by identifier.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be loaded.
    pub fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, ControlError> {
        Ok(self.store.get_operation(operation_id)?)
    }

    /// Returns durable audit records in append order.
    ///
    /// # Errors
    ///
    /// Returns a store error when metadata cannot be loaded.
    pub fn audit_events(&self) -> Result<Vec<AuditEvent>, ControlError> {
        Ok(self.store.audit_events()?)
    }

    /// Appends an audit record owned by the authenticated gateway or service.
    ///
    /// # Errors
    ///
    /// Returns a store error when the event cannot be committed.
    #[allow(clippy::too_many_arguments)]
    pub fn record_audit(
        &mut self,
        tenant: impl Into<String>,
        sandbox: impl Into<String>,
        action: impl Into<String>,
        actor: impl Into<String>,
        at_unix_ms: u64,
        operation_id: Option<String>,
        details: serde_json::Value,
    ) -> Result<AuditEvent, ControlError> {
        let tenant = tenant.into();
        let sandbox = sandbox.into();
        let action = action.into();
        let actor = actor.into();
        if let Some(event) = self.store.try_record_audit(
            &tenant,
            &sandbox,
            &action,
            &actor,
            at_unix_ms,
            operation_id.as_deref(),
            &details,
        )? {
            return Ok(event);
        }
        self.mutate(|state| {
            state.next_sequence = state.next_sequence.saturating_add(1);
            let event = AuditEvent {
                event_id: format!("audit-{}", state.next_sequence),
                at_unix_ms,
                tenant,
                sandbox,
                action,
                actor,
                operation_id,
                details,
            };
            state.audit_events.push(event.clone());
            Ok(event)
        })
    }

    /// Creates a sandbox intent and a durable asynchronous operation.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid specifications, duplicate identities,
    /// idempotency conflicts, or store failures.
    pub fn create(&mut self, request: CreateRequest) -> Result<OperationRef, ControlError> {
        self.create_with_policy(request, SandboxPolicy::default())
    }

    /// Creates a sandbox with controller-owned cloud policies.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid specifications, policies, duplicate
    /// identities, idempotency conflicts, or store failures.
    pub fn create_with_policy(
        &mut self,
        request: CreateRequest,
        mut policy: SandboxPolicy,
    ) -> Result<OperationRef, ControlError> {
        request
            .spec
            .validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        policy.validate()?;
        policy.ensure_secret_placeholders();
        if let Some(operation) = self.store.try_create_with_policy(&request, &policy)? {
            return Ok(operation);
        }
        self.mutate(|state| {
            if let Some(existing) = state.idempotency.iter().find(|entry| {
                entry.tenant == request.key.tenant && entry.key == request.idempotency_key.0
            }) {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == request.key.tenant
                            && sandbox.sandbox == request.key.sandbox.as_str()
                    })
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no sandbox".into())
                    })?;
                if sandbox.spec != PersistedSpec::from_spec(&request.spec)
                    || sandbox.policy != policy
                {
                    return Err(ControlError::IdempotencyConflict);
                }
                return Ok(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: operation.command.as_ref().map(|kind| NodeCommand {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        kind: kind.clone(),
                    }),
                    replayed: true,
                });
            }
            if state.sandboxes.iter().any(|sandbox| {
                sandbox.tenant == request.key.tenant
                    && sandbox.sandbox == request.key.sandbox.as_str()
            }) {
                return Err(ControlError::AlreadyExists(request.key.clone()));
            }
            // Node agents and artifact stores currently key runtime state by
            // the sandbox identifier. Keep that namespace collision-free
            // across tenants until the tenant is carried through the node
            // protocol and storage manifest keys.
            if state
                .sandboxes
                .iter()
                .any(|sandbox| sandbox.sandbox == request.key.sandbox.as_str())
            {
                return Err(ControlError::AlreadyExists(request.key.clone()));
            }
            let sandbox =
                PersistedSandbox::new(&request.key, &request.spec, request.now_unix_ms, policy);
            let public_sandbox = sandbox.to_public()?;
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Create,
                tenant: request.key.tenant.clone(),
                sandbox: request.key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Pending,
                generation: sandbox.runtime_generation,
                fence_token: sandbox.fence_token,
                command: None,
                error: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes.push(sandbox);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: request.key.tenant,
                key: request.idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(OperationRef {
                operation_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            })
        })
    }

    /// Registers or refreshes a node heartbeat.
    ///
    /// # Errors
    ///
    /// Returns a store error when the heartbeat cannot be persisted.
    pub fn heartbeat(
        &mut self,
        node: NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<(), ControlError> {
        if let Some(()) =
            self.store
                .try_heartbeat(&node, capacity_cpu, capacity_memory_mib, now_unix_ms)?
        {
            return Ok(());
        }
        self.mutate(|state| {
            if let Some(existing) = state.nodes.iter_mut().find(|entry| entry.id == node.0) {
                existing.last_heartbeat_unix_ms = now_unix_ms;
                existing.capacity_cpu = capacity_cpu;
                existing.capacity_memory_mib = capacity_memory_mib;
            } else {
                state.nodes.push(PersistedNode {
                    id: node.0,
                    last_heartbeat_unix_ms: now_unix_ms,
                    capacity_cpu,
                    capacity_memory_mib,
                });
            }
            Ok(())
        })
    }

    /// Returns commands whose durable operation is still waiting for the
    /// supplied node to report an event.
    ///
    /// The result is intentionally derived from the durable state on every
    /// poll. A node may retry a response after a network failure and the
    /// operation id makes the node-side application idempotent.
    ///
    /// # Errors
    ///
    /// Returns a store or persisted-spec error when metadata cannot be read.
    pub fn pending_node_commands(&self, node: &NodeId) -> Result<Vec<NodeDispatch>, ControlError> {
        self.store
            .pending_node_commands(node)?
            .into_iter()
            .filter_map(|(operation, sandbox)| {
                let kind = operation.command.clone()?;
                Some((operation, sandbox, kind))
            })
            .map(|(operation, sandbox, kind)| {
                Ok(NodeDispatch {
                    tenant: sandbox.tenant.clone(),
                    request: NodeApplyRequest {
                        command: NodeCommand {
                            operation_id: operation.id,
                            sandbox: sandbox.sandbox,
                            generation: operation.generation,
                            fence_token: operation.fence_token,
                            kind,
                        },
                        spec: NodeSpec::from_spec_and_policy(
                            &sandbox.spec.to_spec()?,
                            sandbox.policy,
                        ),
                    },
                })
            })
            .collect()
    }

    /// Returns guest commands waiting for a node to execute them.
    ///
    /// Results are committed through [`Self::apply_node_exec_result`]. The
    /// operation id and fencing values make polling and result retries safe.
    ///
    /// # Errors
    ///
    /// Returns a store or persisted-spec error when metadata cannot be read.
    pub fn pending_node_execs(&self, node: &NodeId) -> Result<Vec<NodeExecDispatch>, ControlError> {
        Ok(self
            .store
            .pending_node_execs(node)?
            .into_iter()
            .map(|(operation, sandbox, request)| NodeExecDispatch {
                tenant: sandbox.tenant,
                request: NodeExecRequest {
                    operation_id: operation.id,
                    sandbox: sandbox.sandbox,
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    request: request.request,
                },
            })
            .collect())
    }

    /// Requests execution of one guest command on the assigned node.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not running or assigned, the
    /// revision is stale, the idempotency key conflicts, or storage fails.
    #[allow(clippy::too_many_lines)]
    pub fn exec(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        request: ExecRequest,
    ) -> Result<ExecOperationRef, ControlError> {
        if request.program.trim().is_empty() {
            return Err(ControlError::InvalidSpec(
                "exec program must not be empty".into(),
            ));
        }
        if let Some(exec_ref) =
            self.store
                .try_exec(key, expected_revision, &idempotency_key, &request)?
        {
            return Ok(exec_ref);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "exec idempotency record has no operation".into(),
                        )
                    })?;
                if operation.kind != OperationKind::Exec {
                    return Err(ControlError::IdempotencyConflict);
                }
                let sandbox = find_sandbox(state, key)?;
                let persisted = state
                    .exec_requests
                    .iter()
                    .find(|request| request.operation_id == operation.id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "exec operation has no persisted request".into(),
                        )
                    })?;
                return Ok(ExecOperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    request: NodeExecRequest {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        request: persisted.request.clone(),
                    },
                    replayed: true,
                });
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let sandbox = &state.sandboxes[sandbox_index];
            if sandbox.revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: sandbox.revision,
                });
            }
            if sandbox.observed != SandboxStateWire::Running {
                return Err(ControlError::InvalidNodeState(
                    "exec requires a running sandbox".into(),
                ));
            }
            if sandbox.assigned_node.is_none() {
                return Err(ControlError::InvalidNodeState(
                    "sandbox has not been assigned to a node".into(),
                ));
            }
            let generation = sandbox.runtime_generation;
            let fence_token = sandbox.fence_token;
            let mut updated_sandbox = sandbox.clone();
            updated_sandbox.last_activity_unix_ms = unix_now_ms();
            updated_sandbox.revision = updated_sandbox.revision.saturating_add(1);
            let public_sandbox = updated_sandbox.to_public()?;
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Exec,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: None,
                error: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes[sandbox_index] = updated_sandbox;
            state.operations.push(operation);
            state.exec_requests.push(PersistedExecRequest {
                operation_id: operation_id.clone(),
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                request: request.clone(),
            });
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(ExecOperationRef {
                operation_id: operation_id.clone(),
                sandbox: public_sandbox,
                operation: public_operation,
                request: NodeExecRequest {
                    operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation,
                    fence_token,
                    request,
                },
                replayed: false,
            })
        })
    }

    /// Applies one node execution result and durably completes its operation.
    ///
    /// # Errors
    ///
    /// Returns an error when the operation or fence is unknown, the event does
    /// not belong to the sandbox, or storage fails.
    pub fn apply_node_exec_result(
        &mut self,
        key: &SandboxKey,
        result: NodeExecResult,
    ) -> Result<ExecRecord, ControlError> {
        if let Some(record) = self.store.try_apply_node_exec_result(key, &result)? {
            return Ok(record);
        }
        self.mutate(|state| {
            if result.sandbox != key.sandbox.as_str() {
                return Err(ControlError::InvalidNodeState(
                    "exec result sandbox does not match the target".into(),
                ));
            }
            let operation_index = state
                .operations
                .iter()
                .position(|operation| operation.id == result.operation_id)
                .ok_or_else(|| {
                    ControlError::InvalidNodeState(
                        "exec result references an unknown operation".into(),
                    )
                })?;
            let operation = &state.operations[operation_index];
            if operation.kind != OperationKind::Exec
                || operation.tenant != key.tenant
                || operation.sandbox != key.sandbox.as_str()
            {
                return Err(ControlError::InvalidNodeState(
                    "exec result operation does not belong to the target".into(),
                ));
            }
            if operation.generation != result.generation
                || operation.fence_token != result.fence_token
            {
                return Err(ControlError::StaleFence {
                    expected_generation: operation.generation,
                    expected_fence: operation.fence_token,
                });
            }
            if let Some(existing) = state
                .exec_results
                .iter()
                .find(|existing| existing.operation_id == result.operation_id)
            {
                return Ok(ExecRecord {
                    operation_id: existing.operation_id.clone(),
                    request_id: existing.request_id,
                    stdout: existing.stdout.clone(),
                    stderr: existing.stderr.clone(),
                    exit_code: existing.exit_code,
                    error: existing.error.clone(),
                });
            }
            let record = PersistedExecResult {
                operation_id: result.operation_id.clone(),
                request_id: result.request_id,
                stdout: result.stdout,
                stderr: result.stderr,
                exit_code: if result.error.is_some() {
                    None
                } else {
                    Some(result.exit_code)
                },
                error: result.error,
            };
            let public = ExecRecord {
                operation_id: record.operation_id.clone(),
                request_id: record.request_id,
                stdout: record.stdout.clone(),
                stderr: record.stderr.clone(),
                exit_code: record.exit_code,
                error: record.error.clone(),
            };
            state.exec_results.push(record);
            let operation = &mut state.operations[operation_index];
            operation.phase = if public.error.is_some() {
                OperationPhase::Failed
            } else {
                OperationPhase::Succeeded
            };
            operation.error.clone_from(&public.error);
            let updated_op = operation.clone();
            push_operation_transitioned_audit(state, &updated_op);
            Ok(public)
        })
    }

    /// Fails closed for runtimes that were owned by a node process which has
    /// restarted without a reattach protocol.
    ///
    /// The node assignment is released only after the observed state is marked
    /// failed. A scheduler can then place a fresh restore or launch operation
    /// without treating an in-memory runtime map as durable truth.
    ///
    /// # Errors
    ///
    /// Returns a store error when the reconciliation cannot be committed.
    pub fn reconcile_node_restart(&mut self, node: &NodeId) -> Result<u64, ControlError> {
        if let Some(affected) = self.store.try_reconcile_node_restart(node)? {
            return Ok(affected);
        }
        self.mutate(|state| {
            let mut affected = 0_u64;
            let mut affected_keys = HashSet::new();
            for sandbox in &mut state.sandboxes {
                if sandbox.assigned_node.as_deref() != Some(node.0.as_str())
                    || matches!(
                        sandbox.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
                {
                    continue;
                }
                affected_keys.insert((sandbox.tenant.clone(), sandbox.sandbox.clone()));
                sandbox.observed = SandboxStateWire::Failed;
                sandbox.desired = DesiredState::Stopped;
                sandbox.assigned_node = None;
                sandbox.runtime_generation = sandbox.runtime_generation.saturating_add(1);
                sandbox.fence_token = sandbox.fence_token.saturating_add(1);
                sandbox.revision = sandbox.revision.saturating_add(1);
                affected = affected.saturating_add(1);
            }
            if !affected_keys.is_empty() {
                let mut transitioned = Vec::new();
                for operation in &mut state.operations {
                    if matches!(
                        operation.phase,
                        OperationPhase::Pending | OperationPhase::Running
                    ) && affected_keys
                        .contains(&(operation.tenant.clone(), operation.sandbox.clone()))
                    {
                        operation.phase = OperationPhase::Failed;
                        operation.error =
                            Some("node agent restarted before runtime reattach".into());
                        transitioned.push(operation.clone());
                    }
                }
                for operation in &transitioned {
                    push_operation_transitioned_audit(state, operation);
                }
            }
            Ok(affected)
        })
    }

    /// Assigns a sandbox to a registered node and advances its fencing token.
    ///
    /// # Errors
    ///
    /// Returns an error when the node is unknown, the revision is stale, or
    /// metadata cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn assign_node(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        if let Some(command) =
            self.store
                .try_assign_node(key, node, expected_revision, &idempotency_key)?
        {
            return Ok(command);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                if !matches!(
                    operation.kind,
                    OperationKind::Start | OperationKind::Restore
                ) {
                    return Err(ControlError::IdempotencyConflict);
                }
                let command_kind = operation.command.clone().ok_or_else(|| {
                    ControlError::InvalidNodeState("assignment operation has no command".into())
                })?;
                return Ok(NodeCommand {
                    operation_id: operation.id.clone(),
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    kind: command_kind,
                });
            }
            if !state.nodes.iter().any(|entry| entry.id == node.0) {
                return Err(ControlError::NodeNotFound(node.clone()));
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            if state.sandboxes[sandbox_index].revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: state.sandboxes[sandbox_index].revision,
                });
            }
            let (generation, fence_token, operation_kind, command_kind) = {
                let sandbox = &mut state.sandboxes[sandbox_index];
                sandbox.assigned_node = Some(node.0.clone());
                // Re-assignment is also the recovery transition after a
                // failed node or restore. Keep the public state honest while
                // the replacement node materializes the runtime.
                sandbox.observed = SandboxStateWire::Creating;
                sandbox.fence_token = sandbox.fence_token.saturating_add(1);
                sandbox.revision = sandbox.revision.saturating_add(1);
                let (operation_kind, command_kind) = sandbox.checkpoint.as_ref().map_or(
                    (OperationKind::Start, NodeCommandKind::Start),
                    |checkpoint| {
                        (
                            OperationKind::Restore,
                            NodeCommandKind::Restore {
                                checkpoint: checkpoint.clone(),
                            },
                        )
                    },
                );
                (
                    sandbox.runtime_generation,
                    sandbox.fence_token,
                    operation_kind,
                    command_kind,
                )
            };
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: operation_kind,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: Some(command_kind.clone()),
                error: None,
            };
            push_operation_requested_audit(state, &operation);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(NodeCommand {
                operation_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation,
                fence_token,
                kind: command_kind,
            })
        })
    }

    /// Assigns a sandbox with an existing checkpoint for an explicit restore.
    ///
    /// This keeps the public restore operation distinct from a first launch
    /// while reusing the same node fencing and idempotency path.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox has no checkpoint or assignment
    /// cannot be committed.
    pub fn restore(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<NodeCommand, ControlError> {
        if self.get(key)?.checkpoint.is_none() {
            return Err(ControlError::MissingCheckpoint(key.clone()));
        }
        self.assign_node(key, node, expected_revision, idempotency_key)
    }

    /// Requests a pause plus memory-and-disk checkpoint on the assigned node.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not assigned, the revision is
    /// stale, or the idempotency key conflicts.
    pub fn pause(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        checkpoint_id: impl Into<String>,
    ) -> Result<OperationRef, ControlError> {
        self.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            OperationKind::Snapshot,
            DesiredState::Paused,
            NodeCommandKind::Snapshot {
                checkpoint_id: checkpoint_id.into(),
            },
        )
    }

    /// Requests resumption of a paused runtime.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not assigned, the revision is
    /// stale, or the idempotency key conflicts.
    pub fn resume(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<OperationRef, ControlError> {
        self.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            OperationKind::Resume,
            DesiredState::Running,
            NodeCommandKind::Resume,
        )
    }

    /// Requests destruction of a runtime and release of its node resources.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is not assigned, the revision is
    /// stale, or the idempotency key conflicts.
    pub fn destroy(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<OperationRef, ControlError> {
        self.request_node_command(
            key,
            expected_revision,
            idempotency_key,
            OperationKind::Destroy,
            DesiredState::Stopped,
            NodeCommandKind::Destroy,
        )
    }

    /// Applies a node observation, rejecting old assignments before touching state.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is unknown, the fence is stale, or
    /// metadata cannot be committed.
    pub fn apply_node_event(
        &mut self,
        key: &SandboxKey,
        event: NodeEvent,
    ) -> Result<SandboxRecord, ControlError> {
        if let Some(record) = self.store.try_apply_node_event(key, &event)? {
            return Ok(record);
        }
        self.mutate(|state| {
            let NodeEvent {
                operation_id,
                sandbox: event_sandbox,
                generation,
                fence_token,
                observed,
                checkpoint,
                error,
                ..
            } = event;
            if event_sandbox != key.sandbox.as_str() {
                return Err(ControlError::InvalidNodeState(
                    "node event sandbox does not match the target".into(),
                ));
            }
            let operation_index = state
                .operations
                .iter()
                .position(|operation| operation.id == operation_id)
                .ok_or_else(|| {
                    ControlError::InvalidNodeState(
                        "node event references an unknown operation".into(),
                    )
                })?;
            let operation = &state.operations[operation_index];
            if operation.tenant != key.tenant || operation.sandbox != key.sandbox.as_str() {
                return Err(ControlError::InvalidNodeState(
                    "node event operation does not belong to the target".into(),
                ));
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let sandbox = &state.sandboxes[sandbox_index];
            if sandbox.runtime_generation != generation || sandbox.fence_token != fence_token {
                return Err(ControlError::StaleFence {
                    expected_generation: sandbox.runtime_generation,
                    expected_fence: sandbox.fence_token,
                });
            }
            if operation.phase == OperationPhase::Succeeded
                || operation.phase == OperationPhase::Failed
            {
                return sandbox.to_public();
            }
            let mut updated_sandbox = sandbox.clone();
            updated_sandbox.observed = observed;
            if checkpoint.is_some() {
                updated_sandbox.checkpoint.clone_from(&checkpoint);
            }
            if observed == SandboxStateWire::Stopped && operation.kind == OperationKind::Destroy {
                updated_sandbox.assigned_node = None;
            }
            updated_sandbox.revision = updated_sandbox.revision.saturating_add(1);
            let public = updated_sandbox.to_public()?;
            state.sandboxes[sandbox_index] = updated_sandbox;
            let operation = &mut state.operations[operation_index];
            operation.phase = if error.is_some() {
                OperationPhase::Failed
            } else {
                OperationPhase::Succeeded
            };
            operation.error = error;
            let updated_op = operation.clone();
            push_operation_transitioned_audit(state, &updated_op);
            Ok(public)
        })
    }

    #[allow(clippy::too_many_lines)]
    fn request_node_command(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: NodeCommandKind,
    ) -> Result<OperationRef, ControlError> {
        if let Some(op_ref) = self.store.try_request_node_command(
            key,
            expected_revision,
            &idempotency_key,
            kind,
            desired,
            &command_kind,
        )? {
            return Ok(op_ref);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                if operation.kind != kind {
                    return Err(ControlError::IdempotencyConflict);
                }
                let sandbox = find_sandbox(state, key)?;
                return Ok(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: operation.command.as_ref().map(|kind| NodeCommand {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        kind: kind.clone(),
                    }),
                    replayed: true,
                });
            }
            let sandbox_index = state
                .sandboxes
                .iter()
                .position(|sandbox| {
                    sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str()
                })
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            if state.sandboxes[sandbox_index].revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: state.sandboxes[sandbox_index].revision,
                });
            }
            if !command_is_valid_for_state(&command_kind, state.sandboxes[sandbox_index].observed) {
                return Err(ControlError::InvalidNodeState(
                    "requested node operation is incompatible with observed sandbox state".into(),
                ));
            }
            if state.sandboxes[sandbox_index].assigned_node.is_none() {
                return Err(ControlError::InvalidNodeState(
                    "sandbox has not been assigned to a node".into(),
                ));
            }
            let mut updated_sandbox = state.sandboxes[sandbox_index].clone();
            updated_sandbox.desired = desired;
            updated_sandbox.revision = updated_sandbox.revision.saturating_add(1);
            let public_sandbox = updated_sandbox.to_public()?;
            let generation = updated_sandbox.runtime_generation;
            let fence_token = updated_sandbox.fence_token;
            let sandbox_name = updated_sandbox.sandbox.clone();
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind,
                tenant: key.tenant.clone(),
                sandbox: sandbox_name,
                phase: OperationPhase::Running,
                generation,
                fence_token,
                command: Some(command_kind.clone()),
                error: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes[sandbox_index] = updated_sandbox;
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(OperationRef {
                operation_id: operation_id.clone(),
                sandbox: public_sandbox,
                operation: public_operation,
                command: Some(NodeCommand {
                    operation_id,
                    sandbox: key.sandbox.as_str().to_owned(),
                    generation,
                    fence_token,
                    kind: command_kind,
                }),
                replayed: false,
            })
        })
    }

    /// Renews a lease explicitly. Expired soft leases may be renewed before the
    /// hard deadline, while a hard-expired sandbox remains terminal.
    ///
    /// # Errors
    ///
    /// Returns an error when the revision is stale, the extension is invalid,
    /// the hard deadline has passed, or metadata cannot be committed.
    pub fn renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<SandboxRecord, ControlError> {
        if extension_ms == 0 {
            return Err(ControlError::InvalidSpec(
                "lease extension must be greater than zero".into(),
            ));
        }
        if let Some(record) =
            self.store
                .try_renew_lease(key, expected_revision, extension_ms, now_unix_ms)?
        {
            return Ok(record);
        }
        self.mutate(|state| {
            let sandbox = find_sandbox_mut(state, key)?;
            if sandbox.revision != expected_revision {
                return Err(ControlError::RevisionConflict {
                    expected: expected_revision,
                    actual: sandbox.revision,
                });
            }
            sandbox.lease.renew(extension_ms, now_unix_ms)?;
            sandbox.last_activity_unix_ms = now_unix_ms;
            sandbox.revision = sandbox.revision.saturating_add(1);
            sandbox.to_public()
        })
    }

    /// Creates a metadata-only child from a checkpoint. The artifact reference
    /// is shared and the child gets an independent runtime generation.
    ///
    /// # Errors
    ///
    /// Returns an error when the source has no checkpoint, the child exists, or
    /// metadata cannot be committed.
    #[allow(clippy::too_many_lines)]
    pub fn fork(
        &mut self,
        source: &SandboxKey,
        child: SandboxKey,
        idempotency_key: IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<OperationRef, ControlError> {
        if let Some(op_ref) = self
            .store
            .try_fork(source, &child, &idempotency_key, now_unix_ms)?
        {
            return Ok(op_ref);
        }
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == child.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "fork idempotency record has no operation".into(),
                        )
                    })?;
                let sandbox = state
                    .sandboxes
                    .iter()
                    .find(|sandbox| {
                        sandbox.tenant == child.tenant && sandbox.sandbox == child.sandbox.as_str()
                    })
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState(
                            "fork idempotency record has no sandbox".into(),
                        )
                    })?;
                return Ok(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: operation.command.as_ref().map(|kind| NodeCommand {
                        operation_id: operation.id.clone(),
                        sandbox: sandbox.sandbox.clone(),
                        generation: operation.generation,
                        fence_token: operation.fence_token,
                        kind: kind.clone(),
                    }),
                    replayed: true,
                });
            }
            if state.sandboxes.iter().any(|entry| {
                entry.tenant == child.tenant && entry.sandbox == child.sandbox.as_str()
            }) {
                return Err(ControlError::AlreadyExists(child.clone()));
            }
            // Forked runtimes use the child sandbox identifier for local
            // writable layers, pins, and remote checkpoint namespaces. Do
            // not allow a cross-tenant child to alias an existing namespace.
            if state
                .sandboxes
                .iter()
                .any(|entry| entry.sandbox == child.sandbox.as_str())
            {
                return Err(ControlError::AlreadyExists(child.clone()));
            }
            let source_record = find_sandbox(state, source)?.clone();
            let checkpoint = source_record
                .checkpoint
                .clone()
                .ok_or_else(|| ControlError::MissingCheckpoint(source.clone()))?;
            let mut child_record = source_record;
            child.tenant.clone_into(&mut child_record.tenant);
            child.sandbox.as_str().clone_into(&mut child_record.sandbox);
            child_record.observed = SandboxStateWire::Creating;
            child_record.desired = DesiredState::Running;
            child_record.runtime_generation = child_record.runtime_generation.saturating_add(1);
            child_record.fence_token = 0;
            child_record.assigned_node = None;
            child_record.revision = 1;
            child_record.checkpoint = Some(checkpoint);
            child_record.lease = LeaseRecord::from_spec(&child_record.spec.to_spec()?, now_unix_ms);
            child_record.last_activity_unix_ms = now_unix_ms;
            let public_sandbox = child_record.to_public()?;
            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Fork,
                tenant: child.tenant.clone(),
                sandbox: child.sandbox.as_str().to_owned(),
                // Fork is a metadata operation. The child runtime restore is
                // a separate assignment operation, so the fork itself is
                // complete once the durable child reference is committed.
                phase: OperationPhase::Succeeded,
                generation: child_record.runtime_generation,
                fence_token: 0,
                command: None,
                error: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.sandboxes.push(child_record);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: child.tenant,
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(OperationRef {
                operation_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            })
        })
    }

    /// Returns a public sandbox record after a restart or a remote read.
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox is unknown or metadata cannot be read.
    pub fn get(&self, key: &SandboxKey) -> Result<SandboxRecord, ControlError> {
        self.store
            .get_sandbox(key)?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?
            .to_public()
    }

    /// Returns running sandboxes whose idle policy has reached its pause
    /// deadline. A controller turns these records into normal pause operations
    /// so the lifecycle remains fenced and auditable.
    ///
    /// # Errors
    ///
    /// Returns a store or serialization error when metadata cannot be read.
    pub fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<SandboxRecord>, ControlError> {
        self.store
            .autopause_due(now_unix_ms)?
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Converts autopause candidates whose grace period has elapsed into
    /// ordinary, idempotent pause operations.
    ///
    /// The idle deadline and the grace deadline are deliberately separate.
    /// [`Self::autopause_due`] exposes candidates at the idle deadline for
    /// observability and renewal, while this method is the controller action
    /// that creates a checkpoint only after the grace window closes.
    ///
    /// # Errors
    ///
    /// Returns a control or persistence error when a candidate cannot be
    /// converted into a fenced pause operation.
    pub fn reconcile_autopause(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Vec<OperationRef>, ControlError> {
        let candidates = self.autopause_due(now_unix_ms)?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            if sandbox.assigned_node.is_none() {
                continue;
            }
            let grace_deadline = sandbox
                .last_activity_unix_ms
                .saturating_add(sandbox.policy.autopause.idle_ttl_ms)
                .saturating_add(sandbox.policy.autopause.grace_period_ms);
            if now_unix_ms < grace_deadline {
                continue;
            }
            let checkpoint_id = format!(
                "autopause-{}-{}",
                sandbox.key.sandbox, sandbox.last_activity_unix_ms
            );
            let idempotency_key = IdempotencyKey::new(format!(
                "autopause-{}-{}",
                sandbox.key.sandbox, sandbox.last_activity_unix_ms
            ))?;
            operations.push(self.pause(
                &sandbox.key,
                sandbox.revision,
                idempotency_key,
                checkpoint_id,
            )?);
        }
        Ok(operations)
    }

    /// Returns active sandboxes whose hard lease deadline has elapsed.
    ///
    /// # Errors
    ///
    /// Returns a store or serialization error when metadata cannot be read.
    pub fn expired_leases_due(&self, now_unix_ms: u64) -> Result<Vec<SandboxRecord>, ControlError> {
        self.store
            .expired_leases_due(now_unix_ms)?
            .iter()
            .map(PersistedSandbox::to_public)
            .collect()
    }

    /// Reclaims sandboxes whose hard lease deadline has elapsed.
    ///
    /// Assigned running/paused sandboxes are converted into idempotent
    /// `Destroy` commands; unassigned sandboxes are stopped directly so they
    /// immediately release tenant quotas.
    ///
    /// # Errors
    ///
    /// Returns a control or persistence error when reclamation fails.
    pub fn reconcile_expired_leases(
        &mut self,
        now_unix_ms: u64,
    ) -> Result<Vec<OperationRef>, ControlError> {
        let candidates = self.expired_leases_due(now_unix_ms)?;
        let mut operations = Vec::new();
        for sandbox in candidates {
            let idem_raw = format!("lease-expire-{}-{}", sandbox.key.sandbox, sandbox.revision);
            let idempotency_key = IdempotencyKey::new(idem_raw)?;
            if sandbox.assigned_node.is_some()
                && matches!(
                    sandbox.observed,
                    SandboxState::Running | SandboxState::Paused
                )
            {
                match self.destroy(&sandbox.key, sandbox.revision, idempotency_key) {
                    Ok(op) => operations.push(op),
                    Err(
                        ControlError::RevisionConflict { .. } | ControlError::InvalidNodeState(_),
                    ) => {}
                    Err(error) => return Err(error),
                }
            } else {
                let expired = self.expire_unassigned_sandbox(
                    &sandbox.key,
                    sandbox.revision,
                    idempotency_key,
                )?;
                if let Some(op) = expired {
                    operations.push(op);
                }
            }
        }
        Ok(operations)
    }

    /// Counts non-terminal (`observed` not `Stopped` or `Failed`) sandboxes
    /// belonging to `tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError`] when metadata cannot be read.
    pub fn active_sandbox_count(&self, tenant: &str) -> Result<u64, ControlError> {
        let state = self.store.load()?.normalized();
        let count = state
            .sandboxes
            .iter()
            .filter(|sandbox| {
                sandbox.tenant == tenant
                    && !matches!(
                        sandbox.observed,
                        SandboxStateWire::Stopped | SandboxStateWire::Failed
                    )
            })
            .count() as u64;
        Ok(count)
    }

    fn expire_unassigned_sandbox(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
    ) -> Result<Option<OperationRef>, ControlError> {
        self.mutate(|state| {
            if let Some(existing) = state
                .idempotency
                .iter()
                .find(|entry| entry.tenant == key.tenant && entry.key == idempotency_key.0)
            {
                let operation = state
                    .operations
                    .iter()
                    .find(|operation| operation.id == existing.operation_id)
                    .ok_or_else(|| {
                        ControlError::InvalidNodeState("idempotency record has no operation".into())
                    })?;
                let sandbox = find_sandbox(state, key)?;
                return Ok(Some(OperationRef {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.to_public()?,
                    operation: operation.to_public()?,
                    command: None,
                    replayed: true,
                }));
            }
            let sandbox = find_sandbox_mut(state, key)?;
            if sandbox.revision != expected_revision
                || matches!(
                    sandbox.observed,
                    SandboxStateWire::Stopped | SandboxStateWire::Failed
                )
            {
                return Ok(None);
            }
            sandbox.desired = DesiredState::Stopped;
            sandbox.observed = SandboxStateWire::Stopped;
            sandbox.assigned_node = None;
            sandbox.revision = sandbox.revision.saturating_add(1);
            let generation = sandbox.runtime_generation;
            let fence_token = sandbox.fence_token;
            let public_sandbox = sandbox.to_public()?;

            let operation_id = state.next_operation_id();
            let operation = PersistedOperation {
                id: operation_id.clone(),
                kind: OperationKind::Destroy,
                tenant: key.tenant.clone(),
                sandbox: key.sandbox.as_str().to_owned(),
                phase: OperationPhase::Succeeded,
                generation,
                fence_token,
                command: None,
                error: None,
            };
            let public_operation = operation.to_public()?;
            push_operation_requested_audit(state, &operation);
            state.operations.push(operation);
            state.idempotency.push(PersistedIdempotency {
                tenant: key.tenant.clone(),
                key: idempotency_key.0,
                operation_id: operation_id.clone(),
            });
            Ok(Some(OperationRef {
                operation_id,
                sandbox: public_sandbox,
                operation: public_operation,
                command: None,
                replayed: false,
            }))
        })
    }

    fn mutate<T>(
        &mut self,
        mutation: impl FnOnce(&mut ControlState) -> Result<T, ControlError>,
    ) -> Result<T, ControlError> {
        if let Some(state) = self.store.state_mut() {
            if state.version == 0 {
                state.version = STATE_VERSION;
            }
            let result = mutation(state)?;
            state.version = STATE_VERSION;
            state.store_revision = state.store_revision.saturating_add(1);
            return Ok(result);
        }
        let before = self.store.load()?.normalized();
        let mut state = before.clone();
        let result = mutation(&mut state)?;
        state.version = STATE_VERSION;
        state.store_revision = state.store_revision.saturating_add(1);
        self.store.commit(&before, &state)?;
        Ok(result)
    }
}

pub(crate) fn requested_audit_action(kind: OperationKind) -> String {
    format!("operation.{kind:?}.requested").to_ascii_lowercase()
}

pub(crate) fn transitioned_audit_action(kind: OperationKind) -> String {
    format!("operation.{kind:?}.transitioned").to_ascii_lowercase()
}

fn push_operation_requested_audit(state: &mut ControlState, operation: &PersistedOperation) {
    state.next_sequence = state.next_sequence.saturating_add(1);
    state.audit_events.push(AuditEvent {
        event_id: format!("audit-{}", state.next_sequence),
        at_unix_ms: unix_now_ms(),
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: requested_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase}),
    });
}

fn push_operation_transitioned_audit(state: &mut ControlState, operation: &PersistedOperation) {
    state.next_sequence = state.next_sequence.saturating_add(1);
    state.audit_events.push(AuditEvent {
        event_id: format!("audit-{}", state.next_sequence),
        at_unix_ms: unix_now_ms(),
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: transitioned_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase, "error": operation.error}),
    });
}

impl ControlState {
    fn next_operation_id(&mut self) -> String {
        self.next_sequence = self.next_sequence.saturating_add(1);
        format!("op-{}", self.next_sequence)
    }
}

impl PersistedSandbox {
    fn new(key: &SandboxKey, spec: &SandboxSpec, now: u64, policy: SandboxPolicy) -> Self {
        Self {
            tenant: key.tenant.clone(),
            sandbox: key.sandbox.as_str().to_owned(),
            spec: PersistedSpec::from_spec(spec),
            desired: DesiredState::Running,
            observed: SandboxStateWire::Creating,
            runtime_generation: 1,
            fence_token: 0,
            assigned_node: None,
            checkpoint: None,
            lease: LeaseRecord::from_spec(spec, now),
            revision: 1,
            policy,
            last_activity_unix_ms: now,
        }
    }

    fn to_public(&self) -> Result<SandboxRecord, ControlError> {
        let sandbox = SandboxId::new(self.sandbox.clone())
            .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?;
        let assigned_node = self.assigned_node.clone().map(NodeId::new).transpose()?;
        Ok(SandboxRecord {
            key: SandboxKey::new(self.tenant.clone(), sandbox)?,
            spec: self.spec.to_spec()?,
            desired: self.desired,
            observed: self.observed.into(),
            runtime_generation: self.runtime_generation,
            fence_token: self.fence_token,
            assigned_node,
            checkpoint: self.checkpoint.clone(),
            lease: self.lease.clone(),
            revision: self.revision,
            policy: self.policy.clone(),
            last_activity_unix_ms: self.last_activity_unix_ms,
        })
    }
}

impl PersistedSpec {
    fn from_spec(spec: &SandboxSpec) -> Self {
        Self {
            image_ref: spec.image_ref.clone(),
            vcpu_count: spec.vcpu_count,
            memory_mib: spec.memory_mib,
            hard_ttl_ms: spec.hard_ttl.map(duration_ms),
            lease_ttl_ms: spec.lease_ttl.map(duration_ms),
            renewal_window_ms: duration_ms(spec.renewal_window),
        }
    }

    fn to_spec(&self) -> Result<SandboxSpec, ControlError> {
        let spec = SandboxSpec {
            image_ref: self.image_ref.clone(),
            vcpu_count: self.vcpu_count,
            memory_mib: self.memory_mib,
            hard_ttl: self.hard_ttl_ms.map(std::time::Duration::from_millis),
            lease_ttl: self.lease_ttl_ms.map(std::time::Duration::from_millis),
            renewal_window: std::time::Duration::from_millis(self.renewal_window_ms),
        };
        spec.validate()
            .map_err(|error| ControlError::InvalidSpec(error.to_string()))?;
        Ok(spec)
    }
}

fn duration_ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

impl PersistedOperation {
    fn to_public(&self) -> Result<Operation, ControlError> {
        Ok(Operation {
            id: self.id.clone(),
            kind: self.kind,
            sandbox: SandboxKey::new(
                self.tenant.clone(),
                SandboxId::new(self.sandbox.clone())
                    .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
            )?,
            phase: self.phase,
            generation: self.generation,
            fence_token: self.fence_token,
            error: self.error.clone(),
        })
    }
}

fn find_sandbox<'a>(
    state: &'a ControlState,
    key: &SandboxKey,
) -> Result<&'a PersistedSandbox, ControlError> {
    state
        .sandboxes
        .iter()
        .find(|sandbox| sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str())
        .ok_or_else(|| ControlError::NotFound(key.clone()))
}

fn find_sandbox_mut<'a>(
    state: &'a mut ControlState,
    key: &SandboxKey,
) -> Result<&'a mut PersistedSandbox, ControlError> {
    state
        .sandboxes
        .iter_mut()
        .find(|sandbox| sandbox.tenant == key.tenant && sandbox.sandbox == key.sandbox.as_str())
        .ok_or_else(|| ControlError::NotFound(key.clone()))
}

fn command_is_valid_for_state(command: &NodeCommandKind, observed: SandboxStateWire) -> bool {
    match command {
        NodeCommandKind::Pause | NodeCommandKind::Snapshot { .. } => {
            observed == SandboxStateWire::Running
        }
        NodeCommandKind::Resume => observed == SandboxStateWire::Paused,
        NodeCommandKind::Destroy => {
            matches!(
                observed,
                SandboxStateWire::Running | SandboxStateWire::Paused
            )
        }
        NodeCommandKind::Start | NodeCommandKind::Restore { .. } => {
            observed == SandboxStateWire::Creating
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn key(tenant: &str, sandbox: &str) -> SandboxKey {
        SandboxKey::new(tenant, SandboxId::new(sandbox).expect("valid id")).expect("valid key")
    }

    fn spec() -> SandboxSpec {
        SandboxSpec {
            image_ref: "oci://example/base".into(),
            vcpu_count: 2,
            memory_mib: 512,
            hard_ttl: Some(Duration::from_secs(60)),
            lease_ttl: Some(Duration::from_secs(20)),
            renewal_window: Duration::from_secs(5),
        }
    }

    fn create<S: ControlStore>(plane: &mut ControlPlane<S>) -> OperationRef {
        plane
            .create(CreateRequest {
                key: key("t1", "s1"),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("create-1").expect("valid key"),
                now_unix_ms: 100,
            })
            .expect("create")
    }

    #[test]
    fn create_is_idempotent_and_persists() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let first = create(&mut plane);
        let second = plane
            .create(CreateRequest {
                key: key("t1", "s1"),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("create-1").expect("valid key"),
                now_unix_ms: 200,
            })
            .expect("replay");
        assert!(!first.replayed);
        assert!(second.replayed);
        assert_eq!(first.operation_id, second.operation_id);
        assert_eq!(plane.state().expect("state").sandboxes.len(), 1);
    }

    #[test]
    fn sandbox_id_namespace_is_global_across_tenants() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        create(&mut plane);
        let error = plane
            .create(CreateRequest {
                key: key("t2", "s1"),
                spec: spec(),
                idempotency_key: IdempotencyKey::new("create-t2-s1").expect("valid key"),
                now_unix_ms: 100,
            })
            .expect_err("a node-visible sandbox id must not alias another tenant");
        assert!(matches!(error, ControlError::AlreadyExists(key) if key.tenant == "t2"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn policy_is_durable_and_autopause_is_detectable() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let policy = SandboxPolicy {
            profile: None,
            autopause: AutopausePolicy {
                enabled: true,
                idle_ttl_ms: 50,
                grace_period_ms: 10,
            },
            network: NetworkPolicy {
                default_ingress: NetworkAction::Deny,
                default_egress: NetworkAction::Allow,
                rules: vec![NetworkRule {
                    direction: NetworkDirection::Egress,
                    action: NetworkAction::Allow,
                    cidr: "10.0.0.0/8".into(),
                    port_start: 443,
                    port_end: 443,
                    protocol: "tcp".into(),
                }],
                ..NetworkPolicy::default()
            },
            vaults: vec![VaultRef {
                name: "runtime".into(),
                secret_ref: "secret/data/runtime".into(),
                mount_path: "/run/secrets/runtime".into(),
                read_only: true,
            }],
            mounts: vec![MountSpec {
                name: "workspace".into(),
                source: "oss://bucket/workspace".into(),
                mount_path: "/workspace".into(),
                read_only: false,
                ..MountSpec::default()
            }],
            secrets: Vec::new(),
        };
        let created = plane
            .create_with_policy(
                CreateRequest {
                    key: key("t1", "s1"),
                    spec: spec(),
                    idempotency_key: IdempotencyKey::new("create-policy").expect("key"),
                    now_unix_ms: 100,
                },
                policy.clone(),
            )
            .expect("create");
        assert_eq!(created.sandbox.policy, policy);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 4, 4096, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-policy").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
            )
            .expect("running");
        assert_eq!(plane.autopause_due(149).expect("due").len(), 0);
        assert_eq!(plane.autopause_due(150).expect("due").len(), 1);
        assert_eq!(
            plane
                .reconcile_autopause(150)
                .expect("grace window remains open")
                .len(),
            0
        );
        let autopause = plane.reconcile_autopause(160).expect("autopause operation");
        assert_eq!(autopause.len(), 1);
        assert_eq!(autopause[0].operation.kind, OperationKind::Snapshot);
        assert!(
            plane
                .reconcile_autopause(161)
                .expect("autopause is idempotent while pending")
                .iter()
                .all(|operation| operation.replayed)
        );
        let audit = plane
            .record_audit(
                "t1",
                "s1",
                "autopause_due",
                "controller",
                150,
                None,
                serde_json::json!({"grace_period_ms": 10}),
            )
            .expect("audit");
        assert_eq!(
            plane.audit_events().expect("audit list").last(),
            Some(&audit)
        );
    }

    #[test]
    fn policy_validation_rejects_unsafe_mount_and_autopause_values() {
        let mut invalid = SandboxPolicy::default();
        invalid.autopause.enabled = true;
        assert!(invalid.validate().is_err());
        invalid.autopause.idle_ttl_ms = 1;
        invalid.mounts.push(MountSpec {
            name: "workspace".into(),
            source: "oss://bucket".into(),
            mount_path: "relative/path".into(),
            read_only: true,
            ..MountSpec::default()
        });
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn exec_is_durable_fenced_and_idempotent() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 4, 4096, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
            )
            .expect("running event");
        let request = ExecRequest {
            request_id: 7,
            program: "/bin/echo".into(),
            args: vec!["hello".into()],
            cwd: None,
            env: BTreeMap::new(),
            timeout_ms: None,
        };
        let operation = plane
            .exec(
                &key("t1", "s1"),
                3,
                IdempotencyKey::new("exec-1").expect("key"),
                request.clone(),
            )
            .expect("exec");
        assert!(!operation.replayed);
        assert_eq!(plane.pending_node_execs(&node).expect("pending").len(), 1);
        let replay = plane
            .exec(
                &key("t1", "s1"),
                3,
                IdempotencyKey::new("exec-1").expect("key"),
                request,
            )
            .expect("replay");
        assert!(replay.replayed);
        let result = plane
            .apply_node_exec_result(
                &key("t1", "s1"),
                NodeExecResult {
                    operation_id: operation.operation_id.clone(),
                    sandbox: "s1".into(),
                    generation: operation.request.generation,
                    fence_token: operation.request.fence_token,
                    request_id: 7,
                    stdout: b"hello\n".to_vec(),
                    stderr: Vec::new(),
                    exit_code: 0,
                    error: None,
                },
            )
            .expect("result");
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(plane.pending_node_execs(&node).expect("empty").len(), 0);
        assert_eq!(plane.state().expect("state").operations.len(), 3);
    }

    #[test]
    fn stale_node_event_is_rejected_without_mutating_state() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let command = plane
            .assign_node(
                &key("t1", "s1"),
                &NodeId::new("node-a").expect("node"),
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        let stale = NodeEvent {
            operation_id: command.operation_id.clone(),
            sandbox: "s1".into(),
            generation: command.generation,
            fence_token: command.fence_token.saturating_sub(1),
            observed: SandboxStateWire::Running,
            checkpoint: None,
            error: None,
        };
        assert!(matches!(
            plane.apply_node_event(&key("t1", "s1"), stale),
            Err(ControlError::StaleFence { .. })
        ));
        assert_eq!(
            plane.get(&key("t1", "s1")).expect("get").observed,
            SandboxState::Creating
        );
    }

    #[test]
    fn assignment_and_pause_requests_are_idempotent() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let node = NodeId::new("node-a").expect("node");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        let replayed_assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("replay assignment");
        assert_eq!(assignment, replayed_assignment);
        let pending = plane
            .pending_node_commands(&node)
            .expect("pending commands");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].tenant, "t1");
        assert_eq!(pending[0].request.command, assignment);
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id.clone(),
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
            )
            .expect("start event");
        assert_eq!(
            plane
                .pending_node_commands(&node)
                .expect("no pending commands")
                .len(),
            0
        );
        let running = plane.get(&key("t1", "s1")).expect("running");
        let paused = plane
            .pause(
                &key("t1", "s1"),
                running.revision,
                IdempotencyKey::new("pause-1").expect("key"),
                "checkpoint-1",
            )
            .expect("pause request");
        let replayed_pause = plane
            .pause(
                &key("t1", "s1"),
                1,
                IdempotencyKey::new("pause-1").expect("key"),
                "different-checkpoint",
            )
            .expect("replay pause");
        assert_eq!(paused.operation_id, replayed_pause.operation_id);
        assert_eq!(paused.command, replayed_pause.command);
        assert!(replayed_pause.replayed);
        assert_eq!(paused.sandbox.desired, DesiredState::Paused);
        assert_eq!(
            paused.command,
            Some(NodeCommand {
                operation_id: paused.operation_id.clone(),
                sandbox: "s1".into(),
                generation: 1,
                fence_token: 1,
                kind: NodeCommandKind::Snapshot {
                    checkpoint_id: "checkpoint-1".into(),
                },
            })
        );
    }

    #[test]
    fn renewal_stops_at_hard_deadline() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let renewed = plane
            .renew_lease(&key("t1", "s1"), created.sandbox.revision, 100_000, 5_000)
            .expect("renew before hard deadline");
        assert_eq!(renewed.lease.expires_at_unix_ms, Some(60_100));
        assert!(matches!(
            plane.renew_lease(&key("t1", "s1"), renewed.revision, 1, 60_100),
            Err(ControlError::LeaseHardExpired)
        ));
    }

    #[test]
    fn fork_shares_checkpoint_reference_and_gets_new_generation() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let command = plane
            .assign_node(
                &key("t1", "s1"),
                &NodeId::new("node-a").expect("node"),
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: command.operation_id,
                    sandbox: "s1".into(),
                    generation: command.generation,
                    fence_token: command.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                },
            )
            .expect("event");
        let forked = plane
            .fork(
                &key("t1", "s1"),
                key("t1", "s2"),
                IdempotencyKey::new("fork-1").expect("key"),
                200,
            )
            .expect("fork");
        assert_eq!(
            forked.sandbox.checkpoint,
            Some(CheckpointRef {
                source_sandbox: "s1".into(),
                checkpoint_id: "cp-1".into()
            })
        );
        assert_eq!(forked.sandbox.runtime_generation, 2);
        assert_eq!(forked.sandbox.fence_token, 0);
        assert_eq!(forked.operation.kind, OperationKind::Fork);
        assert_eq!(forked.operation.phase, OperationPhase::Succeeded);
        assert!(forked.command.is_none());
        let child_command = plane
            .assign_node(
                &key("t1", "s2"),
                &NodeId::new("node-a").expect("node"),
                forked.sandbox.revision,
                IdempotencyKey::new("assign-child").expect("key"),
            )
            .expect("child assignment");
        assert!(matches!(
            child_command.kind,
            NodeCommandKind::Restore {
                checkpoint: CheckpointRef {
                    source_sandbox,
                    checkpoint_id
                }
            } if source_sandbox == "s1" && checkpoint_id == "cp-1"
        ));
    }

    #[test]
    fn cross_tenant_fork_cannot_alias_an_existing_sandbox_namespace() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let command = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-source").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: command.operation_id,
                    sandbox: "s1".into(),
                    generation: command.generation,
                    fence_token: command.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                },
            )
            .expect("checkpoint event");
        let error = plane
            .fork(
                &key("t1", "s1"),
                key("t2", "s1"),
                IdempotencyKey::new("fork-t2-s1").expect("key"),
                200,
            )
            .expect_err("a cross-tenant child must not alias the source id");
        assert!(matches!(error, ControlError::AlreadyExists(key) if key.tenant == "t2"));
    }

    #[test]
    fn failed_restore_can_retry_on_another_node_with_a_fresh_fence() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let source_node = NodeId::new("node-a").expect("node");
        let target_node = NodeId::new("node-b").expect("node");
        plane
            .heartbeat(source_node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        plane
            .heartbeat(target_node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let start = plane
            .assign_node(
                &key("t1", "s1"),
                &source_node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-source").expect("key"),
            )
            .expect("assign source");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: start.operation_id,
                    sandbox: "s1".into(),
                    generation: start.generation,
                    fence_token: start.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                },
            )
            .expect("checkpoint event");
        let fork = plane
            .fork(
                &key("t1", "s1"),
                key("t1", "s2"),
                IdempotencyKey::new("fork-1").expect("key"),
                200,
            )
            .expect("fork");
        let first_restore = plane
            .assign_node(
                &key("t1", "s2"),
                &target_node,
                fork.sandbox.revision,
                IdempotencyKey::new("assign-child-1").expect("key"),
            )
            .expect("assign child");
        plane
            .apply_node_event(
                &key("t1", "s2"),
                NodeEvent {
                    operation_id: first_restore.operation_id,
                    sandbox: "s2".into(),
                    generation: first_restore.generation,
                    fence_token: first_restore.fence_token,
                    observed: SandboxStateWire::Failed,
                    checkpoint: None,
                    error: Some("target node lost the artifact".into()),
                },
            )
            .expect("failed restore event");
        let failed = plane.get(&key("t1", "s2")).expect("failed child");
        assert_eq!(failed.observed, SandboxState::Failed);
        let retry = plane
            .assign_node(
                &key("t1", "s2"),
                &source_node,
                failed.revision,
                IdempotencyKey::new("assign-child-2").expect("key"),
            )
            .expect("retry restore");
        assert!(retry.fence_token > first_restore.fence_token);
        assert!(matches!(retry.kind, NodeCommandKind::Restore { .. }));
        assert_eq!(
            plane.get(&key("t1", "s2")).expect("retrying").observed,
            SandboxState::Creating
        );
    }

    #[test]
    fn rejects_pause_when_sandbox_is_not_running() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        plane
            .heartbeat(NodeId::new("node-a").expect("node"), 8, 16_384, 100)
            .expect("heartbeat");
        let node = NodeId::new("node-a").expect("node");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
            )
            .expect("running event");
        let record = plane.get(&key("t1", "s1")).expect("record");
        let pause = plane.pause(
            &key("t1", "s1"),
            record.revision,
            IdempotencyKey::new("pause-1").expect("key"),
            "cp-1",
        );
        assert!(pause.is_ok());
        let pause = pause.expect("pause request");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: pause.operation_id,
                    sandbox: "s1".into(),
                    generation: pause.operation.generation,
                    fence_token: pause.operation.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(CheckpointRef {
                        source_sandbox: "s1".into(),
                        checkpoint_id: "cp-1".into(),
                    }),
                    error: None,
                },
            )
            .expect("paused event");
        let record = plane.get(&key("t1", "s1")).expect("record");
        let duplicate = plane.pause(
            &key("t1", "s1"),
            record.revision,
            IdempotencyKey::new("pause-2").expect("key"),
            "cp-2",
        );
        assert!(duplicate.is_err());
    }

    #[test]
    fn destroy_releases_node_assignment_after_stopped_event() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
            )
            .expect("running event");
        let running = plane.get(&key("t1", "s1")).expect("running");
        let destroy = plane
            .destroy(
                &key("t1", "s1"),
                running.revision,
                IdempotencyKey::new("destroy-1").expect("key"),
            )
            .expect("destroy request");
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: destroy.operation_id,
                    sandbox: "s1".into(),
                    generation: destroy.operation.generation,
                    fence_token: destroy.operation.fence_token,
                    observed: SandboxStateWire::Stopped,
                    checkpoint: None,
                    error: None,
                },
            )
            .expect("stopped event");
        assert!(
            plane
                .get(&key("t1", "s1"))
                .expect("record")
                .assigned_node
                .is_none()
        );
    }

    #[test]
    fn node_restart_fails_closed_and_releases_running_sandboxes() {
        let mut plane = ControlPlane::new(MemoryStore::default());
        let created = create(&mut plane);
        let node = NodeId::new("node-a").expect("node");
        plane
            .heartbeat(node.clone(), 8, 16_384, 100)
            .expect("heartbeat");
        let assignment = plane
            .assign_node(
                &key("t1", "s1"),
                &node,
                created.sandbox.revision,
                IdempotencyKey::new("assign-1").expect("key"),
            )
            .expect("assign");
        let assignment_operation_id = assignment.operation_id.clone();
        plane
            .apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment.operation_id,
                    sandbox: "s1".into(),
                    generation: assignment.generation,
                    fence_token: assignment.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
            )
            .expect("running event");
        assert_eq!(plane.reconcile_node_restart(&node).expect("reconcile"), 1);
        let record = plane.get(&key("t1", "s1")).expect("record");
        assert_eq!(record.observed, SandboxState::Failed);
        assert_eq!(record.desired, DesiredState::Stopped);
        assert!(record.assigned_node.is_none());
        assert!(matches!(
            plane.apply_node_event(
                &key("t1", "s1"),
                NodeEvent {
                    operation_id: assignment_operation_id,
                    sandbox: "s1".into(),
                    generation: 1,
                    fence_token: 1,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                },
            ),
            Err(ControlError::StaleFence { .. })
        ));
    }

    #[test]
    fn file_store_recovers_state_after_reopen() {
        let path = std::env::temp_dir().join(format!("mabox-control-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut plane = ControlPlane::new(FileStore::new(&path));
        create(&mut plane);
        let reopened = ControlPlane::new(FileStore::new(&path));
        assert_eq!(
            reopened.get(&key("t1", "s1")).expect("recovered").revision,
            1
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn node_frame_round_trips_apply_request() {
        let request = NodeApplyRequest {
            command: NodeCommand {
                operation_id: "op-1".into(),
                sandbox: "sandbox-1".into(),
                generation: 2,
                fence_token: 3,
                kind: NodeCommandKind::Start,
            },
            spec: NodeSpec::from_spec(&spec()),
        };
        let message = NodeWireMessage::Apply(request);
        let mut bytes = Vec::new();
        write_node_frame(&mut bytes, &message).expect("frame should encode");
        let decoded = read_node_frame(&mut bytes.as_slice())
            .expect("frame should decode")
            .expect("frame should be present");
        assert_eq!(decoded, message);
    }

    #[test]
    fn node_frame_rejects_oversized_payloads() {
        let message = NodeWireMessage::Error {
            message: "x".repeat(MAX_NODE_FRAME_BYTES),
        };
        let error = write_node_frame(&mut Vec::new(), &message).expect_err("frame is too large");
        assert!(matches!(error, NodeWireError::FrameTooLarge(_)));
    }

    #[test]
    fn postgres_tls_rewrites_verify_modes_for_driver_and_maps_policy() {
        let ca = OsStr::new("/etc/mabox/ca.crt");

        let (uri_full, verify_full) = prepare_postgres_connection(
            "postgresql://mabox:s3cret@34.120.1.2:5432/mabox?connect_timeout=5&sslmode=verify-full&application_name=mabox",
            Some(ca),
        )
        .expect("verify-full URI should succeed");
        assert_eq!(
            uri_full,
            "postgresql://mabox:s3cret@34.120.1.2:5432/mabox?connect_timeout=5&sslmode=require&application_name=mabox"
        );
        assert_eq!(verify_full, PostgresTlsVerify::VerifyFull);
        assert!(uri_full.parse::<postgres::Config>().is_ok());

        let (uri_ca, verify_ca) = prepare_postgres_connection(
            "postgres://mabox@db.example/mabox?SSLMODE=VERIFY-CA",
            Some(ca),
        )
        .expect("verify-ca URI should succeed");
        assert_eq!(uri_ca, "postgres://mabox@db.example/mabox?sslmode=require");
        assert_eq!(verify_ca, PostgresTlsVerify::VerifyCa);
        assert!(uri_ca.parse::<postgres::Config>().is_ok());

        let (kv_full, kv_verify) = prepare_postgres_connection(
            "host=34.120.1.2 user=mabox dbname=mabox sslmode='verify-full'",
            Some(ca),
        )
        .expect("verify-full key-value DSN should succeed");
        assert_eq!(
            kv_full,
            "host=34.120.1.2 user=mabox dbname=mabox sslmode='require'"
        );
        assert_eq!(kv_verify, PostgresTlsVerify::VerifyFull);
        assert!(kv_full.parse::<postgres::Config>().is_ok());

        let (_, require_no_ca) = prepare_postgres_connection(
            "postgresql://mabox@db.example/mabox?sslmode=require",
            None,
        )
        .expect("require without CA");
        assert_eq!(require_no_ca, PostgresTlsVerify::None);

        let (_, require_with_ca) = prepare_postgres_connection(
            "postgresql://mabox@db.example/mabox?sslmode=require",
            Some(ca),
        )
        .expect("require with CA");
        assert_eq!(require_with_ca, PostgresTlsVerify::VerifyCa);

        let (_, disable_mode) = prepare_postgres_connection(
            "postgresql://mabox@127.0.0.1/mabox?sslmode=disable",
            Some(ca),
        )
        .expect("disable mode");
        assert_eq!(disable_mode, PostgresTlsVerify::None);

        let err =
            prepare_postgres_connection("postgresql://mabox@db.example/mabox?sslmode=bogus", None)
                .expect_err("invalid sslmode should fail");
        assert!(err.to_string().contains("unsupported PostgreSQL sslmode"));
    }

    #[test]
    fn runtime_profile_catalog_builtins_overlay_and_validation() {
        let catalog = ProfileCatalog::builtin();
        assert_eq!(catalog.list().len(), 5);
        let micro = catalog.get("micro-tool").expect("micro-tool preset");
        assert!(!micro.track_dirty_pages);
        assert_eq!(micro.default_network_egress, Some(NetworkAction::Deny));
        assert_eq!(micro.max_vcpu_count, Some(2));
        assert_eq!(micro.max_memory_mib, Some(512));

        let coding = catalog.get("coding-agent").expect("coding-agent preset");
        assert!(coding.track_dirty_pages);
        assert!(coding.evict_on_pause);
        assert!(coding.prefer_uffd);
        assert_eq!(coding.balloon_mib, Some(512));
        assert!(coding.free_page_reporting);

        let overlay = ProfileCatalog::from_json_overlay(
            r#"[{
                "name": "python-fast",
                "description": "Trimmed Python golden snapshot profile",
                "rootfs_ref": "/artifacts/python.ext4",
                "kernel_ref": "/artifacts/vmlinux-micro",
                "golden_snapshot": {
                    "source_sandbox": "golden-python",
                    "checkpoint_id": "v1"
                },
                "boot_args": "reboot=k panic=1 pci=off quiet init=/usr/local/bin/mabox-guest-agent",
                "default_vcpu_count": 1,
                "default_memory_mib": 256,
                "max_vcpu_count": 2,
                "max_memory_mib": 512,
                "track_dirty_pages": false,
                "evict_on_pause": true,
                "prefer_uffd": true,
                "required_capabilities": ["vsock", "urandom"]
            }]"#,
        )
        .expect("valid JSON overlay");
        let py = overlay.get("python-fast").expect("custom profile");
        assert_eq!(py.rootfs_ref.as_deref(), Some("/artifacts/python.ext4"));
        assert_eq!(
            py.golden_snapshot
                .as_ref()
                .map(|g| g.checkpoint_id.as_str()),
            Some("v1")
        );

        // Rejects path traversal, relative rootfs, and invalid profile names.
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"../escape","default_vcpu_count":1,"default_memory_mib":256}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-rootfs","rootfs_ref":"relative/rootfs.ext4","default_vcpu_count":1,"default_memory_mib":256}]"#
            )
            .is_err()
        );
        assert!(
            ProfileCatalog::from_json_overlay(
                r#"[{"name":"bad-kernel","kernel_ref":"/opt/../etc/passwd","default_vcpu_count":1,"default_memory_mib":256}]"#
            )
            .is_err()
        );

        let mut policy = SandboxPolicy {
            profile: Some("coding-agent".to_owned()),
            ..SandboxPolicy::default()
        };
        policy.validate().expect("valid profile name");
        let encoded = serde_json::to_string(&policy).expect("serialize");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, policy);

        policy.profile = Some("Bad Uppercase!".to_owned());
        assert!(policy.validate().is_err());
    }

    #[test]
    fn network_host_policy_validation_and_backwards_compat() {
        let mut policy = SandboxPolicy::default();
        policy.network.allowed_hosts = vec![
            "api.openai.com".to_owned(),
            "*.github.com".to_owned(),
            "localhost".to_owned(),
        ];
        policy.network.blocked_hosts = vec!["169.254.169.254".to_owned(), "*.internal".to_owned()];
        policy.network.allow_private_ips = true;
        policy.validate().expect("valid host patterns");

        let encoded = serde_json::to_string(&policy).expect("serialize");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, policy);

        // Legacy JSON without allowed_hosts/blocked_hosts/allow_private_ips decodes cleanly.
        let legacy: NetworkPolicy = serde_json::from_str(
            r#"{"default_ingress":"Deny","default_egress":"Allow","rules":[]}"#,
        )
        .expect("legacy network policy");
        assert_eq!(legacy, NetworkPolicy::default());
        let legacy_reencoded = serde_json::to_string(&legacy).expect("re-encode");
        assert!(!legacy_reencoded.contains("allowed_hosts"));
        assert!(!legacy_reencoded.contains("blocked_hosts"));
        assert!(!legacy_reencoded.contains("allow_private_ips"));

        for bad in [
            "",
            "   ",
            "https://api.openai.com",
            "api.openai.com/v1",
            "bad host.com",
            "bad\nhost.com",
            "*",
            "*.",
            "foo.*.com",
            "*.*.com",
            ".leading.com",
            "trailing.com.",
            "-bad.com",
            "bad-.com",
        ] {
            let mut p = SandboxPolicy::default();
            p.network.allowed_hosts = vec![bad.to_owned()];
            assert!(
                p.validate().is_err(),
                "expected allowed_hosts {bad:?} to fail"
            );

            let mut p2 = SandboxPolicy::default();
            p2.network.blocked_hosts = vec![bad.to_owned()];
            assert!(
                p2.validate().is_err(),
                "expected blocked_hosts {bad:?} to fail"
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn secret_binding_validation_and_deterministic_placeholder_generation() {
        let policy = SandboxPolicy {
            secrets: vec![
                SecretBinding {
                    env_name: "OPENAI_API_KEY".to_owned(),
                    placeholder: String::new(),
                    allowed_hosts: vec!["api.openai.com".to_owned(), "*.openai.com".to_owned()],
                    secret_ref: "gcp://secrets/openai".to_owned(),
                },
                SecretBinding {
                    env_name: "GITHUB_TOKEN".to_owned(),
                    placeholder: "custom_placeholder_token".to_owned(),
                    allowed_hosts: vec!["api.github.com".to_owned()],
                    secret_ref: "gcp://secrets/github".to_owned(),
                },
            ],
            ..SandboxPolicy::default()
        };
        policy.validate().expect("valid secret bindings");

        let mut plane = ControlPlane::new(MemoryStore::default());
        let req = CreateRequest {
            key: key("t-sec", "sb-sec"),
            spec: spec(),
            idempotency_key: IdempotencyKey::new("create-sec").expect("idem"),
            now_unix_ms: 1_000,
        };
        let created = plane
            .create_with_policy(req.clone(), policy.clone())
            .expect("create with secrets");
        let generated = &created.sandbox.policy.secrets[0].placeholder;
        assert!(generated.starts_with("mabox_secret_"));
        assert_eq!(generated.len(), "mabox_secret_".len() + 24);
        assert_eq!(
            created.sandbox.policy.secrets[1].placeholder,
            "custom_placeholder_token"
        );

        // Idempotent replay with original empty placeholder must compute the exact same token.
        let replayed = plane
            .create_with_policy(req, policy.clone())
            .expect("idempotent replay with empty placeholder");
        assert!(replayed.replayed);
        assert_eq!(replayed.sandbox.policy, created.sandbox.policy);

        // Calling ensure_secret_placeholders directly is deterministic and idempotent.
        let mut copy = policy.clone();
        copy.ensure_secret_placeholders();
        assert_eq!(copy.secrets[0].placeholder, *generated);
        copy.ensure_secret_placeholders();
        assert_eq!(copy.secrets[0].placeholder, *generated);

        // Rejects empty allowed_hosts.
        let mut bad = SandboxPolicy::default();
        bad.secrets.push(SecretBinding {
            env_name: "API_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: Vec::new(),
            secret_ref: "vault://k".to_owned(),
        });
        assert!(bad.validate().is_err());

        // Rejects invalid env_name.
        for bad_env in ["", "1ABC", "BAD-NAME", "BAD NAME", "BAD.NAME"] {
            let mut p = SandboxPolicy::default();
            p.secrets.push(SecretBinding {
                env_name: bad_env.to_owned(),
                placeholder: String::new(),
                allowed_hosts: vec!["api.example.com".to_owned()],
                secret_ref: "vault://k".to_owned(),
            });
            assert!(
                p.validate().is_err(),
                "expected env_name {bad_env:?} to fail"
            );
        }

        // Rejects duplicate env_name.
        let mut dup = SandboxPolicy::default();
        dup.secrets.push(SecretBinding {
            env_name: "DUP_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_ref: "vault://k1".to_owned(),
        });
        dup.secrets.push(SecretBinding {
            env_name: "DUP_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.other.com".to_owned()],
            secret_ref: "vault://k2".to_owned(),
        });
        assert!(dup.validate().is_err());

        // Rejects empty secret_ref and whitespace/control chars in placeholder.
        let mut empty_ref = SandboxPolicy::default();
        empty_ref.secrets.push(SecretBinding {
            env_name: "VALID_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_ref: "   ".to_owned(),
        });
        assert!(empty_ref.validate().is_err());

        let mut bad_placeholder = SandboxPolicy::default();
        bad_placeholder.secrets.push(SecretBinding {
            env_name: "VALID_KEY".to_owned(),
            placeholder: "has space".to_owned(),
            allowed_hosts: vec!["api.example.com".to_owned()],
            secret_ref: "vault://k".to_owned(),
        });
        assert!(bad_placeholder.validate().is_err());
    }

    #[test]
    fn mount_kinds_write_modes_hide_paths_and_exec_request_round_trip() {
        let mut policy = SandboxPolicy::default();
        policy.mounts.push(MountSpec {
            name: "scratch".into(),
            source: String::new(),
            mount_path: "/tmp/scratch".into(),
            read_only: false,
            kind: MountKind::Memory,
            write_mode: MountWriteMode::ReadWrite,
            hide_paths: Vec::new(),
        });
        policy.mounts.push(MountSpec {
            name: "repo".into(),
            source: "/srv/repo".into(),
            mount_path: "/workspace".into(),
            read_only: false,
            kind: MountKind::Shadow,
            write_mode: MountWriteMode::Ephemeral,
            hide_paths: vec![".env".into(), "secrets/prod.key".into()],
        });
        policy.validate().expect("memory and shadow mounts valid");

        let encoded = serde_json::to_string(&policy).expect("encode policy");
        let decoded: SandboxPolicy = serde_json::from_str(&encoded).expect("decode policy");
        assert_eq!(decoded, policy);

        // HostPath / Shadow still require non-empty source.
        let mut bad_shadow = SandboxPolicy::default();
        bad_shadow.mounts.push(MountSpec {
            name: "shadow-empty".into(),
            source: String::new(),
            mount_path: "/workspace".into(),
            read_only: false,
            kind: MountKind::Shadow,
            write_mode: MountWriteMode::Ephemeral,
            hide_paths: Vec::new(),
        });
        assert!(bad_shadow.validate().is_err());

        // Traversal in hide_paths is rejected.
        let mut bad_hide = SandboxPolicy::default();
        bad_hide.mounts.push(MountSpec {
            name: "repo".into(),
            source: "/srv/repo".into(),
            mount_path: "/workspace".into(),
            read_only: false,
            kind: MountKind::Shadow,
            write_mode: MountWriteMode::ReadOnly,
            hide_paths: vec!["../escape".into()],
        });
        assert!(bad_hide.validate().is_err());

        // Legacy ExecRequest JSON without env/timeout_ms decodes cleanly.
        let legacy_exec: ExecRequest = serde_json::from_str(
            r#"{"request_id":1,"program":"/bin/echo","args":["ok"],"cwd":null}"#,
        )
        .expect("legacy exec request");
        assert!(legacy_exec.env.is_empty());
        assert_eq!(legacy_exec.timeout_ms, None);

        let mut env = BTreeMap::new();
        env.insert("KEY".into(), "VAL".into());
        let rich_exec = ExecRequest {
            request_id: 2,
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "echo $KEY".into()],
            cwd: Some("/workspace".into()),
            env,
            timeout_ms: Some(10_000),
        };
        let encoded_exec = serde_json::to_string(&rich_exec).expect("encode exec");
        let decoded_exec: ExecRequest = serde_json::from_str(&encoded_exec).expect("decode exec");
        assert_eq!(decoded_exec, rich_exec);
    }

    #[test]
    fn node_capacities_and_scheduler_respect_overcommit_paused_release_and_soft_cordon() {
        let mut control = ControlPlane::new(MemoryStore::default());
        let node_a = NodeId::new("node-a").expect("valid node");
        let node_b = NodeId::new("node-b").expect("valid node");
        let node_c = NodeId::new("node-c").expect("valid node");

        // node-a: 16 overcommitted vCPUs, 8192 MiB; node-b: 8 vCPUs, 4096 MiB; node-c: soft-cordoned (0, 0).
        control
            .heartbeat(node_a.clone(), 16, 8192, 1000)
            .expect("hb a");
        control
            .heartbeat(node_b.clone(), 8, 4096, 1000)
            .expect("hb b");
        control.heartbeat(node_c.clone(), 0, 0, 1000).expect("hb c");

        // Assign two active sandboxes to node-a (2 vCPU, 2048 MiB each -> 4 vCPU, 4096 MiB allocated).
        for idx in 1..=2 {
            let key = SandboxKey::new("t", SandboxId::new(format!("sb-{idx}")).expect("id"))
                .expect("key");
            let created = control
                .create(CreateRequest {
                    key: key.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: 2,
                        memory_mib: 2048,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(30),
                    },
                    idempotency_key: IdempotencyKey::new(format!("create-{idx}")).expect("idem"),
                    now_unix_ms: 1000,
                })
                .expect("create");
            control
                .assign_node(
                    &key,
                    &node_a,
                    created.sandbox.revision,
                    IdempotencyKey::new(format!("assign-{idx}")).expect("idem"),
                )
                .expect("assign");
        }

        let state = control.state().expect("state");
        let caps = state.node_capacities();
        let cap_a = caps.iter().find(|c| c.id == "node-a").expect("node-a");
        let cap_b = caps.iter().find(|c| c.id == "node-b").expect("node-b");
        let cap_c = caps.iter().find(|c| c.id == "node-c").expect("node-c");
        assert_eq!(cap_a.allocated_cpu, 4);
        assert_eq!(cap_a.allocated_memory_mib, 4096);
        assert_eq!(cap_a.available_cpu, 12);
        assert_eq!(cap_a.available_memory_mib, 4096);
        assert!(cap_a.schedulable);
        assert_eq!(cap_b.available_memory_mib, 4096);
        assert!(!cap_c.schedulable);

        // Tie on available memory (4096 MiB) -> picks node-a due to higher available CPU (12 vs 8).
        let picked = state
            .select_node_for_spec(2, 2048, 1000, 60_000)
            .expect("should pick node");
        assert_eq!(picked.id, "node-a");

        // Request exceeding node-b's CPU (10 vCPUs) still fits node-a (12 free).
        let big = state
            .select_node_for_spec(10, 1024, 1000, 60_000)
            .expect("should pick node-a");
        assert_eq!(big.id, "node-a");

        // Soft-cordoned node-c is never picked even for tiny workloads when other nodes are full.
        assert!(state.select_node_for_spec(1, 5000, 1000, 60_000).is_none());
    }
}
