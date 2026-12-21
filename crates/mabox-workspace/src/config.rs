//! Project configuration (`.mabox/workspace.toml`) parsing, rendering, and
//! repository identity helpers.
//!
//! Zero external TOML dependency: implements a strict, deterministic parser
//! and canonical serializer for `.mabox/workspace.toml`.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::WorkspaceError;

/// Relative path to the workspace config inside a repository root.
pub const WORKSPACE_CONFIG_REL_PATH: &str = ".mabox/workspace.toml";

/// Default guest mount path for the isolated repository.
pub const DEFAULT_WORKDIR: &str = "/repo";

/// Default base specification for `mabox wt fork`.
pub const DEFAULT_BASE_SPEC: &str = "working-tree";

/// Default branch prefix for `mabox wt publish --mode branch`.
pub const DEFAULT_PUBLISH_BRANCH_PREFIX: &str = "mabox/";

/// Default idle eviction timeout (seconds) for local idle VMs with no active
/// exec, PTY, port-forward, or background service.
pub const DEFAULT_IDLE_EVICT_SECS: u64 = 120;

/// Default guest vCPU count when neither CLI flags nor `.mabox/workspace.toml`
/// specify one.
pub const DEFAULT_VCPU_COUNT: u8 = 1;

/// Default guest memory (MiB) when neither CLI flags nor `.mabox/workspace.toml`
/// specify one.
pub const DEFAULT_MEMORY_MIB: u32 = 512;

/// Built-in non-overridable security defaults hidden from guests by default.
pub const DEFAULT_HIDE_PATHS: &[&str] = &[".env", ".env.*", ".git/hooks", "*.pem", "*.key"];

/// Default maximum exported patch size accepted by the host validator (32 MiB).
pub const DEFAULT_MAX_PATCH_BYTES: usize = 32 * 1024 * 1024;

/// Fixed logical size (64 GiB sparse) for per-repo `base.ext4` and cloned
/// per-worktree block disks so they match Apple VZ Golden Snapshot geometry.
pub const DEFAULT_BASE_DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Local worktree storage backend selection under `[runtime]`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageBackend {
    /// Automatically uses `BlockExt4` on filesystems supporting O(1) file
    /// reflinks (macOS APFS, Linux XFS/Btrfs) and transparently falls back to
    /// `OverlayFs` on non-reflink filesystems (Linux ext4, NTFS) or when the
    /// guest image lacks `mkfs.ext4`.
    #[default]
    Auto,
    /// Persistent per-repo sparse `base.ext4` block disk cloned O(1) per
    /// worktree and attached directly as `/dev/vdb`.
    BlockExt4,
    /// Zero-redundancy read-only `VirtioFS` + Linux `overlayfs (redirect_dir=on)`.
    OverlayFs,
    /// Boot directly from the configured ADR-011 Template (remote or local)
    /// without host shadow directory copying or `base.ext4` seeding, injecting
    /// only the host Git working-tree delta if dirty (Issue #289).
    CloudTemplate,
}

impl StorageBackend {
    /// Parses a storage backend name (`auto`, `block-ext4`, `overlayfs`,
    /// `cloud-template`).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Config`] if the string is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, WorkspaceError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "block-ext4" | "block_ext4" | "block" | "ext4" => Ok(Self::BlockExt4),
            "overlayfs" | "overlay" | "shadow" => Ok(Self::OverlayFs),
            "cloud-template" | "cloud_template" | "cloud" | "template" => Ok(Self::CloudTemplate),
            other => Err(WorkspaceError::Config(format!(
                "unsupported storage_backend `{other}`; expected `auto`, `block-ext4`, `overlayfs`, or `cloud-template`"
            ))),
        }
    }

    /// Canonical kebab-case string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::BlockExt4 => "block-ext4",
            Self::OverlayFs => "overlayfs",
            Self::CloudTemplate => "cloud-template",
        }
    }
}

/// Top-level `.mabox/workspace.toml` configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    pub version: u32,
    pub workdir: String,
    pub default_base: String,
    pub publish_branch_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_cmd: Option<String>,
    pub runtime: RuntimeConfig,
    pub shadow: ShadowConfig,
    pub network: NetworkConfig,
    pub secrets: BTreeMap<String, SecretSpec>,
}

/// Runtime lifecycle settings under `[runtime]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeConfig {
    pub idle_evict_secs: u64,
    #[serde(default)]
    pub storage_backend: StorageBackend,
    /// Optional default guest vCPU count for worktrees and `base.ext4` warmup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpu: Option<u8>,
    /// Optional default guest memory (MiB) for worktrees and `base.ext4` warmup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    /// Optional repo-relative paths excluded when seeding `base.ext4` from the
    /// host (e.g. `["target"]` to skip incompatible host build artifacts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub base_exclude: Vec<String>,
    /// Optional shell command run inside the Linux VM at `/mnt/base_out` (or
    /// `/repo` during incremental `refresh-base`) to pre-warm build caches
    /// inside `base.ext4` (e.g. `"cargo test --no-run"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_warmup_cmd: Option<String>,
}

/// Shadow mount settings under `[shadow]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShadowConfig {
    pub hide: Vec<String>,
}

/// Egress network policy under `[network]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub allow_private_ips: bool,
}

/// Placeholder-injected secret specification under `[secrets]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecretSpec {
    #[serde(rename = "ref")]
    pub secret_ref: String,
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            version: 1,
            workdir: DEFAULT_WORKDIR.to_owned(),
            default_base: DEFAULT_BASE_SPEC.to_owned(),
            publish_branch_prefix: DEFAULT_PUBLISH_BRANCH_PREFIX.to_owned(),
            template: None,
            test_cmd: None,
            runtime: RuntimeConfig {
                idle_evict_secs: DEFAULT_IDLE_EVICT_SECS,
                storage_backend: StorageBackend::Auto,
                vcpu: None,
                memory_mib: None,
                base_exclude: Vec::new(),
                base_warmup_cmd: None,
            },
            shadow: ShadowConfig {
                hide: DEFAULT_HIDE_PATHS.iter().map(|s| (*s).to_owned()).collect(),
            },
            network: NetworkConfig {
                allow_hosts: Vec::new(),
                allow_private_ips: false,
            },
            secrets: BTreeMap::new(),
        }
    }
}

impl WorkspaceConfig {
    /// Returns the effective merged `hide_paths` combining built-in security
    /// defaults with user-configured entries (deduplicated, preserving order).
    #[must_use]
    pub fn effective_hide_paths(&self, include_defaults: bool, extra: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_unique = |item: &str| {
            let trimmed = item.trim();
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        };
        if include_defaults {
            for item in DEFAULT_HIDE_PATHS {
                push_unique(item);
            }
        }
        for item in &self.shadow.hide {
            push_unique(item);
        }
        for item in extra {
            push_unique(item);
        }
        out
    }

    /// Returns the effective storage backend, honoring `MABOX_WT_STORAGE_BACKEND`
    /// if set in the process environment.
    #[must_use]
    pub fn effective_storage_backend(&self) -> StorageBackend {
        if let Ok(raw) = env::var("MABOX_WT_STORAGE_BACKEND")
            && let Ok(parsed) = StorageBackend::parse(&raw)
        {
            return parsed;
        }
        self.runtime.storage_backend
    }

    /// Returns the effective default vCPU count (`[runtime].vcpu` or `1`).
    #[must_use]
    pub fn effective_vcpu(&self) -> u8 {
        self.runtime.vcpu.unwrap_or(DEFAULT_VCPU_COUNT).max(1)
    }

    /// Returns the effective default memory in MiB (`[runtime].memory_mib` or `512`).
    #[must_use]
    pub fn effective_memory_mib(&self) -> u32 {
        self.runtime
            .memory_mib
            .unwrap_or(DEFAULT_MEMORY_MIB)
            .max(128)
    }

    /// Returns normalized, deduplicated repo-relative paths excluded from
    /// `base.ext4` seeding (`[runtime].base_exclude`).
    #[must_use]
    pub fn effective_base_exclude(&self) -> Vec<String> {
        let mut out = Vec::new();
        for raw in &self.runtime.base_exclude {
            if let Ok(norm) = normalize_base_exclude_entry(raw)
                && !out.iter().any(|existing| existing == &norm)
            {
                out.push(norm);
            }
        }
        out
    }

    /// Loads `.mabox/workspace.toml` from `repo_root` if present, otherwise
    /// returns [`WorkspaceConfig::default`].
    ///
    /// # Errors
    ///
    /// Returns an error if the config file exists but cannot be read or parsed.
    pub fn load_from_repo(repo_root: &Path) -> Result<Self, WorkspaceError> {
        let path = repo_root.join(WORKSPACE_CONFIG_REL_PATH);
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(WorkspaceError::Io(err)),
        };
        parse_workspace_toml(&raw)
    }

    /// Writes `.mabox/workspace.toml` atomically under `repo_root`.
    ///
    /// # Errors
    ///
    /// Returns an error if directories cannot be created or the file cannot be written.
    pub fn save_to_repo(&self, repo_root: &Path) -> Result<PathBuf, WorkspaceError> {
        let path = repo_root.join(WORKSPACE_CONFIG_REL_PATH);
        let content = render_workspace_toml(self);
        crate::registry::atomic_write_bytes(&path, content.as_bytes())?;
        Ok(path)
    }
}

/// Computes a stable short hex identifier for a canonical repository path.
#[must_use]
pub fn repo_id(repo_root: &Path) -> String {
    let canonical = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Resolves the base directory for local `mabox` worktree state
/// (`MABOX_WORKTREES_DIR` or `~/.mabox/worktrees`).
#[must_use]
pub fn default_worktrees_dir() -> PathBuf {
    if let Ok(explicit) = env::var("MABOX_WORKTREES_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    default_mabox_home().join("worktrees")
}

/// Resolves `~/.mabox` (or `MABOX_HOME` if set).
#[must_use]
pub fn default_mabox_home() -> PathBuf {
    if let Ok(explicit) = env::var("MABOX_HOME") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Some(home) = env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")) {
        return PathBuf::from(home).join(".mabox");
    }
    env::temp_dir().join("mabox")
}

/// Renders a [`WorkspaceConfig`] into clean, human-editable TOML.
#[must_use]
pub fn render_workspace_toml(config: &WorkspaceConfig) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "version = {}", config.version);
    let _ = writeln!(out, "workdir = {}", toml_quote(&config.workdir));
    let _ = writeln!(out, "default_base = {}", toml_quote(&config.default_base));
    let _ = writeln!(
        out,
        "publish_branch_prefix = {}",
        toml_quote(&config.publish_branch_prefix)
    );
    if let Some(template) = &config.template {
        let _ = writeln!(out, "template = {}", toml_quote(template));
    }
    if let Some(test_cmd) = &config.test_cmd {
        let _ = writeln!(out, "test_cmd = {}", toml_quote(test_cmd));
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "[runtime]");
    let _ = writeln!(out, "idle_evict_secs = {}", config.runtime.idle_evict_secs);
    if config.runtime.storage_backend != StorageBackend::Auto {
        let _ = writeln!(
            out,
            "storage_backend = {}",
            toml_quote(config.runtime.storage_backend.as_str())
        );
    }
    if let Some(vcpu) = config.runtime.vcpu {
        let _ = writeln!(out, "vcpu = {vcpu}");
    }
    if let Some(memory_mib) = config.runtime.memory_mib {
        let _ = writeln!(out, "memory_mib = {memory_mib}");
    }
    if !config.runtime.base_exclude.is_empty() {
        write_toml_string_array(&mut out, "base_exclude", &config.runtime.base_exclude);
    }
    if let Some(warmup_cmd) = &config.runtime.base_warmup_cmd {
        let _ = writeln!(out, "base_warmup_cmd = {}", toml_quote(warmup_cmd));
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "[shadow]");
    write_toml_string_array(&mut out, "hide", &config.shadow.hide);

    let _ = writeln!(out);
    let _ = writeln!(out, "[network]");
    write_toml_string_array(&mut out, "allow_hosts", &config.network.allow_hosts);
    if config.network.allow_private_ips {
        let _ = writeln!(out, "allow_private_ips = true");
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "[secrets]");
    if config.secrets.is_empty() {
        let _ = writeln!(
            out,
            "# GITHUB_TOKEN = {{ ref = \"env://GITHUB_TOKEN\", hosts = [\"api.github.com\", \"github.com\"] }}"
        );
    } else {
        for (env_name, spec) in &config.secrets {
            let hosts = spec
                .hosts
                .iter()
                .map(|h| toml_quote(h))
                .collect::<Vec<_>>()
                .join(", ");
            if let Some(placeholder) = &spec.placeholder {
                let _ = writeln!(
                    out,
                    "{env_name} = {{ ref = {}, hosts = [{hosts}], placeholder = {} }}",
                    toml_quote(&spec.secret_ref),
                    toml_quote(placeholder)
                );
            } else {
                let _ = writeln!(
                    out,
                    "{env_name} = {{ ref = {}, hosts = [{hosts}] }}",
                    toml_quote(&spec.secret_ref)
                );
            }
        }
    }

    out
}

fn write_toml_string_array(out: &mut String, key: &str, values: &[String]) {
    use std::fmt::Write as _;

    if values.is_empty() {
        let _ = writeln!(out, "{key} = []");
        return;
    }
    let _ = writeln!(out, "{key} = [");
    for value in values {
        let _ = writeln!(out, "  {},", toml_quote(value));
    }
    let _ = writeln!(out, "]");
}

fn toml_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parses `.mabox/workspace.toml` into a [`WorkspaceConfig`].
///
/// # Errors
///
/// Returns [`WorkspaceError::Config`] if the TOML syntax or field types are invalid.
#[allow(clippy::too_many_lines)]
pub fn parse_workspace_toml(input: &str) -> Result<WorkspaceConfig, WorkspaceError> {
    let mut config = WorkspaceConfig::default();
    let mut section = String::new();
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0;

    while idx < lines.len() {
        let raw_line = strip_toml_comment(lines[idx]);
        let trimmed = raw_line.trim();
        idx += 1;

        if trimmed.is_empty() {
            continue;
        }

        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            trimmed[1..trimmed.len() - 1]
                .trim()
                .clone_into(&mut section);
            continue;
        }

        let Some((key_raw, val_start)) = trimmed.split_once('=') else {
            return Err(WorkspaceError::Config(format!(
                "invalid line {idx} in workspace.toml: expected key = value"
            )));
        };
        let key = key_raw.trim();
        let mut value_buf = val_start.trim().to_owned();

        // Accumulate multi-line arrays `[ ... ]` or inline tables `{ ... }`.
        while !delimiters_balanced(&value_buf) {
            if idx >= lines.len() {
                return Err(WorkspaceError::Config(format!(
                    "unterminated value for key `{key}` in workspace.toml"
                )));
            }
            let next_clean = strip_toml_comment(lines[idx]);
            value_buf.push(' ');
            value_buf.push_str(next_clean.trim());
            idx += 1;
        }

        match (section.as_str(), key) {
            ("", "version") => {
                config.version = value_buf.parse::<u32>().map_err(|e| {
                    WorkspaceError::Config(format!("invalid version `{value_buf}`: {e}"))
                })?;
                if config.version != 1 {
                    return Err(WorkspaceError::Config(format!(
                        "unsupported workspace.toml version {}; expected 1",
                        config.version
                    )));
                }
            }
            ("", "workdir") => {
                config.workdir = parse_toml_string(&value_buf)?;
            }
            ("", "default_base") => {
                config.default_base = parse_toml_string(&value_buf)?;
            }
            ("", "publish_branch_prefix") => {
                config.publish_branch_prefix = parse_toml_string(&value_buf)?;
            }
            ("", "template") => {
                let s = parse_toml_string(&value_buf)?;
                config.template = (!s.is_empty()).then_some(s);
            }
            ("", "test_cmd") => {
                let s = parse_toml_string(&value_buf)?;
                config.test_cmd = (!s.is_empty()).then_some(s);
            }
            ("runtime", "idle_evict_secs") => {
                config.runtime.idle_evict_secs = value_buf.parse::<u64>().map_err(|e| {
                    WorkspaceError::Config(format!("invalid idle_evict_secs `{value_buf}`: {e}"))
                })?;
            }
            ("runtime", "storage_backend") => {
                let raw = parse_toml_string(&value_buf)?;
                config.runtime.storage_backend = StorageBackend::parse(&raw)?;
            }
            ("runtime", "vcpu") => {
                let parsed = value_buf.parse::<u8>().map_err(|e| {
                    WorkspaceError::Config(format!("invalid runtime.vcpu `{value_buf}`: {e}"))
                })?;
                if parsed == 0 {
                    return Err(WorkspaceError::Config(
                        "runtime.vcpu must be >= 1".to_owned(),
                    ));
                }
                config.runtime.vcpu = Some(parsed);
            }
            ("runtime", "memory_mib") => {
                let parsed = value_buf.parse::<u32>().map_err(|e| {
                    WorkspaceError::Config(format!("invalid runtime.memory_mib `{value_buf}`: {e}"))
                })?;
                if parsed < 128 {
                    return Err(WorkspaceError::Config(format!(
                        "runtime.memory_mib must be >= 128, got {parsed}"
                    )));
                }
                config.runtime.memory_mib = Some(parsed);
            }
            ("runtime", "base_exclude") => {
                let items = parse_toml_string_array(&value_buf)?;
                let mut validated = Vec::with_capacity(items.len());
                for item in &items {
                    validated.push(normalize_base_exclude_entry(item)?);
                }
                config.runtime.base_exclude = validated;
            }
            ("runtime", "base_warmup_cmd") => {
                let s = parse_toml_string(&value_buf)?;
                config.runtime.base_warmup_cmd = (!s.trim().is_empty()).then_some(s);
            }
            ("shadow", "hide") => {
                config.shadow.hide = parse_toml_string_array(&value_buf)?;
            }
            ("network", "allow_hosts") => {
                config.network.allow_hosts = parse_toml_string_array(&value_buf)?;
            }
            ("network", "allow_private_ips") => {
                config.network.allow_private_ips = parse_toml_bool(&value_buf)?;
            }
            ("secrets", env_name) => {
                let spec = parse_secret_inline_table(&value_buf)?;
                config.secrets.insert(env_name.to_owned(), spec);
            }
            (sec, other) => {
                return Err(WorkspaceError::Config(format!(
                    "unknown key `{other}` in section `[{sec}]`"
                )));
            }
        }
    }

    if !config.workdir.starts_with('/') {
        return Err(WorkspaceError::Config(format!(
            "workdir must be an absolute guest path, got `{}`",
            config.workdir
        )));
    }

    Ok(config)
}

/// Built-in repository ecosystem preset for `mabox wt init --preset <name>`.
///
/// Presets expand explicitly into `.mabox/workspace.toml` (`template`,
/// `base_exclude`, `base_warmup_cmd`, `vcpu`, `memory_mib`, `allow_hosts`)
/// without introducing opaque runtime heuristics; every generated field remains
/// directly editable by users and agents.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkspacePreset {
    Auto,
    Node,
    Electron,
    Rust,
    Python,
}

impl WorkspacePreset {
    /// Parses a CLI/MCP preset string (`auto`, `node`, `electron`, `rust`,
    /// `python`, plus common aliases).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Config`] for unrecognized preset names.
    pub fn parse(raw: &str) -> Result<Self, WorkspaceError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "node" | "node-dev" | "ts" | "typescript" | "js" | "javascript" => Ok(Self::Node),
            "electron" | "electron-dev" => Ok(Self::Electron),
            "rust" | "rust-dev" => Ok(Self::Rust),
            "python" | "python-dev" | "py" => Ok(Self::Python),
            other => Err(WorkspaceError::Config(format!(
                "unknown workspace preset `{other}` (expected `auto`, `node`, `electron`, `rust`, or `python`)"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Node => "node",
            Self::Electron => "electron",
            Self::Rust => "rust",
            Self::Python => "python",
        }
    }
}

/// Concrete resolved preset values derived from a repository's manifest files.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedWorkspacePreset {
    pub preset: WorkspacePreset,
    pub recommended_template: String,
    pub vcpu: u8,
    pub memory_mib: u32,
    pub base_exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_warmup_cmd: Option<String>,
    pub allow_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detected_signals: Vec<String>,
}

const MAX_PACKAGE_JSON_BYTES: u64 = 524_288;
const MAX_NPMRC_BYTES: u64 = 131_072;

fn package_json_uses_electron(pkg_json_path: &Path) -> bool {
    let Ok(meta) = fs::metadata(pkg_json_path) else {
        return false;
    };
    if meta.len() > MAX_PACKAGE_JSON_BYTES {
        return false;
    }
    let Ok(raw) = fs::read_to_string(pkg_json_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return false;
    };
    ["dependencies", "devDependencies", "peerDependencies"]
        .iter()
        .any(|section| {
            val.get(*section)
                .and_then(serde_json::Value::as_object)
                .is_some_and(|deps| deps.contains_key("electron"))
        })
}

fn extract_npmrc_registry_hosts(npmrc_path: &Path) -> Vec<String> {
    let Ok(meta) = fs::metadata(npmrc_path) else {
        return Vec::new();
    };
    if meta.len() > MAX_NPMRC_BYTES {
        return Vec::new();
    }
    let Ok(raw) = fs::read_to_string(npmrc_path) else {
        return Vec::new();
    };
    let mut hosts = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key_trim = key.trim();
        if key_trim != "registry" && !key_trim.ends_with(":registry") {
            continue;
        }
        let url = val.trim().trim_matches('"').trim_matches('\'');
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"));
        let Some(rest) = rest else {
            continue;
        };
        // Drop any path/query and userinfo (`user:pass@host`) so only the host
        // name (without port or credentials) is proposed for `allow_hosts`.
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority
            .rsplit_once('@')
            .map_or(authority, |(_, right)| right);
        let host = if host_port.starts_with('[') {
            host_port
                .strip_prefix('[')
                .and_then(|s| s.split(']').next())
                .unwrap_or("")
        } else {
            host_port.split(':').next().unwrap_or("")
        };
        if !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            && !hosts.iter().any(|h: &String| h.eq_ignore_ascii_case(host))
        {
            hosts.push(host.to_ascii_lowercase());
        }
    }
    hosts
}

/// Resolves a [`WorkspacePreset`] against explicit manifest/lockfile signals in
/// `repo_root`.
///
/// For [`WorkspacePreset::Auto`], returns `None` when no recognized ecosystem
/// manifest is present so `mabox` never fabricates speculative config.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn resolve_workspace_preset(
    preset: WorkspacePreset,
    repo_root: &Path,
) -> Option<ResolvedWorkspacePreset> {
    let mut signals = Vec::new();
    let concrete = match preset {
        WorkspacePreset::Auto => {
            let pkg_json = repo_root.join("package.json");
            if pkg_json.is_file() {
                signals.push("package.json".to_owned());
                if package_json_uses_electron(&pkg_json) {
                    signals.push("package.json:electron".to_owned());
                    WorkspacePreset::Electron
                } else {
                    WorkspacePreset::Node
                }
            } else if repo_root.join("Cargo.toml").is_file() {
                signals.push("Cargo.toml".to_owned());
                WorkspacePreset::Rust
            } else if repo_root.join("pyproject.toml").is_file()
                || repo_root.join("requirements.txt").is_file()
                || repo_root.join("uv.lock").is_file()
            {
                WorkspacePreset::Python
            } else {
                return None;
            }
        }
        other => other,
    };

    match concrete {
        WorkspacePreset::Node | WorkspacePreset::Electron => {
            if repo_root.join("package.json").is_file()
                && !signals.iter().any(|s| s == "package.json")
            {
                signals.push("package.json".to_owned());
            }
            let warmup = if repo_root.join("pnpm-lock.yaml").is_file() {
                signals.push("pnpm-lock.yaml".to_owned());
                "pnpm install --frozen-lockfile"
            } else if repo_root.join("bun.lock").is_file() {
                signals.push("bun.lock".to_owned());
                "bun install --frozen-lockfile"
            } else if repo_root.join("bun.lockb").is_file() {
                signals.push("bun.lockb".to_owned());
                "bun install --frozen-lockfile"
            } else if repo_root.join("yarn.lock").is_file() {
                signals.push("yarn.lock".to_owned());
                "yarn install --frozen-lockfile"
            } else if repo_root.join("package-lock.json").is_file() {
                signals.push("package-lock.json".to_owned());
                "npm ci"
            } else {
                "npm install"
            };
            let mut allow_hosts = vec!["registry.npmjs.org".to_owned()];
            let npmrc = repo_root.join(".npmrc");
            if npmrc.is_file() {
                signals.push(".npmrc".to_owned());
                for host in extract_npmrc_registry_hosts(&npmrc) {
                    if !allow_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                        allow_hosts.push(host);
                    }
                }
            }
            let mut base_exclude = vec![
                "**/node_modules".to_owned(),
                "**/.turbo".to_owned(),
                "**/.next".to_owned(),
                "**/dist".to_owned(),
            ];
            let template = if concrete == WorkspacePreset::Electron {
                base_exclude.push("**/out".to_owned());
                base_exclude.push("**/release".to_owned());
                "electron-dev".to_owned()
            } else {
                "node-dev".to_owned()
            };
            Some(ResolvedWorkspacePreset {
                preset: concrete,
                recommended_template: template,
                vcpu: 4,
                memory_mib: 4096,
                base_exclude,
                base_warmup_cmd: Some(warmup.to_owned()),
                allow_hosts,
                detected_signals: signals,
            })
        }
        WorkspacePreset::Rust => {
            if repo_root.join("Cargo.toml").is_file() && !signals.iter().any(|s| s == "Cargo.toml")
            {
                signals.push("Cargo.toml".to_owned());
            }
            let warmup = if repo_root.join("Cargo.lock").is_file() {
                signals.push("Cargo.lock".to_owned());
                "cargo fetch --locked"
            } else {
                "cargo fetch"
            };
            Some(ResolvedWorkspacePreset {
                preset: WorkspacePreset::Rust,
                recommended_template: "rust-dev".to_owned(),
                vcpu: 4,
                memory_mib: 4096,
                base_exclude: vec!["target".to_owned()],
                base_warmup_cmd: Some(warmup.to_owned()),
                allow_hosts: vec![
                    "crates.io".to_owned(),
                    "index.crates.io".to_owned(),
                    "static.crates.io".to_owned(),
                ],
                detected_signals: signals,
            })
        }
        WorkspacePreset::Python => {
            let warmup = if repo_root.join("uv.lock").is_file() {
                signals.push("uv.lock".to_owned());
                Some("uv sync --frozen".to_owned())
            } else if repo_root.join("poetry.lock").is_file() {
                signals.push("poetry.lock".to_owned());
                Some("poetry install --no-interaction".to_owned())
            } else if repo_root.join("requirements.txt").is_file() {
                signals.push("requirements.txt".to_owned());
                Some("pip install -r requirements.txt".to_owned())
            } else if repo_root.join("pyproject.toml").is_file() {
                signals.push("pyproject.toml".to_owned());
                Some("pip install -e .".to_owned())
            } else {
                None
            };
            Some(ResolvedWorkspacePreset {
                preset: WorkspacePreset::Python,
                recommended_template: "python-dev".to_owned(),
                vcpu: 2,
                memory_mib: 2048,
                base_exclude: vec![
                    ".venv".to_owned(),
                    "**/__pycache__".to_owned(),
                    "**/.pytest_cache".to_owned(),
                    "**/.mypy_cache".to_owned(),
                ],
                base_warmup_cmd: warmup,
                allow_hosts: vec!["pypi.org".to_owned(), "files.pythonhosted.org".to_owned()],
                detected_signals: signals,
            })
        }
        WorkspacePreset::Auto => None,
    }
}

/// Validates and normalizes one `[runtime].base_exclude` repo-relative entry.
///
/// Supports exact repo-relative paths (`"target"`, `"apps/web/dist"`), single-
/// segment wildcards (`"packages/*/node_modules"`), and recursive `**` globs
/// (`"**/node_modules"`, `"**/.turbo"`).
///
/// # Errors
///
/// Returns [`WorkspaceError::Config`] if the path is empty, absolute, escapes
/// the repository root, wipes the entire repository (`*`/`**`), or targets `.git`.
pub fn normalize_base_exclude_entry(raw: &str) -> Result<String, WorkspaceError> {
    let trimmed = raw.trim().trim_start_matches("./").trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(WorkspaceError::Config(
            "runtime.base_exclude entries cannot be empty".to_owned(),
        ));
    }
    if trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(WorkspaceError::Config(format!(
            "runtime.base_exclude entry `{raw}` must be a repo-relative POSIX path"
        )));
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(WorkspaceError::Config(format!(
            "runtime.base_exclude entry `{raw}` cannot contain `.`, `..`, or empty segments"
        )));
    }
    if parts.contains(&".git") {
        return Err(WorkspaceError::Config(
            "runtime.base_exclude cannot exclude `.git`".to_owned(),
        ));
    }
    if parts.iter().all(|p| *p == "*" || *p == "**") {
        return Err(WorkspaceError::Config(format!(
            "runtime.base_exclude entry `{raw}` cannot match the entire repository"
        )));
    }
    Ok(parts.join("/"))
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn delimiters_balanced(value: &str) -> bool {
    let mut brackets: i32 = 0;
    let mut braces: i32 = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for ch in value.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' => brackets += 1,
            ']' => brackets -= 1,
            '{' => braces += 1,
            '}' => braces -= 1,
            _ => {}
        }
    }

    !in_double && !in_single && brackets <= 0 && braces <= 0
}

fn parse_toml_bool(raw: &str) -> Result<bool, WorkspaceError> {
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(WorkspaceError::Config(format!(
            "expected boolean `true` or `false`, got `{other}`"
        ))),
    }
}

fn parse_toml_string(raw: &str) -> Result<String, WorkspaceError> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Ok(inner.to_owned());
    }
    let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return Err(WorkspaceError::Config(format!(
            "expected quoted TOML string, got `{trimmed}`"
        )));
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some(other) => {
                return Err(WorkspaceError::Config(format!(
                    "unsupported escape sequence `\\{other}` in string"
                )));
            }
            None => {
                return Err(WorkspaceError::Config(
                    "dangling backslash in TOML string".to_owned(),
                ));
            }
        }
    }
    Ok(out)
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, WorkspaceError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(WorkspaceError::Config(format!(
            "expected TOML array `[...]`, got `{trimmed}`"
        )));
    };
    let mut out = Vec::new();
    for item in split_top_level(inner, ',') {
        let entry = item.trim();
        if entry.is_empty() {
            continue;
        }
        out.push(parse_toml_string(entry)?);
    }
    Ok(out)
}

fn parse_secret_inline_table(raw: &str) -> Result<SecretSpec, WorkspaceError> {
    let trimmed = raw.trim();
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Err(WorkspaceError::Config(format!(
            "expected inline table `{{ ref = ..., hosts = [...] }}`, got `{trimmed}`"
        )));
    };
    let mut secret_ref: Option<String> = None;
    let mut hosts: Vec<String> = Vec::new();
    let mut placeholder: Option<String> = None;

    for pair in split_top_level(inner, ',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            return Err(WorkspaceError::Config(format!(
                "invalid secret table entry `{pair}`"
            )));
        };
        match k.trim() {
            "ref" => secret_ref = Some(parse_toml_string(v)?),
            "hosts" => hosts = parse_toml_string_array(v)?,
            "placeholder" => placeholder = Some(parse_toml_string(v)?),
            other => {
                return Err(WorkspaceError::Config(format!(
                    "unknown field `{other}` in secret specification"
                )));
            }
        }
    }

    let secret_ref = secret_ref.ok_or_else(|| {
        WorkspaceError::Config("secret specification requires `ref = \"...\"`".to_owned())
    })?;
    if hosts.is_empty() {
        return Err(WorkspaceError::Config(
            "secret specification requires non-empty `hosts = [...]`".to_owned(),
        ));
    }

    Ok(SecretSpec {
        secret_ref,
        hosts,
        placeholder,
    })
}

fn split_top_level(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut brackets: i32 = 0;
    let mut braces: i32 = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '[' => brackets += 1,
            ']' => brackets -= 1,
            '{' => braces += 1,
            '}' => braces -= 1,
            c if c == sep && brackets == 0 && braces == 0 => {
                parts.push(&input[start..idx]);
                start = idx + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};

    use super::*;

    #[test]
    fn concurrent_save_to_repo_never_collides_and_leaves_valid_toml() {
        let base =
            std::env::temp_dir().join(format!("mabox-ws-config-concurrent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir repo");

        let threads = 12;
        let barrier = Arc::new(Barrier::new(threads));
        let handles: Vec<_> = (0..threads)
            .map(|i| {
                let repo = base.clone();
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    for j in 0..10 {
                        let mut cfg = WorkspaceConfig::default();
                        cfg.runtime.idle_evict_secs =
                            u64::try_from(100 + i * 10 + j).unwrap_or(100);
                        cfg.template = Some(format!("tmpl-{i}-{j}"));
                        cfg.save_to_repo(&repo)
                            .expect("concurrent save_to_repo must never fail with ENOENT");
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().expect("join thread");
        }

        let loaded = WorkspaceConfig::load_from_repo(&base).expect("valid workspace.toml on disk");
        assert!(
            loaded
                .template
                .as_deref()
                .is_some_and(|t| t.starts_with("tmpl-"))
        );

        let mabox_dir = base.join(".mabox");
        let leftovers: Vec<_> = fs::read_dir(&mabox_dir)
            .expect("read .mabox")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no leftover temp files expected in .mabox: {leftovers:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_preset_auto_detects_node_npmrc_electron_rust_python_and_empty() {
        let base =
            std::env::temp_dir().join(format!("mabox-ws-preset-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // 1. pnpm monorepo with private .npmrc registry (including credentials stripped).
        let pnpm_repo = base.join("pnpm-repo");
        fs::create_dir_all(&pnpm_repo).expect("mkdir");
        fs::write(pnpm_repo.join("package.json"), r#"{"name":"mono"}"#).expect("write pkg");
        fs::write(pnpm_repo.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n")
            .expect("write lock");
        fs::write(
            pnpm_repo.join(".npmrc"),
            "registry=https://user:secret@npm.corp.internal:8443/repository/npm/\n@acme:registry=https://packages.acme.dev/npm/\n",
        )
        .expect("write npmrc");
        let resolved =
            resolve_workspace_preset(WorkspacePreset::Auto, &pnpm_repo).expect("detect node");
        assert_eq!(resolved.preset, WorkspacePreset::Node);
        assert_eq!(resolved.recommended_template, "node-dev");
        assert_eq!(
            resolved.base_warmup_cmd.as_deref(),
            Some("pnpm install --frozen-lockfile")
        );
        assert!(resolved.base_exclude.iter().any(|e| e == "**/node_modules"));
        assert!(
            resolved
                .allow_hosts
                .iter()
                .any(|h| h == "registry.npmjs.org")
        );
        assert!(
            resolved
                .allow_hosts
                .iter()
                .any(|h| h == "npm.corp.internal")
        );
        assert!(
            resolved
                .allow_hosts
                .iter()
                .any(|h| h == "packages.acme.dev")
        );
        assert!(
            !resolved.allow_hosts.iter().any(|h| h.contains("secret")),
            "credentials must never leak into allow_hosts"
        );

        // 2. Electron repo detected via devDependencies.electron.
        let electron_repo = base.join("electron-repo");
        fs::create_dir_all(&electron_repo).expect("mkdir");
        fs::write(
            electron_repo.join("package.json"),
            r#"{"name":"app","devDependencies":{"electron":"^35.0.0"}}"#,
        )
        .expect("write pkg");
        fs::write(electron_repo.join("yarn.lock"), "").expect("write yarn");
        let resolved_el = resolve_workspace_preset(WorkspacePreset::Auto, &electron_repo)
            .expect("detect electron");
        assert_eq!(resolved_el.preset, WorkspacePreset::Electron);
        assert_eq!(resolved_el.recommended_template, "electron-dev");
        assert_eq!(
            resolved_el.base_warmup_cmd.as_deref(),
            Some("yarn install --frozen-lockfile")
        );

        // 3. Rust repo with Cargo.lock.
        let rust_repo = base.join("rust-repo");
        fs::create_dir_all(&rust_repo).expect("mkdir");
        fs::write(rust_repo.join("Cargo.toml"), "[package]\nname=\"demo\"\n").expect("write");
        fs::write(rust_repo.join("Cargo.lock"), "").expect("write");
        let resolved_rs =
            resolve_workspace_preset(WorkspacePreset::Auto, &rust_repo).expect("detect rust");
        assert_eq!(resolved_rs.preset, WorkspacePreset::Rust);
        assert_eq!(resolved_rs.base_exclude, vec!["target".to_owned()]);
        assert_eq!(
            resolved_rs.base_warmup_cmd.as_deref(),
            Some("cargo fetch --locked")
        );

        // 4. Python repo with uv.lock.
        let py_repo = base.join("py-repo");
        fs::create_dir_all(&py_repo).expect("mkdir");
        fs::write(py_repo.join("pyproject.toml"), "[project]\nname=\"demo\"\n").expect("write");
        fs::write(py_repo.join("uv.lock"), "").expect("write");
        let resolved_py =
            resolve_workspace_preset(WorkspacePreset::Auto, &py_repo).expect("detect python");
        assert_eq!(resolved_py.preset, WorkspacePreset::Python);
        assert_eq!(
            resolved_py.base_warmup_cmd.as_deref(),
            Some("uv sync --frozen")
        );

        // 5. Empty repo returns None under Auto (no speculative config).
        let empty_repo = base.join("empty-repo");
        fs::create_dir_all(&empty_repo).expect("mkdir");
        assert!(resolve_workspace_preset(WorkspacePreset::Auto, &empty_repo).is_none());

        // 6. Preset string labels & explicit preset signal deduplication.
        assert_eq!(WorkspacePreset::Auto.as_str(), "auto");
        assert_eq!(WorkspacePreset::Node.as_str(), "node");
        assert_eq!(WorkspacePreset::Electron.as_str(), "electron");
        assert_eq!(WorkspacePreset::Rust.as_str(), "rust");
        assert_eq!(WorkspacePreset::Python.as_str(), "python");

        assert_eq!(
            resolved
                .detected_signals
                .iter()
                .filter(|s| s.as_str() == "package.json")
                .count(),
            1
        );
        let explicit_node_with_pkg =
            resolve_workspace_preset(WorkspacePreset::Node, &pnpm_repo).expect("explicit node");
        assert_eq!(
            explicit_node_with_pkg
                .detected_signals
                .iter()
                .filter(|s| s.as_str() == "package.json")
                .count(),
            1
        );
        let explicit_node_empty =
            resolve_workspace_preset(WorkspacePreset::Node, &empty_repo).expect("explicit node");
        assert!(
            !explicit_node_empty
                .detected_signals
                .iter()
                .any(|s| s == "package.json")
        );

        assert_eq!(
            resolved_rs
                .detected_signals
                .iter()
                .filter(|s| s.as_str() == "Cargo.toml")
                .count(),
            1
        );
        let explicit_rust_with_toml =
            resolve_workspace_preset(WorkspacePreset::Rust, &rust_repo).expect("explicit rust");
        assert_eq!(
            explicit_rust_with_toml
                .detected_signals
                .iter()
                .filter(|s| s.as_str() == "Cargo.toml")
                .count(),
            1
        );
        let explicit_rust_empty =
            resolve_workspace_preset(WorkspacePreset::Rust, &empty_repo).expect("explicit rust");
        assert!(
            !explicit_rust_empty
                .detected_signals
                .iter()
                .any(|s| s == "Cargo.toml")
        );

        // 7. Python Auto detection via requirements.txt-only and uv.lock-only.
        let req_only = base.join("req-only");
        fs::create_dir_all(&req_only).expect("mkdir");
        fs::write(req_only.join("requirements.txt"), "pytest==8.0.0\n").expect("write");
        assert_eq!(
            resolve_workspace_preset(WorkspacePreset::Auto, &req_only)
                .expect("detect requirements.txt")
                .preset,
            WorkspacePreset::Python
        );
        let uv_only = base.join("uv-only");
        fs::create_dir_all(&uv_only).expect("mkdir");
        fs::write(uv_only.join("uv.lock"), "").expect("write");
        assert_eq!(
            resolve_workspace_preset(WorkspacePreset::Auto, &uv_only)
                .expect("detect uv.lock")
                .preset,
            WorkspacePreset::Python
        );

        // 8. Exact size boundary checks and .npmrc comment/invalid/dedup handling.
        let boundary_dir = base.join("boundary");
        fs::create_dir_all(&boundary_dir).expect("mkdir");
        let pkg_prefix = r#"{"devDependencies":{"electron":"1"},"pad":""#;
        let pkg_suffix = r#""}"#;
        let exact_pkg_path = boundary_dir.join("exact_pkg.json");
        let pad_len = usize::try_from(MAX_PACKAGE_JSON_BYTES).expect("fits")
            - pkg_prefix.len()
            - pkg_suffix.len();
        let exact_pkg = format!("{pkg_prefix}{}{pkg_suffix}", "a".repeat(pad_len));
        assert_eq!(exact_pkg.len() as u64, MAX_PACKAGE_JSON_BYTES);
        fs::write(&exact_pkg_path, &exact_pkg).expect("write exact pkg");
        assert!(package_json_uses_electron(&exact_pkg_path));
        let over_pkg_path = boundary_dir.join("over_pkg.json");
        fs::write(&over_pkg_path, format!("{exact_pkg} ")).expect("write over pkg");
        assert!(!package_json_uses_electron(&over_pkg_path));

        let npmrc_body = "\n#@h:registry=https://hash-comment.example/\n;@s:registry=https://semi-comment.example/\nregistry=https://bad host!.example/\n@a:registry=https://dup.example/npm/\n@b:registry=https://DUP.EXAMPLE/npm/\n";
        let exact_npmrc_path = boundary_dir.join("exact.npmrc");
        let npmrc_pad = usize::try_from(MAX_NPMRC_BYTES).expect("fits") - npmrc_body.len();
        let exact_npmrc = format!("{npmrc_body}{}", " ".repeat(npmrc_pad));
        assert_eq!(exact_npmrc.len() as u64, MAX_NPMRC_BYTES);
        fs::write(&exact_npmrc_path, &exact_npmrc).expect("write exact npmrc");
        assert_eq!(
            extract_npmrc_registry_hosts(&exact_npmrc_path),
            vec!["dup.example".to_owned()]
        );
        let over_npmrc_path = boundary_dir.join("over.npmrc");
        fs::write(&over_npmrc_path, format!("{exact_npmrc} ")).expect("write over npmrc");
        assert_eq!(
            extract_npmrc_registry_hosts(&over_npmrc_path),
            Vec::<String>::new()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn storage_backend_cloud_template_parses_and_roundtrips() {
        for raw in ["cloud-template", "cloud_template", "cloud", "template"] {
            assert_eq!(
                StorageBackend::parse(raw).expect("parse cloud-template"),
                StorageBackend::CloudTemplate
            );
        }
        assert_eq!(StorageBackend::CloudTemplate.as_str(), "cloud-template");
        let mut cfg = WorkspaceConfig::default();
        cfg.runtime.storage_backend = StorageBackend::CloudTemplate;
        let rendered = render_workspace_toml(&cfg);
        assert!(rendered.contains("storage_backend = \"cloud-template\""));
        let parsed = parse_workspace_toml(&rendered).expect("roundtrip parse");
        assert_eq!(
            parsed.runtime.storage_backend,
            StorageBackend::CloudTemplate
        );
    }
}
