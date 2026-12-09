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
}

impl StorageBackend {
    /// Parses a storage backend name (`auto`, `block-ext4`, `overlayfs`).
    ///
    /// # Errors
    ///
    /// Returns [`WorkspaceError::Config`] if the string is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, WorkspaceError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "block-ext4" | "block_ext4" | "block" | "ext4" => Ok(Self::BlockExt4),
            "overlayfs" | "overlay" | "shadow" => Ok(Self::OverlayFs),
            other => Err(WorkspaceError::Config(format!(
                "unsupported storage_backend `{other}`; expected `auto`, `block-ext4`, or `overlayfs`"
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
}
