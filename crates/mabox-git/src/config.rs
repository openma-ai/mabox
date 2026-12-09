//! Zero-config `.mabox/git.toml` parser and deterministic toolchain inference
//! (RFC-0003 §9.2 & AGENTS.md).
//!
//! Design invariants:
//! - Fail-closed defaults: `min_isolation = "micro_vm"`, `allow_hosts = []`,
//!   `export_for_training = false`, hidden sensitive paths
//!   (`[".env", ".env.*", "*.pem", "*.key", ".git/hooks"]`).
//! - Zero silent heuristics: when `.mabox/git.toml` is omitted, toolchain
//!   configuration is inferred deterministically from explicit repository root
//!   manifests (`Cargo.toml`, `package.json`, `pyproject.toml`, `Dockerfile`)
//!   and fails closed if none is present.
//! - Secret references must use host-side secret URIs (`vault://`, `env://`,
//!   `file://`, `aws-sm://`, `gcp-sm://`, `k8s://`, `secret://`) with an
//!   explicit destination `hosts` allowlist; plaintext secret values are rejected.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Only supported `.mabox/git.toml` schema version.
pub const GIT_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default hidden sensitive paths never exposed inside Agent workspaces.
pub const DEFAULT_HIDDEN_PATHS: &[&str] = &[".env", ".env.*", "*.pem", "*.key", ".git/hooks"];

/// Default community trajectory pointer compatibility formats.
pub const DEFAULT_TRAJECTORY_COMPAT: &[&str] = &["agent-trace", "entire"];

/// Allowed host-side secret URI prefixes (plaintext secrets are rejected fail-closed).
const ALLOWED_SECRET_PREFIXES: &[&str] = &[
    "vault://",
    "env://",
    "file://",
    "aws-sm://",
    "gcp-sm://",
    "k8s://",
    "secret://",
];

/// Configuration parsing or deterministic inference error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    ParseToml(String),
    UnsupportedVersion(u32),
    InvalidSecretSpec { name: String, detail: String },
    InvalidHostPattern(String),
    NoDeterministicToolchain,
    Io(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseToml(msg) => write!(f, "failed to parse .mabox/git.toml: {msg}"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "unsupported .mabox/git.toml version {v} (expected {GIT_CONFIG_SCHEMA_VERSION})"
            ),
            Self::InvalidSecretSpec { name, detail } => {
                write!(f, "invalid [secrets.{name}] configuration: {detail}")
            }
            Self::InvalidHostPattern(host) => {
                write!(f, "invalid host allowlist entry {host:?}")
            }
            Self::NoDeterministicToolchain => write!(
                f,
                "cannot deterministically infer toolchain (no .mabox/git.toml, Cargo.toml, package.json, pyproject.toml, or Dockerfile found)"
            ),
            Self::Io(msg) => write!(f, "config I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Fail-closed minimum isolation floor (mirrors ADR-014 `IsolationClass`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsolationFloor {
    Isolate = 0,
    Container = 1,
    Gvisor = 2,
    #[default]
    MicroVm = 3,
}

impl IsolationFloor {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isolate => "isolate",
            Self::Container => "container",
            Self::Gvisor => "gvisor",
            Self::MicroVm => "micro_vm",
        }
    }
}

/// Deployment target mode in `[deploy]`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployMode {
    #[default]
    Auto,
    Isolate,
    Service,
}

impl DeployMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Isolate => "isolate",
            Self::Service => "service",
        }
    }

    /// Parses a CLI/API deploy mode string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ParseToml`] on unknown strings.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "isolate" => Ok(Self::Isolate),
            "service" => Ok(Self::Service),
            other => Err(ConfigError::ParseToml(format!(
                "invalid deploy mode {other:?} (expected auto | isolate | service)"
            ))),
        }
    }
}

const fn default_version() -> u32 {
    GIT_CONFIG_SCHEMA_VERSION
}

const fn default_true() -> bool {
    true
}

fn default_hidden_paths() -> Vec<String> {
    DEFAULT_HIDDEN_PATHS
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn default_trajectory_compat() -> Vec<String> {
    DEFAULT_TRAJECTORY_COMPAT
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// `[env]` section of `.mabox/git.toml`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<String>,
    /// Build-time-only L7 egress allowlist (ADR-011). Never propagated to runtime!
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_allow_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_cmd: Option<String>,
}

/// `[deploy]` section of `.mabox/git.toml`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployConfig {
    #[serde(default)]
    pub mode: DeployMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// `[security]` section of `.mabox/git.toml` (fail-closed defaults).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default)]
    pub min_isolation: IsolationFloor,
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default = "default_hidden_paths")]
    pub hide: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            min_isolation: IsolationFloor::MicroVm,
            allow_hosts: Vec::new(),
            hide: default_hidden_paths(),
        }
    }
}

/// One host-side secret binding under `[secrets]` (placeholder-injected by `mabox-proxy`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    #[serde(rename = "ref")]
    pub secret_ref: String,
    pub hosts: Vec<String>,
}

/// `[trajectory]` section of `.mabox/git.toml` (fail-closed `export_for_training = false`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrajectoryConfig {
    #[serde(default = "default_true")]
    pub capture: bool,
    #[serde(default = "default_trajectory_compat")]
    pub compat: Vec<String>,
    #[serde(default)]
    pub export_for_training: bool,
}

impl Default for TrajectoryConfig {
    fn default() -> Self {
        Self {
            capture: true,
            compat: default_trajectory_compat(),
            export_for_training: false,
        }
    }
}

/// Full parsed `.mabox/git.toml` specification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaboxGitConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub env: EnvConfig,
    #[serde(default)]
    pub deploy: DeployConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretSpec>,
    #[serde(default)]
    pub trajectory: TrajectoryConfig,
}

impl Default for MaboxGitConfig {
    fn default() -> Self {
        Self {
            version: GIT_CONFIG_SCHEMA_VERSION,
            env: EnvConfig::default(),
            deploy: DeployConfig::default(),
            security: SecurityConfig::default(),
            secrets: BTreeMap::new(),
            trajectory: TrajectoryConfig::default(),
        }
    }
}

/// Which authoritative source produced the resolved repository configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainSource {
    ExplicitToml,
    CargoToml,
    PackageJson,
    PyprojectToml,
    Dockerfile,
}

/// Resolved repository configuration combining explicit `.mabox/git.toml` (when
/// present) with deterministic toolchain inference for any omitted `[env]` fields.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedRepoConfig {
    pub source: ToolchainSource,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_allow_hosts: Vec<String>,
    pub config: MaboxGitConfig,
}

/// Parses and validates `.mabox/git.toml` fail-closed.
///
/// # Errors
///
/// Returns [`ConfigError`] on syntax errors, unknown fields, unsupported schema
/// version, malformed host entries, or plaintext secret declarations.
pub fn parse_git_toml(raw: &str) -> Result<MaboxGitConfig, ConfigError> {
    let parsed: MaboxGitConfig =
        toml::from_str(raw).map_err(|err| ConfigError::ParseToml(err.to_string()))?;
    validate_config(&parsed)?;
    Ok(parsed)
}

/// Validates all security invariants on a [`MaboxGitConfig`].
///
/// # Errors
///
/// Returns [`ConfigError`] when version, host allowlists, or secret references
/// violate fail-closed rules.
pub fn validate_config(cfg: &MaboxGitConfig) -> Result<(), ConfigError> {
    if cfg.version != GIT_CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedVersion(cfg.version));
    }
    for host in cfg
        .env
        .build_allow_hosts
        .iter()
        .chain(cfg.security.allow_hosts.iter())
    {
        validate_host_entry(host)?;
    }
    for (name, spec) in &cfg.secrets {
        if name.trim().is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(ConfigError::InvalidSecretSpec {
                name: name.clone(),
                detail: "secret env var name must be ASCII [A-Za-z0-9_]+".to_owned(),
            });
        }
        if !ALLOWED_SECRET_PREFIXES
            .iter()
            .any(|prefix| spec.secret_ref.starts_with(prefix))
        {
            return Err(ConfigError::InvalidSecretSpec {
                name: name.clone(),
                detail: format!(
                    "secret ref {:?} must use a host-side URI prefix (e.g. vault://, env://, file://); plaintext secrets are forbidden",
                    spec.secret_ref
                ),
            });
        }
        if spec.hosts.is_empty() {
            return Err(ConfigError::InvalidSecretSpec {
                name: name.clone(),
                detail: "secret binding must declare at least one allowed destination host"
                    .to_owned(),
            });
        }
        for host in &spec.hosts {
            validate_host_entry(host)?;
        }
    }
    Ok(())
}

fn validate_host_entry(host: &str) -> Result<(), ConfigError> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(ConfigError::InvalidHostPattern(host.to_owned()));
    }
    Ok(())
}

/// Pure Sans-I/O resolver accepting a deterministic map of repository-relative
/// file paths to their UTF-8 contents (e.g. `.mabox/git.toml`, `Cargo.toml`,
/// `package.json`, `pnpm-lock.yaml`, `pyproject.toml`, `uv.lock`, `Dockerfile`).
///
/// # Errors
///
/// Returns [`ConfigError`] when `.mabox/git.toml` is invalid or when no
/// deterministic toolchain manifest exists.
pub fn resolve_repo_config_from_files(
    files: &BTreeMap<String, String>,
) -> Result<ResolvedRepoConfig, ConfigError> {
    let explicit = match files.get(".mabox/git.toml") {
        Some(raw) => Some(parse_git_toml(raw)?),
        None => None,
    };

    let inferred = infer_toolchain_from_files(files);

    match (explicit, inferred) {
        (Some(cfg), inferred_opt) => {
            let (inferred_image, inferred_setup, inferred_verify, inferred_build_hosts) =
                match inferred_opt {
                    Some((_, img, setup, verify, hosts)) => (Some(img), setup, verify, hosts),
                    None => (None, None, None, Vec::new()),
                };
            let image = cfg
                .env
                .image
                .clone()
                .or(inferred_image)
                .ok_or(ConfigError::NoDeterministicToolchain)?;
            let setup = cfg.env.setup.clone().or(inferred_setup);
            let verify = cfg.env.verify.clone().or(inferred_verify);
            let build_allow_hosts = if cfg.env.build_allow_hosts.is_empty() {
                inferred_build_hosts
            } else {
                cfg.env.build_allow_hosts.clone()
            };
            Ok(ResolvedRepoConfig {
                source: ToolchainSource::ExplicitToml,
                image,
                setup,
                verify,
                build_allow_hosts,
                config: cfg,
            })
        }
        (None, Some((source, image, setup, verify, build_allow_hosts))) => Ok(ResolvedRepoConfig {
            source,
            image,
            setup,
            verify,
            build_allow_hosts,
            config: MaboxGitConfig::default(),
        }),
        (None, None) => Err(ConfigError::NoDeterministicToolchain),
    }
}

type InferredToolchain = (
    ToolchainSource,
    String,
    Option<String>,
    Option<String>,
    Vec<String>,
);

fn infer_toolchain_from_files(files: &BTreeMap<String, String>) -> Option<InferredToolchain> {
    if files.contains_key("Cargo.toml") {
        let setup = if files.contains_key("Cargo.lock") {
            "cargo fetch --locked".to_owned()
        } else {
            "cargo fetch".to_owned()
        };
        let verify = if files.contains_key("Cargo.lock") {
            "cargo test --locked".to_owned()
        } else {
            "cargo test".to_owned()
        };
        return Some((
            ToolchainSource::CargoToml,
            "rust:1.85-bookworm".to_owned(),
            Some(setup),
            Some(verify),
            vec![
                "crates.io".to_owned(),
                "static.crates.io".to_owned(),
                "index.crates.io".to_owned(),
            ],
        ));
    }

    if let Some(pkg_raw) = files.get("package.json") {
        let (pm, install_cmd) = detect_node_package_manager(pkg_raw, files);
        let verify = detect_node_verify_script(pkg_raw, pm);
        return Some((
            ToolchainSource::PackageJson,
            "node:22-bookworm".to_owned(),
            Some(install_cmd),
            verify,
            vec!["registry.npmjs.org".to_owned()],
        ));
    }

    if files.contains_key("pyproject.toml") {
        let setup = if files.contains_key("uv.lock") {
            "uv sync --frozen".to_owned()
        } else {
            "pip install -e .".to_owned()
        };
        let verify = if files.contains_key("uv.lock") {
            "uv run pytest".to_owned()
        } else {
            "pytest".to_owned()
        };
        return Some((
            ToolchainSource::PyprojectToml,
            "python:3.12-slim".to_owned(),
            Some(setup),
            Some(verify),
            vec!["pypi.org".to_owned(), "files.pythonhosted.org".to_owned()],
        ));
    }

    if let Some(dockerfile) = files.get("Dockerfile") {
        let image = parse_dockerfile_from_image(dockerfile)
            .unwrap_or_else(|| "dockerfile:./Dockerfile".to_owned());
        return Some((ToolchainSource::Dockerfile, image, None, None, Vec::new()));
    }

    None
}

fn detect_node_package_manager(
    pkg_raw: &str,
    files: &BTreeMap<String, String>,
) -> (&'static str, String) {
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(pkg_raw)
        && let Some(pm) = parsed
            .get("packageManager")
            .and_then(serde_json::Value::as_str)
    {
        if pm.starts_with("pnpm@") {
            return ("pnpm", "pnpm install --frozen-lockfile".to_owned());
        }
        if pm.starts_with("yarn@") {
            return ("yarn", "yarn install --immutable".to_owned());
        }
        if pm.starts_with("bun@") {
            return ("bun", "bun install --frozen-lockfile".to_owned());
        }
    }
    if files.contains_key("pnpm-lock.yaml") {
        ("pnpm", "pnpm install --frozen-lockfile".to_owned())
    } else if files.contains_key("yarn.lock") {
        ("yarn", "yarn install --frozen-lockfile".to_owned())
    } else if files.contains_key("bun.lockb") || files.contains_key("bun.lock") {
        ("bun", "bun install --frozen-lockfile".to_owned())
    } else if files.contains_key("package-lock.json") {
        ("npm", "npm ci".to_owned())
    } else {
        ("npm", "npm install".to_owned())
    }
}

fn detect_node_verify_script(pkg_raw: &str, pm: &str) -> Option<String> {
    let parsed = serde_json::from_str::<serde_json::Value>(pkg_raw).ok()?;
    let scripts = parsed.get("scripts")?.as_object()?;
    let has_test = scripts.contains_key("test");
    let has_typecheck = scripts.contains_key("typecheck");
    match (has_test, has_typecheck) {
        (true, true) => Some(format!("{pm} test && {pm} run typecheck")),
        (true, false) => Some(format!("{pm} test")),
        (false, true) => Some(format!("{pm} run typecheck")),
        (false, false) => None,
    }
}

fn parse_dockerfile_from_image(dockerfile: &str) -> Option<String> {
    let mut last_from = None;
    for line in dockerfile.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(keyword) = parts.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("FROM") {
            continue;
        }
        for token in parts {
            if token.starts_with("--") {
                continue;
            }
            if !token.is_empty() {
                last_from = Some(token.to_owned());
            }
            break;
        }
    }
    last_from
}

/// Reads the known root manifest files from a local repository directory and
/// resolves its configuration deterministically.
///
/// # Errors
///
/// Returns [`ConfigError`] on I/O failures, invalid `.mabox/git.toml`, or
/// missing deterministic toolchain manifests.
pub fn resolve_repo_config_from_dir(repo_root: &Path) -> Result<ResolvedRepoConfig, ConfigError> {
    const CANDIDATES: &[&str] = &[
        ".mabox/git.toml",
        "Cargo.toml",
        "Cargo.lock",
        "package.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lockb",
        "bun.lock",
        "package-lock.json",
        "pyproject.toml",
        "uv.lock",
        "Dockerfile",
    ];
    let mut files = BTreeMap::new();
    for rel in CANDIDATES {
        let full = repo_root.join(rel);
        if full.is_file() {
            let text = std::fs::read_to_string(&full)
                .map_err(|err| ConfigError::Io(format!("{}: {err}", full.display())))?;
            files.insert((*rel).to_owned(), text);
        }
    }
    resolve_repo_config_from_files(&files)
}
