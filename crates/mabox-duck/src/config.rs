//! Minimal zero-config schema & `.mabox/duck.toml` parser (RFC-0005 §6.1).
//!
//! Follows `AGENTS.md` §1–2 strictly:
//! - Zero arbitrary marketing presets (`Fast / Balanced / Safe`).
//! - Orthogonal Pareto-frontier parameters (`isolation_class`, `vcpu`, `memory_mib`,
//!   `idle_pause_ms`, `data_inlining_row_limit`, `allow_udf_python`).
//! - Fail-closed validation blocking empty identifiers, path traversal, and
//!   embedded credentials inside endpoint URLs (`INV-SEC8`).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Default vCPU allocation for an analytical `DuckDB` sandbox.
pub const DEFAULT_VCPU: u32 = 4;
/// Default memory ceiling (MiB) for an analytical `DuckDB` sandbox.
pub const DEFAULT_MEMORY_MIB: u32 = 4096;
/// Minimum memory ceiling (MiB) required to boot `DuckDB` reliably.
pub const MIN_MEMORY_MIB: u32 = 128;
/// Default idle timeout (ms) before Scale-to-Zero pauses a compute sandbox.
pub const DEFAULT_IDLE_PAUSE_MS: u64 = 60_000;
/// Default `DuckLake` small-write data inlining row threshold.
pub const DEFAULT_DATA_INLINING_ROW_LIMIT: u64 = 1_000;
/// Default branch name for every newly created lake.
pub const DEFAULT_BRANCH: &str = "main";
/// Default mount path inside the sandbox for the WORM `MountKind::ObjectStore`.
pub const DEFAULT_LAKE_MOUNT_PATH: &str = "/mnt/lake";
/// Default out-of-core spill directory on sandbox local rootfs (`mabox-ublk`),
/// strictly separated from `MountKind::ObjectStore` (`AGENTS.md` §1).
pub const DEFAULT_TEMP_DIR: &str = "/tmp/duckdb";
/// Default `mabox-duck-server` HTTP bind address.
pub const DEFAULT_DUCK_LISTEN_ADDR: &str = "127.0.0.1:8092";

/// Orthogonal isolation tier mapped to `mabox` `IsolationClass` (ADR-014).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    /// L1 (`crun` / `LinuxNamespace`) — lowest wake latency, shared kernel.
    #[default]
    Container,
    /// L2 (`gVisor`) — user-space Sentry kernel isolation.
    Gvisor,
    /// L3 (`Firecracker` / `Apple VZ`) — dedicated guest kernel microVM.
    MicroVm,
}

impl IsolationTier {
    /// Returns the wire label expected by `mabox-control` `IsolationClass`.
    #[must_use]
    pub const fn as_mabox_wire(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Gvisor => "gvisor",
            Self::MicroVm => "micro_vm",
        }
    }
}

/// Bucket addressing override matching `mabox-control` `ObjectStoreAddressingStyle`.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ObjectStoreAddressingStyle {
    #[default]
    Auto,
    Path,
    VirtualHosted,
}

/// `DuckLake` metadata catalog backend mode.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CatalogMode {
    /// Local embedded SQLite/DuckLake catalog for zero-cloud development (ADR-010).
    #[default]
    Embedded,
    /// Production `#90` HA PostgreSQL catalog over `#87` East-West Private Mesh.
    Postgres,
}

/// Configuration validation errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfigError {
    InvalidToml(String),
    InvalidIdentifier { field: &'static str, value: String },
    InvalidEndpoint(String),
    InvalidComputeBounds(String),
    InvalidCatalogConfig(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidToml(msg) => write!(f, "invalid duck.toml: {msg}"),
            Self::InvalidIdentifier { field, value } => {
                write!(
                    f,
                    "invalid identifier for `{field}`: `{value}` (must be 1..=64 ASCII alphanumeric, `-`, `_`, or `.` without `..`)"
                )
            }
            Self::InvalidEndpoint(msg) => write!(f, "invalid object-store endpoint: {msg}"),
            Self::InvalidComputeBounds(msg) => write!(f, "invalid compute configuration: {msg}"),
            Self::InvalidCatalogConfig(msg) => write!(f, "invalid catalog configuration: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Lake storage configuration (minimal intent: `name` + `bucket`, optional `endpoint`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LakeConfig {
    pub name: String,
    /// S3/OSS/R2/GCS HTTPS endpoint URL. May be empty in local embedded dev mode.
    #[serde(default)]
    pub endpoint: String,
    pub bucket: String,
    /// Optional explicit object prefix. When omitted, derived canonically as
    /// `lake/<tenant>/<lake_name>/`.
    #[serde(default)]
    pub prefix: Option<String>,
    /// Optional explicit `SigV4` region override (auto-inferred when `None`).
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub addressing_style: ObjectStoreAddressingStyle,
    /// Host-side secret reference (`vault://...` / `aws-sm://...` / `gcp://...`).
    /// Never injected as plaintext into the sandbox (`INV-SEC8`).
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// Optional shared-lakehouse sibling flag exposing `#116` `LanceDB` prefix
    /// (`lake/<tenant>/<lake_name>/lance/`) read-only on `/mnt/lance`.
    #[serde(default)]
    pub enable_shared_lance_prefix: bool,
}

/// `DuckLake` catalog configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogConfig {
    #[serde(default)]
    pub mode: CatalogMode,
    /// Internal `#87` East-West mesh hostname (e.g. `ducklake-pg.internal`) when `mode == Postgres`.
    #[serde(default)]
    pub postgres_mesh_host: Option<String>,
    #[serde(default = "default_pg_port")]
    pub postgres_port: u16,
    #[serde(default)]
    pub postgres_database: Option<String>,
    /// Host-side Vault reference for per-tenant least-privilege PG catalog role.
    #[serde(default)]
    pub postgres_credential_ref: Option<String>,
    #[serde(default = "default_inlining_limit")]
    pub data_inlining_row_limit: u64,
}

impl Default for CatalogConfig {
    fn default() -> Self {
        Self {
            mode: CatalogMode::Embedded,
            postgres_mesh_host: None,
            postgres_port: default_pg_port(),
            postgres_database: None,
            postgres_credential_ref: None,
            data_inlining_row_limit: default_inlining_limit(),
        }
    }
}

/// Compute sandbox Pareto-frontier knobs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComputeConfig {
    #[serde(default)]
    pub isolation_class: IsolationTier,
    #[serde(default = "default_vcpu")]
    pub vcpu: u32,
    #[serde(default = "default_memory_mib")]
    pub memory_mib: u32,
    #[serde(default = "default_idle_pause_ms")]
    pub idle_pause_ms: u64,
    /// Fail-closed default: Python/Polars UDF execution must be explicitly opted in.
    #[serde(default)]
    pub allow_udf_python: bool,
    /// Optional explicit template identifier overriding default `mabox-duck-default`.
    #[serde(default)]
    pub template_id: Option<String>,
}

impl Default for ComputeConfig {
    fn default() -> Self {
        Self {
            isolation_class: IsolationTier::Container,
            vcpu: default_vcpu(),
            memory_mib: default_memory_mib(),
            idle_pause_ms: default_idle_pause_ms(),
            allow_udf_python: false,
            template_id: None,
        }
    }
}

/// Root `.mabox/duck.toml` manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MaboxDuckConfig {
    pub lake: LakeConfig,
    #[serde(default)]
    pub catalog: CatalogConfig,
    #[serde(default)]
    pub compute: ComputeConfig,
}

const fn default_pg_port() -> u16 {
    5432
}

const fn default_inlining_limit() -> u64 {
    DEFAULT_DATA_INLINING_ROW_LIMIT
}

const fn default_vcpu() -> u32 {
    DEFAULT_VCPU
}

const fn default_memory_mib() -> u32 {
    DEFAULT_MEMORY_MIB
}

const fn default_idle_pause_ms() -> u64 {
    DEFAULT_IDLE_PAUSE_MS
}

/// Validates a safe slug identifier (tenant, lake name, branch name).
///
/// # Errors
///
/// Returns [`ConfigError::InvalidIdentifier`] if empty, longer than 64 bytes,
/// starts with `.` or `-`, contains `..` or path separators, or has non-ASCII
/// identifier characters.
pub fn validate_identifier(field: &'static str, raw: &str) -> Result<(), ConfigError> {
    if raw.is_empty()
        || raw.len() > 64
        || raw.starts_with('.')
        || raw.starts_with('-')
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ConfigError::InvalidIdentifier {
            field,
            value: raw.to_owned(),
        });
    }
    Ok(())
}

/// Validates an optional object-store endpoint URL fail-closed:
/// - rejects embedded credentials (`user:pass@host`)
/// - requires `https://` (or `http://127.0.0.1` / `http://localhost` for local dev)
/// - rejects whitespace and query/fragment injection.
///
/// # Errors
///
/// Returns [`ConfigError::InvalidEndpoint`] when malformed or insecure.
pub fn validate_object_store_endpoint(endpoint: &str) -> Result<(), ConfigError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ConfigError::InvalidEndpoint(
            "endpoint must not contain whitespace".to_owned(),
        ));
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        let host = r.split('/').next().unwrap_or("");
        let host_no_port = host.split(':').next().unwrap_or("");
        if host_no_port != "127.0.0.1" && host_no_port != "localhost" {
            return Err(ConfigError::InvalidEndpoint(
                "non-local endpoints must use https://".to_owned(),
            ));
        }
        r
    } else {
        return Err(ConfigError::InvalidEndpoint(
            "endpoint must start with https:// (or http://localhost for local dev)".to_owned(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(ConfigError::InvalidEndpoint(
            "endpoint must include a non-empty host".to_owned(),
        ));
    }
    if authority.contains('@') {
        return Err(ConfigError::InvalidEndpoint(
            "endpoint must never embed plaintext credentials (`user:pass@`)".to_owned(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(ConfigError::InvalidEndpoint(
            "endpoint must not include query string or fragment".to_owned(),
        ));
    }
    Ok(())
}

/// Validates an optional safe object-key prefix (no leading `/`, no `..`, no control chars).
///
/// # Errors
///
/// Returns [`ConfigError::InvalidIdentifier`] when malformed.
pub fn validate_object_prefix(prefix: &str) -> Result<(), ConfigError> {
    if prefix.is_empty() {
        return Ok(());
    }
    if prefix.starts_with('/')
        || prefix.contains("..")
        || prefix.contains('\\')
        || prefix.bytes().any(|b| b.is_ascii_control() || b == b'\'')
    {
        return Err(ConfigError::InvalidIdentifier {
            field: "prefix",
            value: prefix.to_owned(),
        });
    }
    Ok(())
}

impl MaboxDuckConfig {
    /// Validates every field of this configuration fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any identifier, endpoint, catalog, or compute bound is invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_identifier("lake.name", &self.lake.name)?;
        validate_identifier("lake.bucket", &self.lake.bucket)?;
        validate_object_store_endpoint(&self.lake.endpoint)?;
        if let Some(prefix) = &self.lake.prefix {
            validate_object_prefix(prefix)?;
        }
        if let Some(cred) = &self.lake.credential_ref
            && (cred.trim().is_empty()
                || cred.contains('\'')
                || cred.bytes().any(|b| b.is_ascii_whitespace()))
        {
            return Err(ConfigError::InvalidIdentifier {
                field: "lake.credential_ref",
                value: cred.clone(),
            });
        }
        if self.compute.vcpu == 0 || self.compute.vcpu > 256 {
            return Err(ConfigError::InvalidComputeBounds(format!(
                "vcpu must be in 1..=256, got {}",
                self.compute.vcpu
            )));
        }
        if self.compute.memory_mib < MIN_MEMORY_MIB || self.compute.memory_mib > 1_048_576 {
            return Err(ConfigError::InvalidComputeBounds(format!(
                "memory_mib must be in {MIN_MEMORY_MIB}..=1048576, got {}",
                self.compute.memory_mib
            )));
        }
        if self.compute.idle_pause_ms < 1_000 {
            return Err(ConfigError::InvalidComputeBounds(format!(
                "idle_pause_ms must be >= 1000 ms, got {}",
                self.compute.idle_pause_ms
            )));
        }
        if self.catalog.mode == CatalogMode::Postgres {
            let host = self
                .catalog
                .postgres_mesh_host
                .as_deref()
                .map_or("", str::trim);
            if host.is_empty()
                || host.contains('\'')
                || host.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(ConfigError::InvalidCatalogConfig(
                    "catalog.postgres_mesh_host is required when catalog.mode = \"postgres\""
                        .to_owned(),
                ));
            }
            if !host.ends_with(".internal") && host != "127.0.0.1" && host != "localhost" {
                return Err(ConfigError::InvalidCatalogConfig(format!(
                    "catalog.postgres_mesh_host `{host}` must use `#87` East-West private mesh (`*.internal`) or localhost"
                )));
            }
            if self.catalog.postgres_port == 0 {
                return Err(ConfigError::InvalidCatalogConfig(
                    "catalog.postgres_port must be > 0".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// Parses and validates `.mabox/duck.toml`.
///
/// # Errors
///
/// Returns [`ConfigError`] on invalid TOML syntax or failed invariant validation.
pub fn parse_duck_toml(raw: &str) -> Result<MaboxDuckConfig, ConfigError> {
    let parsed: MaboxDuckConfig =
        toml::from_str(raw).map_err(|e| ConfigError::InvalidToml(e.to_string()))?;
    parsed.validate()?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_zero_config_parses_with_safe_defaults() {
        let cfg = parse_duck_toml(
            r#"
[lake]
name = "analytics"
bucket = "my-data-lake"
endpoint = "https://oss-cn-hangzhou.aliyuncs.com"
"#,
        )
        .expect("minimal config must parse");
        assert_eq!(cfg.compute.vcpu, DEFAULT_VCPU);
        assert_eq!(cfg.compute.memory_mib, DEFAULT_MEMORY_MIB);
        assert_eq!(cfg.compute.idle_pause_ms, DEFAULT_IDLE_PAUSE_MS);
        assert!(!cfg.compute.allow_udf_python);
        assert_eq!(cfg.catalog.mode, CatalogMode::Embedded);
        assert_eq!(
            cfg.catalog.data_inlining_row_limit,
            DEFAULT_DATA_INLINING_ROW_LIMIT
        );
    }

    #[test]
    fn embedded_credentials_in_endpoint_rejected_fail_closed() {
        let err = parse_duck_toml(
            r#"
[lake]
name = "analytics"
bucket = "my-lake"
endpoint = "https://akid:secret@s3.us-east-1.amazonaws.com"
"#,
        )
        .expect_err("embedded credentials must be rejected");
        assert!(matches!(err, ConfigError::InvalidEndpoint(_)));
    }

    #[test]
    fn public_internet_postgres_catalog_rejected_fail_closed() {
        let err = parse_duck_toml(
            r#"
[lake]
name = "analytics"
bucket = "my-lake"

[catalog]
mode = "postgres"
postgres_mesh_host = "pg.public-cloud.example.com"
"#,
        )
        .expect_err("public PG catalog host must fail closed");
        assert!(matches!(err, ConfigError::InvalidCatalogConfig(_)));
    }

    #[test]
    fn private_mesh_postgres_catalog_accepted() {
        let cfg = parse_duck_toml(
            r#"
[lake]
name = "analytics"
bucket = "my-lake"
endpoint = "https://s3.us-east-1.amazonaws.com"
credential_ref = "vault://oss-lake"

[catalog]
mode = "postgres"
postgres_mesh_host = "ducklake-pg.internal"
postgres_database = "ducklake_analytics"
"#,
        )
        .expect("private mesh PG catalog must validate");
        assert_eq!(cfg.catalog.mode, CatalogMode::Postgres);
    }
}
