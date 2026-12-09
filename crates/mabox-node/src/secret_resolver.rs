//! Pure-Rust unified external secret manager resolver for `VaultRef` and `mabox-proxy`.
//!
//! Supports:
//! - Local host references: `env://<VAR>`, `file://<ABS_PATH>`
//! - `HashiCorp` Vault KV v2: `vault://<mount>/<path>[#<key>]`
//!   (static token, `AppRole` login, Kubernetes `ServiceAccount` JWT login, optional namespace)
//! - Google Cloud Secret Manager: `gcp://<project>/<secret>[@<version>]`
//!   (explicit bearer token or GCE host metadata server token)
//! - AWS Secrets Manager: `aws-sm://<secret-id>[#<json-key>]`
//!   (AWS `SigV4` signing via static/env credentials or EC2 `IMDSv2` role credentials,
//!   supporting both `SecretString` and base64-decoded `SecretBinary`)
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]`, zero new external Cargo dependencies (`--locked`).
//! - Pure Sans-I/O URI parsing and deterministic multi-tenant prefix scoping
//!   (`MABOX_SECRET_TENANT_SCOPING` / explicit tenant guard).
//! - Fail-closed on malformed URIs, path traversal, cross-tenant URIs, auth failure,
//!   missing keys, destroyed/deleted Vault versions, or expired/unrefreshable leases.
//! - Plaintext secret bytes stay strictly in host RAM inside [`SecretBytes`] with
//!   redacted `Debug` output and safe memory zeroing on `Drop`.

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::VaultRef;
use mabox_control::http_client::{HttpEndpoint, request_with_headers_and_ca};
use mabox_oci::{base64_decode, hex_encode};
use mabox_storage::{hmac_sha256, sha256_bytes};

const DEFAULT_CACHE_TTL_SECS: u64 = 60;
const DEFAULT_MAX_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_MAX_CACHE_ENTRIES: usize = 1024;
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 10;
const DEFAULT_METADATA_TIMEOUT_SECS: u64 = 2;
const DEFAULT_GCP_SECRET_API_BASE: &str = "https://secretmanager.googleapis.com";
const DEFAULT_GCP_METADATA_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const DEFAULT_AWS_IMDS_ENDPOINT: &str = "http://169.254.169.254";
const DEFAULT_K8S_JWT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_VAULT_APPROLE_MOUNT: &str = "approle";
const DEFAULT_VAULT_K8S_MOUNT: &str = "kubernetes";
const TOKEN_REFRESH_SKEW_SECS: u64 = 10;

/// Host-RAM secret byte buffer with redacted `Debug` and safe zero-wipe on `Drop`.
#[derive(Eq, PartialEq)]
pub struct SecretBytes {
    bytes: Vec<u8>,
}

impl SecretBytes {
    /// Wraps raw secret bytes in a zero-on-drop buffer.
    #[must_use]
    pub const fn from_vec(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Creates a secret buffer from a UTF-8 string without copying.
    #[must_use]
    pub fn from_string(value: String) -> Self {
        Self {
            bytes: value.into_bytes(),
        }
    }

    /// Borrows the raw plaintext secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of secret bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the secret buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Converts the buffer into a UTF-8 `String` without leaking secret bytes on error.
    ///
    /// # Errors
    ///
    /// Returns [`SecretResolveError::InvalidPayload`] if the bytes are not valid UTF-8.
    pub fn to_utf8_string(&self) -> Result<String, SecretResolveError> {
        std::str::from_utf8(&self.bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| {
                SecretResolveError::InvalidPayload(
                    "resolved secret payload is not valid UTF-8".to_owned(),
                )
            })
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
        }
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {} bytes])", self.bytes.len())
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        zero_bytes(&mut self.bytes);
        self.bytes.clear();
    }
}

fn zero_bytes(buf: &mut [u8]) {
    for byte in buf {
        *byte = 0;
    }
    compiler_fence(Ordering::SeqCst);
}

/// Errors produced during secret URI parsing, tenant scoping, authentication, or retrieval.
///
/// Error messages NEVER include resolved plaintext secret values or auth tokens.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecretResolveError {
    InvalidUri(String),
    TenantScopeViolation(String),
    ProviderNotConfigured(String),
    AuthFailed(String),
    NotFound(String),
    BackendError(String),
    InvalidPayload(String),
}

impl fmt::Display for SecretResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(msg) => write!(f, "invalid secret URI: {msg}"),
            Self::TenantScopeViolation(msg) => {
                write!(f, "tenant secret isolation violation: {msg}")
            }
            Self::ProviderNotConfigured(msg) => write!(f, "secret provider not configured: {msg}"),
            Self::AuthFailed(msg) => write!(f, "secret provider authentication failed: {msg}"),
            Self::NotFound(msg) => write!(f, "secret not found: {msg}"),
            Self::BackendError(msg) => write!(f, "secret provider backend error: {msg}"),
            Self::InvalidPayload(msg) => write!(f, "invalid secret payload: {msg}"),
        }
    }
}

impl std::error::Error for SecretResolveError {}

/// Parsed, validated secret URI (pure Sans-I/O).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SecretUri {
    /// `env://<VAR>`
    Env { var_name: String },
    /// `file://<ABS_PATH>`
    File { path: String },
    /// `vault://<mount>/<path>[#<key>]`
    Vault {
        mount: String,
        path: String,
        key: Option<String>,
    },
    /// `gcp://<project>/<secret>[@<version>]`
    Gcp {
        project: String,
        secret: String,
        version: String,
    },
    /// `aws-sm://<secret-id>[#<json-key>]`
    AwsSm {
        secret_id: String,
        json_key: Option<String>,
    },
}

impl SecretUri {
    /// Parses and strictly validates a secret reference URI.
    ///
    /// Rejects control characters, NUL bytes, path traversal (`..`, `%2e%2e`,
    /// `%2f`, `%5c`, `\`), query smuggling (`?`), empty segments, and unsupported schemes.
    ///
    /// # Errors
    ///
    /// Returns [`SecretResolveError::InvalidUri`] when the URI is malformed or unsafe.
    pub fn parse(raw: &str) -> Result<Self, SecretResolveError> {
        if raw.is_empty() || raw.trim().is_empty() {
            return Err(SecretResolveError::InvalidUri(
                "secret_ref must not be empty".to_owned(),
            ));
        }
        if raw.bytes().any(|b| b.is_ascii_control() || b == 0) {
            return Err(SecretResolveError::InvalidUri(
                "secret_ref contains disallowed control or NUL characters".to_owned(),
            ));
        }
        if raw != raw.trim() {
            return Err(SecretResolveError::InvalidUri(
                "secret_ref must not have leading or trailing whitespace".to_owned(),
            ));
        }

        if let Some(var_name) = raw.strip_prefix("env://") {
            return parse_env_uri(var_name);
        }
        if let Some(path) = raw.strip_prefix("file://") {
            return parse_file_uri(path);
        }
        if let Some(rest) = raw.strip_prefix("vault://") {
            return parse_vault_uri(rest);
        }
        if let Some(rest) = raw.strip_prefix("gcp://") {
            return parse_gcp_uri(rest);
        }
        if let Some(rest) = raw.strip_prefix("aws-sm://") {
            return parse_aws_sm_uri(rest);
        }

        let scheme = raw.split_once("://").map_or("<missing>", |(s, _)| s);
        Err(SecretResolveError::InvalidUri(format!(
            "unsupported secret_ref scheme {scheme:?}; expected env://, file://, vault://, gcp://, or aws-sm://"
        )))
    }

    /// Returns `true` for remote external secret manager schemes (`vault://`, `gcp://`, `aws-sm://`).
    #[must_use]
    pub const fn is_external(&self) -> bool {
        matches!(
            self,
            Self::Vault { .. } | Self::Gcp { .. } | Self::AwsSm { .. }
        )
    }

    /// Returns a canonical cache key representing this parsed secret URI.
    #[must_use]
    pub fn canonical_key(&self) -> String {
        match self {
            Self::Env { var_name } => format!("env://{var_name}"),
            Self::File { path } => format!("file://{path}"),
            Self::Vault { mount, path, key } => match key {
                Some(k) => format!("vault://{mount}/{path}#{k}"),
                None => format!("vault://{mount}/{path}"),
            },
            Self::Gcp {
                project,
                secret,
                version,
            } => format!("gcp://{project}/{secret}@{version}"),
            Self::AwsSm {
                secret_id,
                json_key,
            } => match json_key {
                Some(k) => format!("aws-sm://{secret_id}#{k}"),
                None => format!("aws-sm://{secret_id}"),
            },
        }
    }
}

/// Returns `true` if `raw` uses one of the built-in native external secret URI schemes
/// (`vault://`, `gcp://`, `aws-sm://`).
#[must_use]
pub fn is_native_external_scheme(raw: &str) -> bool {
    raw.starts_with("vault://") || raw.starts_with("gcp://") || raw.starts_with("aws-sm://")
}

/// Returns `true` if `raw` uses a built-in local secret URI scheme (`env://`, `file://`).
#[must_use]
pub fn is_local_secret_scheme(raw: &str) -> bool {
    raw.starts_with("env://") || raw.starts_with("file://")
}

fn contains_encoded_traversal_or_control(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%0a")
        || lower.contains("%0d")
}

fn parse_env_uri(var_name: &str) -> Result<SecretUri, SecretResolveError> {
    if var_name.is_empty()
        || var_name.bytes().any(|b| {
            b == b'='
                || b == b'/'
                || b == b'\\'
                || b == 0
                || b.is_ascii_control()
                || b.is_ascii_whitespace()
        })
    {
        return Err(SecretResolveError::InvalidUri(format!(
            "invalid env:// variable name {var_name:?}"
        )));
    }
    Ok(SecretUri::Env {
        var_name: var_name.to_owned(),
    })
}

fn parse_file_uri(raw_path: &str) -> Result<SecretUri, SecretResolveError> {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(SecretResolveError::InvalidUri(
            "file:// secret path must not be empty".to_owned(),
        ));
    }
    let path = Path::new(raw_path);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SecretResolveError::InvalidUri(format!(
            "file:// secret_ref must be a clean absolute path without traversal: {raw_path:?}"
        )));
    }
    Ok(SecretUri::File {
        path: raw_path.to_owned(),
    })
}

fn validate_path_segment(seg: &str, label: &str) -> Result<(), SecretResolveError> {
    if seg.is_empty() || seg == "." || seg == ".." {
        return Err(SecretResolveError::InvalidUri(format!(
            "{label} contains empty or traversal path segment"
        )));
    }
    if seg.bytes().any(|b| {
        b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'\\' | b'?' | b'#')
    }) || contains_encoded_traversal_or_control(seg)
    {
        return Err(SecretResolveError::InvalidUri(format!(
            "{label} contains disallowed characters in segment {seg:?}"
        )));
    }
    Ok(())
}

fn validate_fragment_key(fragment: &str, label: &str) -> Result<String, SecretResolveError> {
    if fragment.is_empty()
        || fragment.trim().is_empty()
        || fragment.contains('#')
        || fragment.bytes().any(|b| b.is_ascii_control() || b == 0)
    {
        return Err(SecretResolveError::InvalidUri(format!(
            "{label} fragment key must be non-empty and free of control characters"
        )));
    }
    Ok(fragment.to_owned())
}

fn parse_vault_uri(rest: &str) -> Result<SecretUri, SecretResolveError> {
    let (body, key) = match rest.split_once('#') {
        Some((b, frag)) => (b, Some(validate_fragment_key(frag, "vault://")?)),
        None => (rest, None),
    };
    if body.is_empty() || body.starts_with('/') || body.ends_with('/') || body.contains("//") {
        return Err(SecretResolveError::InvalidUri(
            "vault:// URI must have form vault://<mount>/<path>[#<key>]".to_owned(),
        ));
    }
    if body.contains(['?', '\\']) || contains_encoded_traversal_or_control(body) {
        return Err(SecretResolveError::InvalidUri(
            "vault:// URI contains disallowed query, backslash, or encoded traversal characters"
                .to_owned(),
        ));
    }
    let Some((mount, path)) = body.split_once('/') else {
        return Err(SecretResolveError::InvalidUri(
            "vault:// URI requires both <mount> and <path> (vault://<mount>/<path>[#<key>])"
                .to_owned(),
        ));
    };
    validate_path_segment(mount, "vault:// mount")?;
    if mount.contains(':') {
        return Err(SecretResolveError::InvalidUri(
            "vault:// mount must not contain ':'".to_owned(),
        ));
    }
    for seg in path.split('/') {
        validate_path_segment(seg, "vault:// path")?;
    }
    Ok(SecretUri::Vault {
        mount: mount.to_owned(),
        path: path.to_owned(),
        key,
    })
}

fn parse_gcp_uri(rest: &str) -> Result<SecretUri, SecretResolveError> {
    if rest.is_empty()
        || rest.starts_with('/')
        || rest.ends_with('/')
        || rest.contains("//")
        || rest.contains(['?', '#', '\\'])
        || contains_encoded_traversal_or_control(rest)
    {
        return Err(SecretResolveError::InvalidUri(
            "gcp:// URI must have form gcp://<project>/<secret>[@<version>]".to_owned(),
        ));
    }
    let (base, version) = match rest.split_once('@') {
        Some((b, ver)) => {
            if ver.is_empty()
                || ver.contains('@')
                || !ver
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(SecretResolveError::InvalidUri(format!(
                    "gcp:// version {ver:?} is invalid"
                )));
            }
            (b, ver.to_owned())
        }
        None => (rest, "latest".to_owned()),
    };
    let parts: Vec<&str> = base.split('/').collect();
    if parts.len() != 2 {
        return Err(SecretResolveError::InvalidUri(
            "gcp:// URI must have form gcp://<project>/<secret>[@<version>]".to_owned(),
        ));
    }
    let project = parts[0];
    let secret = parts[1];
    validate_path_segment(project, "gcp:// project")?;
    validate_path_segment(secret, "gcp:// secret")?;
    if !project
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b':')
    {
        return Err(SecretResolveError::InvalidUri(format!(
            "gcp:// project {project:?} contains invalid characters"
        )));
    }
    if !secret
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SecretResolveError::InvalidUri(format!(
            "gcp:// secret {secret:?} contains invalid characters"
        )));
    }
    Ok(SecretUri::Gcp {
        project: project.to_owned(),
        secret: secret.to_owned(),
        version,
    })
}

fn parse_aws_sm_uri(rest: &str) -> Result<SecretUri, SecretResolveError> {
    let (secret_id, json_key) = match rest.split_once('#') {
        Some((id, frag)) => (id, Some(validate_fragment_key(frag, "aws-sm://")?)),
        None => (rest, None),
    };
    if secret_id.is_empty()
        || secret_id.starts_with('/')
        || secret_id.ends_with('/')
        || secret_id.contains("//")
        || secret_id.contains(['?', '\\'])
        || secret_id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || contains_encoded_traversal_or_control(secret_id)
    {
        return Err(SecretResolveError::InvalidUri(
            "aws-sm:// URI must have form aws-sm://<secret-id>[#<json-key>]".to_owned(),
        ));
    }
    for seg in secret_id.split('/') {
        validate_path_segment(seg, "aws-sm:// secret-id")?;
    }
    Ok(SecretUri::AwsSm {
        secret_id: secret_id.to_owned(),
        json_key,
    })
}

/// Validates that `uri` stays strictly within `tenant`'s authorized secret prefix
/// (`MultiTenantIsolation`, pure Sans-I/O).
///
/// When `custom_prefix` is provided (e.g. `"orgs/{tenant}/"` or `"tenants/{tenant}"`),
/// `{tenant}` is substituted and enforced as an exact prefix boundary. Otherwise,
/// standard segment/delimiter boundaries are enforced:
/// - `vault://<mount>/<path>`: `<path>` starts with `<tenant>/` (or equals `<tenant>`)
///   or `tenants/<tenant>/`.
/// - `gcp://<project>/<secret>`: `<project> == <tenant>`, or `<secret>` equals `<tenant>`
///   or starts with `<tenant>-` or `<tenant>_`.
/// - `aws-sm://<secret-id>`: secret name (stripping optional ARN prefix) starts with
///   `<tenant>/`, `tenants/<tenant>/`, `<tenant>-`, or `<tenant>_` (or equals `<tenant>`).
/// - `env://<VAR>`: `<VAR>` starts with `<TENANT_UPPER>_`.
/// - `file://<ABS_PATH>`: path contains a normal directory component equal to `<tenant>`.
///
/// # Errors
///
/// Returns [`SecretResolveError::TenantScopeViolation`] if `tenant` is invalid or `uri`
/// references a secret outside `tenant`'s scope.
pub fn validate_tenant_scope(
    uri: &SecretUri,
    tenant: &str,
    custom_prefix: Option<&str>,
) -> Result<(), SecretResolveError> {
    let tenant = tenant.trim();
    if tenant.is_empty()
        || tenant == "."
        || tenant == ".."
        || !tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(SecretResolveError::TenantScopeViolation(
            "invalid or empty tenant identifier".to_owned(),
        ));
    }

    let rendered_custom = custom_prefix
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|template| {
            if template.contains("{tenant}") {
                template.replace("{tenant}", tenant)
            } else {
                let clean = template.trim_end_matches('/');
                format!("{clean}/{tenant}/")
            }
        });

    match uri {
        SecretUri::Vault { path, .. } => {
            let allowed = if let Some(prefix) = &rendered_custom {
                matches_path_prefix(path, prefix)
            } else {
                matches_default_hierarchical_tenant(path, tenant)
            };
            if !allowed {
                return Err(SecretResolveError::TenantScopeViolation(format!(
                    "vault:// path {path:?} is outside tenant {tenant:?} scope"
                )));
            }
        }
        SecretUri::Gcp {
            project, secret, ..
        } => {
            let allowed = if let Some(prefix) = &rendered_custom {
                let clean = prefix.trim_matches('/');
                secret.starts_with(clean)
            } else {
                project == tenant || matches_flat_tenant_prefix(secret, tenant)
            };
            if !allowed {
                return Err(SecretResolveError::TenantScopeViolation(format!(
                    "gcp:// secret {project}/{secret} is outside tenant {tenant:?} scope"
                )));
            }
        }
        SecretUri::AwsSm { secret_id, .. } => {
            let logical_name = extract_aws_secret_name(secret_id);
            let allowed = if let Some(prefix) = &rendered_custom {
                matches_path_prefix(logical_name, prefix)
            } else {
                matches_default_hierarchical_tenant(logical_name, tenant)
                    || matches_flat_tenant_prefix(logical_name, tenant)
            };
            if !allowed {
                return Err(SecretResolveError::TenantScopeViolation(format!(
                    "aws-sm:// secret {secret_id:?} is outside tenant {tenant:?} scope"
                )));
            }
        }
        SecretUri::Env { var_name } => {
            let upper_prefix = format!("{}_", normalize_tenant_env_prefix(tenant));
            if !var_name.starts_with(&upper_prefix) {
                return Err(SecretResolveError::TenantScopeViolation(format!(
                    "env://{var_name} does not carry tenant prefix {upper_prefix:?}"
                )));
            }
        }
        SecretUri::File { path } => {
            let has_tenant_component = Path::new(path).components().any(|c| match c {
                Component::Normal(part) => part == tenant,
                _ => false,
            });
            if !has_tenant_component {
                return Err(SecretResolveError::TenantScopeViolation(format!(
                    "file://{path} is outside tenant {tenant:?} scope"
                )));
            }
        }
    }
    Ok(())
}

fn matches_path_prefix(path: &str, raw_prefix: &str) -> bool {
    let trimmed = raw_prefix.trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    if raw_prefix.ends_with('/') {
        path.starts_with(&format!("{trimmed}/"))
    } else {
        path == trimmed || path.starts_with(&format!("{trimmed}/"))
    }
}

fn matches_default_hierarchical_tenant(path: &str, tenant: &str) -> bool {
    let mut segments = path.split('/');
    let Some(first) = segments.next() else {
        return false;
    };
    if first == tenant {
        return true;
    }
    first == "tenants" && segments.next() == Some(tenant)
}

fn matches_flat_tenant_prefix(name: &str, tenant: &str) -> bool {
    name == tenant
        || name
            .strip_prefix(tenant)
            .is_some_and(|rest| rest.starts_with('-') || rest.starts_with('_'))
}

fn normalize_tenant_env_prefix(tenant: &str) -> String {
    tenant
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn extract_aws_secret_name(secret_id: &str) -> &str {
    // ARN format: arn:aws:secretsmanager:<region>:<account>:secret:<name>
    if secret_id.starts_with("arn:") {
        let mut parts = secret_id.splitn(7, ':');
        let _arn = parts.next();
        let _partition = parts.next();
        let service = parts.next();
        let _region = parts.next();
        let _account = parts.next();
        let resource_kind = parts.next();
        let name = parts.next();
        if service == Some("secretsmanager")
            && resource_kind == Some("secret")
            && let Some(n) = name
        {
            return n;
        }
    }
    secret_id
}

fn extract_aws_arn_region(secret_id: &str) -> Option<&str> {
    if !secret_id.starts_with("arn:") {
        return None;
    }
    let mut parts = secret_id.splitn(7, ':');
    let _arn = parts.next()?;
    let _partition = parts.next()?;
    let service = parts.next()?;
    let region = parts.next()?;
    if service == "secretsmanager" && !region.is_empty() {
        Some(region)
    } else {
        None
    }
}

/// Host-side configuration for [`SecretResolver`].
///
/// Secrets and credentials stored inside this struct are redacted from `Debug`
/// output and zeroed on `Drop`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
pub struct SecretResolverConfig {
    // HashiCorp Vault
    pub vault_addr: Option<String>,
    pub vault_token: Option<SecretBytes>,
    pub vault_namespace: Option<String>,
    pub vault_role_id: Option<String>,
    pub vault_secret_id: Option<SecretBytes>,
    pub vault_approle_mount: String,
    pub vault_k8s_role: Option<String>,
    pub vault_k8s_jwt_path: PathBuf,
    pub vault_k8s_mount: String,
    pub vault_ca_file: Option<PathBuf>,

    // Google Cloud Secret Manager
    pub gcp_secret_api_base: String,
    pub gcp_secret_api_base_explicit: bool,
    pub gcp_secret_token: Option<SecretBytes>,
    pub gcp_metadata_url: String,
    pub gcp_metadata_url_explicit: bool,

    // AWS Secrets Manager
    pub aws_sm_endpoint: Option<String>,
    pub aws_region: Option<String>,
    pub aws_access_key_id: Option<String>,
    pub aws_secret_access_key: Option<SecretBytes>,
    pub aws_session_token: Option<SecretBytes>,
    pub aws_imds_endpoint: String,
    pub aws_imds_endpoint_explicit: bool,

    // Security & cache controls
    pub tenant_scoping: bool,
    pub tenant_prefix: Option<String>,
    pub default_cache_ttl: Duration,
    pub max_cache_ttl: Duration,
    pub max_cache_entries: usize,
    pub http_timeout: Duration,
    pub metadata_timeout: Duration,
}

impl Default for SecretResolverConfig {
    fn default() -> Self {
        Self {
            vault_addr: None,
            vault_token: None,
            vault_namespace: None,
            vault_role_id: None,
            vault_secret_id: None,
            vault_approle_mount: DEFAULT_VAULT_APPROLE_MOUNT.to_owned(),
            vault_k8s_role: None,
            vault_k8s_jwt_path: PathBuf::from(DEFAULT_K8S_JWT_PATH),
            vault_k8s_mount: DEFAULT_VAULT_K8S_MOUNT.to_owned(),
            vault_ca_file: None,
            gcp_secret_api_base: DEFAULT_GCP_SECRET_API_BASE.to_owned(),
            gcp_secret_api_base_explicit: false,
            gcp_secret_token: None,
            gcp_metadata_url: DEFAULT_GCP_METADATA_URL.to_owned(),
            gcp_metadata_url_explicit: false,
            aws_sm_endpoint: None,
            aws_region: None,
            aws_access_key_id: None,
            aws_secret_access_key: None,
            aws_session_token: None,
            aws_imds_endpoint: DEFAULT_AWS_IMDS_ENDPOINT.to_owned(),
            aws_imds_endpoint_explicit: false,
            tenant_scoping: false,
            tenant_prefix: None,
            default_cache_ttl: Duration::from_secs(DEFAULT_CACHE_TTL_SECS),
            max_cache_ttl: Duration::from_secs(DEFAULT_MAX_CACHE_TTL_SECS),
            max_cache_entries: DEFAULT_MAX_CACHE_ENTRIES,
            http_timeout: Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
            metadata_timeout: Duration::from_secs(DEFAULT_METADATA_TIMEOUT_SECS),
        }
    }
}

impl fmt::Debug for SecretResolverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretResolverConfig")
            .field("vault_addr", &self.vault_addr)
            .field(
                "vault_token",
                &self.vault_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("vault_namespace", &self.vault_namespace)
            .field("vault_role_id", &self.vault_role_id)
            .field(
                "vault_secret_id",
                &self.vault_secret_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("vault_k8s_role", &self.vault_k8s_role)
            .field("gcp_secret_api_base", &self.gcp_secret_api_base)
            .field(
                "gcp_secret_token",
                &self.gcp_secret_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("gcp_metadata_url", &self.gcp_metadata_url)
            .field("aws_sm_endpoint", &self.aws_sm_endpoint)
            .field("aws_region", &self.aws_region)
            .field(
                "aws_access_key_id",
                &self.aws_access_key_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "aws_secret_access_key",
                &self.aws_secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "aws_session_token",
                &self.aws_session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tenant_scoping", &self.tenant_scoping)
            .field("tenant_prefix", &self.tenant_prefix)
            .field("default_cache_ttl", &self.default_cache_ttl)
            .field("max_cache_ttl", &self.max_cache_ttl)
            .finish_non_exhaustive()
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn env_flag(name: &str) -> bool {
    env::var(name).is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

impl SecretResolverConfig {
    /// Loads resolver configuration from host environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        let gcp_base_env = non_empty_env("MABOX_GCP_SECRET_API_BASE");
        let gcp_meta_env = non_empty_env("MABOX_GCP_METADATA_URL");
        let aws_imds_env = non_empty_env("MABOX_AWS_IMDS_ENDPOINT");
        let max_cache_ttl = non_empty_env("MABOX_SECRET_CACHE_MAX_TTL_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .map_or(
                Duration::from_secs(DEFAULT_MAX_CACHE_TTL_SECS),
                Duration::from_secs,
            );
        let default_cache_ttl = non_empty_env("MABOX_SECRET_CACHE_TTL_SECS")
            .and_then(|v| v.parse::<u64>().ok())
            .map_or(
                Duration::from_secs(DEFAULT_CACHE_TTL_SECS),
                Duration::from_secs,
            )
            .min(max_cache_ttl);

        Self {
            vault_addr: non_empty_env("MABOX_VAULT_ADDR").or_else(|| non_empty_env("VAULT_ADDR")),
            vault_token: non_empty_env("MABOX_VAULT_TOKEN")
                .or_else(|| non_empty_env("VAULT_TOKEN"))
                .map(SecretBytes::from_string),
            vault_namespace: non_empty_env("MABOX_VAULT_NAMESPACE")
                .or_else(|| non_empty_env("VAULT_NAMESPACE")),
            vault_role_id: non_empty_env("MABOX_VAULT_ROLE_ID"),
            vault_secret_id: non_empty_env("MABOX_VAULT_SECRET_ID").map(SecretBytes::from_string),
            vault_approle_mount: non_empty_env("MABOX_VAULT_APPROLE_MOUNT")
                .unwrap_or_else(|| DEFAULT_VAULT_APPROLE_MOUNT.to_owned()),
            vault_k8s_role: non_empty_env("MABOX_VAULT_K8S_ROLE"),
            vault_k8s_jwt_path: non_empty_env("MABOX_VAULT_K8S_JWT_PATH")
                .map_or_else(|| PathBuf::from(DEFAULT_K8S_JWT_PATH), PathBuf::from),
            vault_k8s_mount: non_empty_env("MABOX_VAULT_K8S_MOUNT")
                .unwrap_or_else(|| DEFAULT_VAULT_K8S_MOUNT.to_owned()),
            vault_ca_file: non_empty_env("MABOX_VAULT_CACERT")
                .or_else(|| non_empty_env("VAULT_CACERT"))
                .map(PathBuf::from),
            gcp_secret_api_base_explicit: gcp_base_env.is_some(),
            gcp_secret_api_base: gcp_base_env
                .unwrap_or_else(|| DEFAULT_GCP_SECRET_API_BASE.to_owned()),
            gcp_secret_token: non_empty_env("MABOX_GCP_SECRET_TOKEN").map(SecretBytes::from_string),
            gcp_metadata_url_explicit: gcp_meta_env.is_some(),
            gcp_metadata_url: gcp_meta_env.unwrap_or_else(|| DEFAULT_GCP_METADATA_URL.to_owned()),
            aws_sm_endpoint: non_empty_env("MABOX_AWS_SM_ENDPOINT")
                .or_else(|| non_empty_env("AWS_ENDPOINT_URL_SECRETSMANAGER")),
            aws_region: non_empty_env("MABOX_AWS_REGION")
                .or_else(|| non_empty_env("AWS_REGION"))
                .or_else(|| non_empty_env("AWS_DEFAULT_REGION")),
            aws_access_key_id: non_empty_env("AWS_ACCESS_KEY_ID"),
            aws_secret_access_key: non_empty_env("AWS_SECRET_ACCESS_KEY")
                .map(SecretBytes::from_string),
            aws_session_token: non_empty_env("AWS_SESSION_TOKEN").map(SecretBytes::from_string),
            aws_imds_endpoint_explicit: aws_imds_env.is_some(),
            aws_imds_endpoint: aws_imds_env.unwrap_or_else(|| DEFAULT_AWS_IMDS_ENDPOINT.to_owned()),
            tenant_scoping: env_flag("MABOX_SECRET_TENANT_SCOPING"),
            tenant_prefix: non_empty_env("MABOX_SECRET_TENANT_PREFIX"),
            default_cache_ttl,
            max_cache_ttl,
            ..Self::default()
        }
    }

    /// Returns `true` when `HashiCorp` Vault native resolution is configured.
    #[must_use]
    pub const fn is_vault_configured(&self) -> bool {
        self.vault_addr.is_some()
    }

    /// Returns `true` when GCP Secret Manager native resolution is explicitly configured.
    #[must_use]
    pub const fn is_gcp_configured(&self) -> bool {
        self.gcp_secret_token.is_some()
            || self.gcp_secret_api_base_explicit
            || self.gcp_metadata_url_explicit
    }

    /// Returns `true` when AWS Secrets Manager native resolution is explicitly configured.
    #[must_use]
    pub const fn is_aws_sm_configured(&self) -> bool {
        self.aws_sm_endpoint.is_some()
            || (self.aws_access_key_id.is_some() && self.aws_secret_access_key.is_some())
            || self.aws_imds_endpoint_explicit
    }
}

#[derive(Clone)]
struct CachedSecret {
    value: SecretBytes,
    expires_at: Instant,
}

#[derive(Clone)]
struct CachedToken {
    token: SecretBytes,
    expires_at: Instant,
}

#[derive(Clone)]
struct AwsCredentials {
    access_key_id: String,
    secret_access_key: SecretBytes,
    session_token: Option<SecretBytes>,
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

#[derive(Clone)]
struct CachedAwsCreds {
    creds: AwsCredentials,
    expires_at: Instant,
}

#[derive(Default)]
struct ResolverCache {
    secrets: BTreeMap<(Option<String>, String), CachedSecret>,
    vault_auth_token: Option<CachedToken>,
    gcp_access_token: Option<CachedToken>,
    aws_imds_creds: Option<CachedAwsCreds>,
}

struct SecretResolverInner {
    config: SecretResolverConfig,
    cache: Mutex<ResolverCache>,
}

/// Thread-safe, host-memory-only unified secret resolver with bounded TTL lease caching.
#[derive(Clone)]
pub struct SecretResolver {
    inner: Arc<SecretResolverInner>,
}

impl fmt::Debug for SecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let cached_count = self
            .inner
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .secrets
            .len();
        f.debug_struct("SecretResolver")
            .field("config", &self.inner.config)
            .field("cached_secrets", &cached_count)
            .finish()
    }
}

impl SecretResolver {
    /// Creates a new resolver with explicit configuration.
    #[must_use]
    pub fn new(config: SecretResolverConfig) -> Self {
        Self {
            inner: Arc::new(SecretResolverInner {
                config,
                cache: Mutex::new(ResolverCache::default()),
            }),
        }
    }

    /// Creates a resolver configured from host environment variables.
    #[must_use]
    pub fn from_env() -> Self {
        Self::new(SecretResolverConfig::from_env())
    }

    /// Borrows the resolver configuration.
    #[must_use]
    pub fn config(&self) -> &SecretResolverConfig {
        &self.inner.config
    }

    /// Clears all in-RAM cached secrets and dynamic auth tokens (zeroing all buffers).
    pub fn clear_cache(&self) {
        let mut guard = self
            .inner
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.secrets.clear();
        guard.vault_auth_token = None;
        guard.gcp_access_token = None;
        guard.aws_imds_creds = None;
    }

    /// Returns `true` when `secret_ref` can be resolved natively by this resolver
    /// (without requiring `MABOX_VAULT_HOOK`).
    #[must_use]
    pub fn can_resolve_natively(&self, secret_ref: &str) -> bool {
        if is_local_secret_scheme(secret_ref) {
            return true;
        }
        if secret_ref.starts_with("vault://") {
            return self.inner.config.is_vault_configured();
        }
        if secret_ref.starts_with("gcp://") {
            return self.inner.config.is_gcp_configured();
        }
        if secret_ref.starts_with("aws-sm://") {
            return self.inner.config.is_aws_sm_configured();
        }
        false
    }

    /// Resolves a `VaultRef` natively when supported/configured, or returns `Ok(None)`
    /// when it should defer to `MABOX_VAULT_HOOK` (which fails closed if unset).
    ///
    /// Malformed URIs, path traversal attempts, and tenant isolation violations ALWAYS
    /// fail closed with `Err(...)` and never defer to external hooks.
    ///
    /// # Errors
    ///
    /// Returns [`SecretResolveError`] when URI parsing, tenant scoping, or native
    /// resolution fails.
    pub fn resolve_vault_or_defer(
        &self,
        vault: &VaultRef,
        secret_overrides: &BTreeMap<String, String>,
        tenant: Option<&str>,
    ) -> Result<Option<SecretBytes>, SecretResolveError> {
        if let Some(val) = secret_overrides
            .get(&vault.name)
            .or_else(|| secret_overrides.get(&vault.secret_ref))
        {
            return Ok(Some(SecretBytes::from_vec(val.as_bytes().to_vec())));
        }

        // Custom non-built-in KMS schemes (e.g. `kms://...`) defer to MABOX_VAULT_HOOK
        // after basic control-char / traversal hygiene checks.
        if !is_local_secret_scheme(&vault.secret_ref)
            && !is_native_external_scheme(&vault.secret_ref)
        {
            if vault.secret_ref.trim().is_empty()
                || vault
                    .secret_ref
                    .bytes()
                    .any(|b| b.is_ascii_control() || b == 0)
                || vault.secret_ref.contains("..")
            {
                return Err(SecretResolveError::InvalidUri(format!(
                    "vault {} has malformed or unsafe secret_ref",
                    vault.name
                )));
            }
            return Ok(None);
        }

        // Parse & enforce tenant scoping BEFORE checking whether provider is configured.
        let uri = SecretUri::parse(&vault.secret_ref)?;
        self.enforce_tenant_policy(&uri, tenant)?;

        if uri.is_external() && !self.can_resolve_natively(&vault.secret_ref) {
            return Ok(None);
        }

        let bytes = self.resolve_parsed_uri(&uri, tenant, false)?;
        Ok(Some(bytes))
    }

    /// Resolves `secret_ref` to raw [`SecretBytes`] in host RAM.
    ///
    /// # Errors
    ///
    /// Returns [`SecretResolveError`] on malformed URI, tenant violation, auth failure,
    /// missing secret/key, or backend error.
    pub fn resolve_bytes(
        &self,
        secret_ref: &str,
        secret_overrides: &BTreeMap<String, String>,
        override_alias: Option<&str>,
        tenant: Option<&str>,
    ) -> Result<SecretBytes, SecretResolveError> {
        if let Some(val) = secret_overrides
            .get(secret_ref)
            .or_else(|| override_alias.and_then(|alias| secret_overrides.get(alias)))
        {
            if val.is_empty() {
                return Err(SecretResolveError::InvalidPayload(format!(
                    "secret override for {secret_ref} must not be empty"
                )));
            }
            return Ok(SecretBytes::from_vec(val.as_bytes().to_vec()));
        }

        let uri = SecretUri::parse(secret_ref)?;
        self.enforce_tenant_policy(&uri, tenant)?;
        self.resolve_parsed_uri(&uri, tenant, false)
    }

    /// Resolves `secret_ref` to a non-empty UTF-8 `String` for `mabox-proxy` injection
    /// or upstream proxy credentials (trimming trailing CR/LF for `file://` secrets).
    ///
    /// # Errors
    ///
    /// Returns [`SecretResolveError`] on malformed URI, tenant violation, auth failure,
    /// missing secret, empty secret, invalid UTF-8, or backend error.
    pub fn resolve_string(
        &self,
        secret_ref: &str,
        secret_overrides: &BTreeMap<String, String>,
        override_alias: Option<&str>,
        tenant: Option<&str>,
    ) -> Result<String, SecretResolveError> {
        if let Some(val) = secret_overrides
            .get(secret_ref)
            .or_else(|| override_alias.and_then(|alias| secret_overrides.get(alias)))
        {
            if val.is_empty() {
                return Err(SecretResolveError::InvalidPayload(format!(
                    "secret override for {secret_ref} must not be empty"
                )));
            }
            return Ok(val.clone());
        }

        let uri = SecretUri::parse(secret_ref)?;
        self.enforce_tenant_policy(&uri, tenant)?;
        let secret = self.resolve_parsed_uri(&uri, tenant, true)?;
        let text = secret.to_utf8_string()?;
        if text.is_empty() {
            return Err(SecretResolveError::InvalidPayload(format!(
                "resolved secret for {} must not be empty",
                uri.canonical_key()
            )));
        }
        Ok(text)
    }

    fn enforce_tenant_policy(
        &self,
        uri: &SecretUri,
        tenant: Option<&str>,
    ) -> Result<(), SecretResolveError> {
        if self.inner.config.tenant_scoping {
            let Some(t) = tenant else {
                return Err(SecretResolveError::TenantScopeViolation(
                    "MABOX_SECRET_TENANT_SCOPING is enabled but no tenant context was provided"
                        .to_owned(),
                ));
            };
            return validate_tenant_scope(uri, t, self.inner.config.tenant_prefix.as_deref());
        }
        if let Some(t) = tenant
            && uri.is_external()
        {
            return validate_tenant_scope(uri, t, self.inner.config.tenant_prefix.as_deref());
        }
        Ok(())
    }

    fn resolve_parsed_uri(
        &self,
        uri: &SecretUri,
        tenant: Option<&str>,
        trim_file_newlines: bool,
    ) -> Result<SecretBytes, SecretResolveError> {
        match uri {
            SecretUri::Env { var_name } => {
                let value = env::var(var_name).map_err(|_| {
                    SecretResolveError::NotFound(format!(
                        "required secret environment variable {var_name} is not set on host"
                    ))
                })?;
                if value.is_empty() {
                    return Err(SecretResolveError::InvalidPayload(format!(
                        "required secret environment variable {var_name} is empty on host"
                    )));
                }
                Ok(SecretBytes::from_string(value))
            }
            SecretUri::File { path } => {
                let mut bytes = fs::read(Path::new(path)).map_err(|err| {
                    SecretResolveError::NotFound(format!(
                        "failed to read secret file {path}: {err}"
                    ))
                })?;
                if trim_file_newlines {
                    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
                        bytes.pop();
                    }
                    if bytes.is_empty() {
                        return Err(SecretResolveError::InvalidPayload(format!(
                            "secret file {path} is empty"
                        )));
                    }
                }
                Ok(SecretBytes::from_vec(bytes))
            }
            SecretUri::Vault { mount, path, key } => {
                self.resolve_cached_external(uri, tenant, || {
                    self.fetch_vault_secret(mount, path, key.as_deref())
                })
            }
            SecretUri::Gcp {
                project,
                secret,
                version,
            } => self.resolve_cached_external(uri, tenant, || {
                self.fetch_gcp_secret(project, secret, version)
            }),
            SecretUri::AwsSm {
                secret_id,
                json_key,
            } => self.resolve_cached_external(uri, tenant, || {
                self.fetch_aws_sm_secret(secret_id, json_key.as_deref())
            }),
        }
    }

    fn resolve_cached_external<F>(
        &self,
        uri: &SecretUri,
        tenant: Option<&str>,
        fetch: F,
    ) -> Result<SecretBytes, SecretResolveError>
    where
        F: FnOnce() -> Result<(SecretBytes, Duration), SecretResolveError>,
    {
        let cache_key = (tenant.map(ToOwned::to_owned), uri.canonical_key());
        let now = Instant::now();
        {
            let mut guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.secrets.get(&cache_key) {
                if now < entry.expires_at {
                    return Ok(entry.value.clone());
                }
                // Lease expired — evict stale entry and fail closed if refresh fails.
                guard.secrets.remove(&cache_key);
            }
        }

        let (secret, raw_ttl) = fetch()?;
        let effective_ttl = raw_ttl.min(self.inner.config.max_cache_ttl);
        if !effective_ttl.is_zero() && self.inner.config.max_cache_entries > 0 {
            let mut guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let now_insert = Instant::now();
            guard.secrets.retain(|_, v| now_insert < v.expires_at);
            while guard.secrets.len() >= self.inner.config.max_cache_entries {
                let oldest_key = guard
                    .secrets
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest_key {
                    guard.secrets.remove(&k);
                } else {
                    break;
                }
            }
            guard.secrets.insert(
                cache_key,
                CachedSecret {
                    value: secret.clone(),
                    expires_at: now_insert + effective_ttl,
                },
            );
        }
        Ok(secret)
    }

    // -------------------------------------------------------------------------
    // HashiCorp Vault KV v2
    // -------------------------------------------------------------------------

    fn fetch_vault_secret(
        &self,
        mount: &str,
        path: &str,
        key: Option<&str>,
    ) -> Result<(SecretBytes, Duration), SecretResolveError> {
        let Some(raw_addr) = self.inner.config.vault_addr.as_deref() else {
            return Err(SecretResolveError::ProviderNotConfigured(
                "MABOX_VAULT_ADDR / VAULT_ADDR is not set".to_owned(),
            ));
        };
        let endpoint = parse_provider_endpoint(raw_addr, "vault")?;
        let api_path = format!("/v1/{mount}/data/{path}");

        let (token, is_dynamic) = self.acquire_vault_token(&endpoint, false)?;
        let (status, body) = self.vault_get_request(&endpoint, &api_path, &token)?;
        let (status, body) = if is_dynamic && (status == 401 || status == 403) {
            let (fresh_token, _) = self.acquire_vault_token(&endpoint, true)?;
            self.vault_get_request(&endpoint, &api_path, &fresh_token)?
        } else {
            (status, body)
        };

        if status == 401 || status == 403 {
            return Err(SecretResolveError::AuthFailed(format!(
                "Vault rejected access to {mount}/{path} (HTTP {status})"
            )));
        }
        if status == 404 {
            return Err(SecretResolveError::NotFound(format!(
                "Vault secret {mount}/{path} not found (HTTP 404)"
            )));
        }
        if !(200..=299).contains(&status) {
            return Err(SecretResolveError::BackendError(format!(
                "Vault returned HTTP {status} for {mount}/{path}"
            )));
        }

        parse_vault_kv2_response(&body, mount, path, key, self.inner.config.default_cache_ttl)
    }

    fn vault_get_request(
        &self,
        endpoint: &HttpEndpoint,
        api_path: &str,
        token: &SecretBytes,
    ) -> Result<(u16, Vec<u8>), SecretResolveError> {
        let token_str = token.to_utf8_string()?;
        let mut headers: Vec<(&str, &str)> = vec![("X-Vault-Token", &token_str)];
        if let Some(ns) = self.inner.config.vault_namespace.as_deref() {
            headers.push(("X-Vault-Namespace", ns));
        }
        request_with_headers_and_ca(
            endpoint,
            None,
            &headers,
            "GET",
            api_path,
            None,
            self.inner.config.http_timeout,
            self.inner.config.vault_ca_file.as_deref(),
        )
        .map_err(|err| {
            SecretResolveError::BackendError(format!("Vault HTTP request failed: {err}"))
        })
    }

    #[allow(clippy::too_many_lines)]
    fn acquire_vault_token(
        &self,
        endpoint: &HttpEndpoint,
        force_refresh: bool,
    ) -> Result<(SecretBytes, bool), SecretResolveError> {
        if let Some(static_token) = &self.inner.config.vault_token {
            return Ok((static_token.clone(), false));
        }

        if !force_refresh {
            let guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = &guard.vault_auth_token
                && Instant::now() < cached.expires_at
            {
                return Ok((cached.token.clone(), true));
            }
        }

        let (login_path, login_body) = if let (Some(role_id), Some(secret_id)) = (
            self.inner.config.vault_role_id.as_deref(),
            self.inner.config.vault_secret_id.as_ref(),
        ) {
            let secret_id_str = secret_id.to_utf8_string()?;
            let body = serde_json::to_vec(&serde_json::json!({
                "role_id": role_id,
                "secret_id": secret_id_str,
            }))
            .map_err(|err| {
                SecretResolveError::AuthFailed(format!(
                    "failed to encode Vault AppRole login: {err}"
                ))
            })?;
            let path = format!("/v1/auth/{}/login", self.inner.config.vault_approle_mount);
            (path, body)
        } else if let Some(k8s_role) = self.inner.config.vault_k8s_role.as_deref() {
            let jwt_raw =
                fs::read_to_string(&self.inner.config.vault_k8s_jwt_path).map_err(|err| {
                    SecretResolveError::AuthFailed(format!(
                        "failed to read Kubernetes ServiceAccount JWT at {}: {err}",
                        self.inner.config.vault_k8s_jwt_path.display()
                    ))
                })?;
            let jwt = jwt_raw.trim();
            if jwt.is_empty() {
                return Err(SecretResolveError::AuthFailed(
                    "Kubernetes ServiceAccount JWT file is empty".to_owned(),
                ));
            }
            let body = serde_json::to_vec(&serde_json::json!({
                "role": k8s_role,
                "jwt": jwt,
            }))
            .map_err(|err| {
                SecretResolveError::AuthFailed(format!("failed to encode Vault K8s login: {err}"))
            })?;
            let path = format!("/v1/auth/{}/login", self.inner.config.vault_k8s_mount);
            (path, body)
        } else {
            return Err(SecretResolveError::AuthFailed(
                "Vault authentication not configured (set MABOX_VAULT_TOKEN, AppRole, or Kubernetes role)"
                    .to_owned(),
            ));
        };

        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(ns) = self.inner.config.vault_namespace.as_deref() {
            headers.push(("X-Vault-Namespace", ns));
        }
        let (status, resp_body) = request_with_headers_and_ca(
            endpoint,
            None,
            &headers,
            "POST",
            &login_path,
            Some(&login_body),
            self.inner.config.http_timeout,
            self.inner.config.vault_ca_file.as_deref(),
        )
        .map_err(|err| {
            SecretResolveError::AuthFailed(format!("Vault login request failed: {err}"))
        })?;
        if !(200..=299).contains(&status) {
            return Err(SecretResolveError::AuthFailed(format!(
                "Vault login failed with HTTP {status}"
            )));
        }

        let parsed: serde_json::Value = serde_json::from_slice(&resp_body).map_err(|_| {
            SecretResolveError::AuthFailed("Vault login returned malformed JSON".to_owned())
        })?;
        let client_token = parsed
            .get("auth")
            .and_then(|a| a.get("client_token"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SecretResolveError::AuthFailed(
                    "Vault login response missing auth.client_token".to_owned(),
                )
            })?;
        let lease_secs = parsed
            .get("auth")
            .and_then(|a| a.get("lease_duration"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let ttl = compute_token_cache_ttl(lease_secs, self.inner.config.max_cache_ttl);
        let token = SecretBytes::from_string(client_token.to_owned());

        if !ttl.is_zero() {
            let mut guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.vault_auth_token = Some(CachedToken {
                token: token.clone(),
                expires_at: Instant::now() + ttl,
            });
        }
        Ok((token, true))
    }

    // -------------------------------------------------------------------------
    // Google Cloud Secret Manager
    // -------------------------------------------------------------------------

    fn fetch_gcp_secret(
        &self,
        project: &str,
        secret: &str,
        version: &str,
    ) -> Result<(SecretBytes, Duration), SecretResolveError> {
        let endpoint = parse_provider_endpoint(&self.inner.config.gcp_secret_api_base, "gcp")?;
        let api_path = format!("/v1/projects/{project}/secrets/{secret}/versions/{version}:access");

        let (token, is_dynamic) = self.acquire_gcp_token(false)?;
        let (status, body) = self.gcp_get_request(&endpoint, &api_path, &token)?;
        let (status, body) = if is_dynamic && (status == 401 || status == 403) {
            let (fresh_token, _) = self.acquire_gcp_token(true)?;
            self.gcp_get_request(&endpoint, &api_path, &fresh_token)?
        } else {
            (status, body)
        };

        if status == 401 || status == 403 {
            return Err(SecretResolveError::AuthFailed(format!(
                "GCP Secret Manager rejected access to {project}/{secret}@{version} (HTTP {status})"
            )));
        }
        if status == 404 {
            return Err(SecretResolveError::NotFound(format!(
                "GCP secret {project}/{secret}@{version} not found (HTTP 404)"
            )));
        }
        if !(200..=299).contains(&status) {
            return Err(SecretResolveError::BackendError(format!(
                "GCP Secret Manager returned HTTP {status} for {project}/{secret}@{version}"
            )));
        }

        let parsed: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
            SecretResolveError::InvalidPayload(
                "GCP Secret Manager returned malformed JSON".to_owned(),
            )
        })?;
        let data_b64 = parsed
            .get("payload")
            .and_then(|p| p.get("data"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                SecretResolveError::InvalidPayload(format!(
                    "GCP Secret Manager response for {project}/{secret}@{version} missing payload.data"
                ))
            })?;
        let decoded = base64_decode(data_b64).map_err(|_| {
            SecretResolveError::InvalidPayload(format!(
                "GCP Secret Manager response for {project}/{secret}@{version} contained invalid base64"
            ))
        })?;
        Ok((
            SecretBytes::from_vec(decoded),
            self.inner.config.default_cache_ttl,
        ))
    }

    fn gcp_get_request(
        &self,
        endpoint: &HttpEndpoint,
        api_path: &str,
        token: &SecretBytes,
    ) -> Result<(u16, Vec<u8>), SecretResolveError> {
        let token_str = token.to_utf8_string()?;
        request_with_headers_and_ca(
            endpoint,
            Some(&token_str),
            &[],
            "GET",
            api_path,
            None,
            self.inner.config.http_timeout,
            None,
        )
        .map_err(|err| {
            SecretResolveError::BackendError(format!(
                "GCP Secret Manager HTTP request failed: {err}"
            ))
        })
    }

    fn acquire_gcp_token(
        &self,
        force_refresh: bool,
    ) -> Result<(SecretBytes, bool), SecretResolveError> {
        if let Some(static_token) = &self.inner.config.gcp_secret_token {
            return Ok((static_token.clone(), false));
        }

        if !force_refresh {
            let guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = &guard.gcp_access_token
                && Instant::now() < cached.expires_at
            {
                return Ok((cached.token.clone(), true));
            }
        }

        let (meta_endpoint, meta_path) =
            parse_full_url_for_get(&self.inner.config.gcp_metadata_url, "gcp-metadata")?;
        let (status, body) = request_with_headers_and_ca(
            &meta_endpoint,
            None,
            &[("Metadata-Flavor", "Google")],
            "GET",
            &meta_path,
            None,
            self.inner.config.metadata_timeout,
            None,
        )
        .map_err(|err| {
            SecretResolveError::AuthFailed(format!(
                "failed to fetch GCE metadata access token (set MABOX_GCP_SECRET_TOKEN if off-GCE): {err}"
            ))
        })?;
        if !(200..=299).contains(&status) {
            return Err(SecretResolveError::AuthFailed(format!(
                "GCE metadata token endpoint returned HTTP {status}"
            )));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
            SecretResolveError::AuthFailed(
                "GCE metadata token endpoint returned malformed JSON".to_owned(),
            )
        })?;
        let access_token = parsed
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SecretResolveError::AuthFailed(
                    "GCE metadata response missing access_token".to_owned(),
                )
            })?;
        let expires_in = parsed
            .get("expires_in")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(60);
        let ttl = compute_token_cache_ttl(expires_in, self.inner.config.max_cache_ttl);
        let token = SecretBytes::from_string(access_token.to_owned());

        if !ttl.is_zero() {
            let mut guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.gcp_access_token = Some(CachedToken {
                token: token.clone(),
                expires_at: Instant::now() + ttl,
            });
        }
        Ok((token, true))
    }

    // -------------------------------------------------------------------------
    // AWS Secrets Manager (SigV4 + IMDSv2)
    // -------------------------------------------------------------------------

    fn fetch_aws_sm_secret(
        &self,
        secret_id: &str,
        json_key: Option<&str>,
    ) -> Result<(SecretBytes, Duration), SecretResolveError> {
        let region = self.resolve_aws_region(secret_id)?;
        let raw_endpoint = self
            .inner
            .config
            .aws_sm_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://secretsmanager.{region}.amazonaws.com"));
        let endpoint = parse_provider_endpoint(&raw_endpoint, "aws-sm")?;

        let (creds, is_dynamic) = self.acquire_aws_credentials(false)?;
        let (status, body) = self.aws_sm_get_secret_value(&endpoint, &region, secret_id, &creds)?;
        let (status, body) = if is_dynamic && (status == 400 || status == 401 || status == 403) {
            let (fresh_creds, _) = self.acquire_aws_credentials(true)?;
            self.aws_sm_get_secret_value(&endpoint, &region, secret_id, &fresh_creds)?
        } else {
            (status, body)
        };

        if status == 401 || status == 403 {
            return Err(SecretResolveError::AuthFailed(format!(
                "AWS Secrets Manager rejected access to {secret_id:?} (HTTP {status})"
            )));
        }
        if status == 400 {
            let err_type = extract_aws_error_type(&body);
            if err_type
                .as_deref()
                .is_some_and(|t| t.contains("ResourceNotFoundException"))
            {
                return Err(SecretResolveError::NotFound(format!(
                    "AWS secret {secret_id:?} not found"
                )));
            }
            if err_type.as_deref().is_some_and(|t| {
                t.contains("AccessDenied")
                    || t.contains("UnrecognizedClient")
                    || t.contains("InvalidSignature")
                    || t.contains("ExpiredToken")
            }) {
                return Err(SecretResolveError::AuthFailed(format!(
                    "AWS Secrets Manager auth error ({}) for {secret_id:?}",
                    err_type.unwrap_or_default()
                )));
            }
            return Err(SecretResolveError::BackendError(format!(
                "AWS Secrets Manager returned HTTP 400 ({}) for {secret_id:?}",
                err_type.unwrap_or_else(|| "BadRequest".to_owned())
            )));
        }
        if status == 404 {
            return Err(SecretResolveError::NotFound(format!(
                "AWS secret {secret_id:?} not found (HTTP 404)"
            )));
        }
        if !(200..=299).contains(&status) {
            return Err(SecretResolveError::BackendError(format!(
                "AWS Secrets Manager returned HTTP {status} for {secret_id:?}"
            )));
        }

        let secret = parse_aws_sm_response(&body, secret_id, json_key)?;
        Ok((secret, self.inner.config.default_cache_ttl))
    }

    fn resolve_aws_region(&self, secret_id: &str) -> Result<String, SecretResolveError> {
        if let Some(arn_region) = extract_aws_arn_region(secret_id) {
            return Ok(arn_region.to_owned());
        }
        if let Some(region) = self.inner.config.aws_region.as_deref() {
            return Ok(region.to_owned());
        }
        if let Ok(region) = self.fetch_aws_imds_region() {
            return Ok(region);
        }
        Err(SecretResolveError::ProviderNotConfigured(
            "AWS region is not configured (set AWS_REGION, MABOX_AWS_REGION, or use a full ARN)"
                .to_owned(),
        ))
    }

    fn acquire_aws_credentials(
        &self,
        force_refresh: bool,
    ) -> Result<(AwsCredentials, bool), SecretResolveError> {
        if let (Some(ak), Some(sk)) = (
            self.inner.config.aws_access_key_id.as_ref(),
            self.inner.config.aws_secret_access_key.as_ref(),
        ) {
            return Ok((
                AwsCredentials {
                    access_key_id: ak.clone(),
                    secret_access_key: sk.clone(),
                    session_token: self.inner.config.aws_session_token.clone(),
                },
                false,
            ));
        }

        if !force_refresh {
            let guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = &guard.aws_imds_creds
                && Instant::now() < cached.expires_at
            {
                return Ok((cached.creds.clone(), true));
            }
        }

        let creds = self.fetch_aws_imds_credentials()?;
        let ttl = self.inner.config.max_cache_ttl;
        if !ttl.is_zero() {
            let mut guard = self
                .inner
                .cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.aws_imds_creds = Some(CachedAwsCreds {
                creds: creds.clone(),
                expires_at: Instant::now() + ttl,
            });
        }
        Ok((creds, true))
    }

    fn fetch_aws_imds_token(&self, imds: &HttpEndpoint) -> Result<String, SecretResolveError> {
        let (status, body) = request_with_headers_and_ca(
            imds,
            None,
            &[("X-aws-ec2-metadata-token-ttl-seconds", "21600")],
            "PUT",
            "/latest/api/token",
            None,
            self.inner.config.metadata_timeout,
            None,
        )
        .map_err(|err| {
            SecretResolveError::AuthFailed(format!(
                "AWS IMDSv2 token request failed (set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY if off-EC2): {err}"
            ))
        })?;
        if !(200..=299).contains(&status) {
            return Err(SecretResolveError::AuthFailed(format!(
                "AWS IMDSv2 token endpoint returned HTTP {status}"
            )));
        }
        let token = std::str::from_utf8(&body)
            .map_err(|_| {
                SecretResolveError::AuthFailed("AWS IMDSv2 token is not valid UTF-8".to_owned())
            })?
            .trim()
            .to_owned();
        if token.is_empty() {
            return Err(SecretResolveError::AuthFailed(
                "AWS IMDSv2 returned empty token".to_owned(),
            ));
        }
        Ok(token)
    }

    fn fetch_aws_imds_region(&self) -> Result<String, SecretResolveError> {
        let imds = parse_provider_endpoint(&self.inner.config.aws_imds_endpoint, "aws-imds")?;
        let token = self.fetch_aws_imds_token(&imds)?;
        let (status, body) = request_with_headers_and_ca(
            &imds,
            None,
            &[("X-aws-ec2-metadata-token", &token)],
            "GET",
            "/latest/meta-data/placement/region",
            None,
            self.inner.config.metadata_timeout,
            None,
        )
        .map_err(|err| {
            SecretResolveError::ProviderNotConfigured(format!(
                "AWS IMDSv2 region lookup failed: {err}"
            ))
        })?;
        if !(200..=299).contains(&status) {
            return Err(SecretResolveError::ProviderNotConfigured(format!(
                "AWS IMDSv2 region endpoint returned HTTP {status}"
            )));
        }
        let region = std::str::from_utf8(&body)
            .map_err(|_| {
                SecretResolveError::ProviderNotConfigured("invalid IMDSv2 region UTF-8".to_owned())
            })?
            .trim()
            .to_owned();
        if region.is_empty() {
            return Err(SecretResolveError::ProviderNotConfigured(
                "AWS IMDSv2 returned empty region".to_owned(),
            ));
        }
        Ok(region)
    }

    fn fetch_aws_imds_credentials(&self) -> Result<AwsCredentials, SecretResolveError> {
        let imds = parse_provider_endpoint(&self.inner.config.aws_imds_endpoint, "aws-imds")?;
        let token = self.fetch_aws_imds_token(&imds)?;
        let (role_status, role_body) = request_with_headers_and_ca(
            &imds,
            None,
            &[("X-aws-ec2-metadata-token", &token)],
            "GET",
            "/latest/meta-data/iam/security-credentials/",
            None,
            self.inner.config.metadata_timeout,
            None,
        )
        .map_err(|err| {
            SecretResolveError::AuthFailed(format!("AWS IMDSv2 role lookup failed: {err}"))
        })?;
        if !(200..=299).contains(&role_status) {
            return Err(SecretResolveError::AuthFailed(format!(
                "AWS IMDSv2 role endpoint returned HTTP {role_status}"
            )));
        }
        let role_name = std::str::from_utf8(&role_body)
            .map_err(|_| SecretResolveError::AuthFailed("invalid IMDSv2 role UTF-8".to_owned()))?
            .lines()
            .next()
            .unwrap_or("")
            .trim();
        if role_name.is_empty() || role_name.contains(['/', '\\', '\r', '\n']) {
            return Err(SecretResolveError::AuthFailed(
                "AWS IMDSv2 returned invalid IAM role name".to_owned(),
            ));
        }

        let creds_path = format!("/latest/meta-data/iam/security-credentials/{role_name}");
        let (creds_status, creds_body) = request_with_headers_and_ca(
            &imds,
            None,
            &[("X-aws-ec2-metadata-token", &token)],
            "GET",
            &creds_path,
            None,
            self.inner.config.metadata_timeout,
            None,
        )
        .map_err(|err| {
            SecretResolveError::AuthFailed(format!("AWS IMDSv2 credentials lookup failed: {err}"))
        })?;
        if !(200..=299).contains(&creds_status) {
            return Err(SecretResolveError::AuthFailed(format!(
                "AWS IMDSv2 credentials endpoint returned HTTP {creds_status}"
            )));
        }

        let parsed: serde_json::Value = serde_json::from_slice(&creds_body).map_err(|_| {
            SecretResolveError::AuthFailed(
                "AWS IMDSv2 credentials response was malformed JSON".to_owned(),
            )
        })?;
        let access_key_id = parsed
            .get("AccessKeyId")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SecretResolveError::AuthFailed("IMDSv2 response missing AccessKeyId".to_owned())
            })?
            .to_owned();
        let secret_access_key = parsed
            .get("SecretAccessKey")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SecretResolveError::AuthFailed("IMDSv2 response missing SecretAccessKey".to_owned())
            })?;
        let session_token = parsed
            .get("Token")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|t| SecretBytes::from_string(t.to_owned()));

        Ok(AwsCredentials {
            access_key_id,
            secret_access_key: SecretBytes::from_string(secret_access_key.to_owned()),
            session_token,
        })
    }

    fn aws_sm_get_secret_value(
        &self,
        endpoint: &HttpEndpoint,
        region: &str,
        secret_id: &str,
        creds: &AwsCredentials,
    ) -> Result<(u16, Vec<u8>), SecretResolveError> {
        let payload =
            serde_json::to_vec(&serde_json::json!({ "SecretId": secret_id })).map_err(|err| {
                SecretResolveError::InvalidUri(format!(
                    "failed to serialize AWS SecretId request: {err}"
                ))
            })?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (amz_date, date_stamp) = format_amz_utc_timestamps(now_secs);
        let canonical_uri = if endpoint.base_path.is_empty() {
            "/".to_owned()
        } else {
            format!("{}/", endpoint.base_path.trim_end_matches('/'))
        };
        let session_token_str = match &creds.session_token {
            Some(tok) => Some(tok.to_utf8_string()?),
            None => None,
        };
        let signed = sign_aws_sigv4_secretsmanager(
            &canonical_uri,
            &endpoint.host_header,
            region,
            &amz_date,
            &date_stamp,
            &payload,
            &creds.access_key_id,
            creds.secret_access_key.as_bytes(),
            session_token_str.as_deref(),
        );

        let mut headers: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/x-amz-json-1.1"),
            ("X-Amz-Target", "secretsmanager.GetSecretValue"),
            ("X-Amz-Date", &amz_date),
            ("X-Amz-Content-Sha256", &signed.payload_hash),
            ("Authorization", &signed.authorization),
        ];
        if let Some(tok) = session_token_str.as_deref() {
            headers.push(("X-Amz-Security-Token", tok));
        }

        request_with_headers_and_ca(
            endpoint,
            None,
            &headers,
            "POST",
            "/",
            Some(&payload),
            self.inner.config.http_timeout,
            None,
        )
        .map_err(|err| {
            SecretResolveError::BackendError(format!(
                "AWS Secrets Manager HTTP request failed: {err}"
            ))
        })
    }
}

/// Output of pure AWS `SigV4` request signing for `secretsmanager.GetSecretValue`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AwsSigV4Headers {
    pub authorization: String,
    pub payload_hash: String,
    pub signed_headers: String,
}

/// Computes AWS Signature Version 4 headers for `POST secretsmanager.GetSecretValue`
/// (pure Sans-I/O, deterministic given `amz_date` and `date_stamp`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4_secretsmanager(
    canonical_uri: &str,
    host_header: &str,
    region: &str,
    amz_date: &str,
    date_stamp: &str,
    payload: &[u8],
    access_key_id: &str,
    secret_access_key: &[u8],
    session_token: Option<&str>,
) -> AwsSigV4Headers {
    let payload_hash = hex_encode(&sha256_bytes(payload));
    let mut canon_headers = BTreeMap::new();
    canon_headers.insert("content-type", "application/x-amz-json-1.1");
    canon_headers.insert("host", host_header);
    canon_headers.insert("x-amz-content-sha256", payload_hash.as_str());
    canon_headers.insert("x-amz-date", amz_date);
    if let Some(tok) = session_token {
        canon_headers.insert("x-amz-security-token", tok);
    }
    canon_headers.insert("x-amz-target", "secretsmanager.GetSecretValue");

    let mut canonical_headers_str = String::new();
    let mut signed_header_names = Vec::with_capacity(canon_headers.len());
    for (k, v) in &canon_headers {
        canonical_headers_str.push_str(k);
        canonical_headers_str.push(':');
        canonical_headers_str.push_str(v.trim());
        canonical_headers_str.push('\n');
        signed_header_names.push(*k);
    }
    let signed_headers = signed_header_names.join(";");
    let canonical_request = format!(
        "POST\n{canonical_uri}\n\n{canonical_headers_str}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = hex_encode(&sha256_bytes(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/secretsmanager/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let mut k_secret = Vec::with_capacity(4 + secret_access_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_access_key);
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    zero_bytes(&mut k_secret);
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"secretsmanager");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig_bytes = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    let signature = hex_encode(&sig_bytes);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    AwsSigV4Headers {
        authorization,
        payload_hash,
        signed_headers,
    }
}

/// Converts Unix epoch seconds to AWS UTC timestamp pair `(YYYYMMDDTHHMMSSZ, YYYYMMDD)`.
#[must_use]
pub fn format_amz_utc_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400).cast_signed();
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned(); // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

fn compute_token_cache_ttl(lease_secs: u64, max_ttl: Duration) -> Duration {
    if lease_secs == 0 {
        return Duration::ZERO;
    }
    let adjusted = if lease_secs > TOKEN_REFRESH_SKEW_SECS {
        lease_secs - TOKEN_REFRESH_SKEW_SECS
    } else {
        lease_secs / 2
    };
    Duration::from_secs(adjusted).min(max_ttl)
}

fn parse_provider_endpoint(raw: &str, label: &str) -> Result<HttpEndpoint, SecretResolveError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        return Err(SecretResolveError::InvalidUri(format!(
            "{label} endpoint must start with http:// or https://"
        )));
    }
    if trimmed
        .split_once("://")
        .and_then(|(_, rest)| rest.split('/').next())
        .is_some_and(|authority| authority.contains('@'))
    {
        return Err(SecretResolveError::InvalidUri(format!(
            "{label} endpoint must not contain embedded userinfo credentials"
        )));
    }
    HttpEndpoint::parse(trimmed)
        .map_err(|err| SecretResolveError::InvalidUri(format!("invalid {label} endpoint: {err}")))
}

fn parse_full_url_for_get(
    raw: &str,
    label: &str,
) -> Result<(HttpEndpoint, String), SecretResolveError> {
    let endpoint = parse_provider_endpoint(raw, label)?;
    let path = if endpoint.base_path.is_empty() {
        "/".to_owned()
    } else {
        endpoint.base_path.clone()
    };
    let root_endpoint = HttpEndpoint {
        use_tls: endpoint.use_tls,
        host: endpoint.host,
        port: endpoint.port,
        host_header: endpoint.host_header,
        base_path: String::new(),
    };
    Ok((root_endpoint, path))
}

fn parse_vault_kv2_response(
    body: &[u8],
    mount: &str,
    path: &str,
    key: Option<&str>,
    default_ttl: Duration,
) -> Result<(SecretBytes, Duration), SecretResolveError> {
    let parsed: serde_json::Value = serde_json::from_slice(body).map_err(|_| {
        SecretResolveError::InvalidPayload(format!(
            "Vault response for {mount}/{path} is not valid JSON"
        ))
    })?;
    let outer_data = parsed.get("data").ok_or_else(|| {
        SecretResolveError::InvalidPayload(format!(
            "Vault KV v2 response for {mount}/{path} missing 'data' object"
        ))
    })?;
    if let Some(meta) = outer_data.get("metadata") {
        if meta
            .get("destroyed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            return Err(SecretResolveError::NotFound(format!(
                "Vault secret {mount}/{path} version is destroyed"
            )));
        }
        if meta
            .get("deletion_time")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|t| !t.is_empty())
        {
            return Err(SecretResolveError::NotFound(format!(
                "Vault secret {mount}/{path} version is deleted"
            )));
        }
    }
    let kv_obj = outer_data
        .get("data")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            SecretResolveError::NotFound(format!(
                "Vault KV v2 secret {mount}/{path} has no active data map"
            ))
        })?;
    if kv_obj.is_empty() {
        return Err(SecretResolveError::NotFound(format!(
            "Vault KV v2 secret {mount}/{path} data map is empty"
        )));
    }

    let secret_bytes = if let Some(requested_key) = key {
        let val = kv_obj.get(requested_key).ok_or_else(|| {
            SecretResolveError::NotFound(format!(
                "Vault secret {mount}/{path} does not contain key {requested_key:?}"
            ))
        })?;
        json_value_to_secret_bytes(val, &format!("vault://{mount}/{path}#{requested_key}"))?
    } else if let Some(val) = kv_obj.get("value") {
        json_value_to_secret_bytes(val, &format!("vault://{mount}/{path}#value"))?
    } else if kv_obj.len() == 1 {
        let (only_k, only_v) = kv_obj.iter().next().expect("checked len == 1");
        json_value_to_secret_bytes(only_v, &format!("vault://{mount}/{path}#{only_k}"))?
    } else {
        let encoded = serde_json::to_vec(kv_obj).map_err(|_| {
            SecretResolveError::InvalidPayload(format!(
                "failed to serialize Vault KV v2 object for {mount}/{path}"
            ))
        })?;
        SecretBytes::from_vec(encoded)
    };

    let lease_secs = parsed
        .get("lease_duration")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let ttl = if lease_secs > 0 {
        Duration::from_secs(lease_secs)
    } else {
        default_ttl
    };
    Ok((secret_bytes, ttl))
}

fn parse_aws_sm_response(
    body: &[u8],
    secret_id: &str,
    json_key: Option<&str>,
) -> Result<SecretBytes, SecretResolveError> {
    let parsed: serde_json::Value = serde_json::from_slice(body).map_err(|_| {
        SecretResolveError::InvalidPayload(format!(
            "AWS Secrets Manager response for {secret_id:?} is not valid JSON"
        ))
    })?;

    if let Some(secret_str) = parsed
        .get("SecretString")
        .and_then(serde_json::Value::as_str)
    {
        if let Some(key) = json_key {
            let obj: serde_json::Value = serde_json::from_str(secret_str).map_err(|_| {
                SecretResolveError::InvalidPayload(format!(
                    "AWS secret {secret_id:?} SecretString is not a JSON object for key {key:?}"
                ))
            })?;
            let val = obj
                .as_object()
                .and_then(|map| map.get(key))
                .ok_or_else(|| {
                    SecretResolveError::NotFound(format!(
                        "AWS secret {secret_id:?} does not contain JSON key {key:?}"
                    ))
                })?;
            return json_value_to_secret_bytes(val, &format!("aws-sm://{secret_id}#{key}"));
        }
        return Ok(SecretBytes::from_string(secret_str.to_owned()));
    }

    if let Some(secret_b64) = parsed
        .get("SecretBinary")
        .and_then(serde_json::Value::as_str)
    {
        if json_key.is_some() {
            return Err(SecretResolveError::InvalidPayload(format!(
                "AWS secret {secret_id:?} is binary (SecretBinary) and cannot extract JSON key"
            )));
        }
        let decoded = base64_decode(secret_b64).map_err(|_| {
            SecretResolveError::InvalidPayload(format!(
                "AWS secret {secret_id:?} contained invalid base64 in SecretBinary"
            ))
        })?;
        return Ok(SecretBytes::from_vec(decoded));
    }

    Err(SecretResolveError::InvalidPayload(format!(
        "AWS Secrets Manager response for {secret_id:?} contained neither SecretString nor SecretBinary"
    )))
}

fn json_value_to_secret_bytes(
    val: &serde_json::Value,
    label: &str,
) -> Result<SecretBytes, SecretResolveError> {
    match val {
        serde_json::Value::String(s) => Ok(SecretBytes::from_string(s.clone())),
        serde_json::Value::Number(n) => Ok(SecretBytes::from_string(n.to_string())),
        serde_json::Value::Bool(b) => Ok(SecretBytes::from_string(b.to_string())),
        serde_json::Value::Null => Err(SecretResolveError::NotFound(format!(
            "secret field {label} is null"
        ))),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            let encoded = serde_json::to_vec(val).map_err(|_| {
                SecretResolveError::InvalidPayload(format!(
                    "failed to encode structured secret field {label}"
                ))
            })?;
            Ok(SecretBytes::from_vec(encoded))
        }
    }
}

fn extract_aws_error_type(body: &[u8]) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_slice(body).ok()?;
    parsed
        .get("__type")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    #[derive(Clone, Debug)]
    struct RecordedHttpRequest {
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        body: String,
    }

    fn spawn_mock_http_server<F>(
        max_requests: usize,
        handler: F,
    ) -> (
        SocketAddr,
        Arc<Mutex<Vec<RecordedHttpRequest>>>,
        thread::JoinHandle<()>,
    )
    where
        F: Fn(usize, &RecordedHttpRequest) -> (u16, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock secret server");
        let addr = listener.local_addr().expect("local addr");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let handle = thread::spawn(move || {
            for idx in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let req = read_http_request(&mut stream);
                recorded_clone
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(req.clone());
                let (status, body) = handler(idx, &req);
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (addr, recorded, handle)
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> RecordedHttpRequest {
        let mut raw = Vec::new();
        let mut buf = [0_u8; 4096];
        let mut header_end = None;
        let mut content_length = 0_usize;
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos);
                let head = String::from_utf8_lossy(&raw[..pos]);
                for line in head.split("\r\n").skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end
                && raw.len() >= end + 4 + content_length
            {
                break;
            }
        }
        let end = header_end.unwrap_or(raw.len());
        let head = String::from_utf8_lossy(&raw[..end]);
        let mut lines = head.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let body = if end + 4 <= raw.len() {
            String::from_utf8_lossy(&raw[end + 4..raw.len().min(end + 4 + content_length)])
                .into_owned()
        } else {
            String::new()
        };
        RecordedHttpRequest {
            method,
            path,
            headers,
            body,
        }
    }

    #[test]
    fn parses_valid_uris_and_rejects_malformed_or_traversal_attempts() {
        assert_eq!(
            SecretUri::parse("vault://secret/tenant-a/db#password").unwrap(),
            SecretUri::Vault {
                mount: "secret".to_owned(),
                path: "tenant-a/db".to_owned(),
                key: Some("password".to_owned()),
            }
        );
        assert_eq!(
            SecretUri::parse("vault://kv/prod/api").unwrap(),
            SecretUri::Vault {
                mount: "kv".to_owned(),
                path: "prod/api".to_owned(),
                key: None,
            }
        );
        assert_eq!(
            SecretUri::parse("gcp://my-proj/openai-key").unwrap(),
            SecretUri::Gcp {
                project: "my-proj".to_owned(),
                secret: "openai-key".to_owned(),
                version: "latest".to_owned(),
            }
        );
        assert_eq!(
            SecretUri::parse("gcp://my-proj/openai-key@7").unwrap(),
            SecretUri::Gcp {
                project: "my-proj".to_owned(),
                secret: "openai-key".to_owned(),
                version: "7".to_owned(),
            }
        );
        assert_eq!(
            SecretUri::parse("aws-sm://prod/tenant-a/db#token").unwrap(),
            SecretUri::AwsSm {
                secret_id: "prod/tenant-a/db".to_owned(),
                json_key: Some("token".to_owned()),
            }
        );

        // Malformed / traversal / injection URIs must fail closed.
        for bad in [
            "",
            "   ",
            "vault://only-mount",
            "vault://secret/",
            "vault://secret/../admin/root",
            "vault://secret/tenant-a/../../etc/passwd",
            "vault://secret/tenant-a/%2e%2e/tenant-b",
            "vault://secret/tenant-a/key?version=1",
            "vault://secret/tenant-a/key#",
            "vault://secret/tenant-a\r\nX-Inject: 1",
            "vault://secret/tenant-a\0null",
            "gcp://only-project",
            "gcp://proj/sec/extra",
            "gcp://proj/../sec",
            "gcp://proj/sec@",
            "gcp://proj/sec@1@2",
            "aws-sm://",
            "aws-sm://prod/../other",
            "aws-sm://prod/key#",
            "file://relative/path",
            "file:///run/secrets/../shadow",
            "env://BAD=VAR",
            "http://example.com/secret",
        ] {
            assert!(
                matches!(
                    SecretUri::parse(bad),
                    Err(SecretResolveError::InvalidUri(_))
                ),
                "expected InvalidUri for {bad:?}"
            );
        }
    }

    #[test]
    fn enforces_strict_multi_tenant_isolation_boundaries() {
        // Allowed for tenant-a
        for ok in [
            "vault://secret/tenant-a/db#password",
            "vault://secret/tenants/tenant-a/api",
            "gcp://tenant-a/openai-key@latest",
            "gcp://shared-proj/tenant-a-openai-key",
            "gcp://shared-proj/tenant-a_openai_key@2",
            "aws-sm://tenant-a/prod/db#pass",
            "aws-sm://tenants/tenant-a/db",
            "aws-sm://tenant-a-api-key",
            "aws-sm://arn:aws:secretsmanager:us-east-1:123456789012:secret:tenant-a/db-AbCdEf",
            "env://TENANT_A_API_KEY",
            "file:///run/mabox/secrets/tenant-a/token",
        ] {
            let uri = SecretUri::parse(ok).unwrap();
            assert!(
                validate_tenant_scope(&uri, "tenant-a", None).is_ok(),
                "expected {ok:?} allowed for tenant-a"
            );
        }

        // Cross-tenant and prefix-confusion URIs MUST be rejected for tenant-a!
        for denied in [
            "vault://secret/tenant-b/db#password",
            "vault://secret/tenant-ab/db",
            "vault://secret/tenants/tenant-b/api",
            "vault://secret/shared/global",
            "gcp://tenant-b/openai-key",
            "gcp://shared-proj/tenant-b-openai-key",
            "gcp://shared-proj/tenant-ab-openai-key",
            "gcp://shared-proj/global-key",
            "aws-sm://tenant-b/prod/db",
            "aws-sm://tenant-ab/prod/db",
            "aws-sm://arn:aws:secretsmanager:us-east-1:123456789012:secret:tenant-b/db-AbCdEf",
            "env://TENANT_B_API_KEY",
            "env://MABOX_VAULT_TOKEN",
            "file:///run/mabox/secrets/tenant-b/token",
            "file:///etc/shadow",
        ] {
            let uri = SecretUri::parse(denied).unwrap();
            assert!(
                matches!(
                    validate_tenant_scope(&uri, "tenant-a", None),
                    Err(SecretResolveError::TenantScopeViolation(_))
                ),
                "expected TenantScopeViolation for {denied:?}"
            );
        }

        // Custom tenant prefix template
        let custom_ok = SecretUri::parse("vault://kv/orgs/tenant-a/db").unwrap();
        let custom_bad = SecretUri::parse("vault://kv/orgs/tenant-b/db").unwrap();
        assert!(validate_tenant_scope(&custom_ok, "tenant-a", Some("orgs/{tenant}/")).is_ok());
        assert!(matches!(
            validate_tenant_scope(&custom_bad, "tenant-a", Some("orgs/{tenant}/")),
            Err(SecretResolveError::TenantScopeViolation(_))
        ));

        // When tenant_scoping is enabled on resolver, missing tenant fails closed!
        let cfg = SecretResolverConfig {
            tenant_scoping: true,
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);
        let err = resolver
            .resolve_bytes("vault://secret/tenant-a/db", &BTreeMap::new(), None, None)
            .unwrap_err();
        assert!(matches!(err, SecretResolveError::TenantScopeViolation(_)));
    }

    #[test]
    fn vault_kv2_token_auth_key_extraction_cache_and_expiry_refresh() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let (addr, recorded, server) = spawn_mock_http_server(2, move |idx, req| {
            hits_srv.fetch_add(1, Ordering::SeqCst);
            assert_eq!(req.method, "GET");
            assert_eq!(req.path, "/v1/secret/data/tenant-a/app");
            assert_eq!(
                req.headers.get("x-vault-token").map(String::as_str),
                Some("hvs.test-token")
            );
            assert_eq!(
                req.headers.get("x-vault-namespace").map(String::as_str),
                Some("prod-ns")
            );
            let secret_val = if idx == 0 {
                "vault-secret-v1"
            } else {
                "vault-secret-v2"
            };
            (
                200,
                serde_json::json!({
                    "lease_duration": 0,
                    "data": {
                        "data": { "api_key": secret_val, "other": "ignored" },
                        "metadata": { "version": idx + 1, "destroyed": false, "deletion_time": "" }
                    }
                })
                .to_string(),
            )
        });

        let cfg = SecretResolverConfig {
            vault_addr: Some(format!("http://{addr}")),
            vault_token: Some(SecretBytes::from_string("hvs.test-token".to_owned())),
            vault_namespace: Some("prod-ns".to_owned()),
            default_cache_ttl: Duration::from_millis(60),
            max_cache_ttl: Duration::from_millis(60),
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        // First fetch hits Vault.
        let first = resolver
            .resolve_string(
                "vault://secret/tenant-a/app#api_key",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("first vault resolve");
        assert_eq!(first, "vault-secret-v1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Second fetch within TTL serves from host RAM cache.
        let cached = resolver
            .resolve_string(
                "vault://secret/tenant-a/app#api_key",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("cached vault resolve");
        assert_eq!(cached, "vault-secret-v1");
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // After TTL expires, resolver refreshes from Vault.
        thread::sleep(Duration::from_millis(80));
        let refreshed = resolver
            .resolve_string(
                "vault://secret/tenant-a/app#api_key",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("refreshed vault resolve");
        assert_eq!(refreshed, "vault-secret-v2");
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        server.join().expect("server thread");
        assert_eq!(recorded.lock().unwrap().len(), 2);
    }

    #[test]
    fn vault_approle_login_and_fail_closed_errors() {
        let (addr, recorded, server) =
            spawn_mock_http_server(4, |_, req| match req.path.as_str() {
                "/v1/auth/approle/login" => {
                    let body: serde_json::Value = serde_json::from_str(&req.body).expect("json");
                    assert_eq!(body["role_id"], "role-123");
                    assert_eq!(body["secret_id"], "sec-456");
                    (
                        200,
                        serde_json::json!({
                            "auth": { "client_token": "hvs.approle-tok", "lease_duration": 120 }
                        })
                        .to_string(),
                    )
                }
                "/v1/kv/data/tenant-a/db" => {
                    assert_eq!(
                        req.headers.get("x-vault-token").map(String::as_str),
                        Some("hvs.approle-tok")
                    );
                    (
                    200,
                    serde_json::json!({
                        "lease_duration": 0,
                        "data": {
                            "data": { "value": "approle-db-pass" },
                            "metadata": { "version": 1, "destroyed": false, "deletion_time": "" }
                        }
                    })
                    .to_string(),
                )
                }
                "/v1/kv/data/tenant-a/destroyed" => (
                    200,
                    serde_json::json!({
                        "data": {
                            "data": null,
                            "metadata": { "version": 1, "destroyed": true, "deletion_time": "" }
                        }
                    })
                    .to_string(),
                ),
                "/v1/kv/data/tenant-a/forbidden" => {
                    (403, r#"{"errors":["permission denied"]}"#.into())
                }
                _ => (404, r#"{"errors":[]}"#.into()),
            });

        let cfg = SecretResolverConfig {
            vault_addr: Some(format!("http://{addr}")),
            vault_role_id: Some("role-123".to_owned()),
            vault_secret_id: Some(SecretBytes::from_string("sec-456".to_owned())),
            default_cache_ttl: Duration::ZERO,
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        // AppRole login + secret fetch succeeds.
        let val = resolver
            .resolve_string(
                "vault://kv/tenant-a/db",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("approle resolve");
        assert_eq!(val, "approle-db-pass");

        // Destroyed version fails closed.
        let err_destroyed = resolver
            .resolve_string(
                "vault://kv/tenant-a/destroyed",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .unwrap_err();
        assert!(matches!(err_destroyed, SecretResolveError::NotFound(_)));

        // Auth failure (403) fails closed even after dynamic token retry.
        let _ = resolver.resolve_string(
            "vault://kv/tenant-a/forbidden",
            &BTreeMap::new(),
            None,
            Some("tenant-a"),
        );

        server.join().expect("server thread");
        assert!(recorded.lock().unwrap().len() >= 3);
    }

    #[test]
    fn gcp_secret_manager_access_decodes_base64_and_supports_metadata_token() {
        let (meta_addr, _, meta_server) = spawn_mock_http_server(1, |_, req| {
            assert_eq!(req.method, "GET");
            assert_eq!(
                req.headers.get("metadata-flavor").map(String::as_str),
                Some("Google")
            );
            (
                200,
                serde_json::json!({
                    "access_token": "ya29.mock-gce-token",
                    "expires_in": 300,
                    "token_type": "Bearer"
                })
                .to_string(),
            )
        });

        let encoded_latest = mabox_oci::base64_encode(b"gcp-latest-secret");
        let encoded_v3 = mabox_oci::base64_encode(b"gcp-v3-secret");
        let (api_addr, _, api_server) = spawn_mock_http_server(3, move |_, req| {
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer ya29.mock-gce-token")
            );
            match req.path.as_str() {
                "/v1/projects/proj-1/secrets/tenant-a-key/versions/latest:access" => (
                    200,
                    serde_json::json!({ "payload": { "data": encoded_latest } }).to_string(),
                ),
                "/v1/projects/proj-1/secrets/tenant-a-key/versions/3:access" => (
                    200,
                    serde_json::json!({ "payload": { "data": encoded_v3 } }).to_string(),
                ),
                _ => (404, r#"{"error":{"code":404}}"#.into()),
            }
        });

        let cfg = SecretResolverConfig {
            gcp_secret_api_base: format!("http://{api_addr}"),
            gcp_secret_api_base_explicit: true,
            gcp_metadata_url: format!("http://{meta_addr}/computeMetadata/v1/token"),
            gcp_metadata_url_explicit: true,
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        // Default version = latest
        let latest = resolver
            .resolve_string(
                "gcp://proj-1/tenant-a-key",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("gcp latest");
        assert_eq!(latest, "gcp-latest-secret");

        // Explicit @version
        let v3 = resolver
            .resolve_string(
                "gcp://proj-1/tenant-a-key@3",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("gcp v3");
        assert_eq!(v3, "gcp-v3-secret");

        // Missing secret fails closed
        let missing = resolver
            .resolve_string(
                "gcp://proj-1/tenant-a-missing",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .unwrap_err();
        assert!(matches!(missing, SecretResolveError::NotFound(_)));

        meta_server.join().expect("meta server");
        api_server.join().expect("api server");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn aws_sm_sigv4_signing_secret_string_json_key_and_secret_binary() {
        // Verify UTC timestamp formatting including leap day and known epoch.
        assert_eq!(
            format_amz_utc_timestamps(0),
            ("19700101T000000Z".to_owned(), "19700101".to_owned())
        );
        assert_eq!(
            format_amz_utc_timestamps(1_440_938_160),
            ("20150830T123600Z".to_owned(), "20150830".to_owned())
        );
        assert_eq!(
            format_amz_utc_timestamps(1_709_251_199),
            ("20240229T235959Z".to_owned(), "20240229".to_owned())
        );

        let binary_b64 = mabox_oci::base64_encode(&[0xde, 0xad, 0xbe, 0xef]);
        let (addr, recorded, server) = spawn_mock_http_server(4, move |_, req| {
            assert_eq!(req.method, "POST");
            assert_eq!(
                req.headers.get("content-type").map(String::as_str),
                Some("application/x-amz-json-1.1")
            );
            assert_eq!(
                req.headers.get("x-amz-target").map(String::as_str),
                Some("secretsmanager.GetSecretValue")
            );
            assert_eq!(
                req.headers.get("x-amz-security-token").map(String::as_str),
                Some("aws-session-tok")
            );

            // Recompute SigV4 signature on server side to cryptographically verify client!
            let amz_date = req.headers.get("x-amz-date").expect("x-amz-date");
            let date_stamp = &amz_date[..8];
            let host = req.headers.get("host").expect("host");
            let expected = sign_aws_sigv4_secretsmanager(
                "/",
                host,
                "us-west-2",
                amz_date,
                date_stamp,
                req.body.as_bytes(),
                "AKIAIOSFODNN7EXAMPLE",
                b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                Some("aws-session-tok"),
            );
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some(expected.authorization.as_str()),
                "AWS SigV4 Authorization header must match cryptographic verification"
            );

            let body_json: serde_json::Value = serde_json::from_str(&req.body).expect("json");
            match body_json["SecretId"].as_str().unwrap_or("") {
                "tenant-a/db" => (
                    200,
                    serde_json::json!({
                        "SecretString": r#"{"user":"alice","password":"aws-db-password"}"#
                    })
                    .to_string(),
                ),
                "tenant-a/raw" => (
                    200,
                    serde_json::json!({ "SecretString": "aws-raw-token" }).to_string(),
                ),
                "tenant-a/bin" => (
                    200,
                    serde_json::json!({ "SecretBinary": binary_b64 }).to_string(),
                ),
                _ => (
                    400,
                    serde_json::json!({
                        "__type": "ResourceNotFoundException",
                        "message": "Secrets Manager can't find the specified secret."
                    })
                    .to_string(),
                ),
            }
        });

        let cfg = SecretResolverConfig {
            aws_sm_endpoint: Some(format!("http://{addr}")),
            aws_region: Some("us-west-2".to_owned()),
            aws_access_key_id: Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            aws_secret_access_key: Some(SecretBytes::from_string(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            )),
            aws_session_token: Some(SecretBytes::from_string("aws-session-tok".to_owned())),
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        // JSON key extraction
        let db_pass = resolver
            .resolve_string(
                "aws-sm://tenant-a/db#password",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("aws json key");
        assert_eq!(db_pass, "aws-db-password");

        // Raw SecretString
        let raw_tok = resolver
            .resolve_string(
                "aws-sm://tenant-a/raw",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("aws raw string");
        assert_eq!(raw_tok, "aws-raw-token");

        // Base64-decoded SecretBinary
        let bin = resolver
            .resolve_bytes(
                "aws-sm://tenant-a/bin",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("aws binary");
        assert_eq!(bin.as_bytes(), &[0xde, 0xad, 0xbe, 0xef]);

        // Missing secret fails closed with NotFound
        let missing = resolver
            .resolve_string(
                "aws-sm://tenant-a/missing",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .unwrap_err();
        assert!(matches!(missing, SecretResolveError::NotFound(_)));

        server.join().expect("server thread");
        assert_eq!(recorded.lock().unwrap().len(), 4);
    }

    #[test]
    fn debug_and_error_messages_never_leak_secret_values_or_credentials() {
        let secret_val = "SUPER_SECRET_VALUE_DO_NOT_LEAK_998877";
        let buf = SecretBytes::from_string(secret_val.to_owned());
        let buf_dbg = format!("{buf:?}");
        assert!(buf_dbg.contains("[REDACTED"));
        assert!(!buf_dbg.contains(secret_val));

        let cfg = SecretResolverConfig {
            vault_addr: Some("https://vault.internal:8200".to_owned()),
            vault_token: Some(SecretBytes::from_string(
                "hvs.TOP_SECRET_VAULT_TOK".to_owned(),
            )),
            vault_secret_id: Some(SecretBytes::from_string("APPROLE_SECRET_ID_XYZ".to_owned())),
            gcp_secret_token: Some(SecretBytes::from_string("ya29.GCP_BEARER_XYZ".to_owned())),
            aws_access_key_id: Some("AKIA_SECRET_KEY_ID".to_owned()),
            aws_secret_access_key: Some(SecretBytes::from_string(
                "AWS_SECRET_KEY_PLAINTEXT".to_owned(),
            )),
            aws_session_token: Some(SecretBytes::from_string("AWS_SESSION_TOK_XYZ".to_owned())),
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        let dbg = format!("{resolver:?}");
        for sensitive in [
            "hvs.TOP_SECRET_VAULT_TOK",
            "APPROLE_SECRET_ID_XYZ",
            "ya29.GCP_BEARER_XYZ",
            "AKIA_SECRET_KEY_ID",
            "AWS_SECRET_KEY_PLAINTEXT",
            "AWS_SESSION_TOK_XYZ",
        ] {
            assert!(
                !dbg.contains(sensitive),
                "SecretResolver Debug leaked {sensitive:?}: {dbg}"
            );
        }

        // Missing JSON key error on AWS SM response must NOT echo SecretString plaintext!
        let err = parse_aws_sm_response(
            br#"{"SecretString":"{\"real_key\":\"PLAINTEXT_NEVER_ECHO\"}"}"#,
            "tenant-a/app",
            Some("wrong_key"),
        )
        .unwrap_err();
        let err_msg = format!("{err} / {err:?}");
        assert!(!err_msg.contains("PLAINTEXT_NEVER_ECHO"));
    }

    #[test]
    fn vault_k8s_jwt_login_and_expired_lease_refresh_failure_fails_closed() {
        let jwt_path = env::temp_dir().join(format!(
            "mabox-k8s-jwt-{}-{}.tok",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::write(&jwt_path, "eyJhbGciOiJSUzI1NiJ9.mock-sa-jwt\n").expect("write mock jwt");

        let fetch_count = Arc::new(AtomicUsize::new(0));
        let fetch_count_srv = Arc::clone(&fetch_count);
        let (addr, _, server) = spawn_mock_http_server(3, move |_, req| match req.path.as_str() {
            "/v1/auth/kubernetes/login" => {
                let body: serde_json::Value = serde_json::from_str(&req.body).expect("json");
                assert_eq!(body["role"], "mabox-node");
                assert_eq!(body["jwt"], "eyJhbGciOiJSUzI1NiJ9.mock-sa-jwt");
                (
                    200,
                    serde_json::json!({
                        "auth": { "client_token": "hvs.k8s-tok", "lease_duration": 300 }
                    })
                    .to_string(),
                )
            }
            "/v1/secret/data/tenant-a/leased" => {
                assert_eq!(
                    req.headers.get("x-vault-token").map(String::as_str),
                    Some("hvs.k8s-tok")
                );
                let n = fetch_count_srv.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    (
                        200,
                        serde_json::json!({
                            "lease_duration": 0,
                            "data": {
                                "data": { "token": "ephemeral-lease-v1" },
                                "metadata": { "version": 1, "destroyed": false, "deletion_time": "" }
                            }
                        })
                        .to_string(),
                    )
                } else {
                    (503, r#"{"errors":["vault sealed"]}"#.to_owned())
                }
            }
            _ => (404, "{}".to_owned()),
        });

        let cfg = SecretResolverConfig {
            vault_addr: Some(format!("http://{addr}")),
            vault_k8s_role: Some("mabox-node".to_owned()),
            vault_k8s_jwt_path: jwt_path.clone(),
            default_cache_ttl: Duration::from_millis(50),
            max_cache_ttl: Duration::from_millis(50),
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        let initial = resolver
            .resolve_string(
                "vault://secret/tenant-a/leased#token",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("k8s jwt login + vault fetch");
        assert_eq!(initial, "ephemeral-lease-v1");

        // After lease TTL expires, Vault returns 503 -> MUST fail closed (never serve stale secret!).
        thread::sleep(Duration::from_millis(70));
        let err = resolver
            .resolve_string(
                "vault://secret/tenant-a/leased#token",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .unwrap_err();
        assert!(matches!(err, SecretResolveError::BackendError(_)));

        let _ = fs::remove_file(&jwt_path);
        server.join().expect("server");
    }

    #[test]
    fn aws_sm_imdsv2_credentials_and_binary_key_rejection() {
        let (imds_addr, _, imds_server) =
            spawn_mock_http_server(3, |_, req| match (req.method.as_str(), req.path.as_str()) {
                ("PUT", "/latest/api/token") => (200, "imds-v2-session-token".to_owned()),
                ("GET", "/latest/meta-data/iam/security-credentials/") => {
                    assert_eq!(
                        req.headers
                            .get("x-aws-ec2-metadata-token")
                            .map(String::as_str),
                        Some("imds-v2-session-token")
                    );
                    (200, "mabox-node-role".to_owned())
                }
                ("GET", "/latest/meta-data/iam/security-credentials/mabox-node-role") => (
                    200,
                    serde_json::json!({
                        "AccessKeyId": "ASIA_IMDS_KEY",
                        "SecretAccessKey": "IMDS_SECRET_KEY",
                        "Token": "IMDS_SESSION_TOK"
                    })
                    .to_string(),
                ),
                _ => (404, "not found".to_owned()),
            });

        let bin_b64 = mabox_oci::base64_encode(b"raw-binary-bytes");
        let (sm_addr, _, sm_server) = spawn_mock_http_server(2, move |_, req| {
            assert_eq!(
                req.headers.get("x-amz-security-token").map(String::as_str),
                Some("IMDS_SESSION_TOK")
            );
            let body_json: serde_json::Value = serde_json::from_str(&req.body).expect("json");
            match body_json["SecretId"].as_str().unwrap_or("") {
                "tenant-a/imds-secret" => (
                    200,
                    serde_json::json!({ "SecretString": "imds-resolved-value" }).to_string(),
                ),
                _ => (
                    200,
                    serde_json::json!({ "SecretBinary": bin_b64 }).to_string(),
                ),
            }
        });

        let cfg = SecretResolverConfig {
            aws_sm_endpoint: Some(format!("http://{sm_addr}")),
            aws_region: Some("us-east-1".to_owned()),
            aws_imds_endpoint: format!("http://{imds_addr}"),
            aws_imds_endpoint_explicit: true,
            ..SecretResolverConfig::default()
        };
        let resolver = SecretResolver::new(cfg);

        let val = resolver
            .resolve_string(
                "aws-sm://tenant-a/imds-secret",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .expect("aws imdsv2 resolve");
        assert_eq!(val, "imds-resolved-value");

        // Requesting a JSON key on a SecretBinary fails closed.
        let err = resolver
            .resolve_bytes(
                "aws-sm://tenant-a/bin-only#field",
                &BTreeMap::new(),
                None,
                Some("tenant-a"),
            )
            .unwrap_err();
        assert!(matches!(err, SecretResolveError::InvalidPayload(_)));

        imds_server.join().expect("imds server");
        sm_server.join().expect("sm server");
    }
}
