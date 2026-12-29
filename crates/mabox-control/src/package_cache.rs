//! Host-managed read-only package-manager cache layer catalog and admission
//! resolution (Issue #106, `INV-SEC10` / `INV-L32`).
//!
//! Orthogonal to OCI base images and ADR-020 harnesses, package cache layers
//! deliver immutable language dependency caches (`uv`/`pip`, `pnpm`/`npm`,
//! `cargo`, `go`, or explicit `custom`) read-only beneath per-sandbox private
//! writable overlays across L1 `crun`, L2 `gVisor`, and L3 `Firecracker`.
//!
//! Security & Pareto guarantees:
//! - `PublicImmutable` layers MUST carry a verified 64-hex SHA-256 content
//!   digest (`cas://<sha256>` or explicit `sha256`) and can only be published
//!   or deleted by cluster admins.
//! - `TenantPrivate` layers are strictly isolated to `owner_tenant`: cross-tenant
//!   listing, lookup, mutation, and sandbox attachment always fail closed.
//! - Zero silent heuristics: opt-in declarative selection with explicit env
//!   wiring merged without overwriting user-supplied variables.

use std::collections::BTreeMap;
use std::env;

pub use mabox_core::fsm::package_cache::{
    DEFAULT_PACKAGE_CACHE_ROOT, MAX_PACKAGE_CACHE_ENV_ENTRIES, MAX_PACKAGE_CACHES_PER_SANDBOX,
    PackageCacheEcosystem, PackageCacheScope, apply_package_cache_env,
    authorize_package_cache_catalog_read, authorize_package_cache_catalog_write,
    authorize_package_cache_for_sandbox, build_package_cache_env, normalize_sha256_hex,
    validate_package_cache_mount_path, validate_package_cache_mount_set,
};
use serde::{Deserialize, Serialize};

use crate::{ControlError, validate_harness_id, validate_harness_version};

/// Validates a package cache identifier slug (`[a-z0-9][a-z0-9._-]{0,63}`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when malformed.
pub fn validate_package_cache_id(id: &str) -> Result<(), ControlError> {
    validate_harness_id(id).map_err(|err| {
        ControlError::InvalidSpec(err.to_string().replace("harness", "package cache"))
    })
}

/// Validates a package cache version string (`[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when malformed.
pub fn validate_package_cache_version(version: &str) -> Result<(), ControlError> {
    validate_harness_version(version).map_err(|err| {
        ControlError::InvalidSpec(err.to_string().replace("harness", "package cache"))
    })
}

/// Validates a caller-supplied package cache selector (`id` or `id@version`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when malformed.
pub fn validate_package_cache_ref(raw: &str) -> Result<(), ControlError> {
    let trimmed = raw.trim();
    if let Some((id, version)) = trimmed.split_once('@') {
        validate_package_cache_id(id)?;
        validate_package_cache_version(version)?;
        return Ok(());
    }
    validate_package_cache_id(trimmed)
}

fn validate_cache_arch_key(arch: &str) -> Result<(), ControlError> {
    if matches!(
        arch,
        "any" | "linux/amd64" | "linux/arm64" | "amd64" | "arm64"
    ) {
        return Ok(());
    }
    Err(ControlError::InvalidSpec(format!(
        "unsupported package cache architecture key {arch:?}; expected any, linux/amd64, or linux/arm64"
    )))
}

fn extract_cas_sha256(artifact: &str) -> Result<Option<String>, ControlError> {
    let trimmed = artifact.trim();
    let Some(cas_rest) = trimmed.strip_prefix("cas://") else {
        return Ok(None);
    };
    normalize_sha256_hex(cas_rest).map(Some).map_err(|err| {
        ControlError::InvalidSpec(format!("invalid cas:// artifact {trimmed:?}: {err}"))
    })
}

fn validate_cache_artifact_ref(artifact: &str) -> Result<Option<String>, ControlError> {
    let trimmed = artifact.trim();
    if trimmed.len() > 512 {
        return Err(ControlError::InvalidSpec(
            "package cache artifact ref must be 1..=512 characters".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ControlError::InvalidSpec(format!(
            "package cache artifact ref {trimmed:?} contains whitespace or control characters"
        )));
    }
    if trimmed.starts_with("cas://") {
        return extract_cas_sha256(trimmed);
    }
    if let Some(oci_rest) = trimmed.strip_prefix("oci://") {
        if oci_rest.is_empty() {
            return Err(ControlError::InvalidSpec(
                "package cache oci:// artifact ref must not be empty".into(),
            ));
        }
        return Ok(None);
    }
    if trimmed.starts_with('/') {
        return Ok(None);
    }
    Err(ControlError::InvalidSpec(format!(
        "package cache artifact ref {trimmed:?} must start with `cas://`, `oci://`, or an absolute path"
    )))
}

fn validate_env_defaults(
    label: &str,
    env_defaults: &BTreeMap<String, String>,
) -> Result<(), ControlError> {
    if env_defaults.len() > MAX_PACKAGE_CACHE_ENV_ENTRIES {
        return Err(ControlError::InvalidSpec(format!(
            "{label} exceeds maximum {MAX_PACKAGE_CACHE_ENV_ENTRIES} env_defaults entries"
        )));
    }
    for key in env_defaults.keys() {
        if key.is_empty() || key.contains('=') || key.bytes().any(|b| b.is_ascii_control()) {
            return Err(ControlError::InvalidSpec(format!(
                "{label} has invalid env_defaults key {key:?}"
            )));
        }
    }
    Ok(())
}

fn resolve_effective_sha256(
    manifest_sha256: Option<&str>,
    cas_sha256: Option<String>,
) -> Result<Option<String>, ControlError> {
    match (manifest_sha256, cas_sha256) {
        (Some(explicit), Some(cas)) => {
            let norm = normalize_sha256_hex(explicit)
                .map_err(|err| ControlError::InvalidSpec(err.to_string()))?;
            if norm != cas {
                return Err(ControlError::InvalidSpec(format!(
                    "package cache sha256 {norm} does not match cas:// digest {cas}"
                )));
            }
            Ok(Some(norm))
        }
        (Some(explicit), None) => normalize_sha256_hex(explicit)
            .map(Some)
            .map_err(|err| ControlError::InvalidSpec(err.to_string())),
        (None, Some(cas)) => Ok(Some(cas)),
        (None, None) => Ok(None),
    }
}

/// Declarative, versioned package-manager cache layer registered in
/// [`PackageCacheCatalog`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageCacheManifest {
    /// Stable package cache slug (e.g. `"python-uv-core"`, `"rust-cargo"`, `"acme-pypi"`).
    pub id: String,
    /// Immutable release or snapshot version (e.g. `"2026.12.1"`).
    pub version: String,
    /// Target package-manager ecosystem supplying canonical mount path & env vars.
    pub ecosystem: PackageCacheEcosystem,
    /// Visibility & multi-tenant isolation scope (`public_immutable` or `tenant_private`).
    pub scope: PackageCacheScope,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Immutable cache artifacts keyed by OCI arch (`"linux/amd64"`, `"linux/arm64"`, or `"any"`).
    pub artifacts_by_arch: BTreeMap<String, String>,
    /// Optional explicit 64-hex SHA-256 content digest. Automatically derived
    /// when `artifact_ref` is `cas://<sha256>`, and mandatory for all
    /// `PublicImmutable` cache layers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Optional guest mountpoint override (default `ecosystem.default_mount_path()`,
    /// strictly outside `/workspace`, `/run/mabox-vaults`, and `/.mabox/harness`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_path: Option<String>,
    /// Optional explicit guest environment variables merged on top of canonical
    /// ecosystem defaults (never overwrites caller-supplied sandbox env).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_defaults: BTreeMap<String, String>,
}

impl PackageCacheManifest {
    /// Returns the canonical `id@version` selector string.
    #[must_use]
    pub fn canonical_ref(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }

    /// Returns the effective guest mountpoint (`mount_path` override or
    /// canonical ecosystem default).
    #[must_use]
    pub fn effective_mount_path(&self) -> &str {
        self.mount_path
            .as_deref()
            .unwrap_or_else(|| self.ecosystem.default_mount_path())
    }

    /// Validates all manifest fields fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any field violates syntax,
    /// mount isolation, tenant scope, or SHA-256 digest requirements.
    pub fn validate(&self) -> Result<(), ControlError> {
        validate_package_cache_id(&self.id)?;
        validate_package_cache_version(&self.version)?;
        if let PackageCacheScope::TenantPrivate { owner_tenant } = &self.scope
            && owner_tenant.trim().is_empty()
        {
            return Err(ControlError::InvalidSpec(
                "tenant_private package cache must specify non-empty owner_tenant".into(),
            ));
        }
        if self.artifacts_by_arch.is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "package cache {} must declare at least one architecture artifact",
                self.canonical_ref()
            )));
        }
        for (arch, artifact) in &self.artifacts_by_arch {
            validate_cache_arch_key(arch)?;
            let cas_sha = validate_cache_artifact_ref(artifact)?;
            let effective_sha = resolve_effective_sha256(self.sha256.as_deref(), cas_sha)?;
            if self.scope.is_public_immutable() && effective_sha.is_none() {
                return Err(ControlError::InvalidSpec(format!(
                    "public_immutable package cache {} arch {arch} requires a cas://<sha256> ref or explicit sha256",
                    self.canonical_ref()
                )));
            }
        }
        validate_package_cache_mount_path(self.effective_mount_path())
            .map_err(|err| ControlError::InvalidSpec(err.to_string()))?;
        validate_env_defaults(
            &format!("package cache {}", self.canonical_ref()),
            &self.env_defaults,
        )?;
        Ok(())
    }

    /// Resolves this manifest into a worker-ready [`ResolvedPackageCacheLayer`]
    /// for `sandbox_tenant` and `target_arch`, enforcing `INV-SEC10`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on tenant isolation failure,
    /// missing architecture artifact, or invalid digest/mount configuration.
    pub fn resolve_for_sandbox(
        &self,
        sandbox_tenant: Option<&str>,
        target_arch: &str,
    ) -> Result<ResolvedPackageCacheLayer, ControlError> {
        let short = target_arch.strip_prefix("linux/").unwrap_or(target_arch);
        let full = format!("linux/{short}");
        let artifact = self
            .artifacts_by_arch
            .get(&full)
            .or_else(|| self.artifacts_by_arch.get(short))
            .or_else(|| self.artifacts_by_arch.get("any"))
            .ok_or_else(|| {
                ControlError::InvalidSpec(format!(
                    "package cache {} has no artifact for architecture {full}",
                    self.canonical_ref()
                ))
            })?;
        let cas_sha = validate_cache_artifact_ref(artifact)?;
        let sha256 = resolve_effective_sha256(self.sha256.as_deref(), cas_sha)?;
        authorize_package_cache_for_sandbox(&self.scope, sandbox_tenant, sha256.as_deref())
            .map_err(|err| ControlError::InvalidSpec(err.to_string()))?;
        let mount_path = self.effective_mount_path().to_owned();
        let env_defaults = build_package_cache_env(self.ecosystem, &mount_path, &self.env_defaults);
        let resolved = ResolvedPackageCacheLayer {
            cache_ref: self.canonical_ref(),
            ecosystem: self.ecosystem,
            scope: self.scope.clone(),
            artifact_ref: artifact.clone(),
            sha256,
            mount_path,
            env_defaults,
        };
        resolved.validate(sandbox_tenant)?;
        Ok(resolved)
    }
}

/// Concrete, worker-ready read-only package cache layer specification embedded
/// on [`crate::SandboxPolicy::resolved_package_caches`] during admission/restore.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedPackageCacheLayer {
    /// Canonical `id@version` selector resolved by the control plane.
    pub cache_ref: String,
    pub ecosystem: PackageCacheEcosystem,
    pub scope: PackageCacheScope,
    /// Immutable artifact (`cas://<sha256>`, `oci://...`, or absolute host path).
    pub artifact_ref: String,
    /// Verified lowercase 64-hex SHA-256 digest (mandatory for `PublicImmutable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Guest overlay mountpoint (strictly outside `/workspace`).
    pub mount_path: String,
    /// Materialized explicit environment variables merged into sandbox env.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_defaults: BTreeMap<String, String>,
}

impl ResolvedPackageCacheLayer {
    /// Validates this resolved layer fail-closed; when `sandbox_tenant` is
    /// `Some`, additionally enforces strict `TenantPrivate` ownership (`INV-SEC10`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] on any invariant violation.
    pub fn validate(&self, sandbox_tenant: Option<&str>) -> Result<(), ControlError> {
        validate_package_cache_ref(&self.cache_ref)?;
        let cas_sha = validate_cache_artifact_ref(&self.artifact_ref)?;
        let effective_sha = resolve_effective_sha256(self.sha256.as_deref(), cas_sha)?;
        if self.scope.is_public_immutable() {
            authorize_package_cache_for_sandbox(
                &self.scope,
                sandbox_tenant,
                effective_sha.as_deref(),
            )
            .map_err(|err| ControlError::InvalidSpec(err.to_string()))?;
        } else if let Some(tenant) = sandbox_tenant {
            authorize_package_cache_for_sandbox(
                &self.scope,
                Some(tenant),
                effective_sha.as_deref(),
            )
            .map_err(|err| ControlError::InvalidSpec(err.to_string()))?;
        } else if let PackageCacheScope::TenantPrivate { owner_tenant } = &self.scope
            && owner_tenant.trim().is_empty()
        {
            return Err(ControlError::InvalidSpec(
                "tenant_private package cache must specify non-empty owner_tenant".into(),
            ));
        }
        validate_package_cache_mount_path(&self.mount_path)
            .map_err(|err| ControlError::InvalidSpec(err.to_string()))?;
        validate_env_defaults(
            &format!("resolved package cache {}", self.cache_ref),
            &self.env_defaults,
        )?;
        Ok(())
    }

    /// Merges `env_defaults` into `target_env` without overwriting user env.
    pub fn apply_env_defaults(&self, target_env: &mut BTreeMap<String, String>) {
        apply_package_cache_env(&self.env_defaults, target_env);
    }
}

fn version_sort_key(version: &str) -> (Vec<u64>, String) {
    let nums = version
        .split(['.', '-', '+'])
        .map_while(|part| part.parse::<u64>().ok())
        .collect();
    (nums, version.to_owned())
}

/// Catalog of versioned package cache manifests keyed by `id@version`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PackageCacheCatalog {
    manifests: BTreeMap<String, PackageCacheManifest>,
}

impl PackageCacheCatalog {
    /// Creates an empty package cache catalog.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            manifests: BTreeMap::new(),
        }
    }

    /// Parses a JSON array of [`PackageCacheManifest`] entries.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when JSON parsing or validation fails.
    pub fn from_json(json: &str) -> Result<Self, ControlError> {
        let trimmed = json.trim();
        if trimmed.is_empty() {
            return Ok(Self::new());
        }
        let entries: Vec<PackageCacheManifest> =
            serde_json::from_str(trimmed).map_err(|error| {
                ControlError::InvalidSpec(format!("invalid MABOX_PACKAGE_CACHES_JSON: {error}"))
            })?;
        let mut catalog = Self::new();
        for manifest in entries {
            catalog.upsert(manifest)?;
        }
        Ok(catalog)
    }

    /// Loads the catalog from `MABOX_PACKAGE_CACHES_JSON` when set, otherwise empty.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `MABOX_PACKAGE_CACHES_JSON`
    /// is malformed or contains an invalid manifest.
    pub fn from_env() -> Result<Self, ControlError> {
        match env::var("MABOX_PACKAGE_CACHES_JSON") {
            Ok(raw) => Self::from_json(&raw),
            Err(_) => Ok(Self::new()),
        }
    }

    /// Inserts or replaces a validated manifest keyed by `id@version`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when validation fails.
    pub fn upsert(
        &mut self,
        manifest: PackageCacheManifest,
    ) -> Result<PackageCacheManifest, ControlError> {
        manifest.validate()?;
        self.manifests
            .insert(manifest.canonical_ref(), manifest.clone());
        Ok(manifest)
    }

    /// Returns all manifests in deterministic canonical order.
    #[must_use]
    pub fn list_all(&self) -> Vec<PackageCacheManifest> {
        self.manifests.values().cloned().collect()
    }

    /// Returns ONLY the manifests visible to `(caller_tenant, is_admin)`
    /// (`PublicImmutable` + caller's own `TenantPrivate`, `INV-SEC10`).
    #[must_use]
    pub fn list_for_caller(
        &self,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Vec<PackageCacheManifest> {
        self.manifests
            .values()
            .filter(|m| authorize_package_cache_catalog_read(&m.scope, caller_tenant, is_admin))
            .cloned()
            .collect()
    }

    /// Looks up a raw manifest by exact `id@version` or latest `id` without
    /// tenant filtering (used internally for existence vs `403 Forbidden` checks).
    #[must_use]
    pub fn get_unfiltered(&self, id_or_ref: &str) -> Option<&PackageCacheManifest> {
        let trimmed = id_or_ref.trim();
        if trimmed.contains('@') {
            return self.manifests.get(trimmed);
        }
        self.manifests
            .values()
            .filter(|m| m.id == trimmed)
            .max_by_key(|m| version_sort_key(&m.version))
    }

    /// Looks up a manifest visible to `(caller_tenant, is_admin)`.
    #[must_use]
    pub fn get_for_caller(
        &self,
        id_or_ref: &str,
        caller_tenant: Option<&str>,
        is_admin: bool,
    ) -> Option<&PackageCacheManifest> {
        let trimmed = id_or_ref.trim();
        if trimmed.contains('@') {
            return self.manifests.get(trimmed).filter(|m| {
                authorize_package_cache_catalog_read(&m.scope, caller_tenant, is_admin)
            });
        }
        self.manifests
            .values()
            .filter(|m| {
                m.id == trimmed
                    && authorize_package_cache_catalog_read(&m.scope, caller_tenant, is_admin)
            })
            .max_by_key(|m| version_sort_key(&m.version))
    }

    /// Resolves `raw_ref` (`id` or `id@version`) for a sandbox owned by
    /// `sandbox_tenant` on `target_arch`, enforcing `INV-SEC10` fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when unknown, unauthorized for
    /// `sandbox_tenant`, or missing a matching architecture artifact.
    pub fn resolve_for_sandbox(
        &self,
        raw_ref: &str,
        sandbox_tenant: Option<&str>,
        target_arch: &str,
    ) -> Result<ResolvedPackageCacheLayer, ControlError> {
        validate_package_cache_ref(raw_ref)?;
        let trimmed = raw_ref.trim();
        let manifest = if trimmed.contains('@') {
            self.manifests.get(trimmed).ok_or_else(|| {
                ControlError::InvalidSpec(format!("unknown package cache: {trimmed}"))
            })?
        } else {
            // Look up visible manifests first; if none are visible, check if a
            // hidden cross-tenant private cache exists to fail closed explicitly.
            if let Some(visible) = self.get_for_caller(trimmed, sandbox_tenant, false) {
                visible
            } else if self.get_unfiltered(trimmed).is_some() {
                return Err(ControlError::InvalidSpec(format!(
                    "cross-tenant access to tenant_private package cache {trimmed} denied"
                )));
            } else {
                return Err(ControlError::InvalidSpec(format!(
                    "unknown package cache: {trimmed}"
                )));
            }
        };
        manifest.resolve_for_sandbox(sandbox_tenant, target_arch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn public_uv_manifest(version: &str, sha: &str) -> PackageCacheManifest {
        PackageCacheManifest {
            id: "python-uv".to_owned(),
            version: version.to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            description: "Shared uv wheel cache".to_owned(),
            artifacts_by_arch: BTreeMap::from([("linux/amd64".to_owned(), format!("cas://{sha}"))]),
            sha256: None,
            mount_path: None,
            env_defaults: BTreeMap::new(),
        }
    }

    fn private_cargo_manifest(owner: &str, version: &str) -> PackageCacheManifest {
        PackageCacheManifest {
            id: "internal-cargo".to_owned(),
            version: version.to_owned(),
            ecosystem: PackageCacheEcosystem::Cargo,
            scope: PackageCacheScope::TenantPrivate {
                owner_tenant: owner.to_owned(),
            },
            description: "Tenant private crates cache".to_owned(),
            artifacts_by_arch: BTreeMap::from([(
                "any".to_owned(),
                "/var/cache/cargo-t1".to_owned(),
            )]),
            sha256: None,
            mount_path: None,
            env_defaults: BTreeMap::from([("CARGO_NET_OFFLINE".to_owned(), "true".to_owned())]),
        }
    }

    #[test]
    fn manifest_validation_enforces_sha256_mount_and_arch_rules() {
        let valid_pub = public_uv_manifest("1.0.0", SHA_A);
        assert!(valid_pub.validate().is_ok());
        assert_eq!(valid_pub.effective_mount_path(), "/.mabox/pkg-cache/uv");

        // PublicImmutable with local path and NO sha256 fails closed.
        let mut missing_sha = valid_pub.clone();
        missing_sha.artifacts_by_arch =
            BTreeMap::from([("any".to_owned(), "/opt/cache/uv".to_owned())]);
        assert!(missing_sha.validate().is_err());

        // Adding explicit sha256 makes local path PublicImmutable valid.
        missing_sha.sha256 = Some(SHA_A.to_owned());
        assert!(missing_sha.validate().is_ok());

        // Mismatched explicit sha256 vs cas:// digest fails closed.
        let mut mismatch = valid_pub.clone();
        mismatch.sha256 = Some(SHA_B.to_owned());
        assert!(mismatch.validate().is_err());

        // Matching explicit sha256 + cas:// succeeds.
        let mut matched = valid_pub.clone();
        matched.sha256 = Some(SHA_A.to_owned());
        assert!(matched.validate().is_ok());

        // Empty artifacts, bad arch, bad artifact scheme, empty oci://, whitespace, bad env key.
        let mut bad = valid_pub.clone();
        bad.artifacts_by_arch.clear();
        assert!(bad.validate().is_err());

        let mut bad_arch = valid_pub.clone();
        bad_arch.artifacts_by_arch =
            BTreeMap::from([("windows/amd64".to_owned(), format!("cas://{SHA_A}"))]);
        assert!(bad_arch.validate().is_err());

        let mut bad_scheme = valid_pub.clone();
        bad_scheme.artifacts_by_arch =
            BTreeMap::from([("any".to_owned(), "http://evil/cache".to_owned())]);
        assert!(bad_scheme.validate().is_err());

        let mut empty_oci = valid_pub.clone();
        empty_oci.artifacts_by_arch = BTreeMap::from([("any".to_owned(), "oci://".to_owned())]);
        empty_oci.sha256 = Some(SHA_A.to_owned());
        assert!(empty_oci.validate().is_err());

        let mut valid_oci = valid_pub.clone();
        valid_oci.artifacts_by_arch =
            BTreeMap::from([("any".to_owned(), "oci://ghcr.io/org/cache:v1".to_owned())]);
        valid_oci.sha256 = Some(SHA_A.to_owned());
        assert!(valid_oci.validate().is_ok());

        let mut bad_ws = valid_pub.clone();
        bad_ws.artifacts_by_arch =
            BTreeMap::from([("any".to_owned(), "/opt/cache with space".to_owned())]);
        bad_ws.sha256 = Some(SHA_A.to_owned());
        assert!(bad_ws.validate().is_err());

        let mut bad_mount = valid_pub.clone();
        bad_mount.mount_path = Some("/workspace/cache".to_owned());
        assert!(bad_mount.validate().is_err());

        let mut bad_env = valid_pub.clone();
        bad_env
            .env_defaults
            .insert("BAD=KEY".to_owned(), "1".to_owned());
        assert!(bad_env.validate().is_err());

        let mut ctrl_env = valid_pub.clone();
        ctrl_env
            .env_defaults
            .insert("BAD\nKEY".to_owned(), "1".to_owned());
        assert!(ctrl_env.validate().is_err());

        let mut empty_key_env = valid_pub.clone();
        empty_key_env
            .env_defaults
            .insert(String::new(), "1".to_owned());
        assert!(empty_key_env.validate().is_err());

        let mut exact_max_env = valid_pub.clone();
        for i in 0..MAX_PACKAGE_CACHE_ENV_ENTRIES {
            exact_max_env
                .env_defaults
                .insert(format!("K{i}"), "1".to_owned());
        }
        assert!(exact_max_env.validate().is_ok());

        let mut too_many_env = exact_max_env;
        too_many_env
            .env_defaults
            .insert("OVER".to_owned(), "1".to_owned());
        assert!(too_many_env.validate().is_err());

        let blank_owner = private_cargo_manifest("  ", "1.0.0");
        assert!(blank_owner.validate().is_err());

        assert!(validate_package_cache_ref("").is_err());
        assert!(validate_package_cache_ref(&"a".repeat(130)).is_err());
        assert!(validate_package_cache_ref("python-uv").is_ok());
        assert!(validate_package_cache_ref("python-uv@1.2.3").is_ok());
        assert!(validate_package_cache_ref("BAD@1.0").is_err());
        assert!(validate_package_cache_ref("ok@!bad").is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn catalog_resolution_enforces_semver_arch_fallback_and_multi_tenant_isolation() {
        let mut catalog = PackageCacheCatalog::new();
        catalog
            .upsert(public_uv_manifest("1.0.0", SHA_A))
            .expect("v1");
        catalog
            .upsert(public_uv_manifest("1.2.0", SHA_A))
            .expect("v1.2");
        catalog
            .upsert(public_uv_manifest("1.10.0", SHA_B))
            .expect("v1.10");
        catalog
            .upsert(private_cargo_manifest("tenant-a", "2.0.0"))
            .expect("t1 priv");

        // Listing hides tenant-a's private cache from tenant-b, exposes to tenant-a and admin.
        assert_eq!(catalog.list_all().len(), 4);
        assert_eq!(catalog.list_for_caller(Some("tenant-a"), false).len(), 4);
        assert_eq!(catalog.list_for_caller(Some("tenant-b"), false).len(), 3);
        assert_eq!(catalog.list_for_caller(None, true).len(), 4);

        // Unversioned public lookup picks highest numeric semver (1.10.0 > 1.2.0 even though
        // "1.10.0" < "1.2.0" lexicographically) and matches short arch too.
        let resolved_pub = catalog
            .resolve_for_sandbox("python-uv", Some("tenant-b"), "amd64")
            .expect("resolve latest public");
        assert_eq!(resolved_pub.cache_ref, "python-uv@1.10.0");
        assert_eq!(resolved_pub.sha256.as_deref(), Some(SHA_B));
        assert_eq!(
            resolved_pub
                .env_defaults
                .get("UV_CACHE_DIR")
                .map(String::as_str),
            Some("/.mabox/pkg-cache/uv")
        );

        // Missing arch fails closed.
        assert!(
            catalog
                .resolve_for_sandbox("python-uv@1.0.0", Some("tenant-b"), "linux/arm64")
                .is_err()
        );

        // Tenant-a resolves its own private "any"-arch cache with merged env_defaults.
        let resolved_priv = catalog
            .resolve_for_sandbox("internal-cargo", Some("tenant-a"), "linux/arm64")
            .expect("tenant-a resolves own private");
        assert_eq!(resolved_priv.cache_ref, "internal-cargo@2.0.0");
        assert_eq!(
            resolved_priv
                .env_defaults
                .get("CARGO_HOME")
                .map(String::as_str),
            Some("/.mabox/pkg-cache/cargo")
        );
        assert_eq!(
            resolved_priv
                .env_defaults
                .get("CARGO_NET_OFFLINE")
                .map(String::as_str),
            Some("true")
        );

        // Tenant-b attempting to resolve tenant-a's private cache fails closed (both unversioned and exact).
        assert!(
            catalog
                .resolve_for_sandbox("internal-cargo", Some("tenant-b"), "linux/amd64")
                .is_err()
        );
        assert!(
            catalog
                .resolve_for_sandbox("internal-cargo@2.0.0", Some("tenant-b"), "linux/amd64")
                .is_err()
        );
        assert!(
            catalog
                .get_for_caller("internal-cargo@2.0.0", Some("tenant-b"), false)
                .is_none()
        );
        assert!(
            catalog
                .get_for_caller("internal-cargo@2.0.0", Some("tenant-a"), false)
                .is_some()
        );
        assert!(
            catalog
                .resolve_for_sandbox("nonexistent", Some("tenant-a"), "linux/amd64")
                .is_err()
        );

        // JSON round-trip via PackageCacheCatalog::from_json.
        let json = serde_json::to_string(&catalog.list_all()).expect("serialize");
        let parsed = PackageCacheCatalog::from_json(&json).expect("from_json");
        assert_eq!(parsed, catalog);
        assert_eq!(
            PackageCacheCatalog::from_json("   ").expect("empty"),
            PackageCacheCatalog::new()
        );
        assert!(PackageCacheCatalog::from_json("not-json").is_err());

        // Resolved layer validate enforces tenant ownership & public digest.
        assert!(resolved_priv.validate(Some("tenant-a")).is_ok());
        assert!(resolved_priv.validate(Some("tenant-b")).is_err());
        assert!(resolved_priv.validate(None).is_ok());
        let mut target_env = BTreeMap::from([("CARGO_HOME".to_owned(), "/user/cargo".to_owned())]);
        resolved_priv.apply_env_defaults(&mut target_env);
        assert_eq!(
            target_env.get("CARGO_HOME").map(String::as_str),
            Some("/user/cargo")
        );
        assert_eq!(
            target_env.get("CARGO_NET_OFFLINE").map(String::as_str),
            Some("true")
        );

        // Policy validation, RestoreOptions structural change + env refresh, and CHBL affinity keys.
        let mut pol = crate::SandboxPolicy {
            package_caches: vec!["python-uv@1.10.0".to_owned()],
            resolved_package_caches: vec![resolved_pub.clone()],
            ..crate::SandboxPolicy::default()
        };
        assert!(pol.validate().is_ok());
        // Exactly MAX_PACKAGE_CACHES_PER_SANDBOX selectors passes (`>` vs `>=` boundary).
        let mut exact_max_sel = crate::SandboxPolicy {
            package_caches: (0..MAX_PACKAGE_CACHES_PER_SANDBOX)
                .map(|i| format!("c{i}@1.0"))
                .collect(),
            ..crate::SandboxPolicy::default()
        };
        assert!(exact_max_sel.validate().is_ok());
        exact_max_sel.package_caches.push("c8@1.0".to_owned());
        assert!(exact_max_sel.validate().is_err());
        let bad_sel = crate::SandboxPolicy {
            package_caches: vec!["INVALID_REF!".to_owned()],
            ..crate::SandboxPolicy::default()
        };
        assert!(bad_sel.validate().is_err());

        // CHBL preferred artifacts & peer hints include cas:// package cache digests.
        let mut cp = crate::ControlPlane::new(crate::MemoryStore::default());
        let peer_metrics: crate::NodeHeartbeatMetrics = serde_json::from_value(serde_json::json!({
            "capacity_cpu": 8,
            "capacity_memory_mib": 16384,
            "availability_zone": "us-central1-a",
            "cached_artifacts": [format!("cas:{SHA_B}")],
            "peer_advertise_addr": "http://10.0.0.2:9090"
        }))
        .expect("peer metrics");
        let target_metrics: crate::NodeHeartbeatMetrics =
            serde_json::from_value(serde_json::json!({
                "capacity_cpu": 8,
                "capacity_memory_mib": 16384,
                "availability_zone": "us-central1-a"
            }))
            .expect("target metrics");
        cp.heartbeat_with_metrics(
            crate::NodeId::new("peer-warm").unwrap(),
            peer_metrics,
            1_000,
        )
        .expect("hb peer");
        cp.heartbeat_with_metrics(
            crate::NodeId::new("target-node").unwrap(),
            target_metrics,
            1_000,
        )
        .expect("hb target");
        let sb_key = crate::SandboxKey {
            tenant: "tenant-a".to_owned(),
            sandbox: mabox_core::SandboxId::new("sb-aff").unwrap(),
        };
        cp.create_with_policy(
            crate::CreateRequest {
                key: sb_key.clone(),
                spec: mabox_core::SandboxSpec {
                    image_ref: "/rootfs.ext4".to_owned(),
                    vcpu_count: 2,
                    memory_mib: 512,
                    lease_ttl: None,
                    hard_ttl: None,
                    renewal_window: std::time::Duration::from_secs(10),
                },
                idempotency_key: crate::IdempotencyKey::new("idem-aff-1").unwrap(),
                now_unix_ms: 1_000,
            },
            pol.clone(),
        )
        .expect("create sb");
        let state = cp.state().expect("state");
        let sb_rec = state
            .sandboxes
            .iter()
            .find(|s| s.sandbox == sb_key.sandbox.as_str())
            .expect("sb rec");
        let pref = crate::sandbox_preferred_artifacts(sb_rec, None, None);
        assert!(pref.iter().any(|k| k == &format!("cas:{SHA_B}")));
        let dispatch = crate::NodeDispatch {
            tenant: "tenant-a".to_owned(),
            request: crate::NodeApplyRequest {
                command: crate::NodeCommand {
                    operation_id: "op-1".to_owned(),
                    sandbox: sb_key.sandbox.as_str().to_owned(),
                    generation: 1,
                    fence_token: 1,
                    kind: crate::NodeCommandKind::Start,
                },
                spec: crate::NodeSpec {
                    image_ref: "/rootfs.ext4".to_owned(),
                    vcpu_count: 2,
                    memory_mib: 512,
                    disk_size_mib: None,
                    lease_ttl_ms: None,
                    hard_ttl_ms: None,
                    renewal_window_ms: 10_000,
                    policy: pol.clone(),
                },
                peer_hints: Vec::new(),
                local_only_checkpoint: false,
                eager_peer_handoff: false,
            },
        };
        let hints = crate::resolve_start_peer_hints_from_nodes(
            &state.nodes,
            None,
            "target-node",
            &dispatch,
            None,
            1_000,
            30_000,
        );
        assert_eq!(hints, vec!["http://10.0.0.2:9090".to_owned()]);

        let mut overlap = pol.clone();
        overlap.resolved_package_caches.push(resolved_pub);
        assert!(overlap.validate().is_err());
        let mut cross_pol = crate::SandboxPolicy {
            resolved_package_caches: vec![resolved_priv.clone()],
            ..crate::SandboxPolicy::default()
        };
        cross_pol
            .labels
            .insert("mabox.tenant".to_owned(), "tenant-b".to_owned());
        assert!(cross_pol.validate().is_err());

        pol.template_env
            .insert("UV_CACHE_DIR".to_owned(), "/.mabox/pkg-cache/uv".to_owned());
        pol.template_env
            .insert("KEEP_ME".to_owned(), "1".to_owned());
        let mut ov_only_sel = pol.clone();
        ov_only_sel.package_caches = vec!["internal-cargo@2.0.0".to_owned()];
        let ro_sel = crate::RestoreOptions {
            policy_override: Some(Box::new(ov_only_sel)),
            ..crate::RestoreOptions::default()
        };
        assert!(ro_sel.has_structural_policy_change(&pol));
        let mut ov_only_res = pol.clone();
        ov_only_res.template_env.clear();
        ov_only_res.resolved_package_caches = vec![resolved_priv];
        let ro_res = crate::RestoreOptions {
            restore_mode: Some(crate::RestoreMode::Disk),
            policy_override: Some(Box::new(ov_only_res)),
            ..crate::RestoreOptions::default()
        };
        assert!(ro_res.has_structural_policy_change(&pol));
        let mut spec = crate::PersistedSpec {
            image_ref: "/rootfs.ext4".to_owned(),
            vcpu_count: 2,
            memory_mib: 512,
            lease_ttl_ms: None,
            hard_ttl_ms: None,
            renewal_window_ms: 10_000,
        };
        let mut target_pol = pol;
        ro_res
            .validate_and_apply(&mut spec, &mut target_pol)
            .expect("disk restore override refreshes package cache env");
        assert!(!target_pol.template_env.contains_key("UV_CACHE_DIR"));
        assert_eq!(
            target_pol
                .template_env
                .get("CARGO_HOME")
                .map(String::as_str),
            Some("/.mabox/pkg-cache/cargo")
        );
        assert_eq!(
            target_pol.template_env.get("KEEP_ME").map(String::as_str),
            Some("1")
        );

        // Exact artifact ref length boundary (512 allowed, 513 and 514 rejected) and empty ref.
        assert!(validate_cache_artifact_ref(&format!("/{}", "a".repeat(511))).is_ok());
        assert!(validate_cache_artifact_ref(&format!("/{}", "a".repeat(512))).is_err());
        assert!(validate_cache_artifact_ref(&format!("/{}", "a".repeat(513))).is_err());
        assert!(validate_cache_artifact_ref("").is_err());
        assert!(validate_package_cache_ref("").is_err());
        assert!(
            validate_package_cache_ref(&format!("{}@{}", "a".repeat(64), "1".repeat(64))).is_ok()
        );
        assert!(
            validate_package_cache_ref(&format!("{}@{}", "a".repeat(65), "1".repeat(64))).is_err()
        );
    }

    #[cfg(not(miri))]
    #[test]
    fn from_env_loads_catalog_from_process_environment() {
        if std::env::var("MABOX_PACKAGE_CACHES_JSON").is_ok() {
            let loaded = PackageCacheCatalog::from_env().expect("from_env in subprocess");
            assert_eq!(loaded.list_all().len(), 1);
            assert_eq!(loaded.list_all()[0].canonical_ref(), "python-uv@1.0.0");
            return;
        }
        assert_eq!(
            PackageCacheCatalog::from_env().expect("unset env"),
            PackageCacheCatalog::new()
        );
        let json = serde_json::to_string(&vec![public_uv_manifest("1.0.0", SHA_A)]).expect("json");
        let exe = std::env::current_exe().expect("current_exe");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("package_cache::tests::from_env_loads_catalog_from_process_environment")
            .arg("--nocapture")
            .env("MABOX_PACKAGE_CACHES_JSON", json)
            .output()
            .expect("spawn subprocess");
        assert!(
            output.status.success(),
            "from_env subprocess failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
