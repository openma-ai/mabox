//! Pluggable versioned agent harness catalog and resolution (ADR-020).
//!
//! Harnesses are delivered as orthogonal, read-only runtime bundles mounted
//! outside `/workspace` (default `/.mabox/harness`) so user/evaluation OCI
//! images never suffer `N x M` rebuild explosion or runtime internet installs.

use std::collections::BTreeMap;
use std::env;

use serde::{Deserialize, Serialize};

use crate::ControlError;

/// Default guest mountpoint for read-only harness bundles (strictly outside `/workspace`).
pub const DEFAULT_HARNESS_MOUNT_PATH: &str = "/.mabox/harness";
/// Default relative binary directory inside a mounted harness bundle.
pub const DEFAULT_HARNESS_BIN_REL_PATH: &str = "bin";
const DEFAULT_GUEST_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_HARNESS_OVERRIDE_PATHS: usize = 32;
const MAX_HARNESS_ENV_ENTRIES: usize = 64;
const MAX_HARNESS_ACP_ARGS: usize = 32;

fn default_harness_mount_path() -> String {
    DEFAULT_HARNESS_MOUNT_PATH.to_owned()
}

fn default_harness_bin_rel_path() -> String {
    DEFAULT_HARNESS_BIN_REL_PATH.to_owned()
}

/// Returns the canonical OCI `os/arch` key for the current host (`linux/amd64`
/// or `linux/arm64`).
#[must_use]
pub fn default_harness_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "linux/arm64",
        _ => "linux/amd64",
    }
}

/// Validates a harness identifier slug (`[a-z0-9][a-z0-9._-]{0,63}`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the identifier is empty, too
/// long, or contains disallowed characters.
pub fn validate_harness_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty() || id.len() > 64 {
        return Err(ControlError::InvalidSpec(format!(
            "harness id {id:?} must be 1..=64 characters"
        )));
    }
    let bytes = id.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(ControlError::InvalidSpec(format!(
            "harness id {id:?} must start with lowercase ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "harness id {id:?} contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validates a harness version string (`[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the version is empty, too long,
/// or contains disallowed characters.
pub fn validate_harness_version(version: &str) -> Result<(), ControlError> {
    if version.is_empty() || version.len() > 64 {
        return Err(ControlError::InvalidSpec(format!(
            "harness version {version:?} must be 1..=64 characters"
        )));
    }
    let bytes = version.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ControlError::InvalidSpec(format!(
            "harness version {version:?} must start with an ASCII letter or digit"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "harness version {version:?} contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_guest_abs_path(path: &str, label: &str) -> Result<(), ControlError> {
    if !path.starts_with('/') || path.len() < 2 || path.ends_with('/') {
        return Err(ControlError::InvalidSpec(format!(
            "{label} {path:?} must be a normalized non-root absolute path"
        )));
    }
    if path.bytes().any(|b| {
        b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b':' | b',' | b'=' | b'"')
    }) {
        return Err(ControlError::InvalidSpec(format!(
            "{label} {path:?} contains characters disallowed in guest mount/boot directives"
        )));
    }
    if path
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        return Err(ControlError::InvalidSpec(format!(
            "{label} {path:?} must not contain `.` or `..` path traversal segments"
        )));
    }
    Ok(())
}

fn validate_harness_mount_path(path: &str) -> Result<(), ControlError> {
    validate_guest_abs_path(path, "harness mount_path")?;
    if path == "/workspace" || path.starts_with("/workspace/") {
        return Err(ControlError::InvalidSpec(format!(
            "harness mount_path {path:?} must stay strictly outside /workspace"
        )));
    }
    Ok(())
}

fn validate_bin_rel_path(rel: &str) -> Result<(), ControlError> {
    if rel.is_empty() || rel.len() > 128 || rel.starts_with('/') || rel.ends_with('/') {
        return Err(ControlError::InvalidSpec(format!(
            "harness bin_rel_path {rel:?} must be a non-empty relative path"
        )));
    }
    if rel.bytes().any(|b| {
        b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b':' | b',' | b'=' | b'"')
    }) {
        return Err(ControlError::InvalidSpec(format!(
            "harness bin_rel_path {rel:?} contains disallowed characters"
        )));
    }
    if rel
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(ControlError::InvalidSpec(format!(
            "harness bin_rel_path {rel:?} contains invalid path segments"
        )));
    }
    Ok(())
}

fn validate_artifact_ref(artifact: &str) -> Result<(), ControlError> {
    let trimmed = artifact.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(ControlError::InvalidSpec(
            "harness artifact ref must be 1..=512 characters".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ControlError::InvalidSpec(format!(
            "harness artifact ref {trimmed:?} contains whitespace or control characters"
        )));
    }
    if let Some(cas_hex) = trimmed.strip_prefix("cas://") {
        let hex = cas_hex.strip_prefix("sha256:").unwrap_or(cas_hex);
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ControlError::InvalidSpec(format!(
                "harness cas:// artifact ref {trimmed:?} must carry a 64-hex SHA-256 digest"
            )));
        }
        return Ok(());
    }
    if let Some(oci_rest) = trimmed.strip_prefix("oci://") {
        if oci_rest.is_empty() {
            return Err(ControlError::InvalidSpec(
                "harness oci:// artifact ref must not be empty".into(),
            ));
        }
        return Ok(());
    }
    if trimmed.starts_with('/') {
        return Ok(());
    }
    Err(ControlError::InvalidSpec(format!(
        "harness artifact ref {trimmed:?} must start with `cas://`, `oci://`, or an absolute path"
    )))
}

fn validate_arch_key(arch: &str) -> Result<(), ControlError> {
    let valid = matches!(arch, "linux/amd64" | "linux/arm64" | "amd64" | "arm64");
    if !valid {
        return Err(ControlError::InvalidSpec(format!(
            "unsupported harness architecture key {arch:?}; expected linux/amd64 or linux/arm64"
        )));
    }
    Ok(())
}

/// Validates a caller-supplied harness selector (`id`, `id@version`,
/// `cas://<sha256>`, or `oci://...@sha256:...`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the reference is syntactically
/// invalid.
pub fn validate_harness_ref(raw: &str) -> Result<(), ControlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(ControlError::InvalidSpec(
            "harness reference must be 1..=512 characters".into(),
        ));
    }
    if trimmed.starts_with("cas://") || trimmed.starts_with("oci://") {
        return validate_artifact_ref(trimmed);
    }
    if let Some((id, version)) = trimmed.split_once('@') {
        validate_harness_id(id)?;
        validate_harness_version(version)?;
        return Ok(());
    }
    validate_harness_id(trimmed)
}

/// Declarative, versioned harness bundle registered in [`HarnessCatalog`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HarnessManifest {
    /// Stable harness slug (e.g. `"codex"`, `"claude-code"`, `"opencode"`, `"openma-worker"`).
    pub id: String,
    /// Immutable semantic or release version (e.g. `"0.48.0"`).
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Read-only bundle artifacts keyed by OCI arch (`"linux/amd64"`, `"linux/arm64"`).
    pub artifacts_by_arch: BTreeMap<String, String>,
    /// Guest read-only mountpoint (default `"/.mabox/harness"`, strictly outside `/workspace`).
    #[serde(default = "default_harness_mount_path")]
    pub mount_path: String,
    /// Relative directory inside `mount_path` containing entrypoint binaries (default `"bin"`).
    #[serde(default = "default_harness_bin_rel_path")]
    pub bin_rel_path: String,
    /// Optional absolute guest binary paths overlaid with `MS_BIND | MS_REMOUNT | MS_RDONLY`
    /// (e.g. `["/usr/local/bin/codex", "/usr/bin/codex"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub override_paths: Vec<String>,
    /// Default guest environment variables merged without overwriting explicit user env.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_defaults: BTreeMap<String, String>,
    /// Advisory default upstream API hosts (never silently opens fail-closed `Deny` egress).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_egress_hosts: Vec<String>,
    /// Advisory secret binding slot names expected by this harness (e.g. `["OPENAI_API_KEY"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_slots: Vec<String>,
    /// Optional default ACP stdio server command launched inside the sandbox by `mabox acp`
    /// (e.g. `["codex-acp"]`, `["opencode", "acp"]`, `["gemini", "--experimental-acp"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acp_command: Vec<String>,
}

impl HarnessManifest {
    /// Returns the canonical `id@version` selector string.
    #[must_use]
    pub fn canonical_ref(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }

    /// Validates all manifest fields fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any field is invalid.
    pub fn validate(&self) -> Result<(), ControlError> {
        validate_harness_id(&self.id)?;
        validate_harness_version(&self.version)?;
        if self.artifacts_by_arch.is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "harness {} must declare at least one architecture artifact",
                self.canonical_ref()
            )));
        }
        for (arch, artifact) in &self.artifacts_by_arch {
            validate_arch_key(arch)?;
            validate_artifact_ref(artifact)?;
        }
        validate_harness_mount_path(&self.mount_path)?;
        validate_bin_rel_path(&self.bin_rel_path)?;
        if self.override_paths.len() > MAX_HARNESS_OVERRIDE_PATHS {
            return Err(ControlError::InvalidSpec(format!(
                "harness {} exceeds maximum {} override_paths",
                self.canonical_ref(),
                MAX_HARNESS_OVERRIDE_PATHS
            )));
        }
        for path in &self.override_paths {
            validate_guest_abs_path(path, "harness override_path")?;
        }
        if self.env_defaults.len() > MAX_HARNESS_ENV_ENTRIES {
            return Err(ControlError::InvalidSpec(format!(
                "harness {} exceeds maximum {} env_defaults entries",
                self.canonical_ref(),
                MAX_HARNESS_ENV_ENTRIES
            )));
        }
        for key in self.env_defaults.keys() {
            if key.is_empty()
                || key.contains('=')
                || key.bytes().any(|b| b.is_ascii_control() || b == b'\0')
            {
                return Err(ControlError::InvalidSpec(format!(
                    "harness {} has invalid env_defaults key {key:?}",
                    self.canonical_ref()
                )));
            }
        }
        if self.acp_command.len() > MAX_HARNESS_ACP_ARGS {
            return Err(ControlError::InvalidSpec(format!(
                "harness {} exceeds maximum {} acp_command args",
                self.canonical_ref(),
                MAX_HARNESS_ACP_ARGS
            )));
        }
        if let Some(first) = self.acp_command.first()
            && first.trim().is_empty()
        {
            return Err(ControlError::InvalidSpec(format!(
                "harness {} acp_command[0] must not be empty",
                self.canonical_ref()
            )));
        }
        Ok(())
    }

    /// Resolves this manifest for `target_arch` (accepting `"linux/amd64"`,
    /// `"amd64"`, `"linux/arm64"`, or `"arm64"`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when no artifact matches
    /// `target_arch`.
    pub fn resolve_for_arch(&self, target_arch: &str) -> Result<ResolvedHarnessSpec, ControlError> {
        let short = target_arch.strip_prefix("linux/").unwrap_or(target_arch);
        let full = format!("linux/{short}");
        let artifact = self
            .artifacts_by_arch
            .get(&full)
            .or_else(|| self.artifacts_by_arch.get(short))
            .or_else(|| {
                (self.artifacts_by_arch.len() == 1)
                    .then(|| self.artifacts_by_arch.values().next())
                    .flatten()
            })
            .ok_or_else(|| {
                ControlError::InvalidSpec(format!(
                    "harness {} has no artifact for architecture {full}",
                    self.canonical_ref()
                ))
            })?;
        let spec = ResolvedHarnessSpec {
            harness_ref: self.canonical_ref(),
            artifact_ref: artifact.clone(),
            mount_path: self.mount_path.clone(),
            bin_rel_path: self.bin_rel_path.clone(),
            override_paths: self.override_paths.clone(),
            env_defaults: self.env_defaults.clone(),
            acp_command: self.acp_command.clone(),
        };
        spec.validate()?;
        Ok(spec)
    }
}

/// Concrete, worker-ready read-only harness mount specification embedded on
/// [`crate::SandboxPolicy::resolved_harness`] during admission/restore.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResolvedHarnessSpec {
    /// Canonical harness selector (`id@version` or raw `cas://` / `oci://` ref).
    pub harness_ref: String,
    /// Immutable read-only bundle artifact (`cas://<sha256>`, `oci://...`, or local path).
    pub artifact_ref: String,
    #[serde(default = "default_harness_mount_path")]
    pub mount_path: String,
    #[serde(default = "default_harness_bin_rel_path")]
    pub bin_rel_path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub override_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_defaults: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acp_command: Vec<String>,
}

impl ResolvedHarnessSpec {
    /// Validates this resolved harness spec fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when any path or artifact ref is invalid.
    pub fn validate(&self) -> Result<(), ControlError> {
        validate_harness_ref(&self.harness_ref)?;
        validate_artifact_ref(&self.artifact_ref)?;
        validate_harness_mount_path(&self.mount_path)?;
        validate_bin_rel_path(&self.bin_rel_path)?;
        if self.override_paths.len() > MAX_HARNESS_OVERRIDE_PATHS {
            return Err(ControlError::InvalidSpec(format!(
                "resolved harness {} exceeds maximum {} override_paths",
                self.harness_ref, MAX_HARNESS_OVERRIDE_PATHS
            )));
        }
        for path in &self.override_paths {
            validate_guest_abs_path(path, "resolved harness override_path")?;
        }
        Ok(())
    }

    /// Returns `<mount_path>/<bin_rel_path>` (e.g. `"/.mabox/harness/bin"`).
    #[must_use]
    pub fn bin_dir(&self) -> String {
        format!(
            "{}/{}",
            self.mount_path.trim_end_matches('/'),
            self.bin_rel_path.trim_matches('/')
        )
    }

    /// Returns `(source_path, target_path)` pairs for PID 1 read-only bind
    /// overrides (`<mount_path>/<bin_rel_path>/<basename>` -> `<override_path>`).
    #[must_use]
    pub fn override_bindings(&self) -> Vec<(String, String)> {
        let bin_dir = self.bin_dir();
        let mut out = Vec::with_capacity(self.override_paths.len());
        for target in &self.override_paths {
            if let Some(basename) = target.rsplit('/').next().filter(|name| !name.is_empty()) {
                out.push((format!("{bin_dir}/{basename}"), target.clone()));
            }
        }
        out
    }

    /// Merges `env_defaults` into `target_env` without overwriting caller-set
    /// keys and prepends [`Self::bin_dir`] onto `PATH` (idempotently).
    pub fn apply_env_defaults(&self, target_env: &mut BTreeMap<String, String>) {
        for (key, value) in &self.env_defaults {
            target_env
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        let bin_dir = self.bin_dir();
        match target_env.get_mut("PATH") {
            Some(existing) => {
                if !existing.split(':').any(|entry| entry == bin_dir) {
                    if existing.is_empty() {
                        *existing = format!("{bin_dir}:{DEFAULT_GUEST_PATH}");
                    } else {
                        *existing = format!("{bin_dir}:{existing}");
                    }
                }
            }
            None => {
                target_env.insert("PATH".to_owned(), format!("{bin_dir}:{DEFAULT_GUEST_PATH}"));
            }
        }
    }
}

/// Catalog of versioned pluggable harness manifests keyed by `id@version`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HarnessCatalog {
    manifests: BTreeMap<String, HarnessManifest>,
}

impl HarnessCatalog {
    /// Creates an empty harness catalog.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            manifests: BTreeMap::new(),
        }
    }

    /// Parses a JSON array of [`HarnessManifest`] entries.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when JSON parsing or manifest
    /// validation fails.
    pub fn from_json(json: &str) -> Result<Self, ControlError> {
        let trimmed = json.trim();
        if trimmed.is_empty() {
            return Ok(Self::new());
        }
        let entries: Vec<HarnessManifest> = serde_json::from_str(trimmed).map_err(|error| {
            ControlError::InvalidSpec(format!("invalid MABOX_HARNESSES_JSON: {error}"))
        })?;
        let mut catalog = Self::new();
        for manifest in entries {
            catalog.upsert(manifest)?;
        }
        Ok(catalog)
    }

    /// Loads the catalog from `MABOX_HARNESSES_JSON` when set, otherwise empty.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when `MABOX_HARNESSES_JSON` is
    /// malformed or contains an invalid manifest.
    pub fn from_env() -> Result<Self, ControlError> {
        match env::var("MABOX_HARNESSES_JSON") {
            Ok(raw) if !raw.trim().is_empty() => Self::from_json(&raw),
            _ => Ok(Self::new()),
        }
    }

    /// Inserts or replaces one validated [`HarnessManifest`].
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when validation fails.
    pub fn upsert(&mut self, manifest: HarnessManifest) -> Result<HarnessManifest, ControlError> {
        manifest.validate()?;
        self.manifests
            .insert(manifest.canonical_ref(), manifest.clone());
        Ok(manifest)
    }

    /// Removes one manifest by canonical `id@version`, or all versions matching
    /// bare `id`. Returns the number of removed manifests.
    pub fn remove(&mut self, id_or_ref: &str) -> usize {
        let trimmed = id_or_ref.trim();
        if trimmed.contains('@') {
            return usize::from(self.manifests.remove(trimmed).is_some());
        }
        let keys: Vec<String> = self
            .manifests
            .iter()
            .filter(|(_, m)| m.id == trimmed)
            .map(|(k, _)| k.clone())
            .collect();
        let removed = keys.len();
        for key in keys {
            self.manifests.remove(&key);
        }
        removed
    }

    /// Looks up a manifest by exact `id@version`, or by bare `id` (returning
    /// the highest semver-like version registered for `id`).
    #[must_use]
    pub fn get(&self, id_or_ref: &str) -> Option<&HarnessManifest> {
        let trimmed = id_or_ref.trim();
        if let Some(exact) = self.manifests.get(trimmed) {
            return Some(exact);
        }
        if trimmed.contains('@') {
            return None;
        }
        self.manifests
            .values()
            .filter(|manifest| manifest.id == trimmed)
            .max_by(|a, b| compare_versions(&a.version, &b.version))
    }

    /// Returns all registered manifests sorted by canonical `id@version`.
    #[must_use]
    pub fn list(&self) -> Vec<HarnessManifest> {
        self.manifests.values().cloned().collect()
    }

    /// Resolves a harness selector (`id@version`, bare `id`, or raw digest-pinned
    /// `cas://<sha256>` / `oci://...@sha256:...`) into a worker-ready
    /// [`ResolvedHarnessSpec`] for `target_arch`.
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the selector is malformed,
    /// unknown, or lacks an artifact for `target_arch`.
    pub fn resolve(
        &self,
        harness_ref: &str,
        target_arch: &str,
    ) -> Result<ResolvedHarnessSpec, ControlError> {
        let trimmed = harness_ref.trim();
        validate_harness_ref(trimmed)?;
        if trimmed.starts_with("cas://") || trimmed.starts_with("oci://") {
            let spec = ResolvedHarnessSpec {
                harness_ref: trimmed.to_owned(),
                artifact_ref: trimmed.to_owned(),
                mount_path: default_harness_mount_path(),
                bin_rel_path: default_harness_bin_rel_path(),
                override_paths: Vec::new(),
                env_defaults: BTreeMap::new(),
                acp_command: Vec::new(),
            };
            spec.validate()?;
            return Ok(spec);
        }
        let manifest = self.get(trimmed).ok_or_else(|| {
            ControlError::InvalidSpec(format!("unknown harness reference: {trimmed}"))
        })?;
        manifest.resolve_for_arch(target_arch)
    }
}

fn parse_version_segments(version: &str) -> Vec<Result<u64, &str>> {
    version
        .split(['.', '-', '+'])
        .map(|part| part.parse::<u64>().map_err(|_| part))
        .collect()
}

fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let pa = parse_version_segments(a);
    let pb = parse_version_segments(b);
    for (left, right) in pa.iter().zip(pb.iter()) {
        let ord = match (left, right) {
            (Ok(x), Ok(y)) => x.cmp(y),
            (Err(x), Err(y)) => x.cmp(y),
            (Ok(_), Err(_)) => std::cmp::Ordering::Greater,
            (Err(_), Ok(_)) => std::cmp::Ordering::Less,
        };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    pa.len().cmp(&pb.len()).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(id: &str, version: &str) -> HarnessManifest {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux/amd64".to_owned(),
            format!("cas://{}", "a".repeat(64)),
        );
        artifacts.insert(
            "linux/arm64".to_owned(),
            format!("cas://{}", "b".repeat(64)),
        );
        let mut env_defaults = BTreeMap::new();
        env_defaults.insert("CODEX_HOME".to_owned(), "/.mabox/harness-home".to_owned());
        HarnessManifest {
            id: id.to_owned(),
            version: version.to_owned(),
            description: "Codex static musl bundle".to_owned(),
            artifacts_by_arch: artifacts,
            mount_path: DEFAULT_HARNESS_MOUNT_PATH.to_owned(),
            bin_rel_path: DEFAULT_HARNESS_BIN_REL_PATH.to_owned(),
            override_paths: vec![
                "/usr/local/bin/codex".to_owned(),
                "/usr/bin/codex".to_owned(),
            ],
            env_defaults,
            default_egress_hosts: vec!["api.openai.com".to_owned()],
            secret_slots: vec!["OPENAI_API_KEY".to_owned()],
            acp_command: vec!["codex-acp".to_owned()],
        }
    }

    #[test]
    fn catalog_resolves_pinned_latest_raw_refs_and_env_defaults() {
        let mut catalog = HarnessCatalog::new();
        catalog
            .upsert(sample_manifest("codex", "0.9.0"))
            .expect("upsert 0.9.0");
        catalog
            .upsert(sample_manifest("codex", "0.48.0"))
            .expect("upsert 0.48.0");

        // Bare id resolves semver-highest 0.48.0 (not lexicographic 0.9.0!).
        let latest = catalog
            .resolve("codex", "linux/arm64")
            .expect("resolve latest");
        assert_eq!(latest.harness_ref, "codex@0.48.0");
        assert_eq!(latest.artifact_ref, format!("cas://{}", "b".repeat(64)));
        assert_eq!(latest.bin_dir(), "/.mabox/harness/bin");
        assert_eq!(
            latest.override_bindings(),
            vec![
                (
                    "/.mabox/harness/bin/codex".to_owned(),
                    "/usr/local/bin/codex".to_owned()
                ),
                (
                    "/.mabox/harness/bin/codex".to_owned(),
                    "/usr/bin/codex".to_owned()
                ),
            ]
        );
        assert_eq!(latest.acp_command, vec!["codex-acp".to_owned()]);

        let pinned = catalog
            .resolve("codex@0.9.0", "amd64")
            .expect("resolve pinned");
        assert_eq!(pinned.harness_ref, "codex@0.9.0");
        assert_eq!(pinned.artifact_ref, format!("cas://{}", "a".repeat(64)));

        // Env defaults preserve user-supplied values and prepend PATH once.
        let mut env = BTreeMap::new();
        env.insert("CODEX_HOME".to_owned(), "/custom/home".to_owned());
        latest.apply_env_defaults(&mut env);
        latest.apply_env_defaults(&mut env);
        assert_eq!(
            env.get("CODEX_HOME").map(String::as_str),
            Some("/custom/home")
        );
        assert!(
            env.get("PATH")
                .expect("PATH set")
                .starts_with("/.mabox/harness/bin:")
        );
        assert_eq!(
            env["PATH"]
                .split(':')
                .filter(|p| *p == "/.mabox/harness/bin")
                .count(),
            1
        );

        // Raw cas:// and oci:// refs resolve directly without catalog registration.
        let raw_cas = format!("cas://{}", "c".repeat(64));
        let resolved_raw = catalog
            .resolve(&raw_cas, "linux/amd64")
            .expect("resolve raw cas");
        assert_eq!(resolved_raw.artifact_ref, raw_cas);
        assert_eq!(resolved_raw.mount_path, DEFAULT_HARNESS_MOUNT_PATH);

        // Remove single version vs bare id.
        assert_eq!(catalog.remove("codex@0.9.0"), 1);
        assert!(catalog.get("codex@0.9.0").is_none());
        assert_eq!(
            catalog.get("codex").expect("0.48.0 remains").version,
            "0.48.0"
        );
        assert_eq!(catalog.remove("codex"), 1);
        assert_eq!(catalog.list().len(), 0);
    }

    #[test]
    fn manifest_validation_rejects_workspace_mount_and_traversal() {
        let mut bad_mount = sample_manifest("codex", "0.48.0");
        bad_mount.mount_path = "/workspace/harness".to_owned();
        assert!(bad_mount.validate().is_err());

        let mut bad_override = sample_manifest("codex", "0.48.0");
        bad_override.override_paths = vec!["/usr/local/../bin/codex".to_owned()];
        assert!(bad_override.validate().is_err());

        let mut bad_rel = sample_manifest("codex", "0.48.0");
        bad_rel.bin_rel_path = "../bin".to_owned();
        assert!(bad_rel.validate().is_err());

        let mut bad_cas = sample_manifest("codex", "0.48.0");
        bad_cas
            .artifacts_by_arch
            .insert("linux/amd64".to_owned(), "cas://not-hex".to_owned());
        assert!(bad_cas.validate().is_err());
    }
}
