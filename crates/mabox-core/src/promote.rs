//! Pure Sans-I/O Sandbox-to-Service promotion contract, `.mabox/output/manifest.json`
//! strict parser/validator, and atomic canary traffic-split planner (RFC-0003 §7,
//! Issue #124).
//!
//! Design invariants (AGENTS.md & ADR-014):
//! - **Zero silent heuristics**: `mabox` core never globs `**/*.js` or guesses
//!   framework layouts. Only an explicit, versioned `.mabox/output/manifest.json`
//!   contract is accepted for `mode = "isolate"` (L3 -> L0 distill).
//! - **Fail-closed security boundary**: rejects path traversal (`..`), absolute
//!   paths, backslashes/drive prefixes, symlink escapes, `.git/**`, `.env*`,
//!   private key files (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`), `node_modules/`,
//!   glob wildcards, unknown manifest versions, unknown JSON fields, duplicate
//!   JSON keys, and missing entry files before any bytes enter CAS or shift traffic.
//! - **Deterministic**: pure value transformations using `BTreeMap`/`BTreeSet`
//!   with zero I/O, zero wall clock, and zero extra crate dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Default guest-relative path for the deterministic L0 distill output manifest.
pub const DEFAULT_OUTPUT_MANIFEST_PATH: &str = ".mabox/output/manifest.json";

/// Only supported schema version for `.mabox/output/manifest.json`.
pub const OUTPUT_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Default bounded timeout for the in-sandbox smoke check before CAS commit (ms).
pub const DEFAULT_SMOKE_CHECK_TIMEOUT_MS: u64 = 2_000;

/// Minimum allowed smoke-check timeout (ms).
pub const MIN_SMOKE_CHECK_TIMEOUT_MS: u64 = 50;

/// Maximum allowed smoke-check timeout (ms).
pub const MAX_SMOKE_CHECK_TIMEOUT_MS: u64 = 15_000;

/// Maximum number of route rules accepted in one output manifest.
pub const MAX_PROMOTE_ROUTES: usize = 64;

/// Maximum manifest JSON byte size accepted before parsing (256 KiB).
pub const MAX_OUTPUT_MANIFEST_BYTES: usize = 256 * 1024;

/// Default upper bound on distilled `bundle_root` archive size (64 MiB).
pub const DEFAULT_MAX_DISTILL_BUNDLE_BYTES: u64 = 64 * 1024 * 1024;

/// Default upper bound on distilled `assets` archive size (256 MiB).
pub const DEFAULT_MAX_DISTILL_ASSETS_BYTES: u64 = 256 * 1024 * 1024;

/// Explicit, orthogonal Sandbox-to-Service promotion modes (RFC-0003 §7).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PromoteMode {
    /// L3 -> L0 Distill: read & validate `.mabox/output/manifest.json`, run
    /// bounded in-sandbox smoke check, pack clean `bundle_root` + optional
    /// `assets` into CAS, and register an L0 `ServiceRevision` (with optional
    /// L3-nested isolate hardening per ADR-014 §1.4).
    #[default]
    Isolate,
    /// Same-Tier O(1) Checkpoint Promotion: strip dev harness & Shadow mounts,
    /// swap to production `SandboxPolicy` (never downgrading `IsolationClass`),
    /// seal a production `Checkpoint`, and register a same-tier Scale-to-Zero
    /// L2/L3 `ServiceRevision`.
    Service,
}

impl PromoteMode {
    /// Canonical lowercase wire/CLI string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isolate => "isolate",
            Self::Service => "service",
        }
    }

    /// Parses a CLI/API promotion mode string.
    ///
    /// # Errors
    ///
    /// Returns [`PromotePlanError::InvalidMode`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, PromotePlanError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "isolate" => Ok(Self::Isolate),
            "service" => Ok(Self::Service),
            other => Err(PromotePlanError::InvalidMode(other.to_owned())),
        }
    }
}

/// Target L0 isolate runtime declared in `.mabox/output/manifest.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputRuntime {
    /// Cloudflare open-source `workerd` JS/TS Workers runtime.
    Workerd,
    /// Memory-safe Rust `wasmtime` WASI Preview 2 (`wasi:http`) runtime.
    Wasmtime,
}

impl OutputRuntime {
    /// Canonical lowercase runtime name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workerd => "workerd",
            Self::Wasmtime => "wasmtime",
        }
    }

    /// Canonical artifact format key recorded in `TemplateRecord::artifacts_by_format`.
    #[must_use]
    pub const fn artifact_format_key(self) -> &'static str {
        match self {
            Self::Workerd => "js_bundle",
            Self::Wasmtime => "wasm_component",
        }
    }
}

/// Destination target for a route rule inside `.mabox/output/manifest.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromoteRouteTarget {
    /// Serve static files from `assets` (`ObjectStore` / CAS).
    Assets,
    /// Route dynamic HTTP traffic to the distilled L0 `entry` worker/component.
    Entry,
}

impl PromoteRouteTarget {
    /// Canonical lowercase route target name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assets => "assets",
            Self::Entry => "entry",
        }
    }
}

/// Declarative path-prefix route in `.mabox/output/manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteRoute {
    pub prefix: String,
    pub target: PromoteRouteTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<String>,
}

/// Deterministic L3 -> L0 output contract read from `.mabox/output/manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputManifest {
    pub version: u32,
    pub runtime: OutputRuntime,
    pub bundle_root: String,
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<PromoteRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compat_date: Option<String>,
}

/// How the pre-commit smoke check was executed during L3 -> L0 distillation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmokeCheckMode {
    /// Live in-sandbox execution of `workerd` / `wasmtime` with HTTP readiness probe.
    LiveRuntimeProbe,
    /// Deterministic offline/static contract validation (used when runtime binary
    /// is not installed inside a minimal sandbox and `require_live_smoke == false`).
    StaticContractFallback,
}

/// Structured audit report from the pre-CAS smoke check.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SmokeCheckReport {
    pub mode: SmokeCheckMode,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    pub duration_ms: u64,
    pub detail: String,
}

/// Metadata returned by a worker node after distilling an L3 sandbox into CAS.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DistilledIsolateArtifact {
    pub manifest: OutputManifest,
    /// SHA-256 hex digest of the packed bundle blob in `mabox-storage` CAS.
    pub bundle_cas_digest: String,
    pub bundle_bytes: u64,
    pub bundle_file_count: u32,
    /// `true` when the CAS blob is a canonical deterministic tar archive of
    /// multiple bundle files (e.g. ESM chunks + `.wasm` sub-modules); `false`
    /// when it is a single standalone `.wasm` or `.js`/`.mjs` entry file.
    pub bundle_is_tar: bool,
    /// Optional SHA-256 hex digest of the packed static `assets` tar in CAS/ObjectStore.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assets_cas_digest: Option<String>,
    #[serde(default)]
    pub assets_bytes: u64,
    #[serde(default)]
    pub assets_file_count: u32,
    /// Number of benign OS metadata files (`.DS_Store`, `Thumbs.db`, `._*`) stripped.
    #[serde(default)]
    pub stripped_os_files: u32,
    pub smoke_check: SmokeCheckReport,
}

/// Classification of one candidate file encountered while packing `bundle_root`
/// or `assets`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleEntryDisposition {
    /// Clean regular file to include in the distilled CAS artifact.
    Keep,
    /// Benign OS metadata junk (`.DS_Store`, `Thumbs.db`, `._*`) stripped cleanly.
    StripOsJunk,
}

/// Fail-closed validation errors for `.mabox/output/manifest.json` and bundle trees.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestValidationError {
    EmptyManifest,
    ManifestTooLarge {
        bytes: usize,
        max_bytes: usize,
    },
    JsonSyntax(String),
    DuplicateKey(String),
    UnknownField(String),
    MissingField(&'static str),
    InvalidFieldType {
        field: String,
        expected: &'static str,
    },
    UnsupportedVersion(u32),
    InvalidRuntime(String),
    InvalidPath {
        field: String,
        reason: String,
    },
    ForbiddenPath {
        field: String,
        path: String,
        reason: &'static str,
    },
    SymlinkEscape {
        path: String,
    },
    InvalidCompatDate(String),
    InvalidRoute(String),
    MissingEntryFile(String),
    InvalidBundleArtifact(String),
}

impl fmt::Display for ManifestValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyManifest => {
                f.write_str("output manifest is empty; expected .mabox/output/manifest.json v1")
            }
            Self::ManifestTooLarge { bytes, max_bytes } => write!(
                f,
                "output manifest size ({bytes} bytes) exceeds maximum ({max_bytes} bytes)"
            ),
            Self::JsonSyntax(msg) => write!(f, "invalid output manifest JSON: {msg}"),
            Self::DuplicateKey(key) => {
                write!(f, "output manifest contains duplicate JSON key {key:?}")
            }
            Self::UnknownField(field) => write!(
                f,
                "output manifest contains unknown field {field:?} (strict v1 schema forbids extra keys)"
            ),
            Self::MissingField(field) => {
                write!(f, "output manifest is missing required field {field:?}")
            }
            Self::InvalidFieldType { field, expected } => write!(
                f,
                "output manifest field {field:?} has wrong type (expected {expected})"
            ),
            Self::UnsupportedVersion(v) => write!(
                f,
                "unsupported output manifest version {v} (only version {OUTPUT_MANIFEST_SCHEMA_VERSION} is supported)"
            ),
            Self::InvalidRuntime(rt) => write!(
                f,
                "unsupported output manifest runtime {rt:?} (expected \"workerd\" or \"wasmtime\")"
            ),
            Self::InvalidPath { field, reason } => {
                write!(f, "invalid path in {field}: {reason}")
            }
            Self::ForbiddenPath {
                field,
                path,
                reason,
            } => write!(
                f,
                "forbidden path {path:?} in {field}: {reason}; point bundle_root/assets at a clean build output directory"
            ),
            Self::SymlinkEscape { path } => write!(
                f,
                "symlink or hardlink entry {path:?} is forbidden in distilled output bundles (fail-closed anti-escape)"
            ),
            Self::InvalidCompatDate(raw) => write!(
                f,
                "invalid compat_date {raw:?}; expected ISO calendar date YYYY-MM-DD"
            ),
            Self::InvalidRoute(msg) => write!(f, "invalid output manifest route: {msg}"),
            Self::MissingEntryFile(path) => write!(
                f,
                "declared manifest entry file {path:?} was not found in bundle_root"
            ),
            Self::InvalidBundleArtifact(msg) => {
                write!(f, "invalid distilled bundle artifact: {msg}")
            }
        }
    }
}

impl std::error::Error for ManifestValidationError {}

/// Errors produced by pure promotion planning helpers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PromotePlanError {
    InvalidMode(String),
    InvalidCanaryPercent(u8),
    CanaryRequiresExistingRevision,
    InvalidExistingWeights(u16),
    EmptyRevisionId,
}

impl fmt::Display for PromotePlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMode(raw) => write!(
                f,
                "invalid promote mode {raw:?}; expected \"isolate\" or \"service\""
            ),
            Self::InvalidCanaryPercent(pct) => {
                write!(f, "canary_percent must be 0..=100, got {pct}")
            }
            Self::CanaryRequiresExistingRevision => f.write_str(
                "canary_percent < 100 requires an existing active revision on the target service",
            ),
            Self::InvalidExistingWeights(sum) => {
                write!(
                    f,
                    "existing service traffic weights must sum to 100, got {sum}"
                )
            }
            Self::EmptyRevisionId => f.write_str("revision_id must not be empty"),
        }
    }
}

impl std::error::Error for PromotePlanError {}

impl OutputManifest {
    /// Parses and validates a raw `.mabox/output/manifest.json` document using
    /// the zero-dependency strict RFC 8259 JSON parser.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestValidationError`] if JSON syntax, types, fields,
    /// schema version, paths, routes, or `compat_date` are invalid.
    pub fn parse_json(raw: &str) -> Result<Self, ManifestValidationError> {
        parse_output_manifest_json(raw)
    }

    /// Normalizes validated relative paths (`bundle_root`, `entry`, `assets`)
    /// into canonical POSIX slash-separated form without `./` prefixes or
    /// trailing slashes.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestValidationError`] on any fail-closed contract violation.
    pub fn validate(&self) -> Result<(), ManifestValidationError> {
        if self.version != OUTPUT_MANIFEST_SCHEMA_VERSION {
            return Err(ManifestValidationError::UnsupportedVersion(self.version));
        }

        let _bundle_root = validate_safe_relative_path("bundle_root", &self.bundle_root, false)?;
        let entry_norm = validate_safe_relative_path("entry", &self.entry, false)?;

        // Fail-closed extension check per runtime (zero framework guessing).
        match self.runtime {
            OutputRuntime::Workerd => {
                if !has_any_extension(&entry_norm, &["js", "mjs", "cjs"]) {
                    return Err(ManifestValidationError::InvalidPath {
                        field: "entry".to_owned(),
                        reason: format!(
                            "workerd entry {entry_norm:?} must end with .js, .mjs, or .cjs"
                        ),
                    });
                }
            }
            OutputRuntime::Wasmtime => {
                if !has_any_extension(&entry_norm, &["wasm", "cwasm"]) {
                    return Err(ManifestValidationError::InvalidPath {
                        field: "entry".to_owned(),
                        reason: format!(
                            "wasmtime entry {entry_norm:?} must end with .wasm or .cwasm"
                        ),
                    });
                }
            }
        }

        if let Some(assets) = &self.assets {
            let _ = validate_safe_relative_path("assets", assets, false)?;
        }

        if self.routes.len() > MAX_PROMOTE_ROUTES {
            return Err(ManifestValidationError::InvalidRoute(format!(
                "routes count {} exceeds maximum {MAX_PROMOTE_ROUTES}",
                self.routes.len()
            )));
        }

        let mut seen_prefixes = BTreeSet::new();
        for (idx, route) in self.routes.iter().enumerate() {
            validate_promote_route(idx, route, self.assets.is_some())?;
            if !seen_prefixes.insert(route.prefix.as_str()) {
                return Err(ManifestValidationError::InvalidRoute(format!(
                    "duplicate route prefix {:?}",
                    route.prefix
                )));
            }
        }

        if let Some(compat_date) = &self.compat_date {
            validate_compat_date(compat_date)?;
        }

        Ok(())
    }

    /// Returns a normalized copy of the manifest with clean POSIX relative paths.
    ///
    /// # Errors
    ///
    /// Returns [`ManifestValidationError`] if validation fails.
    pub fn normalized(mut self) -> Result<Self, ManifestValidationError> {
        self.validate()?;
        self.bundle_root = validate_safe_relative_path("bundle_root", &self.bundle_root, false)?;
        self.entry = validate_safe_relative_path("entry", &self.entry, false)?;
        if let Some(assets) = self.assets.take() {
            self.assets = Some(validate_safe_relative_path("assets", &assets, false)?);
        }
        Ok(self)
    }
}

/// Validates a caller-supplied manifest relative path (e.g. `.mabox/output/manifest.json`).
///
/// # Errors
///
/// Returns [`ManifestValidationError`] if the path is empty, absolute, contains
/// `..`, backslashes, glob characters, `.git`, `.env*`, or `node_modules`.
pub fn validate_manifest_path(raw: &str) -> Result<String, ManifestValidationError> {
    let norm = validate_safe_relative_path("manifest_path", raw, false)?;
    if !has_any_extension(&norm, &["json"]) {
        return Err(ManifestValidationError::InvalidPath {
            field: "manifest_path".to_owned(),
            reason: format!("manifest path {norm:?} must end with .json"),
        });
    }
    Ok(norm)
}

fn has_any_extension(path: &str, exts: &[&str]) -> bool {
    std::path::Path::new(path)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| exts.iter().any(|cand| ext.eq_ignore_ascii_case(cand)))
}

/// Validates a relative path from a guest `bundle_root` or `assets` archive
/// (fail-closed against traversal, symlinks, `.git/**`, `.env*`, private keys,
/// and `node_modules/**`, while classifying benign OS metadata for stripping).
///
/// # Errors
///
/// Returns [`ManifestValidationError`] on any security or policy violation.
pub fn validate_bundle_entry_path(
    raw: &str,
    is_symlink_or_hardlink: bool,
) -> Result<(String, BundleEntryDisposition), ManifestValidationError> {
    if is_symlink_or_hardlink {
        return Err(ManifestValidationError::SymlinkEscape {
            path: raw.to_owned(),
        });
    }
    let norm = validate_safe_relative_path("bundle_entry", raw, true)?;
    let file_name = norm.rsplit('/').next().unwrap_or(norm.as_str());
    if is_os_metadata_junk(file_name) {
        return Ok((norm, BundleEntryDisposition::StripOsJunk));
    }
    Ok((norm, BundleEntryDisposition::Keep))
}

/// Classifies benign OS desktop metadata files that are stripped cleanly when
/// packing distilled output directories.
#[must_use]
pub fn is_os_metadata_junk(file_name: &str) -> bool {
    file_name == ".DS_Store"
        || file_name.eq_ignore_ascii_case("Thumbs.db")
        || file_name.eq_ignore_ascii_case("desktop.ini")
        || file_name.starts_with("._")
}

/// Validates and normalizes a relative path without allowing absolute paths,
/// Windows drive prefixes, backslashes, `..`, NUL/control characters, glob
/// wildcards, `.git`, `node_modules`, `.env*`, or private key filenames.
fn validate_safe_relative_path(
    field: &str,
    raw: &str,
    allow_leading_dot_slash: bool,
) -> Result<String, ManifestValidationError> {
    if raw.is_empty() {
        return Err(ManifestValidationError::InvalidPath {
            field: field.to_owned(),
            reason: "path must not be empty".to_owned(),
        });
    }
    if raw.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(ManifestValidationError::InvalidPath {
            field: field.to_owned(),
            reason: "path must not contain control or NUL characters".to_owned(),
        });
    }
    if raw.contains('\\') {
        return Err(ManifestValidationError::InvalidPath {
            field: field.to_owned(),
            reason: "path must use POSIX '/' separators (backslashes are forbidden)".to_owned(),
        });
    }
    if raw.starts_with('/') {
        return Err(ManifestValidationError::InvalidPath {
            field: field.to_owned(),
            reason: format!("absolute path {raw:?} is forbidden; path must be relative"),
        });
    }
    // Reject Windows drive-letter prefixes like `C:...`
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ManifestValidationError::InvalidPath {
            field: field.to_owned(),
            reason: format!("drive-prefixed path {raw:?} is forbidden"),
        });
    }
    // Zero implicit file-globbing in manifest fields.
    if !allow_leading_dot_slash && raw.chars().any(|c| matches!(c, '*' | '?' | '[' | ']')) {
        return Err(ManifestValidationError::InvalidPath {
            field: field.to_owned(),
            reason: format!(
                "glob wildcard in {raw:?} is forbidden (mabox core performs zero implicit globbing)"
            ),
        });
    }

    let trimmed = if allow_leading_dot_slash {
        let mut s = raw;
        while let Some(rest) = s.strip_prefix("./") {
            s = rest;
        }
        s.trim_end_matches('/')
    } else {
        raw.trim_end_matches('/')
    };

    if trimmed.is_empty() {
        return Err(ManifestValidationError::InvalidPath {
            field: field.to_owned(),
            reason: "path must name a concrete relative path".to_owned(),
        });
    }

    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            return Err(ManifestValidationError::InvalidPath {
                field: field.to_owned(),
                reason: format!("path {raw:?} contains empty path segment '//'"),
            });
        }
        if seg == ".." {
            return Err(ManifestValidationError::InvalidPath {
                field: field.to_owned(),
                reason: format!("path traversal '..' is forbidden in {raw:?}"),
            });
        }
        if seg == "." {
            return Err(ManifestValidationError::InvalidPath {
                field: field.to_owned(),
                reason: format!("non-canonical '.' segment is forbidden in {raw:?}"),
            });
        }
        check_forbidden_segment(field, raw, seg)?;
        segments.push(seg);
    }

    Ok(segments.join("/"))
}

fn check_forbidden_segment(
    field: &str,
    full_path: &str,
    seg: &str,
) -> Result<(), ManifestValidationError> {
    if seg == ".git" {
        return Err(ManifestValidationError::ForbiddenPath {
            field: field.to_owned(),
            path: full_path.to_owned(),
            reason: ".git metadata must never be bundled",
        });
    }
    if seg == "node_modules" {
        return Err(ManifestValidationError::ForbiddenPath {
            field: field.to_owned(),
            path: full_path.to_owned(),
            reason: "node_modules/ bundling is forbidden; bundle ESM chunks into bundle_root",
        });
    }
    let lower = seg.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return Err(ManifestValidationError::ForbiddenPath {
            field: field.to_owned(),
            path: full_path.to_owned(),
            reason: ".env* secret files must never be bundled into CAS",
        });
    }
    if has_any_extension(seg, &["pem", "key"]) || lower == "id_rsa" || lower == "id_ed25519" {
        return Err(ManifestValidationError::ForbiddenPath {
            field: field.to_owned(),
            path: full_path.to_owned(),
            reason: "private key / credential files must never be bundled into CAS",
        });
    }
    Ok(())
}

fn validate_promote_route(
    idx: usize,
    route: &PromoteRoute,
    has_assets: bool,
) -> Result<(), ManifestValidationError> {
    if !route.prefix.starts_with('/') {
        return Err(ManifestValidationError::InvalidRoute(format!(
            "routes[{idx}].prefix {:?} must start with '/'",
            route.prefix
        )));
    }
    if route
        .prefix
        .bytes()
        .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ManifestValidationError::InvalidRoute(format!(
            "routes[{idx}].prefix {:?} must not contain whitespace or control bytes",
            route.prefix
        )));
    }
    if route.prefix.split('/').any(|seg| seg == "..") {
        return Err(ManifestValidationError::InvalidRoute(format!(
            "routes[{idx}].prefix {:?} must not contain '..'",
            route.prefix
        )));
    }
    if route.target == PromoteRouteTarget::Assets && !has_assets {
        return Err(ManifestValidationError::InvalidRoute(format!(
            "routes[{idx}] targets \"assets\" but manifest.assets is not set"
        )));
    }
    if let Some(cc) = &route.cache_control
        && (cc.trim().is_empty() || cc.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n'))
    {
        return Err(ManifestValidationError::InvalidRoute(format!(
            "routes[{idx}].cache_control {cc:?} must be non-empty without CR/LF/NUL"
        )));
    }
    Ok(())
}

fn validate_compat_date(raw: &str) -> Result<(), ManifestValidationError> {
    let b = raw.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(ManifestValidationError::InvalidCompatDate(raw.to_owned()));
    }
    let year: u16 = raw[0..4]
        .parse()
        .map_err(|_| ManifestValidationError::InvalidCompatDate(raw.to_owned()))?;
    let month: u8 = raw[5..7]
        .parse()
        .map_err(|_| ManifestValidationError::InvalidCompatDate(raw.to_owned()))?;
    let day: u8 = raw[8..10]
        .parse()
        .map_err(|_| ManifestValidationError::InvalidCompatDate(raw.to_owned()))?;
    if !(2020..=2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(ManifestValidationError::InvalidCompatDate(raw.to_owned()));
    }
    Ok(())
}

/// Validates a `.wasm` / `.cwasm` entry artifact payload fail-closed.
///
/// # Errors
///
/// Returns [`ManifestValidationError::InvalidBundleArtifact`] when empty or
/// missing the WebAssembly binary magic header `\0asm` (for `.wasm`).
pub fn validate_wasm_entry_bytes(
    entry_path: &str,
    bytes: &[u8],
) -> Result<(), ManifestValidationError> {
    if bytes.is_empty() {
        return Err(ManifestValidationError::InvalidBundleArtifact(format!(
            "wasmtime entry {entry_path:?} is empty"
        )));
    }
    if has_any_extension(entry_path, &["wasm"]) && !bytes.starts_with(b"\0asm") {
        return Err(ManifestValidationError::InvalidBundleArtifact(format!(
            "wasmtime entry {entry_path:?} does not start with valid WebAssembly magic \\0asm"
        )));
    }
    Ok(())
}

/// Deterministic static ESM module-resolution & forbidden-syscall import check
/// for `workerd` bundles (used both before live runtime smoke probes and as the
/// deterministic offline verification contract).
///
/// Checks:
/// 1. Entry file exists, is non-empty valid UTF-8.
/// 2. Every relative ES module specifier (`./...` or `../...`) referenced via
///    `from '...'` / `import '...'` resolves inside `files` without escaping
///    `bundle_root`.
/// 3. Rejects direct imports of forbidden host-OS Node modules
///    (`child_process`, `node:child_process`, `worker_threads`, `node:worker_threads`,
///    `cluster`, `node:cluster`, `dgram`, `node:dgram`, `net`, `node:net`, `fs`,
///    `node:fs`, `node:fs/promises`) that violate the L0 isolate syscall boundary.
///
/// # Errors
///
/// Returns [`ManifestValidationError`] on missing entry, invalid UTF-8, missing
/// relative module, bundle escape, or forbidden host-OS import.
pub fn validate_workerd_bundle_static(
    entry_path: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<(), ManifestValidationError> {
    let Some(entry_bytes) = files.get(entry_path) else {
        return Err(ManifestValidationError::MissingEntryFile(
            entry_path.to_owned(),
        ));
    };
    if entry_bytes.is_empty() {
        return Err(ManifestValidationError::InvalidBundleArtifact(format!(
            "workerd entry {entry_path:?} is empty"
        )));
    }
    if std::str::from_utf8(entry_bytes).is_err() {
        return Err(ManifestValidationError::InvalidBundleArtifact(format!(
            "workerd entry {entry_path:?} is not valid UTF-8"
        )));
    }

    for (rel_path, content) in files {
        if !has_any_extension(rel_path, &["js", "mjs", "cjs"]) {
            continue;
        }
        let Ok(src) = std::str::from_utf8(content) else {
            return Err(ManifestValidationError::InvalidBundleArtifact(format!(
                "JS module {rel_path:?} is not valid UTF-8"
            )));
        };
        for specifier in extract_static_import_specifiers(src) {
            if is_forbidden_isolate_host_module(&specifier) {
                return Err(ManifestValidationError::InvalidBundleArtifact(format!(
                    "module {rel_path:?} imports forbidden host syscall module {specifier:?}; L0 workerd isolates forbid direct OS/process/filesystem modules (use --mode service for full Linux)"
                )));
            }
            if specifier.starts_with("./") || specifier.starts_with("../") {
                let Some(resolved) = resolve_relative_module_path(rel_path, &specifier) else {
                    return Err(ManifestValidationError::InvalidBundleArtifact(format!(
                        "module {rel_path:?} imports {specifier:?} which escapes bundle_root"
                    )));
                };
                if !files.contains_key(&resolved) {
                    return Err(ManifestValidationError::InvalidBundleArtifact(format!(
                        "module {rel_path:?} imports missing local module {specifier:?} (resolved {resolved:?})"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn is_forbidden_isolate_host_module(specifier: &str) -> bool {
    matches!(
        specifier,
        "child_process"
            | "node:child_process"
            | "fs"
            | "node:fs"
            | "fs/promises"
            | "node:fs/promises"
            | "net"
            | "node:net"
            | "dgram"
            | "node:dgram"
            | "cluster"
            | "node:cluster"
            | "worker_threads"
            | "node:worker_threads"
    )
}

fn resolve_relative_module_path(from_file: &str, specifier: &str) -> Option<String> {
    // Strip optional query/hash suffix
    let clean_spec = specifier.split(['?', '#']).next().unwrap_or(specifier);
    let mut parts: Vec<&str> = from_file.split('/').collect();
    parts.pop(); // remove filename to get parent directory
    for seg in clean_spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn extract_static_import_specifiers(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*") {
            continue;
        }
        // Match `import ... from "..."` / `export ... from "..."`
        if (trimmed.starts_with("import ")
            || trimmed.starts_with("import{")
            || trimmed.starts_with("export ")
            || trimmed.starts_with("export{"))
            && let Some(idx) = trimmed.find("from")
        {
            let after = trimmed[idx + 4..].trim_start();
            if let Some(spec) = take_quoted_literal(after) {
                out.push(spec);
                continue;
            }
        }
        // Match bare side-effect import `import "./poly.js"`
        if let Some(rest) = trimmed.strip_prefix("import") {
            let after = rest.trim_start();
            if (after.starts_with('"') || after.starts_with('\''))
                && let Some(spec) = take_quoted_literal(after)
            {
                out.push(spec);
            }
        }
    }
    out
}

fn take_quoted_literal(s: &str) -> Option<String> {
    let mut chars = s.chars();
    let quote = chars.next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut buf = String::new();
    let mut escaped = false;
    for ch in chars {
        if escaped {
            buf.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == quote {
            return Some(buf);
        }
        buf.push(ch);
    }
    None
}

/// Computes an atomic weighted traffic split summing to exactly `100` when
/// promoting `new_revision_id` onto a service with `existing` traffic targets.
///
/// - `canary_percent = None` or `Some(100)`: atomic 100% cutover to `new_revision_id`.
/// - `canary_percent = Some(pct)` where `1 <= pct < 100`: allocates `pct` to
///   `new_revision_id` and proportionally scales existing non-`new_revision_id`
///   targets to sum to `100 - pct` using deterministic largest-remainder rounding.
/// - `canary_percent = Some(0)`: keeps existing targets summing to `100` and
///   attaches `(new_revision_id, 0)` (dark-launch).
///
/// # Errors
///
/// Returns [`PromotePlanError`] when `canary_percent > 100`, `new_revision_id`
/// is empty, or `canary_percent < 100` is requested with no existing revisions.
pub fn compute_promote_traffic_split(
    existing: &[(String, u8)],
    new_revision_id: &str,
    canary_percent: Option<u8>,
) -> Result<Vec<(String, u8)>, PromotePlanError> {
    if new_revision_id.trim().is_empty() {
        return Err(PromotePlanError::EmptyRevisionId);
    }
    let pct = canary_percent.unwrap_or(100);
    if pct > 100 {
        return Err(PromotePlanError::InvalidCanaryPercent(pct));
    }
    if pct == 100 {
        return Ok(vec![(new_revision_id.to_owned(), 100)]);
    }

    // Filter out any prior entry for `new_revision_id` and keep active existing targets.
    let prior: Vec<(&str, u8)> = existing
        .iter()
        .filter(|(rev, weight)| rev != new_revision_id && *weight > 0)
        .map(|(rev, weight)| (rev.as_str(), *weight))
        .collect();
    if prior.is_empty() {
        return Err(PromotePlanError::CanaryRequiresExistingRevision);
    }
    let prior_sum: u16 = prior.iter().map(|(_, w)| u16::from(*w)).sum();
    if prior_sum == 0 {
        return Err(PromotePlanError::InvalidExistingWeights(prior_sum));
    }

    let remaining = u16::from(100_u8.saturating_sub(pct));
    let mut scaled: Vec<(String, u8, u16)> = Vec::with_capacity(prior.len());
    let mut assigned = 0_u16;
    for (rev, weight) in &prior {
        let numerator = u16::from(*weight).saturating_mul(remaining);
        let floor_val = numerator / prior_sum;
        let rem_val = numerator % prior_sum;
        assigned = assigned.saturating_add(floor_val);
        scaled.push((
            (*rev).to_owned(),
            u8::try_from(floor_val).unwrap_or(0),
            rem_val,
        ));
    }

    // Distribute rounding deficit deterministically by largest remainder (ties
    // broken by original target order).
    let mut deficit = remaining.saturating_sub(assigned);
    if deficit > 0 {
        let mut indices: Vec<usize> = (0..scaled.len()).collect();
        indices.sort_by(|a, b| scaled[*b].2.cmp(&scaled[*a].2).then_with(|| a.cmp(b)));
        for idx in indices {
            if deficit == 0 {
                break;
            }
            scaled[idx].1 = scaled[idx].1.saturating_add(1);
            deficit -= 1;
        }
    }

    let mut out: Vec<(String, u8)> = scaled
        .into_iter()
        .filter(|(_, w, _)| *w > 0)
        .map(|(rev, w, _)| (rev, w))
        .collect();
    out.push((new_revision_id.to_owned(), pct));
    Ok(out)
}

// ---------------------------------------------------------------------------
// Strict zero-dependency RFC 8259 JSON parser for `.mabox/output/manifest.json`
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum JsonVal {
    Null,
    Bool,
    Uint(u64),
    NegOrFloat,
    Str(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, ManifestValidationError> {
        if depth > 16 {
            return Err(ManifestValidationError::JsonSyntax(
                "JSON nesting depth limit exceeded".to_owned(),
            ));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ManifestValidationError::JsonSyntax(
                "unexpected end of JSON input".to_owned(),
            ));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.parse_literal(b"true", JsonVal::Bool),
            b'f' => self.parse_literal(b"false", JsonVal::Bool),
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(ManifestValidationError::JsonSyntax(format!(
                "unexpected byte {:?} at offset {}",
                other as char, self.pos
            ))),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: JsonVal,
    ) -> Result<JsonVal, ManifestValidationError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(ManifestValidationError::JsonSyntax(format!(
                "invalid literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, ManifestValidationError> {
        let start = self.pos;
        let mut is_neg_or_float = false;
        if self.peek() == Some(b'-') {
            is_neg_or_float = true;
            self.pos += 1;
        }
        let int_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(ManifestValidationError::JsonSyntax(format!(
                    "malformed number at offset {start}"
                )));
            }
        }
        if self.pos == int_start {
            return Err(ManifestValidationError::JsonSyntax(format!(
                "malformed number at offset {start}"
            )));
        }
        if self.peek() == Some(b'.') {
            is_neg_or_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(ManifestValidationError::JsonSyntax(format!(
                    "malformed fraction at offset {start}"
                )));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_neg_or_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(ManifestValidationError::JsonSyntax(format!(
                    "malformed exponent at offset {start}"
                )));
            }
        }
        if is_neg_or_float {
            return Ok(JsonVal::NegOrFloat);
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ManifestValidationError::JsonSyntax(format!("invalid utf-8 number at offset {start}"))
        })?;
        let parsed = slice.parse::<u64>().map_err(|_| {
            ManifestValidationError::JsonSyntax(format!("integer overflow at offset {start}"))
        })?;
        Ok(JsonVal::Uint(parsed))
    }

    fn parse_string(&mut self) -> Result<String, ManifestValidationError> {
        if self.peek() != Some(b'"') {
            return Err(ManifestValidationError::JsonSyntax(format!(
                "expected '\"' at offset {}",
                self.pos
            )));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(ManifestValidationError::JsonSyntax(
                            "unterminated string escape".to_owned(),
                        ));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                ManifestValidationError::JsonSyntax(format!(
                                    "unsupported unicode surrogate escape \\u{code:04x}"
                                ))
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(ManifestValidationError::JsonSyntax(format!(
                                "invalid string escape \\{}",
                                other as char
                            )));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(ManifestValidationError::JsonSyntax(format!(
                        "unescaped control byte 0x{b:02x} in JSON string"
                    )));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                        ManifestValidationError::JsonSyntax("invalid UTF-8 in JSON string".into())
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        ManifestValidationError::JsonSyntax("unexpected EOF in string".into())
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ManifestValidationError::JsonSyntax(
            "unterminated JSON string".to_owned(),
        ))
    }

    fn parse_hex4(&mut self) -> Result<u16, ManifestValidationError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(ManifestValidationError::JsonSyntax(
                "truncated \\uXXXX escape".to_owned(),
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| ManifestValidationError::JsonSyntax("invalid \\uXXXX hex".to_owned()))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| ManifestValidationError::JsonSyntax(format!("invalid hex {slice:?}")))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, ManifestValidationError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => {
                    return Err(ManifestValidationError::JsonSyntax(format!(
                        "expected ',' or ']' in array at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, ManifestValidationError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ManifestValidationError::JsonSyntax(format!(
                    "expected ':' after key {key:?} at offset {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(ManifestValidationError::DuplicateKey(key));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => {
                    return Err(ManifestValidationError::JsonSyntax(format!(
                        "expected ',' or '}}' in object at offset {}",
                        self.pos
                    )));
                }
            }
        }
    }
}

/// Strictly parses and validates a `.mabox/output/manifest.json` string with
/// zero external dependencies (Sans-I/O).
///
/// # Errors
///
/// Returns [`ManifestValidationError`] on any syntax, schema, or security error.
pub fn parse_output_manifest_json(raw: &str) -> Result<OutputManifest, ManifestValidationError> {
    if raw.trim().is_empty() {
        return Err(ManifestValidationError::EmptyManifest);
    }
    if raw.len() > MAX_OUTPUT_MANIFEST_BYTES {
        return Err(ManifestValidationError::ManifestTooLarge {
            bytes: raw.len(),
            max_bytes: MAX_OUTPUT_MANIFEST_BYTES,
        });
    }
    let mut parser = JsonParser::new(raw);
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(ManifestValidationError::JsonSyntax(format!(
            "trailing characters after JSON root at offset {}",
            parser.pos
        )));
    }

    let JsonVal::Object(mut obj) = root else {
        return Err(ManifestValidationError::InvalidFieldType {
            field: "$".to_owned(),
            expected: "JSON object",
        });
    };

    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "version" | "runtime" | "bundle_root" | "entry" | "assets" | "routes" | "compat_date"
        ) {
            return Err(ManifestValidationError::UnknownField(key.clone()));
        }
    }

    let version = match obj.remove("version") {
        Some(JsonVal::Uint(v)) => {
            u32::try_from(v).map_err(|_| ManifestValidationError::UnsupportedVersion(u32::MAX))?
        }
        Some(_) => {
            return Err(ManifestValidationError::InvalidFieldType {
                field: "version".to_owned(),
                expected: "positive integer",
            });
        }
        None => return Err(ManifestValidationError::MissingField("version")),
    };

    let runtime_str = take_required_string(&mut obj, "runtime")?;
    let runtime = match runtime_str.as_str() {
        "workerd" => OutputRuntime::Workerd,
        "wasmtime" => OutputRuntime::Wasmtime,
        other => return Err(ManifestValidationError::InvalidRuntime(other.to_owned())),
    };

    let bundle_root = take_required_string(&mut obj, "bundle_root")?;
    let entry = take_required_string(&mut obj, "entry")?;
    let assets = take_optional_string(&mut obj, "assets")?;
    let compat_date = take_optional_string(&mut obj, "compat_date")?;

    let routes = match obj.remove("routes") {
        None | Some(JsonVal::Null) => Vec::new(),
        Some(JsonVal::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.into_iter().enumerate() {
                out.push(parse_route_val(idx, item)?);
            }
            out
        }
        Some(_) => {
            return Err(ManifestValidationError::InvalidFieldType {
                field: "routes".to_owned(),
                expected: "array",
            });
        }
    };

    let manifest = OutputManifest {
        version,
        runtime,
        bundle_root,
        entry,
        assets,
        routes,
        compat_date,
    };
    manifest.normalized()
}

fn take_required_string(
    obj: &mut BTreeMap<String, JsonVal>,
    field: &'static str,
) -> Result<String, ManifestValidationError> {
    match obj.remove(field) {
        Some(JsonVal::Str(s)) => Ok(s),
        Some(_) => Err(ManifestValidationError::InvalidFieldType {
            field: field.to_owned(),
            expected: "string",
        }),
        None => Err(ManifestValidationError::MissingField(field)),
    }
}

fn take_optional_string(
    obj: &mut BTreeMap<String, JsonVal>,
    field: &'static str,
) -> Result<Option<String>, ManifestValidationError> {
    match obj.remove(field) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s)),
        Some(_) => Err(ManifestValidationError::InvalidFieldType {
            field: field.to_owned(),
            expected: "string or null",
        }),
    }
}

fn parse_route_val(idx: usize, val: JsonVal) -> Result<PromoteRoute, ManifestValidationError> {
    let JsonVal::Object(mut map) = val else {
        return Err(ManifestValidationError::InvalidFieldType {
            field: format!("routes[{idx}]"),
            expected: "object",
        });
    };
    for key in map.keys() {
        if !matches!(key.as_str(), "prefix" | "target" | "cache_control") {
            return Err(ManifestValidationError::UnknownField(format!(
                "routes[{idx}].{key}"
            )));
        }
    }
    let prefix = take_required_string(&mut map, "prefix")?;
    let target_str = take_required_string(&mut map, "target")?;
    let target = match target_str.as_str() {
        "assets" => PromoteRouteTarget::Assets,
        "entry" => PromoteRouteTarget::Entry,
        other => {
            return Err(ManifestValidationError::InvalidRoute(format!(
                "routes[{idx}].target {other:?} must be \"assets\" or \"entry\""
            )));
        }
    };
    let cache_control = take_optional_string(&mut map, "cache_control")?;
    Ok(PromoteRoute {
        prefix,
        target,
        cache_control,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_rfc0003_workerd_manifest() {
        let raw = r#"{
            "version": 1,
            "runtime": "workerd",
            "bundle_root": "dist/server",
            "entry": "index.js",
            "assets": "dist/client",
            "routes": [
                { "prefix": "/assets/", "target": "assets", "cache_control": "public, max-age=31536000, immutable" },
                { "prefix": "/", "target": "entry" }
            ],
            "compat_date": "2026-01-01"
        }"#;
        let parsed = OutputManifest::parse_json(raw).expect("valid manifest");
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.runtime, OutputRuntime::Workerd);
        assert_eq!(parsed.bundle_root, "dist/server");
        assert_eq!(parsed.entry, "index.js");
        assert_eq!(parsed.assets.as_deref(), Some("dist/client"));
        assert_eq!(parsed.routes.len(), 2);
        assert_eq!(parsed.compat_date.as_deref(), Some("2026-01-01"));
    }

    #[test]
    fn parses_valid_wasmtime_manifest() {
        let raw = r#"{
            "version": 1,
            "runtime": "wasmtime",
            "bundle_root": "target/wasm32-wasip2/release",
            "entry": "app.wasm"
        }"#;
        let parsed = parse_output_manifest_json(raw).expect("valid wasmtime manifest");
        assert_eq!(parsed.runtime, OutputRuntime::Wasmtime);
        assert_eq!(parsed.entry, "app.wasm");
        assert!(parsed.assets.is_none());
        assert_eq!(parsed.routes.len(), 0);
    }

    #[test]
    fn rejects_unknown_version_unknown_fields_and_duplicate_keys() {
        assert!(matches!(
            parse_output_manifest_json(
                r#"{"version":2,"runtime":"workerd","bundle_root":"dist","entry":"index.js"}"#
            ),
            Err(ManifestValidationError::UnsupportedVersion(2))
        ));
        assert!(matches!(
            parse_output_manifest_json(
                r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"index.js","framework":"nextjs"}"#
            ),
            Err(ManifestValidationError::UnknownField(ref f)) if f == "framework"
        ));
        assert!(matches!(
            parse_output_manifest_json(
                r#"{"version":1,"version":1,"runtime":"workerd","bundle_root":"dist","entry":"index.js"}"#
            ),
            Err(ManifestValidationError::DuplicateKey(ref k)) if k == "version"
        ));
    }

    #[test]
    fn rejects_traversal_absolute_paths_globs_git_env_and_node_modules() {
        let cases = [
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"../escape","entry":"index.js"}"#,
                "path traversal",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"/etc/passwd","entry":"index.js"}"#,
                "absolute bundle_root",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"../secret.js"}"#,
                "entry traversal",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"dist/*.js","entry":"index.js"}"#,
                "glob wildcard",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":".git/hooks","entry":"index.js"}"#,
                "git directory",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"node_modules/pkg","entry":"index.js"}"#,
                "node_modules",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":".env.local"}"#,
                "env file",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"index.js","assets":".git"}"#,
                "assets git",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"index.js","routes":[{"prefix":"/a","target":"assets"}]}"#,
                "assets route without assets dir",
            ),
            (
                r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"index.js","compat_date":"2026-13-01"}"#,
                "bad compat_date",
            ),
            (
                r#"{"version":1,"runtime":"wasmtime","bundle_root":"dist","entry":"index.js"}"#,
                "wrong extension for wasmtime",
            ),
        ];
        for (raw, label) in cases {
            assert!(
                parse_output_manifest_json(raw).is_err(),
                "expected rejection for {label}: {raw}"
            );
        }
    }

    #[test]
    fn bundle_entry_validator_rejects_symlinks_secrets_git_node_modules_and_strips_os_junk() {
        assert_eq!(
            validate_bundle_entry_path("./chunks/app.js", false),
            Ok(("chunks/app.js".to_owned(), BundleEntryDisposition::Keep))
        );
        assert_eq!(
            validate_bundle_entry_path("./.DS_Store", false),
            Ok((".DS_Store".to_owned(), BundleEntryDisposition::StripOsJunk))
        );
        assert_eq!(
            validate_bundle_entry_path("sub/Thumbs.db", false),
            Ok((
                "sub/Thumbs.db".to_owned(),
                BundleEntryDisposition::StripOsJunk
            ))
        );
        assert!(matches!(
            validate_bundle_entry_path("escape-link", true),
            Err(ManifestValidationError::SymlinkEscape { .. })
        ));
        assert!(validate_bundle_entry_path("../etc/passwd", false).is_err());
        assert!(validate_bundle_entry_path("/etc/shadow", false).is_err());
        assert!(validate_bundle_entry_path(".git/config", false).is_err());
        assert!(validate_bundle_entry_path(".env.production", false).is_err());
        assert!(validate_bundle_entry_path("node_modules/a/index.js", false).is_err());
        assert!(validate_bundle_entry_path("tls/server.key", false).is_err());
    }

    #[test]
    fn static_workerd_bundle_validator_catches_missing_modules_and_forbidden_imports() {
        let mut files = BTreeMap::new();
        files.insert(
            "index.js".to_owned(),
            b"import { greet } from './util.js';\nexport default { fetch() { return new Response(greet()); } };\n"
                .to_vec(),
        );
        files.insert(
            "util.js".to_owned(),
            b"export function greet() { return 'ok'; }\n".to_vec(),
        );
        assert!(validate_workerd_bundle_static("index.js", &files).is_ok());

        // Missing relative module fails closed.
        let mut missing = BTreeMap::new();
        missing.insert(
            "index.js".to_owned(),
            b"import { x } from './nope.js';\n".to_vec(),
        );
        assert!(validate_workerd_bundle_static("index.js", &missing).is_err());

        // Forbidden host syscall module fails closed.
        let mut forbidden = BTreeMap::new();
        forbidden.insert(
            "index.js".to_owned(),
            b"import { execSync } from 'node:child_process';\n".to_vec(),
        );
        assert!(validate_workerd_bundle_static("index.js", &forbidden).is_err());
    }

    #[test]
    fn compute_promote_traffic_split_handles_cutover_canary_and_largest_remainder() {
        // Brand-new service 100% cutover.
        assert_eq!(
            compute_promote_traffic_split(&[], "rev-1", None).unwrap(),
            vec![("rev-1".to_owned(), 100)]
        );
        // Brand-new service canary < 100 fails closed.
        assert_eq!(
            compute_promote_traffic_split(&[], "rev-1", Some(10)),
            Err(PromotePlanError::CanaryRequiresExistingRevision)
        );
        // Single existing revision -> 90/10 split.
        assert_eq!(
            compute_promote_traffic_split(&[("rev-1".to_owned(), 100)], "rev-2", Some(10)).unwrap(),
            vec![("rev-1".to_owned(), 90), ("rev-2".to_owned(), 10)]
        );
        // Three equal existing revisions (34/33/33) with 25% canary -> sums to exact 100.
        let split = compute_promote_traffic_split(
            &[
                ("rev-1".to_owned(), 34),
                ("rev-2".to_owned(), 33),
                ("rev-3".to_owned(), 33),
            ],
            "rev-4",
            Some(25),
        )
        .unwrap();
        let sum: u16 = split.iter().map(|(_, w)| u16::from(*w)).sum();
        assert_eq!(sum, 100);
        assert_eq!(split.last().unwrap(), &("rev-4".to_owned(), 25));

        // Invalid canary > 100 fails closed.
        assert_eq!(
            compute_promote_traffic_split(&[("rev-1".to_owned(), 100)], "rev-2", Some(101)),
            Err(PromotePlanError::InvalidCanaryPercent(101))
        );
    }
}
