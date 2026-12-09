//! Deterministic Tier-1 & Tier-2 Authoritative Framework Manifest Translator
//! (RFC-0003 §7.2 & AGENTS.md "No silent heuristics").
//!
//! Translates machine-readable authoritative framework build manifests into
//! the exact Tier-1 `.mabox/output/manifest.json` contract accepted by
//! `POST /v1/sandboxes/{id}/promote`:
//!
//! - **Tier 1**: Explicit `.mabox/output/manifest.json`
//! - **Tier 2** (all 5 authoritative framework sources):
//!   1. `.wrangler/deploy/config.json` -> redirected `wrangler.json` (`@cloudflare/vite-plugin` / Vite / Hono / Astro / `SvelteKit` / React Router)
//!   2. `.open-next/worker.js` + `.open-next/assets/` (Next.js `OpenNext`)
//!   3. `.output/nitro.json` (Nitro / Nuxt / `TanStack` Start / `SolidStart`)
//!   4. `cargo build --target wasm32-wasip2 --message-format=json` (`compiler-artifact` `.wasm` path)
//!   5. Static site `dist/index.html` (strictly when NO server entry exists)
//! - **Tier 3**: Fail-closed rejection when neither Tier 1 nor Tier 2 matches.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Canonical Tier-1 manifest path inside the guest/repository workspace.
pub const OUTPUT_MANIFEST_PATH: &str = ".mabox/output/manifest.json";

/// Only supported output manifest schema version.
pub const OUTPUT_MANIFEST_VERSION: u32 = 1;

/// Target L0 isolate runtime declared in `.mabox/output/manifest.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputRuntime {
    Workerd,
    Wasmtime,
}

/// Destination target for a route rule inside `.mabox/output/manifest.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromoteRouteTarget {
    Assets,
    Entry,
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

/// Exact Tier-1 `.mabox/output/manifest.json` schema consumed by
/// `POST /v1/sandboxes/{id}/promote` (RFC-0003 §7.2 & Issue #124).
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

/// Which deterministic tier resolved the deployable artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistillTier {
    Tier1Explicit,
    Tier2WranglerRedirect,
    Tier2OpenNext,
    Tier2Nitro,
    Tier2CargoWasi,
    Tier2StaticSite,
}

/// Resolved output manifest + provenance tier.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DistillResolution {
    pub tier: DistillTier,
    pub manifest: OutputManifest,
    /// `true` only for pure static sites (`dist/index.html` with no server entry)
    /// served directly by Edge from `ObjectStore` CAS without starting a Worker.
    pub static_assets_only: bool,
}

/// Pure Sans-I/O input snapshot of workspace files and optional Cargo JSON output.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DistillInput {
    /// Map of repo-relative POSIX paths to UTF-8 text contents for manifest/config files.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Set of existing repo-relative POSIX paths (files or directories) used to verify
    /// presence of binary artifacts or asset directories (e.g. `.open-next/assets`).
    #[serde(default)]
    pub existing_paths: BTreeSet<String>,
    /// Optional raw NDJSON stdout from `cargo build --target wasm32-wasip2 --message-format=json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cargo_wasi_json: Option<String>,
    /// Optional workspace root prefix to strip from absolute Cargo artifact paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root_prefix: Option<String>,
}

impl DistillInput {
    fn has_path(&self, rel: &str) -> bool {
        let norm = rel.trim_matches('/');
        if self.files.contains_key(norm) || self.existing_paths.contains(norm) {
            return true;
        }
        let prefix = format!("{norm}/");
        self.files.keys().any(|k| k.starts_with(&prefix))
            || self.existing_paths.iter().any(|k| k.starts_with(&prefix))
    }
}

/// Fail-closed manifest translation error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DistillError {
    InvalidManifest(String),
    UnsafePath(String),
    NoAuthoritativeManifest { guidance: String },
    Io(String),
}

impl fmt::Display for DistillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidManifest(msg) => write!(f, "invalid authoritative manifest: {msg}"),
            Self::UnsafePath(path) => write!(f, "unsafe path rejected fail-closed: {path:?}"),
            Self::NoAuthoritativeManifest { guidance } => {
                write!(
                    f,
                    "no Tier-1 or Tier-2 authoritative manifest found: {guidance}"
                )
            }
            Self::Io(msg) => write!(f, "distill workspace I/O error: {msg}"),
        }
    }
}

impl std::error::Error for DistillError {}

/// Deterministically resolves Tier-1 or Tier-2 authoritative framework manifests
/// into an [`OutputManifest`]. Fails closed if none is found or if any path is unsafe.
///
/// # Errors
///
/// Returns [`DistillError`] on invalid manifest structure, unsafe path traversal/secret
/// inclusion, or absence of any Tier-1 / Tier-2 authoritative manifest.
pub fn translate_authoritative_manifest(
    input: &DistillInput,
) -> Result<DistillResolution, DistillError> {
    // Tier 1: Explicit `.mabox/output/manifest.json`
    if let Some(raw) = input.files.get(OUTPUT_MANIFEST_PATH) {
        let manifest: OutputManifest = serde_json::from_str(raw).map_err(|err| {
            DistillError::InvalidManifest(format!("{OUTPUT_MANIFEST_PATH}: {err}"))
        })?;
        validate_output_manifest(&manifest)?;
        return Ok(DistillResolution {
            tier: DistillTier::Tier1Explicit,
            manifest,
            static_assets_only: false,
        });
    }

    // Tier 2.1: `.wrangler/deploy/config.json` -> redirected `wrangler.json`
    if let Some(raw_redirect) = input.files.get(".wrangler/deploy/config.json") {
        let manifest = translate_wrangler_redirect(raw_redirect, input)?;
        validate_output_manifest(&manifest)?;
        return Ok(DistillResolution {
            tier: DistillTier::Tier2WranglerRedirect,
            manifest,
            static_assets_only: false,
        });
    }

    // Tier 2.2: Next.js OpenNext (`.open-next/worker.js` + `.open-next/assets/`)
    if input.has_path(".open-next/worker.js") {
        let manifest = translate_opennext(input)?;
        validate_output_manifest(&manifest)?;
        return Ok(DistillResolution {
            tier: DistillTier::Tier2OpenNext,
            manifest,
            static_assets_only: false,
        });
    }

    // Tier 2.3: Nitro / Nuxt / TanStack Start / SolidStart (`.output/nitro.json`)
    if let Some(raw_nitro) = input.files.get(".output/nitro.json") {
        let manifest = translate_nitro(raw_nitro, input)?;
        validate_output_manifest(&manifest)?;
        return Ok(DistillResolution {
            tier: DistillTier::Tier2Nitro,
            manifest,
            static_assets_only: false,
        });
    }

    // Tier 2.4: Rust WASI Preview 2 (`cargo build --target wasm32-wasip2 --message-format=json`)
    if let Some(cargo_json) = input.cargo_wasi_json.as_deref()
        && !cargo_json.trim().is_empty()
    {
        let manifest = translate_cargo_wasi(cargo_json, input.workspace_root_prefix.as_deref())?;
        validate_output_manifest(&manifest)?;
        return Ok(DistillResolution {
            tier: DistillTier::Tier2CargoWasi,
            manifest,
            static_assets_only: false,
        });
    }

    // Tier 2.5: Pure static site (`dist/index.html` with NO server entry)
    if input.has_path("dist/index.html") {
        let server_entries = [
            "dist/server",
            "dist/worker.js",
            "dist/worker.mjs",
            "dist/index.js",
            "dist/index.mjs",
        ];
        if server_entries.iter().any(|entry| input.has_path(entry)) {
            return Err(DistillError::NoAuthoritativeManifest {
                guidance: "found dist/index.html alongside a server entry without a Tier-1 or Tier-2 framework manifest; declare .mabox/output/manifest.json or use --mode service".to_owned(),
            });
        }
        let manifest = OutputManifest {
            version: OUTPUT_MANIFEST_VERSION,
            runtime: OutputRuntime::Workerd,
            bundle_root: "dist".to_owned(),
            entry: "index.html".to_owned(),
            assets: Some("dist".to_owned()),
            routes: vec![PromoteRoute {
                prefix: "/".to_owned(),
                target: PromoteRouteTarget::Assets,
                cache_control: Some("public, max-age=3600".to_owned()),
            }],
            compat_date: None,
        };
        validate_output_manifest(&manifest)?;
        return Ok(DistillResolution {
            tier: DistillTier::Tier2StaticSite,
            manifest,
            static_assets_only: true,
        });
    }

    // Tier 3: Fail-closed rejection
    Err(DistillError::NoAuthoritativeManifest {
        guidance: "pass `--mode service` for same-tier L2/L3 promotion, or emit `.mabox/output/manifest.json` / a supported Tier-2 framework build manifest".to_owned(),
    })
}

fn translate_wrangler_redirect(
    raw_redirect: &str,
    input: &DistillInput,
) -> Result<OutputManifest, DistillError> {
    let redirect_val: serde_json::Value = parse_jsonc(raw_redirect).map_err(|err| {
        DistillError::InvalidManifest(format!(".wrangler/deploy/config.json: {err}"))
    })?;
    let config_path = redirect_val
        .get("configPath")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            DistillError::InvalidManifest(
                ".wrangler/deploy/config.json missing string field `configPath`".to_owned(),
            )
        })?;
    let resolved_config = resolve_relative_posix(".wrangler/deploy", config_path)?;
    let raw_wrangler = input.files.get(&resolved_config).ok_or_else(|| {
        DistillError::InvalidManifest(format!(
            "redirected wrangler config {resolved_config:?} not found"
        ))
    })?;
    let wrangler_val = parse_jsonc(raw_wrangler)
        .map_err(|err| DistillError::InvalidManifest(format!("{resolved_config}: {err}")))?;
    let main_rel = wrangler_val
        .get("main")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            DistillError::InvalidManifest(format!("{resolved_config} missing string field `main`"))
        })?;
    let config_dir = posix_parent(&resolved_config);
    let main_full = resolve_relative_posix(&config_dir, main_rel)?;
    let (bundle_root, entry) = split_root_and_entry(&main_full)?;

    let assets = if let Some(assets_dir) = wrangler_val
        .pointer("/assets/directory")
        .and_then(serde_json::Value::as_str)
    {
        Some(resolve_relative_posix(&config_dir, assets_dir)?)
    } else {
        None
    };

    let compat_date = wrangler_val
        .get("compatibility_date")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);

    let mut routes = Vec::new();
    if assets.is_some() {
        routes.push(PromoteRoute {
            prefix: "/assets/".to_owned(),
            target: PromoteRouteTarget::Assets,
            cache_control: Some("public, max-age=31536000, immutable".to_owned()),
        });
    }
    routes.push(PromoteRoute {
        prefix: "/".to_owned(),
        target: PromoteRouteTarget::Entry,
        cache_control: None,
    });

    Ok(OutputManifest {
        version: OUTPUT_MANIFEST_VERSION,
        runtime: OutputRuntime::Workerd,
        bundle_root,
        entry,
        assets,
        routes,
        compat_date,
    })
}

fn translate_opennext(input: &DistillInput) -> Result<OutputManifest, DistillError> {
    let mut compat_date = None;
    for candidate in ["wrangler.jsonc", "wrangler.json"] {
        if let Some(raw) = input.files.get(candidate) {
            let val = parse_jsonc(raw)
                .map_err(|err| DistillError::InvalidManifest(format!("{candidate}: {err}")))?;
            if let Some(main_str) = val.get("main").and_then(serde_json::Value::as_str) {
                let norm = resolve_relative_posix("", main_str)?;
                if norm != ".open-next/worker.js" {
                    return Err(DistillError::InvalidManifest(format!(
                        "{candidate} `main` ({norm:?}) does not match `.open-next/worker.js`"
                    )));
                }
            }
            compat_date = val
                .get("compatibility_date")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            break;
        }
    }

    let assets = if input.has_path(".open-next/assets") {
        Some(".open-next/assets".to_owned())
    } else {
        None
    };

    let mut routes = Vec::new();
    if assets.is_some() {
        routes.push(PromoteRoute {
            prefix: "/_next/static/".to_owned(),
            target: PromoteRouteTarget::Assets,
            cache_control: Some("public, max-age=31536000, immutable".to_owned()),
        });
    }
    routes.push(PromoteRoute {
        prefix: "/".to_owned(),
        target: PromoteRouteTarget::Entry,
        cache_control: None,
    });

    Ok(OutputManifest {
        version: OUTPUT_MANIFEST_VERSION,
        runtime: OutputRuntime::Workerd,
        bundle_root: ".open-next".to_owned(),
        entry: "worker.js".to_owned(),
        assets,
        routes,
        compat_date,
    })
}

fn translate_nitro(raw_nitro: &str, input: &DistillInput) -> Result<OutputManifest, DistillError> {
    let val: serde_json::Value = serde_json::from_str(raw_nitro)
        .map_err(|err| DistillError::InvalidManifest(format!(".output/nitro.json: {err}")))?;
    if !val.is_object() {
        return Err(DistillError::InvalidManifest(
            ".output/nitro.json must be a JSON object".to_owned(),
        ));
    }

    let entry_path = val
        .pointer("/server/entry")
        .and_then(serde_json::Value::as_str)
        .map_or_else(
            || Ok(".output/server/index.mjs".to_owned()),
            |rel| resolve_relative_posix(".output", rel),
        )?;
    if !input.has_path(&entry_path) {
        return Err(DistillError::InvalidManifest(format!(
            "Nitro server entry {entry_path:?} not found"
        )));
    }
    let (bundle_root, entry) = split_root_and_entry(&entry_path)?;
    let assets = if input.has_path(".output/public") {
        Some(".output/public".to_owned())
    } else {
        None
    };
    let compat_date = val
        .get("date")
        .and_then(serde_json::Value::as_str)
        .and_then(|d| d.get(..10))
        .map(str::to_owned);

    let mut routes = Vec::new();
    if assets.is_some() {
        routes.push(PromoteRoute {
            prefix: "/_nuxt/".to_owned(),
            target: PromoteRouteTarget::Assets,
            cache_control: Some("public, max-age=31536000, immutable".to_owned()),
        });
    }
    routes.push(PromoteRoute {
        prefix: "/".to_owned(),
        target: PromoteRouteTarget::Entry,
        cache_control: None,
    });

    Ok(OutputManifest {
        version: OUTPUT_MANIFEST_VERSION,
        runtime: OutputRuntime::Workerd,
        bundle_root,
        entry,
        assets,
        routes,
        compat_date,
    })
}

fn translate_cargo_wasi(
    cargo_ndjson: &str,
    workspace_root_prefix: Option<&str>,
) -> Result<OutputManifest, DistillError> {
    let mut selected_wasm: Option<String> = None;
    for line in cargo_ndjson.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(serde_json::Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        if let Some(filenames) = val.get("filenames").and_then(serde_json::Value::as_array) {
            for item in filenames {
                if let Some(path) = item.as_str()
                    && std::path::Path::new(path)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("wasm"))
                {
                    selected_wasm = Some(path.to_owned());
                }
            }
        }
    }

    let raw_wasm = selected_wasm.ok_or_else(|| {
        DistillError::InvalidManifest(
            "cargo --message-format=json contained no compiler-artifact .wasm output".to_owned(),
        )
    })?;

    let normalized_raw = raw_wasm.replace('\\', "/");
    let rel_wasm = if let Some(prefix) = workspace_root_prefix {
        let norm_prefix = prefix.replace('\\', "/");
        let norm_prefix = norm_prefix.trim_end_matches('/');
        if let Some(stripped) = normalized_raw.strip_prefix(norm_prefix) {
            stripped.trim_start_matches('/').to_owned()
        } else {
            normalized_raw
        }
    } else if let Some(idx) = normalized_raw.find("target/") {
        normalized_raw[idx..].to_owned()
    } else {
        normalized_raw
    };

    let clean_rel = normalize_safe_rel_path(&rel_wasm)?;
    let (bundle_root, entry) = split_root_and_entry(&clean_rel)?;

    Ok(OutputManifest {
        version: OUTPUT_MANIFEST_VERSION,
        runtime: OutputRuntime::Wasmtime,
        bundle_root,
        entry,
        assets: None,
        routes: vec![PromoteRoute {
            prefix: "/".to_owned(),
            target: PromoteRouteTarget::Entry,
            cache_control: None,
        }],
        compat_date: None,
    })
}

/// Validates an [`OutputManifest`] fail-closed against all security & schema rules.
///
/// # Errors
///
/// Returns [`DistillError`] when schema version is unsupported or any path/route
/// violates containment or secret-exclusion boundaries.
pub fn validate_output_manifest(manifest: &OutputManifest) -> Result<(), DistillError> {
    if manifest.version != OUTPUT_MANIFEST_VERSION {
        return Err(DistillError::InvalidManifest(format!(
            "unsupported manifest version {} (expected {OUTPUT_MANIFEST_VERSION})",
            manifest.version
        )));
    }
    let _ = normalize_safe_rel_path(&manifest.bundle_root)?;
    let _ = normalize_safe_rel_path(&manifest.entry)?;
    if let Some(assets) = &manifest.assets {
        let _ = normalize_safe_rel_path(assets)?;
    }
    for route in &manifest.routes {
        if !route.prefix.starts_with('/') || route.prefix.contains("..") {
            return Err(DistillError::InvalidManifest(format!(
                "invalid route prefix {:?}",
                route.prefix
            )));
        }
        if route.target == PromoteRouteTarget::Assets && manifest.assets.is_none() {
            return Err(DistillError::InvalidManifest(
                "route targets `assets` but manifest `assets` is omitted".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Strips `//` and `/* ... */` comments from JSONC while respecting quoted strings.
fn parse_jsonc(raw: &str) -> Result<serde_json::Value, String> {
    let mut cleaned = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            cleaned.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                cleaned.push(chars[i]);
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            cleaned.push(ch);
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        cleaned.push(ch);
        i += 1;
    }
    // Remove simple trailing commas before `}` or `]`.
    let no_trailing = strip_trailing_commas(&cleaned);
    serde_json::from_str(&no_trailing).map_err(|err| err.to_string())
}

fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let ch = chars[i];
        if in_string {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && matches!(chars[j], '}' | ']') {
                i += 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn posix_parent(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((parent, _)) => parent.to_owned(),
        None => String::new(),
    }
}

fn split_root_and_entry(rel: &str) -> Result<(String, String), DistillError> {
    let clean = normalize_safe_rel_path(rel)?;
    match clean.rsplit_once('/') {
        Some((root, entry)) if !root.is_empty() && !entry.is_empty() => {
            Ok((root.to_owned(), entry.to_owned()))
        }
        _ => Ok((".".to_owned(), clean)),
    }
}

fn resolve_relative_posix(base_dir: &str, target: &str) -> Result<String, DistillError> {
    if target.is_empty() || target.starts_with('/') || target.contains('\\') {
        return Err(DistillError::UnsafePath(target.to_owned()));
    }
    let mut stack: Vec<&str> = Vec::new();
    for seg in base_dir.split('/').filter(|s| !s.is_empty() && *s != ".") {
        stack.push(seg);
    }
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(DistillError::UnsafePath(target.to_owned()));
                }
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return Err(DistillError::UnsafePath(target.to_owned()));
    }
    let joined = stack.join("/");
    normalize_safe_rel_path(&joined)
}

/// Validates a repo-relative path fail-closed against traversal, absolute paths,
/// globs, `.git`, `node_modules`, `.env*`, and private keys.
///
/// # Errors
///
/// Returns [`DistillError::UnsafePath`] if any security boundary is violated.
pub fn normalize_safe_rel_path(raw: &str) -> Result<String, DistillError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.contains('\0')
    {
        return Err(DistillError::UnsafePath(raw.to_owned()));
    }
    if trimmed == "." {
        return Ok(".".to_owned());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".."
            || seg == ".git"
            || seg == "node_modules"
            || seg == ".env"
            || seg.starts_with(".env.")
            || Path::new(seg)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("pem") || e.eq_ignore_ascii_case("key"))
        {
            return Err(DistillError::UnsafePath(raw.to_owned()));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(DistillError::UnsafePath(raw.to_owned()));
    }
    Ok(parts.join("/"))
}

/// Scans a local workspace directory for Tier-1 / Tier-2 authoritative framework
/// manifests and translates them deterministically.
///
/// # Errors
///
/// Returns [`DistillError`] on I/O errors, malformed manifests, or when no
/// authoritative manifest is present.
pub fn translate_workspace_dir(
    root: &Path,
    cargo_wasi_json: Option<&str>,
) -> Result<DistillResolution, DistillError> {
    let mut input = DistillInput {
        files: BTreeMap::new(),
        existing_paths: BTreeSet::new(),
        cargo_wasi_json: cargo_wasi_json.map(str::to_owned),
        workspace_root_prefix: Some(root.to_string_lossy().into_owned()),
    };

    let manifest_files = [
        OUTPUT_MANIFEST_PATH,
        ".wrangler/deploy/config.json",
        "wrangler.jsonc",
        "wrangler.json",
        ".output/nitro.json",
    ];
    for rel in manifest_files {
        let p = root.join(rel);
        if p.is_file() {
            let text = std::fs::read_to_string(&p)
                .map_err(|err| DistillError::Io(format!("{}: {err}", p.display())))?;
            input.files.insert(rel.to_owned(), text);
        }
    }

    // If `.wrangler/deploy/config.json` points to a redirected wrangler config, read it too.
    if let Some(raw_redirect) = input.files.get(".wrangler/deploy/config.json").cloned()
        && let Ok(val) = parse_jsonc(&raw_redirect)
        && let Some(cfg_path) = val.get("configPath").and_then(serde_json::Value::as_str)
        && let Ok(resolved) = resolve_relative_posix(".wrangler/deploy", cfg_path)
    {
        let target = root.join(&resolved);
        if target.is_file() {
            let text = std::fs::read_to_string(&target)
                .map_err(|err| DistillError::Io(format!("{}: {err}", target.display())))?;
            input.files.insert(resolved, text);
        }
    }

    let presence_checks = [
        ".open-next/worker.js",
        ".open-next/assets",
        ".output/server/index.mjs",
        ".output/public",
        "dist/index.html",
        "dist/server",
        "dist/worker.js",
        "dist/worker.mjs",
        "dist/index.js",
        "dist/index.mjs",
    ];
    for rel in presence_checks {
        if root.join(rel).exists() {
            input.existing_paths.insert(rel.to_owned());
        }
    }

    translate_authoritative_manifest(&input)
}
