//! OCI image & artifact VFS backend (`MountKind::OciImage`, ADR-015 §4.2).
//!
//! Supports:
//! - Lazy `eStargz` / `zstd:chunked` / `SOCI` TOC indexing and on-demand
//!   byte-range file reads without downloading or extracting entire layers
//! - Standard OCI layer unpacking into a content-addressed shared host cache
//!   reusing `mabox-oci` (`OciRegistryClient`, `unpack_oci_layers`)
//! - Mandatory per-tenant `HEAD /v2/{repo}/manifests/{ref}` authorization
//!   BEFORE serving cached private layers (prevents cross-tenant cache freeloading)
//! - Fail-closed SSRF validation of registry endpoints, immutable digest pinning
//!   (`@sha256:...`), `sub_path` confinement, SUID/SGID mode stripping, device
//!   node rejection, `max_unpacked_bytes` zip-bomb ceiling, and optional
//!   sandbox-local `ephemeral_cow` writes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mabox_control::{
    ObjectStoreMountConfig, ObjectStorePermissions, OciImageMountConfig, VfsSyncMode,
};
use mabox_oci::{
    OciError, OciImageRef, OciPlatform, OciReferenceKind, OciRegistryClient, OciSource,
    RegistryAuth, unpack_oci_layers,
};
use serde::{Deserialize, Serialize};

use crate::VfsError;
use crate::backend::{ListPage, MultipartUploadHandle, ObjectMeta, UploadedPart, VfsObjectStore};
use crate::ssrf::{OutboundEndpointPolicy, validate_outbound_endpoint};

/// Standard 51-byte `eStargz` footer marker embedded in the trailing gzip extra
/// field (`"STARGZ"`).
pub const ESTARGZ_FOOTER_MAGIC: &[u8; 6] = b"STARGZ";

/// Total length of a standard `eStargz` binary footer (bytes).
pub const ESTARGZ_FOOTER_LEN: usize = 51;

/// Default `max_append_bytes` granted inside an `ephemeral_cow` upper layer.
const EPHEMERAL_COW_MAX_APPEND_BYTES: u64 = 64 * 1024 * 1024;

/// Parsed `eStargz` / `SOCI` Table of Contents JSON structure.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct EstargzToc {
    #[serde(default = "default_toc_version")]
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<EstargzTocEntry>,
}

const fn default_toc_version() -> u32 {
    1
}

/// One entry in an `eStargz` / `SOCI` Table of Contents.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct EstargzTocEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mode: u32,
    #[serde(default)]
    pub offset: u64,
    #[serde(default, rename = "chunkOffset")]
    pub chunk_offset: u64,
    #[serde(default, rename = "chunkSize")]
    pub chunk_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, rename = "linkName", skip_serializing_if = "Option::is_none")]
    pub link_name: Option<String>,
}

/// Encodes a standard 51-byte `eStargz` footer referencing `toc_offset`.
#[must_use]
pub fn encode_estargz_footer(toc_offset: u64) -> [u8; ESTARGZ_FOOTER_LEN] {
    let mut footer = [0_u8; ESTARGZ_FOOTER_LEN];
    // Minimal gzip header + FEXTRA (0x04) carrying 16-hex TOC offset + "STARGZ".
    footer[0] = 0x1f;
    footer[1] = 0x8b;
    footer[2] = 0x08;
    footer[3] = 0x04;
    // XLEN = 26 bytes (2-byte subfield id + 2-byte subfield len + 16 hex + 6 magic).
    footer[10] = 26;
    footer[11] = 0;
    footer[12] = b'S';
    footer[13] = b'G';
    footer[14] = 22;
    footer[15] = 0;
    let hex_offset = format!("{toc_offset:016x}");
    footer[16..32].copy_from_slice(hex_offset.as_bytes());
    footer[32..38].copy_from_slice(ESTARGZ_FOOTER_MAGIC);
    footer
}

/// Parses an `eStargz` 51-byte trailing footer and extracts the TOC byte offset.
///
/// # Errors
///
/// Returns [`VfsError::InvalidInput`] if the footer magic or hex offset is malformed.
pub fn parse_estargz_footer(footer: &[u8]) -> Result<u64, VfsError> {
    if footer.len() < ESTARGZ_FOOTER_LEN {
        return Err(VfsError::InvalidInput(format!(
            "eStargz footer too short: {} bytes (expected {ESTARGZ_FOOTER_LEN})",
            footer.len()
        )));
    }
    let tail = &footer[footer.len() - ESTARGZ_FOOTER_LEN..];
    if tail[0] != 0x1f || tail[1] != 0x8b || &tail[32..38] != ESTARGZ_FOOTER_MAGIC {
        return Err(VfsError::InvalidInput(
            "invalid eStargz footer magic".to_owned(),
        ));
    }
    let hex_str = std::str::from_utf8(&tail[16..32])
        .map_err(|_| VfsError::InvalidInput("non-UTF-8 eStargz TOC offset".to_owned()))?;
    u64::from_str_radix(hex_str, 16).map_err(|err| {
        VfsError::InvalidInput(format!("invalid hex eStargz TOC offset {hex_str:?}: {err}"))
    })
}

/// Byte-range reader for one lazy `eStargz` / `SOCI` layer blob.
pub trait LazyLayerReader: Send + Sync + std::fmt::Debug {
    /// Reads `[offset .. offset + len)` from the layer payload on demand.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if the range cannot be fetched or is out of bounds.
    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, VfsError>;
}

/// Local file-backed [`LazyLayerReader`] performing seek + bounded reads without
/// decompressing or reading the entire layer blob.
#[derive(Debug)]
pub struct FileLazyLayerReader {
    path: PathBuf,
    reads_issued: AtomicU64,
    bytes_read: AtomicU64,
}

impl FileLazyLayerReader {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            reads_issued: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn reads_issued(&self) -> u64 {
        self.reads_issued.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }
}

impl LazyLayerReader for FileLazyLayerReader {
    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0_u8; len];
        let mut total = 0_usize;
        while total < len {
            let n = file.read(&mut buf[total..])?;
            if n == 0 {
                break;
            }
            total += n;
        }
        buf.truncate(total);
        self.reads_issued.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(buf.len() as u64, Ordering::Relaxed);
        Ok(buf)
    }
}

/// In-memory [`LazyLayerReader`] with read-count telemetry (used for lazy TOC
/// benchmarks and offline unit tests).
#[derive(Debug)]
pub struct InMemoryLazyLayerReader {
    payload: Vec<u8>,
    reads_issued: AtomicU64,
    bytes_read: AtomicU64,
}

impl InMemoryLazyLayerReader {
    #[must_use]
    pub const fn new(payload: Vec<u8>) -> Self {
        Self {
            payload,
            reads_issued: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn reads_issued(&self) -> u64 {
        self.reads_issued.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }
}

impl LazyLayerReader for InMemoryLazyLayerReader {
    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let start = usize::try_from(offset)
            .map_err(|_| VfsError::InvalidInput("lazy layer offset overflow".to_owned()))?;
        if start >= self.payload.len() {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len).min(self.payload.len());
        let slice = self.payload[start..end].to_vec();
        self.reads_issued.fetch_add(1, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(slice.len() as u64, Ordering::Relaxed);
        Ok(slice)
    }
}

/// Mandatory tenant manifest authorization hook invoked BEFORE serving any
/// shared host-cached OCI layer (ADR-015 §4.2).
pub trait OciManifestAuthorizer: Send + Sync + std::fmt::Debug {
    /// Verifies that the tenant credentials `auth` are authorized to access
    /// `image_ref` and returns the resolved manifest digest (`sha256:...`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::PermissionDenied`] on HTTP 401/403 or [`VfsError`]
    /// on registry communication failure.
    fn authorize(&self, image_ref: &OciImageRef, auth: &RegistryAuth) -> Result<String, VfsError>;
}

/// Production [`OciManifestAuthorizer`] performing an authenticated
/// `HEAD /v2/{repo}/manifests/{ref}` check via [`OciRegistryClient`].
#[derive(Debug)]
pub struct RegistryHeadAuthorizer {
    client: OciRegistryClient,
}

impl RegistryHeadAuthorizer {
    #[must_use]
    pub const fn new(client: OciRegistryClient) -> Self {
        Self { client }
    }
}

impl OciManifestAuthorizer for RegistryHeadAuthorizer {
    fn authorize(&self, image_ref: &OciImageRef, auth: &RegistryAuth) -> Result<String, VfsError> {
        run_async_blocking(self.client.head_manifest_digest(image_ref, auth)).map_err(map_oci_error)
    }
}

/// Strips SUID (`0o4000`) and SGID (`0o2000`) privilege bits from a POSIX mode.
#[must_use]
pub const fn strip_suid_sgid(mode: u32) -> u32 {
    mode & !0o6000
}

/// Validates and normalizes `OciImageMountConfig::sub_path`, rejecting path
/// traversal (`..`) and null bytes.
///
/// # Errors
///
/// Returns [`VfsError::InvalidInput`] if `sub_path` contains unsafe segments.
pub fn normalize_oci_sub_path(raw: Option<&str>) -> Result<String, VfsError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(String::new());
    };
    if raw.contains('\0') {
        return Err(VfsError::InvalidInput(
            "OCI sub_path contains NUL byte".to_owned(),
        ));
    }
    let mut parts = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(VfsError::InvalidInput(format!(
                "OCI sub_path {raw:?} cannot contain parent directory traversal"
            )));
        }
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

/// Validates a pinned `sha256:<64 hex>` digest string and returns lowercase form.
///
/// # Errors
///
/// Returns [`VfsError::InvalidInput`] when malformed.
pub fn validate_pinned_digest(digest: &str) -> Result<String, VfsError> {
    let trimmed = digest.trim().to_ascii_lowercase();
    let Some(hex) = trimmed.strip_prefix("sha256:") else {
        return Err(VfsError::InvalidInput(format!(
            "OCI pinned_digest must start with sha256:: {digest:?}"
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VfsError::InvalidInput(format!(
            "OCI pinned_digest must contain 64 hex chars: {digest:?}"
        )));
    }
    Ok(trimmed)
}

/// Validates that the remote OCI registry host passes the fail-closed SSRF guard.
///
/// # Errors
///
/// Returns [`VfsError::SsrfBlocked`] or [`VfsError::InvalidInput`] when blocked.
pub fn validate_oci_registry_ssrf(
    policy: &OutboundEndpointPolicy,
    image_ref: &OciImageRef,
) -> Result<(), VfsError> {
    let url = format!("{}://{}", image_ref.scheme(), image_ref.registry);
    let _ = validate_outbound_endpoint(&url, policy)?;
    Ok(())
}

/// Resolves OCI registry auth credentials from `secret_overrides` or `env://`/`file://`.
///
/// # Errors
///
/// Returns [`VfsError::PermissionDenied`] or [`VfsError::InvalidInput`] on failure.
pub fn resolve_oci_registry_auth<S: std::hash::BuildHasher>(
    registry_auth_ref: Option<&str>,
    secret_overrides: &HashMap<String, String, S>,
) -> Result<RegistryAuth, VfsError> {
    let Some(auth_ref) = registry_auth_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(RegistryAuth::Anonymous);
    };
    if let Some(raw) = secret_overrides.get(auth_ref) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(VfsError::PermissionDenied(
                "empty OCI registry auth override".to_owned(),
            ));
        }
        if let Some(tok) = trimmed.strip_prefix("bearer:") {
            return Ok(RegistryAuth::BearerToken(tok.trim().to_owned()));
        }
        if let Some((user, pass)) = trimmed.split_once(':') {
            return Ok(RegistryAuth::Basic {
                username: user.to_owned(),
                password: pass.to_owned(),
            });
        }
        return Ok(RegistryAuth::BearerToken(trimmed.to_owned()));
    }
    RegistryAuth::from_secret_ref(auth_ref).map_err(map_oci_error)
}

/// Builds the [`ObjectStoreMountConfig`] used by [`crate::MaboxVfsEngine`] when
/// wrapping an [`OciVfsBackend`].
///
/// - `ephemeral_cow = false` -> strictly read-only (`-EROFS` on all writes)
/// - `ephemeral_cow = true` -> sandbox-local `BarrierSync` staging upper layer
///   (writes stay strictly inside the sandbox's private staging directory and
///   never mutate the shared OCI cache or remote registry).
#[must_use]
pub fn oci_mount_engine_config(cfg: &OciImageMountConfig) -> ObjectStoreMountConfig {
    let (permissions, sync_mode) = if cfg.ephemeral_cow {
        (
            ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                max_append_bytes: EPHEMERAL_COW_MAX_APPEND_BYTES,
            },
            VfsSyncMode::BarrierSync,
        )
    } else {
        (ObjectStorePermissions::default(), VfsSyncMode::WriteThrough)
    };
    ObjectStoreMountConfig {
        endpoint: format!("oci://{}", cfg.image_ref),
        bucket: cfg.image_ref.clone(),
        prefix: String::new(),
        permissions,
        sync_mode,
        ..ObjectStoreMountConfig::default()
    }
}

#[derive(Clone, Debug)]
struct LazyFileEntry {
    layer_idx: usize,
    offset: u64,
    size: u64,
    mode: u32,
    etag: String,
}

#[derive(Debug)]
enum OciTreeBacking {
    LazyEstargz {
        files: BTreeMap<String, LazyFileEntry>,
        dirs: BTreeSet<String>,
        layers: Vec<Arc<dyn LazyLayerReader>>,
    },
    UnpackedDir {
        root_dir: PathBuf,
        manifest_digest: String,
    },
}

/// Host-managed OCI image / artifact VFS backend implementing [`VfsObjectStore`].
#[derive(Debug)]
pub struct OciVfsBackend {
    endpoint_id: String,
    image_ref: String,
    manifest_digest: String,
    sub_path: String,
    backing: OciTreeBacking,
}

impl OciVfsBackend {
    /// Returns the resolved immutable manifest digest (`sha256:...`).
    #[must_use]
    pub fn manifest_digest(&self) -> &str {
        &self.manifest_digest
    }

    /// Returns the normalized `sub_path` exposed as the mount root (empty for `/`).
    #[must_use]
    pub fn sub_path(&self) -> &str {
        &self.sub_path
    }

    /// Returns the sanitized UNIX mode bits (`SUID`/`SGID` stripped) for `rel_path`
    /// when backed by a lazy `eStargz` TOC.
    #[must_use]
    pub fn lazy_entry_mode(&self, rel_path: &str) -> Option<u32> {
        let key = rel_path.trim_matches('/');
        match &self.backing {
            OciTreeBacking::LazyEstargz { files, .. } => files.get(key).map(|e| e.mode),
            OciTreeBacking::UnpackedDir { .. } => None,
        }
    }

    /// Opens an OCI image mount from either a remote registry or a local
    /// `oci-layout://` directory, enforcing:
    /// 1. SSRF validation on remote registry endpoints
    /// 2. Mandatory per-tenant `HEAD` manifest authorization BEFORE cache reuse
    /// 3. Immutable `pinned_digest` verification
    /// 4. Shared content-addressed unpacking with `max_unpacked_bytes` ceiling,
    ///    SUID/SGID stripping, device-node rejection, and `sub_path` confinement.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on SSRF block, auth failure, digest mismatch,
    /// zip-bomb limit exceeded, unsafe layer entry, or I/O error.
    pub fn open_image(
        cfg: &OciImageMountConfig,
        endpoint_policy: &OutboundEndpointPolicy,
        cache_root: &Path,
        secret_overrides: &HashMap<String, String>,
        authorizer: Option<&dyn OciManifestAuthorizer>,
    ) -> Result<Self, VfsError> {
        let source = OciSource::parse(&cfg.image_ref).map_err(map_oci_error)?;
        let sub_path = normalize_oci_sub_path(cfg.sub_path.as_deref())?;
        let pinned = match &source {
            OciSource::Registry(img_ref) => match &img_ref.reference {
                OciReferenceKind::Digest(digest) => Some(validate_pinned_digest(digest)?),
                OciReferenceKind::Tag(_) => None,
            },
            OciSource::LocalLayout { .. } => None,
        };

        let oci_cache_dir = cache_root.join("oci-blobs");
        fs::create_dir_all(&oci_cache_dir)?;
        let client = OciRegistryClient::new(&oci_cache_dir).map_err(map_oci_error)?;
        let auth = resolve_oci_registry_auth(cfg.registry_auth_ref.as_deref(), secret_overrides)?;

        let resolved_digest = match &source {
            OciSource::Registry(img_ref) => {
                validate_oci_registry_ssrf(endpoint_policy, img_ref)?;
                // Mandatory tenant HEAD manifest check BEFORE touching shared cache!
                let head_digest = if let Some(custom_authz) = authorizer {
                    custom_authz.authorize(img_ref, &auth)?
                } else {
                    RegistryHeadAuthorizer::new(client.clone()).authorize(img_ref, &auth)?
                };
                let normalized_head = validate_pinned_digest(&head_digest)?;
                if let Some(expected) = pinned.as_deref()
                    && expected != normalized_head
                {
                    return Err(VfsError::PreconditionFailed(format!(
                        "OCI manifest digest mismatch for {}: expected {expected}, registry returned {normalized_head}",
                        cfg.image_ref
                    )));
                }
                Some(normalized_head)
            }
            OciSource::LocalLayout { .. } => None,
        };

        // Fast path: if remote HEAD authorized and CAS unpacked dir already exists,
        // reuse shared unpacked directory with zero layer downloads!
        let unpacked_base = cache_root.join("oci-unpacked");
        fs::create_dir_all(&unpacked_base)?;
        if let Some(digest) = resolved_digest.as_deref() {
            let digest_hex = digest.strip_prefix("sha256:").unwrap_or(digest);
            let cached_dir = unpacked_base.join(digest_hex);
            if cached_dir.is_dir() {
                return Self::from_unpacked_dir(cached_dir, digest, cfg);
            }
        }

        // Cache miss (or local layout): pull + unpack into temporary staging dir,
        // harden (zip-bomb ceiling, SUID/SGID strip, device node reject), then
        // atomically publish into the shared CAS unpacked directory.
        let platform = OciPlatform::host_linux();
        let pulled = run_async_blocking(client.pull_image(&source, &platform, &auth))
            .map_err(map_oci_error)?;
        let actual_digest = validate_pinned_digest(&pulled.resolved_manifest_digest)?;
        if let Some(expected) = pinned.as_deref()
            && expected != actual_digest
        {
            return Err(VfsError::PreconditionFailed(format!(
                "OCI pulled manifest digest mismatch for {}: expected {expected}, got {actual_digest}",
                cfg.image_ref
            )));
        }

        let digest_hex = actual_digest
            .strip_prefix("sha256:")
            .unwrap_or(&actual_digest);
        let final_dir = unpacked_base.join(digest_hex);
        if !final_dir.is_dir() {
            let tmp_dir = unpacked_base.join(format!(".{digest_hex}.{}.tmp", std::process::id()));
            let _ = fs::remove_dir_all(&tmp_dir);
            if let Err(err) = unpack_oci_layers(&pulled.layers, &tmp_dir).map_err(map_oci_error) {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(err);
            }
            if let Err(err) = scan_and_harden_unpacked_dir(&tmp_dir, cfg.max_unpacked_bytes) {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(err);
            }
            if let Err(rename_err) = fs::rename(&tmp_dir, &final_dir) {
                let _ = fs::remove_dir_all(&tmp_dir);
                if !final_dir.is_dir() {
                    return Err(VfsError::Io(rename_err));
                }
            }
        }

        let _ = sub_path;
        Self::from_unpacked_dir(final_dir, &actual_digest, cfg)
    }

    /// Constructs an [`OciVfsBackend`] backed by an already-unpacked CAS directory
    /// after applying hardening (`max_unpacked_bytes`, SUID/SGID stripping, device
    /// node rejection) and `sub_path` confinement.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if `sub_path` is invalid, missing, or violates limits.
    pub fn from_unpacked_dir(
        root_dir: PathBuf,
        manifest_digest: &str,
        cfg: &OciImageMountConfig,
    ) -> Result<Self, VfsError> {
        let normalized_digest = validate_pinned_digest(manifest_digest)?;
        let sub_path = normalize_oci_sub_path(cfg.sub_path.as_deref())?;
        scan_and_harden_unpacked_dir(&root_dir, cfg.max_unpacked_bytes)?;

        let effective_root = if sub_path.is_empty() {
            root_dir
        } else {
            let candidate = root_dir.join(&sub_path);
            let canon_root = fs::canonicalize(&root_dir)?;
            let canon_sub = fs::canonicalize(&candidate).map_err(|_| {
                VfsError::NotFound(format!("OCI sub_path {sub_path:?} not found in image"))
            })?;
            if !canon_sub.starts_with(&canon_root) || !canon_sub.is_dir() {
                return Err(VfsError::PermissionDenied(format!(
                    "OCI sub_path {sub_path:?} escapes image root or is not a directory"
                )));
            }
            canon_sub
        };

        Ok(Self {
            endpoint_id: format!("oci:{normalized_digest}"),
            image_ref: cfg.image_ref.clone(),
            manifest_digest: normalized_digest.clone(),
            sub_path,
            backing: OciTreeBacking::UnpackedDir {
                root_dir: effective_root,
                manifest_digest: normalized_digest,
            },
        })
    }

    /// Builds a lazy `eStargz` / `SOCI` VFS backend from ordered layer `(TOC, reader)`
    /// pairs after mandatory tenant `HEAD` manifest authorization and SSRF validation.
    ///
    /// Files are NEVER read or decompressed during mount — only the requested
    /// byte range `[offset .. offset + len)` is fetched on demand when read.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on SSRF block, auth denial, digest mismatch,
    /// device node entry, path traversal, or `max_unpacked_bytes` overflow.
    #[allow(clippy::too_many_lines)]
    pub fn from_estargz_layers(
        cfg: &OciImageMountConfig,
        endpoint_policy: &OutboundEndpointPolicy,
        secret_overrides: &HashMap<String, String>,
        authorizer: &dyn OciManifestAuthorizer,
        layers: Vec<(EstargzToc, Arc<dyn LazyLayerReader>)>,
    ) -> Result<Self, VfsError> {
        let image_ref = OciImageRef::parse(&cfg.image_ref).map_err(map_oci_error)?;
        validate_oci_registry_ssrf(endpoint_policy, &image_ref)?;
        let auth = resolve_oci_registry_auth(cfg.registry_auth_ref.as_deref(), secret_overrides)?;
        let authorized_digest = validate_pinned_digest(&authorizer.authorize(&image_ref, &auth)?)?;
        if let OciReferenceKind::Digest(pinned) = &image_ref.reference {
            let expected = validate_pinned_digest(pinned)?;
            if expected != authorized_digest {
                return Err(VfsError::PreconditionFailed(format!(
                    "OCI pinned digest mismatch: expected {expected}, got {authorized_digest}"
                )));
            }
        }

        let sub_path = normalize_oci_sub_path(cfg.sub_path.as_deref())?;
        let mut merged_files: BTreeMap<String, LazyFileEntry> = BTreeMap::new();
        let mut merged_dirs: BTreeSet<String> = BTreeSet::new();
        let mut readers = Vec::with_capacity(layers.len());

        for (layer_idx, (toc, reader)) in layers.into_iter().enumerate() {
            readers.push(reader);
            for entry in toc.entries {
                // Reject device nodes strictly!
                if matches!(entry.entry_type.as_str(), "char" | "block") {
                    return Err(VfsError::PermissionDenied(format!(
                        "OCI layer contains forbidden device node {:?}",
                        entry.name
                    )));
                }
                let Some(clean_path) = sanitize_toc_path(&entry.name)? else {
                    continue;
                };
                let (parent_dir, base_name) = split_parent_base(&clean_path);

                // Handle OCI opaque whiteout `.wh..wh..opq`.
                if base_name == ".wh..wh..opq" {
                    let prefix = if parent_dir.is_empty() {
                        String::new()
                    } else {
                        format!("{parent_dir}/")
                    };
                    merged_files.retain(|k, _| !k.starts_with(&prefix));
                    merged_dirs.retain(|d| !d.starts_with(&prefix));
                    continue;
                }
                // Handle single-entry whiteout `.wh.<target>`.
                if let Some(target_name) = base_name.strip_prefix(".wh.") {
                    let target = if parent_dir.is_empty() {
                        target_name.to_owned()
                    } else {
                        format!("{parent_dir}/{target_name}")
                    };
                    let target_slash = format!("{target}/");
                    merged_files.retain(|k, _| k != &target && !k.starts_with(&target_slash));
                    merged_dirs.retain(|d| d != &target && !d.starts_with(&target_slash));
                    continue;
                }

                match entry.entry_type.as_str() {
                    "dir" => {
                        insert_ancestor_dirs(&mut merged_dirs, &clean_path);
                        merged_dirs.insert(clean_path);
                    }
                    "reg" => {
                        if !parent_dir.is_empty() {
                            insert_ancestor_dirs(&mut merged_dirs, parent_dir);
                            merged_dirs.insert(parent_dir.to_owned());
                        }
                        let safe_mode =
                            strip_suid_sgid(if entry.mode == 0 { 0o644 } else { entry.mode });
                        let etag = entry.digest.unwrap_or_else(|| {
                            format!("{authorized_digest}:{layer_idx}:{clean_path}")
                        });
                        merged_files.insert(
                            clean_path,
                            LazyFileEntry {
                                layer_idx,
                                offset: entry.offset,
                                size: entry.size,
                                mode: safe_mode,
                                etag,
                            },
                        );
                    }
                    // Ignore auxiliary chunk markers, FIFOs, or metadata-only entries.
                    _ => {}
                }
            }
        }

        // Enforce `max_unpacked_bytes` zip-bomb ceiling across the logical tree.
        let total_logical_bytes: u64 = merged_files
            .values()
            .fold(0_u64, |acc, f| acc.saturating_add(f.size));
        if total_logical_bytes > cfg.max_unpacked_bytes {
            return Err(VfsError::NoSpace(format!(
                "OCI image logical size {total_logical_bytes} bytes exceeds max_unpacked_bytes {}",
                cfg.max_unpacked_bytes
            )));
        }

        // Apply `sub_path` projection if configured.
        let (final_files, final_dirs) = if sub_path.is_empty() {
            (merged_files, merged_dirs)
        } else {
            let prefix = format!("{sub_path}/");
            let mut sub_files = BTreeMap::new();
            for (k, v) in merged_files {
                if let Some(stripped) = k.strip_prefix(&prefix)
                    && !stripped.is_empty()
                {
                    sub_files.insert(stripped.to_owned(), v);
                }
            }
            let mut sub_dirs = BTreeSet::new();
            for d in merged_dirs {
                if let Some(stripped) = d.strip_prefix(&prefix)
                    && !stripped.is_empty()
                {
                    sub_dirs.insert(stripped.to_owned());
                }
            }
            (sub_files, sub_dirs)
        };

        Ok(Self {
            endpoint_id: format!("oci:{authorized_digest}"),
            image_ref: cfg.image_ref.clone(),
            manifest_digest: authorized_digest,
            sub_path,
            backing: OciTreeBacking::LazyEstargz {
                files: final_files,
                dirs: final_dirs,
                layers: readers,
            },
        })
    }
}

impl VfsObjectStore for OciVfsBackend {
    fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    fn bucket_name(&self) -> &str {
        &self.image_ref
    }

    fn requires_auth_gate(&self) -> bool {
        // Mandatory tenant HEAD manifest authorization already succeeded at mount time.
        false
    }

    fn verify_access(&self, _prefix: &str) -> Result<(), VfsError> {
        Ok(())
    }

    fn immutable_cas_digest(&self, key: &str) -> Option<String> {
        let rel = key.trim_matches('/');
        if let OciTreeBacking::LazyEstargz { files, .. } = &self.backing {
            let entry = files.get(rel)?;
            let hex = entry
                .etag
                .strip_prefix("sha256:")
                .unwrap_or(entry.etag.as_str())
                .trim();
            if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(hex.to_ascii_lowercase());
            }
        }
        None
    }

    fn local_backing_path(&self, key: &str) -> Option<PathBuf> {
        let rel = key.trim_matches('/');
        if rel.is_empty() {
            return None;
        }
        match &self.backing {
            OciTreeBacking::UnpackedDir { root_dir, .. } => {
                let path = safe_join_under(root_dir, rel).ok().flatten()?;
                fs::symlink_metadata(&path)
                    .ok()
                    .filter(fs::Metadata::is_file)
                    .map(|_| path)
            }
            OciTreeBacking::LazyEstargz { .. } => None,
        }
    }

    fn head_object(&self, key: &str) -> Result<Option<ObjectMeta>, VfsError> {
        let rel = key.trim_matches('/');
        if rel.is_empty() {
            return Ok(None);
        }
        match &self.backing {
            OciTreeBacking::LazyEstargz { files, .. } => Ok(files.get(rel).map(|f| ObjectMeta {
                key: rel.to_owned(),
                size_bytes: f.size,
                etag: f.etag.clone(),
                last_modified_unix_secs: 0,
            })),
            OciTreeBacking::UnpackedDir {
                root_dir,
                manifest_digest,
            } => {
                let Some(path) = safe_join_under(root_dir, rel)? else {
                    return Ok(None);
                };
                match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() => Ok(Some(ObjectMeta {
                        key: rel.to_owned(),
                        size_bytes: meta.len(),
                        etag: format!("{manifest_digest}:{rel}:{}", meta.len()),
                        last_modified_unix_secs: 0,
                    })),
                    Ok(_) | Err(_) => Ok(None),
                }
            }
        }
    }

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ObjectMeta), VfsError> {
        let rel = key.trim_matches('/');
        match &self.backing {
            OciTreeBacking::LazyEstargz { files, layers, .. } => {
                let entry = files
                    .get(rel)
                    .ok_or_else(|| VfsError::NotFound(format!("OCI entry not found: {rel}")))?;
                let meta = ObjectMeta {
                    key: rel.to_owned(),
                    size_bytes: entry.size,
                    etag: entry.etag.clone(),
                    last_modified_unix_secs: 0,
                };
                if offset >= entry.size || len == 0 {
                    return Ok((Vec::new(), meta));
                }
                let remaining = entry.size.saturating_sub(offset);
                let to_read = usize::try_from(remaining).unwrap_or(usize::MAX).min(len);
                let reader = layers.get(entry.layer_idx).ok_or_else(|| {
                    VfsError::Io(std::io::Error::other("missing lazy OCI layer reader"))
                })?;
                let data = reader.read_range(entry.offset.saturating_add(offset), to_read)?;
                Ok((data, meta))
            }
            OciTreeBacking::UnpackedDir {
                root_dir,
                manifest_digest,
            } => {
                let path = safe_join_under(root_dir, rel)?
                    .ok_or_else(|| VfsError::NotFound(format!("OCI entry not found: {rel}")))?;
                let mut file = File::open(&path).map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        VfsError::NotFound(format!("OCI entry not found: {rel}"))
                    } else {
                        VfsError::Io(err)
                    }
                })?;
                let file_len = file.metadata()?.len();
                let meta = ObjectMeta {
                    key: rel.to_owned(),
                    size_bytes: file_len,
                    etag: format!("{manifest_digest}:{rel}:{file_len}"),
                    last_modified_unix_secs: 0,
                };
                if offset >= file_len || len == 0 {
                    return Ok((Vec::new(), meta));
                }
                file.seek(SeekFrom::Start(offset))?;
                let remaining = file_len.saturating_sub(offset);
                let to_read = usize::try_from(remaining).unwrap_or(usize::MAX).min(len);
                let mut buf = vec![0_u8; to_read];
                let mut got = 0_usize;
                while got < to_read {
                    let n = file.read(&mut buf[got..])?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                buf.truncate(got);
                Ok((buf, meta))
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn list_prefix(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        _continuation_token: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, VfsError> {
        let norm_prefix = prefix.trim_start_matches('/');
        let mut objects = Vec::new();
        let mut common_prefixes = BTreeSet::new();

        match &self.backing {
            OciTreeBacking::LazyEstargz { files, dirs, .. } => {
                for (path, entry) in files {
                    let Some(rest) = path.strip_prefix(norm_prefix) else {
                        continue;
                    };
                    if let Some(delim) = delimiter
                        && let Some(pos) = rest.find(delim)
                    {
                        common_prefixes.insert(format!("{norm_prefix}{}{delim}", &rest[..pos]));
                        continue;
                    }
                    objects.push(ObjectMeta {
                        key: path.clone(),
                        size_bytes: entry.size,
                        etag: entry.etag.clone(),
                        last_modified_unix_secs: 0,
                    });
                }
                if let Some(delim) = delimiter {
                    for dir in dirs {
                        let dir_slash = format!("{dir}/");
                        let Some(rest) = dir_slash.strip_prefix(norm_prefix) else {
                            continue;
                        };
                        if let Some(pos) = rest.find(delim)
                            && pos > 0
                        {
                            common_prefixes.insert(format!("{norm_prefix}{}{delim}", &rest[..pos]));
                        }
                    }
                }
            }
            OciTreeBacking::UnpackedDir {
                root_dir,
                manifest_digest,
            } => {
                let mut stack = vec![String::new()];
                while let Some(cur_rel) = stack.pop() {
                    let cur_abs = if cur_rel.is_empty() {
                        root_dir.clone()
                    } else {
                        root_dir.join(&cur_rel)
                    };
                    let Ok(rd) = fs::read_dir(&cur_abs) else {
                        continue;
                    };
                    for entry in rd.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let child_rel = if cur_rel.is_empty() {
                            name
                        } else {
                            format!("{cur_rel}/{name}")
                        };
                        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                            continue;
                        };
                        if meta.is_dir() {
                            let child_slash = format!("{child_rel}/");
                            if let Some(delim) = delimiter
                                && let Some(rest) = child_slash.strip_prefix(norm_prefix)
                                && let Some(pos) = rest.find(delim)
                                && pos > 0
                            {
                                common_prefixes
                                    .insert(format!("{norm_prefix}{}{delim}", &rest[..pos]));
                                continue;
                            }
                            if norm_prefix.starts_with(&child_slash)
                                || child_slash.starts_with(norm_prefix)
                            {
                                stack.push(child_rel);
                            }
                        } else if meta.is_file() {
                            let Some(rest) = child_rel.strip_prefix(norm_prefix) else {
                                continue;
                            };
                            if let Some(delim) = delimiter
                                && let Some(pos) = rest.find(delim)
                            {
                                common_prefixes
                                    .insert(format!("{norm_prefix}{}{delim}", &rest[..pos]));
                                continue;
                            }
                            objects.push(ObjectMeta {
                                key: child_rel.clone(),
                                size_bytes: meta.len(),
                                etag: format!("{manifest_digest}:{child_rel}:{}", meta.len()),
                                last_modified_unix_secs: 0,
                            });
                        }
                    }
                }
            }
        }

        objects.sort_by(|a, b| a.key.cmp(&b.key));
        if max_keys > 0 && objects.len() > max_keys {
            objects.truncate(max_keys);
        }
        Ok(ListPage {
            objects,
            common_prefixes: common_prefixes.into_iter().collect(),
            next_continuation_token: None,
        })
    }

    fn put_object(
        &self,
        _key: &str,
        _data: &[u8],
        _if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        Err(VfsError::ReadOnlyFs(
            "OCI image backend is read-only; enable ephemeral_cow for sandbox-local writes"
                .to_owned(),
        ))
    }

    fn delete_object(&self, _key: &str, _if_match: Option<&str>) -> Result<(), VfsError> {
        Err(VfsError::ReadOnlyFs(
            "OCI image backend is read-only".to_owned(),
        ))
    }

    fn copy_object(
        &self,
        _src_key: &str,
        _dst_key: &str,
        _if_match_dst: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        Err(VfsError::ReadOnlyFs(
            "OCI image backend is read-only".to_owned(),
        ))
    }

    fn start_multipart(&self, _key: &str) -> Result<MultipartUploadHandle, VfsError> {
        Err(VfsError::ReadOnlyFs(
            "OCI image backend is read-only".to_owned(),
        ))
    }

    fn upload_part(
        &self,
        _handle: &MultipartUploadHandle,
        _part_number: u32,
        _data: Vec<u8>,
    ) -> Result<UploadedPart, VfsError> {
        Err(VfsError::ReadOnlyFs(
            "OCI image backend is read-only".to_owned(),
        ))
    }

    fn complete_multipart(
        &self,
        _handle: &MultipartUploadHandle,
        _parts: &[UploadedPart],
        _if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        Err(VfsError::ReadOnlyFs(
            "OCI image backend is read-only".to_owned(),
        ))
    }

    fn abort_multipart(&self, _handle: &MultipartUploadHandle) -> Result<(), VfsError> {
        Ok(())
    }
}

fn sanitize_toc_path(raw: &str) -> Result<Option<String>, VfsError> {
    if raw.contains('\0') {
        return Err(VfsError::InvalidInput(
            "OCI TOC entry contains NUL byte".to_owned(),
        ));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(VfsError::PermissionDenied(format!(
                "OCI TOC entry escapes root: {raw:?}"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        Ok(None)
    } else {
        Ok(Some(parts.join("/")))
    }
}

fn split_parent_base(path: &str) -> (&str, &str) {
    path.rsplit_once('/').map_or(("", path), |(p, b)| (p, b))
}

fn insert_ancestor_dirs(dirs: &mut BTreeSet<String>, dir_path: &str) {
    let mut acc = String::new();
    for seg in dir_path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        dirs.insert(acc.clone());
    }
}

fn safe_join_under(root: &Path, rel: &str) -> Result<Option<PathBuf>, VfsError> {
    let mut path = root.to_path_buf();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            return Err(VfsError::PermissionDenied(format!(
                "path traversal denied in OCI VFS: {rel:?}"
            )));
        }
        path.push(seg);
    }
    // Verify no symlink escapes `root`.
    if path.symlink_metadata().is_err() {
        return Ok(None);
    }
    let canon_root = fs::canonicalize(root)?;
    let canon_target = fs::canonicalize(&path)?;
    if !canon_target.starts_with(&canon_root) {
        return Err(VfsError::PermissionDenied(format!(
            "OCI symlink escape blocked for {rel:?}"
        )));
    }
    Ok(Some(canon_target))
}

/// Walks an unpacked OCI directory, rejecting device nodes, stripping SUID/SGID
/// bits, and enforcing `max_unpacked_bytes` to defend against archive bombs.
///
/// # Errors
///
/// Returns [`VfsError::NoSpace`] if total bytes exceed `max_unpacked_bytes`,
/// [`VfsError::PermissionDenied`] on device nodes, or [`VfsError::Io`].
pub fn scan_and_harden_unpacked_dir(root: &Path, max_unpacked_bytes: u64) -> Result<u64, VfsError> {
    let mut total_bytes = 0_u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(VfsError::PermissionDenied(
                    "parent traversal component in unpacked OCI tree".to_owned(),
                ));
            }
            let meta = fs::symlink_metadata(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{FileTypeExt, PermissionsExt};
                let ft = meta.file_type();
                if ft.is_block_device() || ft.is_char_device() {
                    return Err(VfsError::PermissionDenied(format!(
                        "forbidden device node in OCI image: {}",
                        path.display()
                    )));
                }
                if !ft.is_symlink() {
                    let mode = meta.permissions().mode();
                    let stripped = strip_suid_sgid(mode);
                    if stripped != mode {
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(stripped));
                    }
                }
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
                if total_bytes > max_unpacked_bytes {
                    return Err(VfsError::NoSpace(format!(
                        "unpacked OCI image size {total_bytes} bytes exceeds max_unpacked_bytes {max_unpacked_bytes}"
                    )));
                }
            }
        }
    }
    Ok(total_bytes)
}

fn map_oci_error(err: OciError) -> VfsError {
    match err {
        OciError::InvalidReference(msg) | OciError::UnsupportedMediaType(msg) => {
            VfsError::InvalidInput(msg)
        }
        OciError::InvalidAuth(msg) | OciError::UnsafeLayerEntry(msg) => {
            VfsError::PermissionDenied(msg)
        }
        OciError::Registry {
            status: Some(401 | 403),
            message,
        } => VfsError::PermissionDenied(message),
        OciError::Registry {
            status: Some(404),
            message,
        } => VfsError::NotFound(message),
        OciError::Registry { message, .. } => VfsError::BackendIo(message),
        OciError::PlatformNotFound { image, os, arch } => {
            VfsError::NotFound(format!("OCI image {image} has no {os}/{arch} manifest"))
        }
        OciError::DigestMismatch { expected, actual } => VfsError::PreconditionFailed(format!(
            "OCI digest mismatch: expected {expected}, got {actual}"
        )),
        OciError::Ext4Pack(msg) | OciError::ErofsPack(msg) => VfsError::InvalidInput(msg),
        OciError::Io(io_err) => VfsError::Io(io_err),
        OciError::Json(json_err) => VfsError::InvalidInput(json_err.to_string()),
    }
}

fn run_async_blocking<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(fut))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime for OCI VFS");
        rt.block_on(fut)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::{TenantReadCache, VfsCacheConfig};
    use crate::engine::{MaboxVfsEngine, VfsEngineOptions};

    #[derive(Debug)]
    struct MockAuthorizer {
        expected_token: String,
        digest: String,
        calls: AtomicU64,
    }

    impl OciManifestAuthorizer for MockAuthorizer {
        fn authorize(
            &self,
            _image_ref: &OciImageRef,
            auth: &RegistryAuth,
        ) -> Result<String, VfsError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            match auth {
                RegistryAuth::BearerToken(tok) if tok == &self.expected_token => {
                    Ok(self.digest.clone())
                }
                _ => Err(VfsError::PermissionDenied(
                    "HTTP 401 unauthorized for private OCI image".to_owned(),
                )),
            }
        }
    }

    fn digest_a() -> String {
        format!("sha256:{}", "a".repeat(64))
    }

    #[test]
    fn estargz_footer_round_trips_and_lazy_toc_reads_only_requested_file() {
        let footer = encode_estargz_footer(0x1234_5678);
        assert_eq!(parse_estargz_footer(&footer).unwrap(), 0x1234_5678);

        // Layer blob has a 64 KiB unused file followed by a tiny 11-byte file.
        let mut blob = vec![b'X'; 65_536];
        let small_offset = blob.len() as u64;
        blob.extend_from_slice(b"hello-skill");
        let reader = Arc::new(InMemoryLazyLayerReader::new(blob));

        let toc = EstargzToc {
            version: 1,
            entries: vec![
                EstargzTocEntry {
                    name: "skills/huge.bin".to_owned(),
                    entry_type: "reg".to_owned(),
                    size: 65_536,
                    mode: 0o4755, // SUID bit must be stripped!
                    offset: 0,
                    ..EstargzTocEntry::default()
                },
                EstargzTocEntry {
                    name: "skills/run.sh".to_owned(),
                    entry_type: "reg".to_owned(),
                    size: 11,
                    mode: 0o6755, // SUID + SGID must be stripped!
                    offset: small_offset,
                    ..EstargzTocEntry::default()
                },
            ],
        };

        let authz = MockAuthorizer {
            expected_token: "secret-tenant-tok".to_owned(),
            digest: digest_a(),
            calls: AtomicU64::new(0),
        };
        let cfg = OciImageMountConfig {
            image_ref: format!("ghcr.io/openma-ai/skills@{}", digest_a()),
            sub_path: Some("skills".to_owned()),
            ephemeral_cow: false,
            registry_auth_ref: Some("vault://oci-token".to_owned()),
            max_unpacked_bytes: 128 * 1024,
        };
        let mut overrides = HashMap::new();
        overrides.insert(
            "vault://oci-token".to_owned(),
            "bearer:secret-tenant-tok".to_owned(),
        );

        // Unauthorized tenant MUST fail closed BEFORE serving cached layer.
        let bad_overrides = HashMap::from([(
            "vault://oci-token".to_owned(),
            "bearer:wrong-tenant".to_owned(),
        )]);
        let denied = OciVfsBackend::from_estargz_layers(
            &cfg,
            &OutboundEndpointPolicy::default(),
            &bad_overrides,
            &authz,
            vec![(toc.clone(), reader.clone())],
        );
        assert!(matches!(denied, Err(VfsError::PermissionDenied(_))));

        // Authorized tenant mounts with ZERO bytes read during mount!
        let backend = OciVfsBackend::from_estargz_layers(
            &cfg,
            &OutboundEndpointPolicy::default(),
            &overrides,
            &authz,
            vec![(toc, reader.clone())],
        )
        .unwrap();
        assert_eq!(authz.calls.load(Ordering::Relaxed), 2);
        assert_eq!(
            reader.bytes_read(),
            0,
            "mount must not download layer files"
        );
        assert_eq!(backend.lazy_entry_mode("run.sh"), Some(0o0755));

        // Reading `run.sh` reads ONLY its 11 bytes — never touches `huge.bin`!
        let (data, meta) = backend.get_range("run.sh", 0, 4096).unwrap();
        assert_eq!(data, b"hello-skill");
        assert_eq!(meta.size_bytes, 11);
        assert_eq!(reader.bytes_read(), 11);
        assert_eq!(reader.reads_issued(), 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn oci_backend_blocks_device_nodes_zip_bombs_ssrf_and_supports_ephemeral_cow() {
        let authz = MockAuthorizer {
            expected_token: "ok".to_owned(),
            digest: digest_a(),
            calls: AtomicU64::new(0),
        };
        let overrides = HashMap::from([("ref".to_owned(), "bearer:ok".to_owned())]);

        // 1) SSRF private registry host blocked.
        let ssrf_cfg = OciImageMountConfig {
            image_ref: "http://169.254.169.254:5000/org/img:v1".to_owned(),
            registry_auth_ref: Some("ref".to_owned()),
            ..OciImageMountConfig::default()
        };
        assert!(matches!(
            OciVfsBackend::from_estargz_layers(
                &ssrf_cfg,
                &OutboundEndpointPolicy::default(),
                &overrides,
                &authz,
                vec![],
            ),
            Err(VfsError::SsrfBlocked(_))
        ));

        // 2) Device node in TOC rejected.
        let dev_toc = EstargzToc {
            version: 1,
            entries: vec![EstargzTocEntry {
                name: "dev/sda".to_owned(),
                entry_type: "block".to_owned(),
                ..EstargzTocEntry::default()
            }],
        };
        let good_cfg = OciImageMountConfig {
            image_ref: "ghcr.io/org/tools:v1".to_owned(),
            registry_auth_ref: Some("ref".to_owned()),
            max_unpacked_bytes: 1024,
            ephemeral_cow: true,
            ..OciImageMountConfig::default()
        };
        assert!(matches!(
            OciVfsBackend::from_estargz_layers(
                &good_cfg,
                &OutboundEndpointPolicy::default(),
                &overrides,
                &authz,
                vec![(dev_toc, Arc::new(InMemoryLazyLayerReader::new(Vec::new())))],
            ),
            Err(VfsError::PermissionDenied(_))
        ));

        // 3) Zip bomb exceeding `max_unpacked_bytes` rejected.
        let bomb_toc = EstargzToc {
            version: 1,
            entries: vec![EstargzTocEntry {
                name: "bomb.bin".to_owned(),
                entry_type: "reg".to_owned(),
                size: 2048,
                ..EstargzTocEntry::default()
            }],
        };
        assert!(matches!(
            OciVfsBackend::from_estargz_layers(
                &good_cfg,
                &OutboundEndpointPolicy::default(),
                &overrides,
                &authz,
                vec![(bomb_toc, Arc::new(InMemoryLazyLayerReader::new(Vec::new())))],
            ),
            Err(VfsError::NoSpace(_))
        ));

        // 4) `ephemeral_cow = true` lets sandbox write locally without mutating OCI image.
        let base_toc = EstargzToc {
            version: 1,
            entries: vec![EstargzTocEntry {
                name: "README.md".to_owned(),
                entry_type: "reg".to_owned(),
                size: 4,
                offset: 0,
                ..EstargzTocEntry::default()
            }],
        };
        let backend = Arc::new(
            OciVfsBackend::from_estargz_layers(
                &good_cfg,
                &OutboundEndpointPolicy::default(),
                &overrides,
                &authz,
                vec![(
                    base_toc,
                    Arc::new(InMemoryLazyLayerReader::new(b"base".to_vec())),
                )],
            )
            .unwrap(),
        );
        let root = std::env::temp_dir().join(format!("mabox-oci-cow-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let engine = MaboxVfsEngine::new(
            VfsEngineOptions::new(
                "tools",
                "tenant-a",
                "/mnt/tools",
                root.join("stage"),
                1,
                oci_mount_engine_config(&good_cfg),
            ),
            backend.clone(),
            cache,
        )
        .unwrap();

        assert_eq!(
            engine.direct_read_file("README.md", None).unwrap().0,
            b"base"
        );
        engine
            .direct_write_file("sandbox-note.txt", b"ephemeral", false)
            .unwrap();
        assert_eq!(
            engine.direct_read_file("sandbox-note.txt", None).unwrap().0,
            b"ephemeral"
        );
        // Shared OCI backend itself remains untouched and strictly read-only.
        assert!(backend.head_object("sandbox-note.txt").unwrap().is_none());
        assert!(matches!(
            backend.put_object("x", b"y", None),
            Err(VfsError::ReadOnlyFs(_))
        ));
        // LazyEstargz layers do not expose a single local file backing path.
        assert_eq!(backend.local_backing_path("README.md"), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn oci_unpacked_dir_exposes_local_backing_path_only_for_regular_files() {
        let root =
            std::env::temp_dir().join(format!("mabox-oci-local-backing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sub")).unwrap();
        let model_file = root.join("sub/weights.bin");
        fs::write(&model_file, vec![0x33_u8; 320 * 1024]).unwrap();

        let cfg = OciImageMountConfig {
            image_ref: "ghcr.io/mabox/model:v1".to_owned(),
            ..OciImageMountConfig::default()
        };
        let backend = OciVfsBackend::from_unpacked_dir(
            root.clone(),
            &format!("sha256:{}", "b".repeat(64)),
            &cfg,
        )
        .unwrap();

        assert_eq!(
            backend.local_backing_path("/sub/weights.bin"),
            Some(fs::canonicalize(&model_file).unwrap())
        );
        assert_eq!(backend.local_backing_path(""), None);
        assert_eq!(backend.local_backing_path("/"), None);
        assert_eq!(backend.local_backing_path("sub"), None);
        assert_eq!(backend.local_backing_path("missing.bin"), None);
        assert_eq!(backend.local_backing_path("../escape"), None);

        let _ = fs::remove_dir_all(&root);
    }
}
