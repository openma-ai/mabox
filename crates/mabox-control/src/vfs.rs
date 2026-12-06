//! Host-managed VFS mount configuration, permission switches, zero-config
//! deployment overrides, and lifecycle RPC report types (ADR-015).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ControlError;

/// Default staging/write buffer byte quota per mount (`2 GiB`).
pub const DEFAULT_VFS_MAX_STAGING_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default maximum number of dirty files staged per mount (`10_000`).
pub const DEFAULT_VFS_MAX_DIRTY_FILES: u64 = 10_000;
/// Default maximum virtual inodes tracked per mount (`100_000`).
pub const DEFAULT_VFS_MAX_INODES: u64 = 100_000;
/// Default maximum concurrent in-flight remote uploads per mount.
pub const DEFAULT_VFS_MAX_PENDING_UPLOADS: u32 = 16;
/// Default maximum deletions permitted in a single `BarrierSync` `flush()`.
pub const DEFAULT_VFS_MAX_DELETES_PER_FLUSH: u64 = 50;
/// Default metadata / negative dentry cache TTL (`5_000 ms`).
pub const DEFAULT_VFS_CACHE_TTL_MS: u64 = 5_000;
/// Default unpacked size ceiling for `MountKind::OciImage` (`4 GiB`).
pub const DEFAULT_OCI_MAX_UNPACKED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum OSS/S3 object key length in UTF-8 bytes (aligned with S3/OSS spec).
pub const MAX_OBJECT_KEY_BYTES: usize = 1023;

/// System paths where mounting external host-managed VFS backends (`ObjectStore`,
/// `OciImage`, `VirtualFs`) is strictly forbidden (ADR-015 §3.1).
pub const FORBIDDEN_VFS_MOUNT_PATHS: &[&str] = &[
    "/", "/tmp", "/run", "/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/lib", "/sbin",
    "/lib64", "/boot",
];

/// Bucket URL addressing style for S3/OSS-compatible endpoints.
///
/// Defaults to [`Self::Auto`], which auto-detects virtual-host vs path-style
/// from `endpoint`; explicit overrides support custom-domain gateways and
/// reverse proxies whose routing cannot be inferred from hostname alone.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectStoreAddressingStyle {
    /// Automatically selects virtual-host for cloud endpoints (Aliyun OSS,
    /// AWS S3, Cloudflare R2, GCS) and path-style for `MinIO`/IP/custom gateways.
    #[default]
    Auto,
    /// `<bucket>.<endpoint>/<key>` (required by Aliyun OSS and virtual-host proxies).
    VirtualHost,
    /// `<endpoint>/<bucket>/<key>` (common for `MinIO` and path-style gateways).
    Path,
}

/// Explicit default-deny write permission switches for `MountKind::ObjectStore`
/// (ADR-015 §3.1).
///
/// When every flag is `false` and `max_append_bytes == 0` (the default), the
/// mount is strictly read-only (`-EROFS`). In-place random writes into existing
/// objects are always forbidden (`-EOPNOTSUPP`) regardless of these switches.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjectStorePermissions {
    /// Allows creating new files (sequential streaming write only).
    #[serde(default)]
    pub allow_create: bool,
    /// Allows `O_TRUNC` full-file replacement of existing objects (and atomic
    /// `rename` over an existing target file).
    #[serde(default)]
    pub allow_overwrite: bool,
    /// Allows `unlink` / `rmdir` / moving pre-existing bucket objects.
    /// Defaults to `false` to block destructive `rm -rf` by default.
    #[serde(default)]
    pub allow_delete: bool,
    /// Maximum existing file size in bytes eligible for `O_APPEND` (`0` =
    /// disabled by default). Users can opt in (e.g. `4 MiB`) so small log/note
    /// appends (`echo >> notes.md`) work while larger files still fail with
    /// `-EOPNOTSUPP`.
    #[serde(default)]
    pub max_append_bytes: u64,
}

impl ObjectStorePermissions {
    /// Returns `true` when every write switch is disabled (strict read-only).
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        !self.allow_create
            && !self.allow_overwrite
            && !self.allow_delete
            && self.max_append_bytes == 0
    }
}

/// Synchronization durability mode for `MountKind::ObjectStore` (ADR-015 §3.2).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsSyncMode {
    /// Streams writes directly to the remote object store and waits for remote
    /// ACK on `close()` / `fsync()` (surfacing failures as `-EIO`).
    #[default]
    WriteThrough,
    /// Isolates writes in host staging until an explicit fenced `flush()`
    /// (supporting `diff`, `rollback`, Commit Guard, and automatic flush on
    /// sandbox `Pause` / `Destroy`).
    BarrierSync,
}

const fn default_max_deletes_per_flush() -> u64 {
    DEFAULT_VFS_MAX_DELETES_PER_FLUSH
}

/// Commit Guard thresholds enforced by `BarrierSync` before mutating remote OSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsCommitGuard {
    /// Maximum object deletions permitted in a single `flush()` batch.
    /// Exceeding this threshold rejects the entire batch before touching OSS.
    #[serde(default = "default_max_deletes_per_flush")]
    pub max_deletes_per_flush: u64,
    /// Optional cap on full-file overwrites in a single `flush()` batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_overwrites_per_flush: Option<u64>,
}

impl Default for VfsCommitGuard {
    fn default() -> Self {
        Self {
            max_deletes_per_flush: DEFAULT_VFS_MAX_DELETES_PER_FLUSH,
            max_overwrites_per_flush: None,
        }
    }
}

const fn default_max_staging_bytes() -> u64 {
    DEFAULT_VFS_MAX_STAGING_BYTES
}

const fn default_max_dirty_files() -> u64 {
    DEFAULT_VFS_MAX_DIRTY_FILES
}

const fn default_max_inodes() -> u64 {
    DEFAULT_VFS_MAX_INODES
}

const fn default_max_pending_uploads() -> u32 {
    DEFAULT_VFS_MAX_PENDING_UPLOADS
}

/// Four hard quotas enforced per VFS mount and surfaced via POSIX `statfs`/`df`
/// (ADR-015 §3.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsMountQuotas {
    /// Hard byte ceiling for staged / buffered write payloads (`-ENOSPC`).
    #[serde(default = "default_max_staging_bytes")]
    pub max_staging_bytes: u64,
    /// Hard count ceiling for dirty staged files (`-EDQUOT`).
    #[serde(default = "default_max_dirty_files")]
    pub max_dirty_files: u64,
    /// Hard ceiling for virtual inodes in host memory (`-ENOSPC`).
    #[serde(default = "default_max_inodes")]
    pub max_inodes: u64,
    /// Maximum concurrent in-flight remote uploads (`-EDQUOT` / backpressure).
    #[serde(default = "default_max_pending_uploads")]
    pub max_pending_uploads: u32,
    /// Optional upload rate cap per minute (`-EDQUOT` when exceeded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uploads_per_minute: Option<u32>,
}

impl Default for VfsMountQuotas {
    fn default() -> Self {
        Self {
            max_staging_bytes: DEFAULT_VFS_MAX_STAGING_BYTES,
            max_dirty_files: DEFAULT_VFS_MAX_DIRTY_FILES,
            max_inodes: DEFAULT_VFS_MAX_INODES,
            max_pending_uploads: DEFAULT_VFS_MAX_PENDING_UPLOADS,
            max_uploads_per_minute: None,
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_cache_ttl_ms() -> u64 {
    DEFAULT_VFS_CACHE_TTL_MS
}

/// Configuration for `MountKind::ObjectStore` (ADR-015 §4.1).
///
/// Only `endpoint` and `bucket` are required; region and addressing style are
/// auto-inferred from `endpoint` across AWS S3, Aliyun OSS, Cloudflare R2,
/// GCS, and `MinIO` / `RustFS` / Ceph RGW. Optional deployment overrides stay
/// available with safe defaults for custom gateways, legacy S3 endpoints, and
/// per-deployment quota/freshness tuning.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjectStoreMountConfig {
    /// S3/OSS-compatible HTTPS endpoint URL (e.g. `https://oss-cn-hangzhou.aliyuncs.com`).
    pub endpoint: String,
    /// Target bucket name.
    pub bucket: String,
    /// Optional object key prefix scoping this mount inside the bucket.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
    /// Optional explicit `SigV4` region override (auto-inferred from `endpoint` when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Bucket addressing style override (default `auto` from `endpoint`).
    #[serde(default)]
    pub addressing_style: ObjectStoreAddressingStyle,
    /// Optional Vault / secret reference supplying tenant object-store credentials.
    /// When `None`, connects anonymously (public read-only buckets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    /// Explicit default-deny write switches (default: strict read-only `-EROFS`).
    #[serde(default)]
    pub permissions: ObjectStorePermissions,
    /// Durability & staging mode (`write_through` vs `barrier_sync`).
    #[serde(default)]
    pub sync_mode: VfsSyncMode,
    /// Hard per-mount host resource quotas (overridable per tenant/workload).
    #[serde(default)]
    pub quotas: VfsMountQuotas,
    /// `BarrierSync` Commit Guard batch thresholds.
    #[serde(default)]
    pub commit_guard: VfsCommitGuard,
    /// Optional trash prefix where deleted objects are copied server-side before
    /// `DeleteObject` executes (useful on buckets without versioning enabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_delete_prefix: Option<String>,
    /// Enforce `If-Match: <base_etag>` on overwrites/deletes (default `true`;
    /// set `false` only for legacy S3-compatible gateways lacking conditional writes).
    #[serde(default = "default_true")]
    pub use_if_match: bool,
    /// Metadata and negative-dentry cache TTL in milliseconds (`0` = always
    /// revalidate metadata with remote OSS while keeping ETag-keyed chunk hits).
    #[serde(default = "default_cache_ttl_ms")]
    pub cache_ttl_ms: u64,
}

impl Default for ObjectStoreMountConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            bucket: String::new(),
            prefix: String::new(),
            region: None,
            addressing_style: ObjectStoreAddressingStyle::Auto,
            credential_ref: None,
            permissions: ObjectStorePermissions::default(),
            sync_mode: VfsSyncMode::WriteThrough,
            quotas: VfsMountQuotas::default(),
            commit_guard: VfsCommitGuard::default(),
            soft_delete_prefix: None,
            use_if_match: true,
            cache_ttl_ms: DEFAULT_VFS_CACHE_TTL_MS,
        }
    }
}

const fn default_oci_max_unpacked_bytes() -> u64 {
    DEFAULT_OCI_MAX_UNPACKED_BYTES
}

/// Configuration for `MountKind::OciImage` (ADR-015 §4.2).
///
/// Only `image_ref` is required; immutable digest pinning uses standard OCI
/// `@sha256:...` syntax inside `image_ref`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciImageMountConfig {
    /// OCI image or artifact reference (`ghcr.io/org/skills:v1` or `...@sha256:...`).
    pub image_ref: String,
    /// Optional subdirectory inside the OCI filesystem tree to expose at `mount_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_path: Option<String>,
    /// When `true`, overlays a sandbox-ephemeral writable `CoW` upper layer over the read-only image.
    #[serde(default)]
    pub ephemeral_cow: bool,
    /// Optional registry credential reference used for mandatory tenant `HEAD` manifest authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_auth_ref: Option<String>,
    /// Hard upper bound on unpacked image bytes (default `4 GiB`; raise for
    /// large ML/CUDA/weights images or lower for constrained tiers).
    #[serde(default = "default_oci_max_unpacked_bytes")]
    pub max_unpacked_bytes: u64,
}

impl Default for OciImageMountConfig {
    fn default() -> Self {
        Self {
            image_ref: String::new(),
            sub_path: None,
            ephemeral_cow: false,
            registry_auth_ref: None,
            max_unpacked_bytes: DEFAULT_OCI_MAX_UNPACKED_BYTES,
        }
    }
}

/// Configuration for `MountKind::VirtualFs` (host-managed virtual filesystem plugin).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VirtualFsMountConfig {
    pub plugin_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
}

/// Classification of one pending staged change in a `BarrierSync` mount.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsDiffKind {
    Create,
    Overwrite,
    Append,
    Delete,
}

/// One pending mutation reported by `GET /v1/sandboxes/{id}/mounts/{name}/diff`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsDiffEntry {
    pub path: String,
    pub kind: VfsDiffKind,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_etag: Option<String>,
}

/// Summary of uncommitted staged changes in a `BarrierSync` mount.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsDiffReport {
    pub mount_name: String,
    pub sync_mode: VfsSyncMode,
    pub staged_bytes: u64,
    pub creates: u64,
    pub overwrites: u64,
    pub appends: u64,
    pub deletes: u64,
    pub entries: Vec<VfsDiffEntry>,
}

/// Result of `POST /v1/sandboxes/{id}/mounts/{name}/flush`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsFlushReport {
    pub mount_name: String,
    pub fence_token: u64,
    pub uploaded_files: u64,
    pub uploaded_bytes: u64,
    pub deleted_files: u64,
    pub soft_deleted_files: u64,
}

/// Result of `POST /v1/sandboxes/{id}/mounts/{name}/rollback`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsRollbackReport {
    pub mount_name: String,
    pub discarded_entries: u64,
    pub reclaimed_bytes: u64,
}

/// Result of `POST /v1/sandboxes/{id}/mounts/{name}/invalidate`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsInvalidateReport {
    pub mount_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    pub evicted_metadata_entries: u64,
    pub evicted_chunk_entries: u64,
}

/// Normalizes a POSIX absolute path lexically (collapsing duplicate slashes and
/// trailing slashes except `/`).
#[must_use]
pub fn normalize_posix_mount_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

/// Validates a host-managed VFS target `mount_path`, strictly blocking system
/// directories (`/`, `/tmp`, `/run`, `/proc`, `/sys`, `/dev`, `/etc`, `/usr`,
/// `/bin`, `/lib`, `/sbin`, `/lib64`, `/boot`) and path traversal segments.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the mount path is malformed or
/// targets a protected system directory.
pub fn validate_vfs_mount_path(raw_path: &str) -> Result<String, ControlError> {
    if raw_path.is_empty() || !raw_path.starts_with('/') || raw_path.chars().any(char::is_control) {
        return Err(ControlError::InvalidSpec(format!(
            "VFS mount_path {raw_path:?} must be a clean absolute POSIX path"
        )));
    }
    if raw_path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(ControlError::InvalidSpec(format!(
            "VFS mount_path {raw_path:?} must not contain `.` or `..` segments"
        )));
    }
    let normalized = normalize_posix_mount_path(raw_path);
    for forbidden in FORBIDDEN_VFS_MOUNT_PATHS {
        if normalized == *forbidden {
            return Err(ControlError::InvalidSpec(format!(
                "VFS mount_path {normalized:?} targets forbidden system directory {forbidden:?}"
            )));
        }
        if *forbidden != "/"
            && normalized
                .strip_prefix(forbidden)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(ControlError::InvalidSpec(format!(
                "VFS mount_path {normalized:?} must not mount beneath system directory {forbidden:?}"
            )));
        }
    }
    Ok(normalized)
}

/// Validates an [`ObjectStoreMountConfig`].
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when required fields, scheme, prefix,
/// or quotas are invalid.
pub fn validate_object_store_mount_config(
    cfg: &ObjectStoreMountConfig,
) -> Result<(), ControlError> {
    let bucket = cfg.bucket.trim();
    if bucket.is_empty() || bucket.contains('/') || bucket.chars().any(char::is_control) {
        return Err(ControlError::InvalidSpec(format!(
            "object_store bucket {bucket:?} must be a non-empty bucket name without `/`"
        )));
    }
    let endpoint = cfg.endpoint.trim();
    if endpoint.is_empty()
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ControlError::InvalidSpec(
            "object_store endpoint must be a non-empty URL without whitespace".into(),
        ));
    }
    let lower_ep = endpoint.to_ascii_lowercase();
    if !lower_ep.starts_with("https://") && !lower_ep.starts_with("http://") {
        return Err(ControlError::InvalidSpec(format!(
            "object_store endpoint {endpoint:?} must start with https:// (or http:// for operator-allowlisted endpoints)"
        )));
    }
    if endpoint.split_once("://").is_some_and(|(_, rest)| {
        rest.split('/')
            .next()
            .is_some_and(|auth| auth.contains('@'))
    }) {
        return Err(ControlError::InvalidSpec(
            "object_store endpoint must not contain embedded userinfo credentials".into(),
        ));
    }
    if cfg.prefix.chars().any(char::is_control)
        || cfg.prefix.split('/').any(|seg| seg == ".." || seg == ".")
        || cfg.prefix.len() > MAX_OBJECT_KEY_BYTES
    {
        return Err(ControlError::InvalidSpec(format!(
            "invalid object_store prefix {:?}",
            cfg.prefix
        )));
    }
    if let Some(soft_prefix) = cfg.soft_delete_prefix.as_deref() {
        let trimmed = soft_prefix.trim();
        if trimmed.is_empty()
            || trimmed.chars().any(char::is_control)
            || trimmed.split('/').any(|seg| seg == ".." || seg == ".")
            || trimmed.len() > MAX_OBJECT_KEY_BYTES
        {
            return Err(ControlError::InvalidSpec(format!(
                "invalid object_store soft_delete_prefix {soft_prefix:?}"
            )));
        }
    }
    if cfg.quotas.max_inodes == 0 {
        return Err(ControlError::InvalidSpec(
            "object_store quotas.max_inodes must be >= 1".into(),
        ));
    }
    if cfg.quotas.max_pending_uploads == 0 {
        return Err(ControlError::InvalidSpec(
            "object_store quotas.max_pending_uploads must be >= 1".into(),
        ));
    }
    Ok(())
}

/// Validates an [`OciImageMountConfig`].
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `image_ref`, `sub_path`, or
/// `max_unpacked_bytes` is invalid.
pub fn validate_oci_image_mount_config(cfg: &OciImageMountConfig) -> Result<(), ControlError> {
    if cfg.image_ref.trim().is_empty()
        || cfg
            .image_ref
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(ControlError::InvalidSpec(format!(
            "oci_image image_ref {:?} must be a non-empty OCI reference",
            cfg.image_ref
        )));
    }
    if let Some(sub_path) = cfg.sub_path.as_deref()
        && (sub_path.chars().any(char::is_control)
            || sub_path.split('/').any(|seg| seg == ".." || seg == "."))
    {
        return Err(ControlError::InvalidSpec(format!(
            "invalid oci_image sub_path {sub_path:?}"
        )));
    }
    if cfg.max_unpacked_bytes == 0 {
        return Err(ControlError::InvalidSpec(
            "oci_image max_unpacked_bytes must be >= 1".into(),
        ));
    }
    Ok(())
}

/// Validates a [`VirtualFsMountConfig`].
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `plugin_name` is empty or invalid.
pub fn validate_virtual_fs_mount_config(cfg: &VirtualFsMountConfig) -> Result<(), ControlError> {
    let name = cfg.plugin_name.trim();
    if name.is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ControlError::InvalidSpec(format!(
            "virtual_fs plugin_name {:?} must be non-empty",
            cfg.plugin_name
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_permissions_are_strictly_read_only() {
        let perms = ObjectStorePermissions::default();
        assert!(perms.is_read_only());
        assert!(!perms.allow_create);
        assert!(!perms.allow_overwrite);
        assert!(!perms.allow_delete);
        assert_eq!(perms.max_append_bytes, 0);

        let with_append = ObjectStorePermissions {
            max_append_bytes: 4 * 1024 * 1024,
            ..ObjectStorePermissions::default()
        };
        assert!(!with_append.is_read_only());
    }

    #[test]
    fn forbidden_system_mount_paths_are_blocked() {
        for bad in [
            "/",
            "/tmp",
            "/tmp/sub",
            "/run",
            "/run/secrets",
            "/proc",
            "/sys",
            "/dev",
            "/etc",
            "/etc/passwd",
            "/usr",
            "/usr/local/bin",
            "/bin",
            "/lib",
            "/sbin",
            "/lib64",
            "/boot",
            "/mnt/../etc",
            "relative/path",
        ] {
            assert!(
                validate_vfs_mount_path(bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }

        assert_eq!(validate_vfs_mount_path("/mnt/oss/").unwrap(), "/mnt/oss");
        assert_eq!(
            validate_vfs_mount_path("/data/bucket").unwrap(),
            "/data/bucket"
        );
        assert_eq!(
            validate_vfs_mount_path("/workspace/inputs").unwrap(),
            "/workspace/inputs"
        );
    }

    #[test]
    fn object_store_config_validation_enforces_hygiene_with_minimal_json() {
        // Minimal two-field JSON deserializes cleanly with safe defaults.
        let minimal: ObjectStoreMountConfig = serde_json::from_str(
            r#"{"endpoint":"https://oss-cn-hangzhou.aliyuncs.com","bucket":"agent-data"}"#,
        )
        .expect("minimal JSON should deserialize");
        assert!(minimal.permissions.is_read_only());
        assert_eq!(minimal.sync_mode, VfsSyncMode::WriteThrough);
        assert_eq!(minimal.region, None);
        assert_eq!(minimal.addressing_style, ObjectStoreAddressingStyle::Auto);
        assert!(minimal.use_if_match);
        assert_eq!(minimal.cache_ttl_ms, DEFAULT_VFS_CACHE_TTL_MS);
        assert!(validate_object_store_mount_config(&minimal).is_ok());

        let mut bad_userinfo = minimal.clone();
        bad_userinfo.endpoint = "https://ak:sk@oss-cn-hangzhou.aliyuncs.com".to_owned();
        assert!(validate_object_store_mount_config(&bad_userinfo).is_err());

        let mut bad_bucket = minimal.clone();
        bad_bucket.bucket = "bucket/nested".to_owned();
        assert!(validate_object_store_mount_config(&bad_bucket).is_err());

        let mut bad_prefix = minimal.clone();
        bad_prefix.prefix = "ok/../escape".to_owned();
        assert!(validate_object_store_mount_config(&bad_prefix).is_err());

        let mut dot_prefix = minimal.clone();
        dot_prefix.prefix = "ok/./current".to_owned();
        assert!(validate_object_store_mount_config(&dot_prefix).is_err());

        let mut dot_soft_delete = minimal.clone();
        dot_soft_delete.soft_delete_prefix = Some("trash/./deleted".to_owned());
        assert!(validate_object_store_mount_config(&dot_soft_delete).is_err());

        let mut long_soft_delete = minimal.clone();
        long_soft_delete.soft_delete_prefix = Some("a".repeat(MAX_OBJECT_KEY_BYTES + 1));
        assert!(validate_object_store_mount_config(&long_soft_delete).is_err());

        let mut zero_inodes = minimal;
        zero_inodes.quotas.max_inodes = 0;
        assert!(validate_object_store_mount_config(&zero_inodes).is_err());
    }
}
