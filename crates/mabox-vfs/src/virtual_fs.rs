//! `MountKind::VirtualFs` extensible plugin backend (ADR-015 Phase 3).
//!
//! Bridges arbitrary host-managed virtual filesystems (e.g., synthetic memory
//! trees, GitHub/Notion/SQL views, or custom JSON-RPC plugins) directly into
//! [`crate::MaboxVfsEngine`] via [`VirtualFsObjectStoreAdapter`], inheriting
//! tenant read caching, hard quotas, FUSE ABI 7.40, `FUSE-over-vsock`,
//! `Dormant`, and `gVisor` `lisafs` with zero extra transport plumbing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::{
    MountSpec, MountWriteMode, ObjectStoreMountConfig, ObjectStorePermissions, VfsSyncMode,
    VirtualFsMountConfig,
};
use ring::digest::{Context as Sha256Context, SHA256};

use crate::VfsError;
use crate::backend::{ListPage, MultipartUploadHandle, ObjectMeta, UploadedPart, VfsObjectStore};
use crate::ssrf::{OutboundEndpointPolicy, validate_outbound_endpoint};

/// Metadata for one entry exposed by a [`VirtualFsPlugin`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VirtualFsEntryMeta {
    pub path: String,
    pub size_bytes: u64,
    pub etag: String,
    pub last_modified_unix_secs: u64,
}

/// Extensible plugin trait for `MountKind::VirtualFs`.
pub trait VirtualFsPlugin: Send + Sync + std::fmt::Debug {
    /// Stable identifier of this plugin instance (used for tenant cache isolation).
    fn plugin_id(&self) -> &str;

    /// Logical namespace / plugin name.
    fn plugin_name(&self) -> &str;

    /// Fetches metadata for `path`, returning `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on backend error.
    fn stat(&self, path: &str) -> Result<Option<VirtualFsEntryMeta>, VfsError>;

    /// Lists entries under `prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on backend error.
    fn list(&self, prefix: &str) -> Result<Vec<VirtualFsEntryMeta>, VfsError>;

    /// Reads byte range `[offset .. offset + len)` from `path`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] or [`VfsError::BackendIo`].
    fn read(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, VfsError>;

    /// Writes full payload to `path` (default: read-only `-EROFS`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::ReadOnlyFs`] by default.
    fn write(&self, _path: &str, _data: &[u8]) -> Result<VirtualFsEntryMeta, VfsError> {
        Err(VfsError::ReadOnlyFs(format!(
            "virtual_fs plugin {:?} is read-only",
            self.plugin_name()
        )))
    }

    /// Optional immutable SHA-256 CAS blob digest backing `path`, when known.
    fn immutable_cas_digest(&self, _path: &str) -> Option<String> {
        None
    }

    /// Deletes `path` (default: read-only `-EROFS`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::ReadOnlyFs`] by default.
    fn delete(&self, _path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnlyFs(format!(
            "virtual_fs plugin {:?} is read-only",
            self.plugin_name()
        )))
    }
}

type MemoryFileRecord = (Vec<u8>, String, u64);

/// Built-in zero-config in-memory [`VirtualFsPlugin`] (`plugin_name = "memory"`).
///
/// Supports seeding initial files via `VirtualFsMountConfig::options` keys
/// prefixed with `seed.` (e.g. `"seed.README.md" => "hello"`).
#[derive(Debug)]
pub struct MemoryVirtualFsPlugin {
    id: String,
    read_only: bool,
    files: Mutex<BTreeMap<String, MemoryFileRecord>>,
}

impl MemoryVirtualFsPlugin {
    /// Creates an empty in-memory virtual filesystem plugin.
    #[must_use]
    pub fn new(id: impl Into<String>, read_only: bool) -> Self {
        Self {
            id: id.into(),
            read_only,
            files: Mutex::new(BTreeMap::new()),
        }
    }

    /// Constructs a [`MemoryVirtualFsPlugin`] from a [`VirtualFsMountConfig`],
    /// populating any `seed.<rel_path>` entries.
    #[must_use]
    pub fn from_config(cfg: &VirtualFsMountConfig, read_only: bool) -> Self {
        let plugin = Self::new(format!("virtualfs:memory:{}", cfg.plugin_name), read_only);
        for (k, v) in &cfg.options {
            if let Some(rel) = k.strip_prefix("seed.") {
                let clean = rel.trim_matches('/');
                if !clean.is_empty() {
                    plugin.seed_file(clean, v.as_bytes());
                }
            }
        }
        plugin
    }

    /// Seeds a file directly into this in-memory plugin (bypasses `read_only`).
    pub fn seed_file(&self, rel_path: &str, content: &[u8]) {
        let key = rel_path.trim_matches('/').to_owned();
        let etag = compute_etag(content);
        let now = unix_now_secs();
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, (content.to_vec(), etag, now));
    }
}

impl VirtualFsPlugin for MemoryVirtualFsPlugin {
    fn plugin_id(&self) -> &str {
        &self.id
    }

    fn plugin_name(&self) -> &'static str {
        "memory"
    }

    fn stat(&self, path: &str) -> Result<Option<VirtualFsEntryMeta>, VfsError> {
        let key = path.trim_matches('/');
        let guard = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .get(key)
            .map(|(bytes, etag, mtime)| VirtualFsEntryMeta {
                path: key.to_owned(),
                size_bytes: bytes.len() as u64,
                etag: etag.clone(),
                last_modified_unix_secs: *mtime,
            }))
    }

    fn list(&self, prefix: &str) -> Result<Vec<VirtualFsEntryMeta>, VfsError> {
        let norm = prefix.trim_start_matches('/');
        let guard = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .iter()
            .filter(|(k, _)| k.starts_with(norm))
            .map(|(k, (bytes, etag, mtime))| VirtualFsEntryMeta {
                path: k.clone(),
                size_bytes: bytes.len() as u64,
                etag: etag.clone(),
                last_modified_unix_secs: *mtime,
            })
            .collect())
    }

    fn read(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let key = path.trim_matches('/');
        let guard = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((bytes, _, _)) = guard.get(key) else {
            return Err(VfsError::NotFound(format!(
                "virtual_fs path not found: {key}"
            )));
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= bytes.len() || len == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(len).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<VirtualFsEntryMeta, VfsError> {
        if self.read_only {
            return Err(VfsError::ReadOnlyFs(
                "memory virtual_fs mount is read-only".to_owned(),
            ));
        }
        let key = path.trim_matches('/').to_owned();
        let etag = compute_etag(data);
        let now = unix_now_secs();
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), (data.to_vec(), etag.clone(), now));
        Ok(VirtualFsEntryMeta {
            path: key,
            size_bytes: data.len() as u64,
            etag,
            last_modified_unix_secs: now,
        })
    }

    fn delete(&self, path: &str) -> Result<(), VfsError> {
        if self.read_only {
            return Err(VfsError::ReadOnlyFs(
                "memory virtual_fs mount is read-only".to_owned(),
            ));
        }
        let key = path.trim_matches('/');
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        Ok(())
    }
}

type InFlightMultipartMap = BTreeMap<String, (String, BTreeMap<u32, Vec<u8>>)>;

/// Adapts any [`VirtualFsPlugin`] to [`VfsObjectStore`] so it mounts uniformly
/// across `MaboxVfsEngine`, FUSE, `FUSE-over-vsock`, `Dormant`, and `lisafs`.
#[derive(Debug)]
pub struct VirtualFsObjectStoreAdapter {
    plugin: Arc<dyn VirtualFsPlugin>,
    next_upload_seq: AtomicU64,
    in_flight_multiparts: Mutex<InFlightMultipartMap>,
}

impl VirtualFsObjectStoreAdapter {
    #[must_use]
    pub fn new(plugin: Arc<dyn VirtualFsPlugin>) -> Self {
        Self {
            plugin,
            next_upload_seq: AtomicU64::new(1),
            in_flight_multiparts: Mutex::new(BTreeMap::new()),
        }
    }

    /// Resolves a built-in `MountKind::VirtualFs` backend from configuration,
    /// enforcing fail-closed SSRF checks on any configured remote `endpoint`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::SsrfBlocked`] if a remote plugin endpoint targets
    /// a forbidden address, or [`VfsError::NotSupported`] for unregistered plugins.
    pub fn from_config(
        cfg: &VirtualFsMountConfig,
        read_only: bool,
        endpoint_policy: &OutboundEndpointPolicy,
    ) -> Result<Self, VfsError> {
        if let Some(ep) = cfg
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = validate_outbound_endpoint(ep, endpoint_policy)?;
        }
        match cfg.plugin_name.trim().to_ascii_lowercase().as_str() {
            "memory" | "mem" => Ok(Self::new(Arc::new(MemoryVirtualFsPlugin::from_config(
                cfg, read_only,
            )))),
            other => Err(VfsError::NotSupported(format!(
                "virtual_fs plugin {other:?} is not registered on this node (built-in: \"memory\")"
            ))),
        }
    }
}

/// Derives the [`ObjectStoreMountConfig`] for wrapping a `MountKind::VirtualFs`
/// mount inside [`crate::MaboxVfsEngine`] directly from `mount.read_only` /
/// `mount.write_mode` (zero extra plugin-specific permission knobs).
#[must_use]
pub fn virtual_fs_engine_config(
    mount: &MountSpec,
    cfg: &VirtualFsMountConfig,
) -> ObjectStoreMountConfig {
    let read_only = mount.read_only || mount.write_mode == MountWriteMode::ReadOnly;
    let permissions = if read_only {
        ObjectStorePermissions::default()
    } else {
        ObjectStorePermissions {
            allow_create: true,
            allow_overwrite: true,
            allow_delete: true,
            max_append_bytes: 0,
        }
    };
    ObjectStoreMountConfig {
        endpoint: cfg
            .endpoint
            .clone()
            .unwrap_or_else(|| format!("virtualfs://{}", cfg.plugin_name)),
        bucket: cfg.plugin_name.clone(),
        prefix: String::new(),
        permissions,
        sync_mode: VfsSyncMode::WriteThrough,
        ..ObjectStoreMountConfig::default()
    }
}

impl VfsObjectStore for VirtualFsObjectStoreAdapter {
    fn endpoint_id(&self) -> &str {
        self.plugin.plugin_id()
    }

    fn bucket_name(&self) -> &str {
        self.plugin.plugin_name()
    }

    fn requires_auth_gate(&self) -> bool {
        false
    }

    fn immutable_cas_digest(&self, key: &str) -> Option<String> {
        self.plugin.immutable_cas_digest(key)
    }

    fn verify_access(&self, _prefix: &str) -> Result<(), VfsError> {
        Ok(())
    }

    fn head_object(&self, key: &str) -> Result<Option<ObjectMeta>, VfsError> {
        Ok(self.plugin.stat(key)?.map(|m| ObjectMeta {
            key: m.path,
            size_bytes: m.size_bytes,
            etag: m.etag,
            last_modified_unix_secs: m.last_modified_unix_secs,
        }))
    }

    fn list_prefix(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        _continuation_token: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, VfsError> {
        let norm = prefix.trim_start_matches('/');
        let entries = self.plugin.list(norm)?;
        let mut objects = Vec::new();
        let mut common_prefixes = BTreeSet::new();

        for entry in entries {
            let Some(rest) = entry.path.strip_prefix(norm) else {
                continue;
            };
            if let Some(delim) = delimiter
                && let Some(pos) = rest.find(delim)
            {
                common_prefixes.insert(format!("{norm}{}{delim}", &rest[..pos]));
                continue;
            }
            objects.push(ObjectMeta {
                key: entry.path,
                size_bytes: entry.size_bytes,
                etag: entry.etag,
                last_modified_unix_secs: entry.last_modified_unix_secs,
            });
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

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ObjectMeta), VfsError> {
        let meta = self
            .head_object(key)?
            .ok_or_else(|| VfsError::NotFound(format!("virtual_fs entry not found: {key}")))?;
        let data = self.plugin.read(key, offset, len)?;
        Ok((data, meta))
    }

    fn put_object(
        &self,
        key: &str,
        data: &[u8],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        if let Some(expected) = if_match
            && let Some(existing) = self.plugin.stat(key)?
            && existing.etag != expected
        {
            return Err(VfsError::PreconditionFailed(format!(
                "virtual_fs If-Match failed on {key}"
            )));
        }
        let m = self.plugin.write(key, data)?;
        Ok(ObjectMeta {
            key: m.path,
            size_bytes: m.size_bytes,
            etag: m.etag,
            last_modified_unix_secs: m.last_modified_unix_secs,
        })
    }

    fn start_multipart(&self, key: &str) -> Result<MultipartUploadHandle, VfsError> {
        let seq = self.next_upload_seq.fetch_add(1, Ordering::Relaxed);
        let upload_id = format!("vfs-mp-{}-{seq}-{}", unix_now_secs(), key.len());
        self.in_flight_multiparts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(upload_id.clone(), (key.to_owned(), BTreeMap::new()));
        Ok(MultipartUploadHandle {
            key: key.to_owned(),
            upload_id,
        })
    }

    fn upload_part(
        &self,
        handle: &MultipartUploadHandle,
        part_number: u32,
        data: Vec<u8>,
    ) -> Result<UploadedPart, VfsError> {
        let etag = compute_etag(&data);
        let mut guard = self
            .in_flight_multiparts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .get_mut(&handle.upload_id)
            .ok_or_else(|| VfsError::NotFound("multipart upload handle not found".to_owned()))?;
        entry.1.insert(part_number, data);
        Ok(UploadedPart { part_number, etag })
    }

    fn complete_multipart(
        &self,
        handle: &MultipartUploadHandle,
        parts: &[UploadedPart],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        let (key, part_map) = self
            .in_flight_multiparts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.upload_id)
            .ok_or_else(|| VfsError::NotFound("multipart upload handle not found".to_owned()))?;
        let mut assembled = Vec::new();
        for p in parts {
            let chunk = part_map.get(&p.part_number).ok_or_else(|| {
                VfsError::InvalidInput(format!("missing multipart part {}", p.part_number))
            })?;
            assembled.extend_from_slice(chunk);
        }
        self.put_object(&key, &assembled, if_match)
    }

    fn abort_multipart(&self, handle: &MultipartUploadHandle) -> Result<(), VfsError> {
        self.in_flight_multiparts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.upload_id);
        Ok(())
    }

    fn copy_object(
        &self,
        src_key: &str,
        dst_key: &str,
        if_match_dst: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        let Some(src_meta) = self.plugin.stat(src_key)? else {
            return Err(VfsError::NotFound(format!(
                "virtual_fs copy source not found: {src_key}"
            )));
        };
        let len = usize::try_from(src_meta.size_bytes).unwrap_or(usize::MAX);
        let data = self.plugin.read(src_key, 0, len)?;
        self.put_object(dst_key, &data, if_match_dst)
    }

    fn delete_object(&self, key: &str, if_match: Option<&str>) -> Result<(), VfsError> {
        if let Some(expected) = if_match
            && let Some(existing) = self.plugin.stat(key)?
            && existing.etag != expected
        {
            return Err(VfsError::PreconditionFailed(format!(
                "virtual_fs If-Match failed on delete {key}"
            )));
        }
        self.plugin.delete(key)
    }
}

fn compute_etag(bytes: &[u8]) -> String {
    let mut ctx = Sha256Context::new(&SHA256);
    ctx.update(bytes);
    let digest = ctx.finish();
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use mabox_control::MountKind;

    use super::*;
    use crate::manager::SandboxVfsManager;

    #[test]
    fn virtual_fs_memory_plugin_mounts_via_manager_and_blocks_ssrf_endpoints() {
        let root = std::env::temp_dir().join(format!("mabox-vfs-plugin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mgr = SandboxVfsManager::new(&root, OutboundEndpointPolicy::default()).unwrap();

        // 1) SSRF endpoint on VirtualFs is blocked fail-closed.
        let bad_cfg = VirtualFsMountConfig {
            plugin_name: "memory".to_owned(),
            endpoint: Some("http://169.254.169.254/plugin".to_owned()),
            options: BTreeMap::new(),
        };
        assert!(matches!(
            VirtualFsObjectStoreAdapter::from_config(&bad_cfg, false, mgr.endpoint_policy()),
            Err(VfsError::SsrfBlocked(_))
        ));

        // 2) Built-in `memory` plugin attaches cleanly through SandboxVfsManager.
        let mount = MountSpec {
            name: "scratch".to_owned(),
            kind: MountKind::VirtualFs,
            source: String::new(),
            mount_path: "/mnt/virt".to_owned(),
            read_only: false,
            write_mode: MountWriteMode::ReadWrite,
            hide_paths: Vec::new(),
            object_store: None,
            oci_image: None,
            virtual_fs: Some(VirtualFsMountConfig {
                plugin_name: "memory".to_owned(),
                endpoint: None,
                options: BTreeMap::from([("seed.info.txt".to_owned(), "seeded".to_owned())]),
            }),
            volume: None,
        };
        mgr.attach_mount_spec(
            "sb-1",
            "tenant-1",
            1,
            &mount,
            &std::collections::HashMap::new(),
            false,
        )
        .unwrap();

        let (engine, rel) = mgr
            .resolve_mount_for_path("sb-1", "/mnt/virt/info.txt")
            .unwrap();
        assert_eq!(rel, "info.txt");
        assert_eq!(engine.direct_read_file(&rel, None).unwrap().0, b"seeded");

        engine.direct_write_file("agent.log", b"ok", false).unwrap();
        assert_eq!(engine.direct_read_file("agent.log", None).unwrap().0, b"ok");

        let _ = std::fs::remove_dir_all(&root);
    }
}
