//! Per-sandbox host-managed VFS mount manager (`SandboxVfsManager`, ADR-015).
//!
//! Coordinates active [`MaboxVfsEngine`] mounts across Dormant, L1 `crun`, and
//! L2 `gVisor` runtimes, providing:
//! - Longest-prefix path resolution (segment-boundary safe)
//! - Optional host `/dev/fuse` mountpoint preparation for container bind mounts
//! - Hot `attach` / `detach`
//! - `flush(fence_token)`, `diff`, `rollback`, `invalidate`
//! - Automatic `BarrierSync` flush on sandbox `Pause` and `Destroy`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use mabox_control::{
    MountKind, MountSpec, VfsDiffReport, VfsFlushReport, VfsInvalidateReport, VfsRollbackReport,
    VfsSyncMode, normalize_posix_mount_path,
};

use crate::VfsError;
use crate::backend::VfsObjectStore;
use crate::cache::{TenantReadCache, VfsCacheConfig};
use crate::engine::{MaboxVfsEngine, VfsEngineOptions};
use crate::host_fuse::HostFuseMount;
use crate::s3_backend::{ResolvedObjectCredentials, S3ObjectStore};
use crate::ssrf::OutboundEndpointPolicy;

/// Host bind-mount descriptor produced when preparing VFS mounts for an OCI
/// container (`crun` / `gVisor`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedHostVfsBind {
    pub mount_name: String,
    pub host_dir: PathBuf,
    pub guest_mount_path: String,
    pub read_only: bool,
}

#[derive(Debug)]
struct MountedVfsEntry {
    normalized_guest_path: String,
    engine: Arc<MaboxVfsEngine>,
    host_fuse: Option<HostFuseMount>,
    staging_dir: PathBuf,
}

/// Thread-safe node-wide coordinator for all host-managed VFS mounts.
#[derive(Debug)]
pub struct SandboxVfsManager {
    work_dir: PathBuf,
    read_cache: Arc<TenantReadCache>,
    endpoint_policy: OutboundEndpointPolicy,
    /// `sandbox_id -> (mount_name -> MountedVfsEntry)`.
    sandboxes: Mutex<HashMap<String, HashMap<String, MountedVfsEntry>>>,
}

impl SandboxVfsManager {
    /// Initializes a [`SandboxVfsManager`] rooted at `work_dir` (creating shared
    /// tenant-isolated `NVMe` chunk cache under `<work_dir>/read-cache`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if working directories cannot be created.
    pub fn new(
        work_dir: impl Into<PathBuf>,
        endpoint_policy: OutboundEndpointPolicy,
    ) -> Result<Self, VfsError> {
        let work_dir = work_dir.into();
        fs::create_dir_all(&work_dir)?;
        let read_cache = Arc::new(TenantReadCache::new(VfsCacheConfig::new(
            work_dir.join("read-cache"),
        ))?);
        Ok(Self {
            work_dir,
            read_cache,
            endpoint_policy,
            sandboxes: Mutex::new(HashMap::new()),
        })
    }

    /// Returns the shared tenant-isolated [`TenantReadCache`].
    #[must_use]
    pub const fn read_cache(&self) -> &Arc<TenantReadCache> {
        &self.read_cache
    }

    /// Returns the configured fail-closed outbound endpoint SSRF policy.
    #[must_use]
    pub const fn endpoint_policy(&self) -> &OutboundEndpointPolicy {
        &self.endpoint_policy
    }

    /// Registers a pre-built [`MaboxVfsEngine`] directly (used for in-memory
    /// backends, custom backends, and unit/integration tests).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::AlreadyExists`] if a mount with the same name or path
    /// is already attached to `sandbox_id`.
    pub fn register_engine(
        &self,
        sandbox_id: &str,
        engine: Arc<MaboxVfsEngine>,
        host_fuse: Option<HostFuseMount>,
    ) -> Result<(), VfsError> {
        let mount_name = engine.mount_name().to_owned();
        let normalized_guest_path = normalize_posix_mount_path(engine.mount_path());
        let staging_dir = self
            .work_dir
            .join("sandboxes")
            .join(sandbox_id)
            .join("staging")
            .join(&mount_name);

        let mut guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mounts = guard.entry(sandbox_id.to_owned()).or_default();
        if mounts.contains_key(&mount_name) {
            return Err(VfsError::AlreadyExists(format!(
                "mount {mount_name:?} already attached to sandbox {sandbox_id:?}"
            )));
        }
        if mounts
            .values()
            .any(|m| m.normalized_guest_path == normalized_guest_path)
        {
            return Err(VfsError::AlreadyExists(format!(
                "mount path {normalized_guest_path:?} already occupied on sandbox {sandbox_id:?}"
            )));
        }
        mounts.insert(
            mount_name,
            MountedVfsEntry {
                normalized_guest_path,
                engine,
                host_fuse,
                staging_dir,
            },
        );
        Ok(())
    }

    /// Attaches one [`MountSpec`] (`MountKind::ObjectStore`) to `sandbox_id`,
    /// optionally mounting a host `/dev/fuse` directory when `mount_host_fuse` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::SsrfBlocked`], [`VfsError::InvalidInput`],
    /// [`VfsError::PermissionDenied`], or [`VfsError::Io`].
    pub fn attach_mount_spec(
        &self,
        sandbox_id: &str,
        tenant_id: &str,
        fence_token: u64,
        mount: &MountSpec,
        secret_overrides: &HashMap<String, String>,
        mount_host_fuse: bool,
    ) -> Result<Option<PreparedHostVfsBind>, VfsError> {
        match mount.kind {
            MountKind::ObjectStore => {
                let cfg = mount.object_store.as_ref().ok_or_else(|| {
                    VfsError::InvalidInput(format!(
                        "mount {:?} of kind object_store is missing object_store config",
                        mount.name
                    ))
                })?;
                let creds = ResolvedObjectCredentials::resolve(
                    cfg.credential_ref.as_deref(),
                    secret_overrides,
                )?;
                let backend: Arc<dyn VfsObjectStore> =
                    Arc::new(S3ObjectStore::connect(cfg, &self.endpoint_policy, &creds)?);
                self.attach_object_store_with_backend(
                    sandbox_id,
                    tenant_id,
                    fence_token,
                    mount,
                    backend,
                    mount_host_fuse,
                )
            }
            MountKind::OciImage | MountKind::VirtualFs => Err(VfsError::NotSupported(format!(
                "mount {:?} kind {:?} backend activates in ADR-015 Phase 2/3",
                mount.name, mount.kind
            ))),
            _ => Ok(None),
        }
    }

    /// Attaches one `MountKind::ObjectStore` using an explicit [`VfsObjectStore`]
    /// backend implementation (supports both real [`S3ObjectStore`] and tests).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on invalid config, duplicate mount, or host FUSE mount failure.
    pub fn attach_object_store_with_backend(
        &self,
        sandbox_id: &str,
        tenant_id: &str,
        fence_token: u64,
        mount: &MountSpec,
        backend: Arc<dyn VfsObjectStore>,
        mount_host_fuse: bool,
    ) -> Result<Option<PreparedHostVfsBind>, VfsError> {
        let cfg = mount
            .object_store
            .clone()
            .ok_or_else(|| VfsError::InvalidInput("missing object_store config".into()))?;
        let staging_dir = self
            .work_dir
            .join("sandboxes")
            .join(sandbox_id)
            .join("staging")
            .join(&mount.name);
        let opts = VfsEngineOptions::new(
            &mount.name,
            tenant_id,
            &mount.mount_path,
            &staging_dir,
            fence_token,
            cfg.clone(),
        );
        let engine = Arc::new(MaboxVfsEngine::new(
            opts,
            backend,
            Arc::clone(&self.read_cache),
        )?);
        let read_only = mount.read_only || cfg.permissions.is_read_only();

        let (host_fuse, prepared_bind) = if mount_host_fuse {
            let host_dir = self
                .work_dir
                .join("sandboxes")
                .join(sandbox_id)
                .join("mnt")
                .join(&mount.name);
            let mounted = HostFuseMount::mount(Arc::clone(&engine), &host_dir)?;
            let bind = PreparedHostVfsBind {
                mount_name: mount.name.clone(),
                host_dir,
                guest_mount_path: normalize_posix_mount_path(&mount.mount_path),
                read_only,
            };
            (Some(mounted), Some(bind))
        } else {
            (None, None)
        };

        self.register_engine(sandbox_id, engine, host_fuse)?;
        Ok(prepared_bind)
    }

    /// Resolves `guest_path` against all VFS mounts attached to `sandbox_id`
    /// using segment-boundary-safe longest-prefix matching.
    ///
    /// Returns `(engine, mount_relative_path)` when matched, or `None` when
    /// `guest_path` belongs to the sandbox's normal rootfs.
    #[must_use]
    pub fn resolve_mount_for_path(
        &self,
        sandbox_id: &str,
        guest_path: &str,
    ) -> Option<(Arc<MaboxVfsEngine>, String)> {
        let normalized = normalize_posix_mount_path(guest_path);
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mounts = guard.get(sandbox_id)?;
        let mut best: Option<(usize, Arc<MaboxVfsEngine>, String)> = None;
        for entry in mounts.values() {
            let prefix = &entry.normalized_guest_path;
            let matched_rel = if normalized == *prefix {
                Some(String::new())
            } else {
                normalized
                    .strip_prefix(prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .map(ToOwned::to_owned)
            };
            if let Some(rel) = matched_rel
                && best
                    .as_ref()
                    .is_none_or(|(best_len, _, _)| prefix.len() > *best_len)
            {
                best = Some((prefix.len(), Arc::clone(&entry.engine), rel));
            }
        }
        best.map(|(_, eng, rel)| (eng, rel))
    }

    /// Returns the engine for `(sandbox_id, mount_name)`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if the sandbox or mount does not exist.
    pub fn get_engine(
        &self,
        sandbox_id: &str,
        mount_name: &str,
    ) -> Result<Arc<MaboxVfsEngine>, VfsError> {
        let guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(sandbox_id)
            .and_then(|m| m.get(mount_name))
            .map(|entry| Arc::clone(&entry.engine))
            .ok_or_else(|| {
                VfsError::NotFound(format!(
                    "VFS mount {mount_name:?} not found on sandbox {sandbox_id:?}"
                ))
            })
    }

    /// Updates the active fence token on every mount attached to `sandbox_id`.
    pub fn update_sandbox_fence(&self, sandbox_id: &str, new_fence_token: u64) {
        let engines: Vec<Arc<MaboxVfsEngine>> = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .get(sandbox_id)
                .map_or_default(|m| m.values().map(|e| Arc::clone(&e.engine)).collect())
        };
        for eng in engines {
            eng.update_fence_token(new_fence_token);
        }
    }

    /// Flushes one named mount using `fence_token`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::StaleFence`],
    /// [`VfsError::CommitGuardTripped`], or backend errors.
    pub fn flush_mount(
        &self,
        sandbox_id: &str,
        mount_name: &str,
        fence_token: u64,
    ) -> Result<VfsFlushReport, VfsError> {
        let engine = self.get_engine(sandbox_id, mount_name)?;
        engine.flush(fence_token)
    }

    /// Auto-flushes every `BarrierSync` mount attached to `sandbox_id` (invoked
    /// automatically before sandbox `Pause` and `Destroy`; ADR-015 §3.2).
    ///
    /// # Errors
    ///
    /// Returns the first flush error if any `BarrierSync` mount fails to commit.
    pub fn flush_all_barrier_mounts(
        &self,
        sandbox_id: &str,
        fence_token: u64,
    ) -> Result<Vec<VfsFlushReport>, VfsError> {
        let engines: Vec<Arc<MaboxVfsEngine>> = {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.get(sandbox_id).map_or_default(|m| {
                m.values()
                    .filter(|e| e.engine.config().sync_mode == VfsSyncMode::BarrierSync)
                    .map(|e| Arc::clone(&e.engine))
                    .collect()
            })
        };
        let mut reports = Vec::with_capacity(engines.len());
        for eng in engines {
            reports.push(eng.flush(fence_token)?);
        }
        Ok(reports)
    }

    /// Returns uncommitted staged mutations for `(sandbox_id, mount_name)`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if the mount does not exist.
    pub fn diff_mount(
        &self,
        sandbox_id: &str,
        mount_name: &str,
    ) -> Result<VfsDiffReport, VfsError> {
        Ok(self.get_engine(sandbox_id, mount_name)?.diff())
    }

    /// Discards uncommitted `BarrierSync` mutations for `(sandbox_id, mount_name)`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if the mount does not exist.
    pub fn rollback_mount(
        &self,
        sandbox_id: &str,
        mount_name: &str,
    ) -> Result<VfsRollbackReport, VfsError> {
        Ok(self.get_engine(sandbox_id, mount_name)?.rollback())
    }

    /// Evicts cached metadata & chunks for `(sandbox_id, mount_name)`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if the mount does not exist.
    pub fn invalidate_mount(
        &self,
        sandbox_id: &str,
        mount_name: &str,
        prefix: Option<&str>,
    ) -> Result<VfsInvalidateReport, VfsError> {
        Ok(self.get_engine(sandbox_id, mount_name)?.invalidate(prefix))
    }

    /// Detaches one named mount (auto-flushing `BarrierSync` first if dirty,
    /// unmounting host `/dev/fuse`, and cleaning staging files).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] or flush errors.
    pub fn detach_mount(
        &self,
        sandbox_id: &str,
        mount_name: &str,
        fence_token: u64,
    ) -> Result<(), VfsError> {
        let engine = self.get_engine(sandbox_id, mount_name)?;
        if engine.config().sync_mode == VfsSyncMode::BarrierSync {
            let _ = engine.flush(fence_token)?;
        }
        let removed = {
            let mut guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .get_mut(sandbox_id)
                .and_then(|mounts| mounts.remove(mount_name))
        };
        if let Some(entry) = removed {
            drop(entry.host_fuse);
            let _ = fs::remove_dir_all(&entry.staging_dir);
        }
        Ok(())
    }

    /// Tears down all VFS mounts for `sandbox_id` (best-effort auto-flush of
    /// `BarrierSync` mounts if `fence_token` is supplied, unmounting all host
    /// `/dev/fuse` mountpoints, and cleaning sandbox VFS work directories).
    pub fn teardown_sandbox(&self, sandbox_id: &str, fence_token: Option<u64>) {
        if let Some(token) = fence_token
            && let Err(err) = self.flush_all_barrier_mounts(sandbox_id, token)
        {
            tracing::warn!(
                sandbox_id,
                error = %err,
                "auto-flush of BarrierSync VFS mounts failed during sandbox teardown"
            );
        }
        let removed = {
            let mut guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.remove(sandbox_id)
        };
        if let Some(mounts) = removed {
            for (_, entry) in mounts {
                drop(entry.host_fuse);
                let _ = fs::remove_dir_all(&entry.staging_dir);
            }
        }
        let sb_dir = self.work_dir.join("sandboxes").join(sandbox_id);
        let _ = fs::remove_dir_all(sb_dir);
    }

    /// Returns the working directory root of this VFS manager.
    #[must_use]
    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::InMemoryObjectStore;
    use mabox_control::{ObjectStoreMountConfig, ObjectStorePermissions};

    #[test]
    fn longest_prefix_routing_and_lifecycle_work_across_mounts() {
        let dir = std::env::temp_dir().join(format!("mabox-vfs-mgr-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mgr = SandboxVfsManager::new(&dir, OutboundEndpointPolicy::default()).unwrap();

        let store_a = Arc::new(InMemoryObjectStore::new(
            "https://oss.example.com",
            "b-root",
        ));
        store_a.seed_object("root.txt", b"root".to_vec());
        let store_b = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b-sub"));
        store_b.seed_object("nested.txt", b"nested".to_vec());

        let m_root = MountSpec {
            name: "data".into(),
            mount_path: "/data".into(),
            kind: MountKind::ObjectStore,
            object_store: Some(ObjectStoreMountConfig {
                endpoint: "https://oss.example.com".into(),
                bucket: "b-root".into(),
                permissions: ObjectStorePermissions {
                    allow_create: true,
                    ..ObjectStorePermissions::default()
                },
                sync_mode: VfsSyncMode::BarrierSync,
                ..ObjectStoreMountConfig::default()
            }),
            ..MountSpec::default()
        };
        let m_sub = MountSpec {
            name: "data-sub".into(),
            mount_path: "/data/sub".into(),
            kind: MountKind::ObjectStore,
            object_store: Some(ObjectStoreMountConfig {
                endpoint: "https://oss.example.com".into(),
                bucket: "b-sub".into(),
                ..ObjectStoreMountConfig::default()
            }),
            ..MountSpec::default()
        };

        mgr.attach_object_store_with_backend("sb-1", "t1", 11, &m_root, store_a.clone(), false)
            .unwrap();
        mgr.attach_object_store_with_backend("sb-1", "t1", 11, &m_sub, store_b, false)
            .unwrap();

        // Longest prefix wins and segment boundaries are respected (`/data2` does NOT match `/data`).
        assert!(mgr.resolve_mount_for_path("sb-1", "/data2/foo").is_none());
        let (eng1, rel1) = mgr
            .resolve_mount_for_path("sb-1", "/data/root.txt")
            .unwrap();
        assert_eq!(eng1.mount_name(), "data");
        assert_eq!(rel1, "root.txt");

        let (eng2, rel2) = mgr
            .resolve_mount_for_path("sb-1", "/data/sub/nested.txt")
            .unwrap();
        assert_eq!(eng2.mount_name(), "data-sub");
        assert_eq!(rel2, "nested.txt");

        // BarrierSync write -> diff -> teardown auto-flushes to remote store!
        eng1.direct_write_file("out.txt", b"auto-flushed", false)
            .unwrap();
        assert_eq!(mgr.diff_mount("sb-1", "data").unwrap().creates, 1);
        assert!(store_a.get_raw("out.txt").is_none());

        mgr.teardown_sandbox("sb-1", Some(11));
        assert_eq!(store_a.get_raw("out.txt").unwrap(), b"auto-flushed");
        assert!(
            mgr.resolve_mount_for_path("sb-1", "/data/root.txt")
                .is_none()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
