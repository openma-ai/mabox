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
    MountKind, MountSpec, SharedNvmeCacheBudget, VfsDiffReport, VfsFlushReport,
    VfsInvalidateReport, VfsRollbackReport, VfsSyncMode, normalize_posix_mount_path,
};

use crate::VfsError;
use crate::backend::VfsObjectStore;
use crate::cache::{PeerChunkFetcher, PeerMetadataFetcher, TenantReadCache, VfsCacheConfig};
use crate::engine::{MaboxVfsEngine, VfsEngineOptions};
use crate::exchange::{
    ExchangeSinkVirtualFsPlugin, SealedPackVirtualFsPlugin, exchange_sink_engine_config,
    sealed_pack_engine_config,
};
use crate::host_fuse::HostFuseMount;
use crate::lisafs::LisafsUnixServer;
use crate::oci_backend::{OciVfsBackend, oci_mount_engine_config};
use crate::s3_backend::{ResolvedObjectCredentials, S3ObjectStore};
use crate::ssrf::OutboundEndpointPolicy;
use crate::virtual_fs::{VirtualFsObjectStoreAdapter, VirtualFsPlugin, virtual_fs_engine_config};

/// Host bind-mount descriptor produced when preparing VFS mounts for an OCI
/// container (`crun` / `gVisor`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedHostVfsBind {
    pub mount_name: String,
    pub host_dir: PathBuf,
    pub guest_mount_path: String,
    pub read_only: bool,
}

/// Direct `gVisor` `lisafs` Unix domain socket binding descriptor produced when
/// promoting VFS mounts to zero-FUSE-hop direct `lisafs` transport (Issue #101).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedLisafsMount {
    pub mount_name: String,
    pub guest_mount_path: String,
    pub socket_path: PathBuf,
    pub read_only: bool,
}

#[derive(Debug)]
struct MountedVfsEntry {
    normalized_guest_path: String,
    read_only: bool,
    engine: Arc<MaboxVfsEngine>,
    host_fuse: Option<HostFuseMount>,
    lisafs_server: Option<LisafsUnixServer>,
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
        Self::new_with_cache_config(work_dir, endpoint_policy, None)
    }

    /// Initializes a [`SandboxVfsManager`] whose [`TenantReadCache`] shares a
    /// unified host [`SharedNvmeCacheBudget`] with `mabox-storage::LayerStore`
    /// (Issue #85).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if working directories cannot be created.
    pub fn new_with_shared_nvme_budget(
        work_dir: impl Into<PathBuf>,
        endpoint_policy: OutboundEndpointPolicy,
        nvme_budget: Arc<SharedNvmeCacheBudget>,
    ) -> Result<Self, VfsError> {
        Self::new_with_cache_config(work_dir, endpoint_policy, Some(nvme_budget))
    }

    fn new_with_cache_config(
        work_dir: impl Into<PathBuf>,
        endpoint_policy: OutboundEndpointPolicy,
        nvme_budget: Option<Arc<SharedNvmeCacheBudget>>,
    ) -> Result<Self, VfsError> {
        let work_dir = work_dir.into();
        fs::create_dir_all(&work_dir)?;
        let mut cache_config = VfsCacheConfig::new(work_dir.join("read-cache"));
        if let Some(budget) = nvme_budget {
            cache_config = cache_config.with_shared_nvme_budget(budget);
        }
        let read_cache = Arc::new(TenantReadCache::new(cache_config)?);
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

    /// Attaches or clears an optional host-side [`PeerChunkFetcher`] on the
    /// shared [`TenantReadCache`] (`Local NVMe -> Same-Pool Peer NVMe -> OSS`).
    pub fn set_peer_chunk_fetcher(&self, fetcher: Option<Arc<dyn PeerChunkFetcher>>) {
        self.read_cache.set_peer_fetcher(fetcher);
    }

    /// Attaches or clears an optional same-AZ Tier-2 HRW [`PeerMetadataFetcher`]
    /// on the shared [`TenantReadCache`] (`Local RAM -> Tier-2 HRW Peer -> OSS`).
    pub fn set_peer_metadata_fetcher(&self, fetcher: Option<Arc<dyn PeerMetadataFetcher>>) {
        self.read_cache.set_peer_metadata_fetcher(fetcher);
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
        let read_only = engine.config().permissions.is_read_only();
        mounts.insert(
            mount_name,
            MountedVfsEntry {
                normalized_guest_path,
                read_only,
                engine,
                host_fuse,
                lisafs_server: None,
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
            MountKind::OciImage => {
                let cfg = mount.oci_image.as_ref().ok_or_else(|| {
                    VfsError::InvalidInput(format!(
                        "mount {:?} of kind oci_image is missing oci_image config",
                        mount.name
                    ))
                })?;
                let oci_cache_root = self.work_dir.join("oci-cache");
                let backend: Arc<dyn VfsObjectStore> = Arc::new(OciVfsBackend::open_image(
                    cfg,
                    &self.endpoint_policy,
                    &oci_cache_root,
                    secret_overrides,
                    None,
                )?);
                self.attach_engine_with_config(
                    sandbox_id,
                    tenant_id,
                    fence_token,
                    mount,
                    oci_mount_engine_config(cfg),
                    backend,
                    !cfg.ephemeral_cow,
                    mount_host_fuse,
                )
            }
            MountKind::VirtualFs => {
                let cfg = mount.virtual_fs.as_ref().ok_or_else(|| {
                    VfsError::InvalidInput(format!(
                        "mount {:?} of kind virtual_fs is missing virtual_fs config",
                        mount.name
                    ))
                })?;
                let read_only =
                    mount.read_only || mount.write_mode == mabox_control::MountWriteMode::ReadOnly;
                let backend: Arc<dyn VfsObjectStore> =
                    Arc::new(VirtualFsObjectStoreAdapter::from_config(
                        cfg,
                        read_only,
                        &self.endpoint_policy,
                    )?);
                self.attach_engine_with_config(
                    sandbox_id,
                    tenant_id,
                    fence_token,
                    mount,
                    virtual_fs_engine_config(mount, cfg),
                    backend,
                    read_only,
                    mount_host_fuse,
                )
            }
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
        let read_only = mount.read_only || cfg.permissions.is_read_only();
        self.attach_engine_with_config(
            sandbox_id,
            tenant_id,
            fence_token,
            mount,
            cfg,
            backend,
            read_only,
            mount_host_fuse,
        )
    }

    /// Attaches any host-side [`VirtualFsPlugin`] to `sandbox_id` with an
    /// explicit [`mabox_control::ObjectStoreMountConfig`] (zero credentials inside
    /// guests; inherits Dormant, host `/dev/fuse`, `FUSE-over-vsock`, and `lisafs`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on duplicate mount name/path or host FUSE error.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_virtual_fs_plugin(
        &self,
        sandbox_id: &str,
        tenant_id: &str,
        fence_token: u64,
        mount: &MountSpec,
        cfg: mabox_control::ObjectStoreMountConfig,
        plugin: Arc<dyn VirtualFsPlugin>,
        read_only: bool,
        mount_host_fuse: bool,
    ) -> Result<Option<PreparedHostVfsBind>, VfsError> {
        let backend: Arc<dyn VfsObjectStore> = Arc::new(VirtualFsObjectStoreAdapter::new(plugin));
        self.attach_engine_with_config(
            sandbox_id,
            tenant_id,
            fence_token,
            mount,
            cfg,
            backend,
            read_only,
            mount_host_fuse,
        )
    }

    /// Attaches a zero-credential [`ExchangeSinkVirtualFsPlugin`] to `sandbox_id`
    /// in either [`VfsSyncMode::WriteThrough`] or [`VfsSyncMode::BarrierSync`] mode.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on duplicate mount or host FUSE failure.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_exchange_sink(
        &self,
        sandbox_id: &str,
        tenant_id: &str,
        fence_token: u64,
        mount: &MountSpec,
        plugin: Arc<ExchangeSinkVirtualFsPlugin>,
        sync_mode: VfsSyncMode,
        mount_host_fuse: bool,
    ) -> Result<Option<PreparedHostVfsBind>, VfsError> {
        let cfg = exchange_sink_engine_config(mount, plugin.exchange_id(), sync_mode);
        self.attach_virtual_fs_plugin(
            sandbox_id,
            tenant_id,
            fence_token,
            mount,
            cfg,
            plugin,
            false,
            mount_host_fuse,
        )
    }

    /// Attaches a strictly read-only, zero-credential [`SealedPackVirtualFsPlugin`]
    /// to `sandbox_id`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] on duplicate mount or host FUSE failure.
    pub fn attach_sealed_pack(
        &self,
        sandbox_id: &str,
        tenant_id: &str,
        fence_token: u64,
        mount: &MountSpec,
        plugin: Arc<SealedPackVirtualFsPlugin>,
        mount_host_fuse: bool,
    ) -> Result<Option<PreparedHostVfsBind>, VfsError> {
        let cfg = sealed_pack_engine_config(mount, plugin.exchange_id());
        self.attach_virtual_fs_plugin(
            sandbox_id,
            tenant_id,
            fence_token,
            mount,
            cfg,
            plugin,
            true,
            mount_host_fuse,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_engine_with_config(
        &self,
        sandbox_id: &str,
        tenant_id: &str,
        fence_token: u64,
        mount: &MountSpec,
        cfg: mabox_control::ObjectStoreMountConfig,
        backend: Arc<dyn VfsObjectStore>,
        read_only: bool,
        mount_host_fuse: bool,
    ) -> Result<Option<PreparedHostVfsBind>, VfsError> {
        let normalized_guest_path = normalize_posix_mount_path(&mount.mount_path);
        // Validate duplicate mount name and path BEFORE creating staging dirs
        // or mounting a host `/dev/fuse` mountpoint.
        {
            let guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(mounts) = guard.get(sandbox_id) {
                if mounts.contains_key(&mount.name) {
                    return Err(VfsError::AlreadyExists(format!(
                        "mount {:?} already attached to sandbox {sandbox_id:?}",
                        mount.name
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
            }
        }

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
            cfg,
        );
        let engine = Arc::new(MaboxVfsEngine::new(
            opts,
            backend,
            Arc::clone(&self.read_cache),
        )?);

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
                guest_mount_path: normalized_guest_path,
                read_only,
            };
            (Some(mounted), Some(bind))
        } else {
            (None, None)
        };

        self.register_engine(sandbox_id, engine, host_fuse)?;
        if read_only
            && let Some(entry) = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(sandbox_id)
                .and_then(|mounts| mounts.get_mut(&mount.name))
        {
            entry.read_only = true;
        }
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

    /// Binds direct `gVisor` `lisafs` Unix domain sockets under `socket_dir` for
    /// all VFS mounts attached to `sandbox_id` (zero extra FUSE hop on L2; ADR-015 Phase 3).
    ///
    /// Returns structured [`PreparedLisafsMount`] descriptors sorted deterministically
    /// by `mount_name`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if socket creation fails or the host is non-Unix.
    pub fn bind_lisafs_mounts(
        &self,
        sandbox_id: &str,
        socket_dir: &Path,
    ) -> Result<Vec<PreparedLisafsMount>, VfsError> {
        let mut guard = self
            .sandboxes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(mounts) = guard.get_mut(sandbox_id) else {
            return Ok(Vec::new());
        };
        let mut bound = Vec::new();
        for (name, entry) in mounts.iter_mut() {
            let socket_path = if let Some(existing) = &entry.lisafs_server {
                existing.socket_path().to_path_buf()
            } else {
                let sock_path = socket_dir.join(format!("lisafs-{name}.sock"));
                let server = LisafsUnixServer::bind(Arc::clone(&entry.engine), &sock_path)?;
                let path = server.socket_path().to_path_buf();
                entry.lisafs_server = Some(server);
                path
            };
            bound.push(PreparedLisafsMount {
                mount_name: name.clone(),
                guest_mount_path: entry.normalized_guest_path.clone(),
                socket_path,
                read_only: entry.read_only,
            });
        }
        bound.sort_by(|a, b| a.mount_name.cmp(&b.mount_name));
        Ok(bound)
    }

    /// Binds direct `gVisor` `lisafs` Unix domain sockets under `socket_dir` for
    /// all VFS mounts attached to `sandbox_id` (zero extra FUSE hop on L2; ADR-015 Phase 3).
    ///
    /// Returns `(mount_name, guest_mount_path, socket_path)` tuples for each bound mount.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if socket creation fails or the host is non-Unix.
    pub fn bind_lisafs_sockets(
        &self,
        sandbox_id: &str,
        socket_dir: &Path,
    ) -> Result<Vec<(String, String, PathBuf)>, VfsError> {
        Ok(self
            .bind_lisafs_mounts(sandbox_id, socket_dir)?
            .into_iter()
            .map(|m| (m.mount_name, m.guest_mount_path, m.socket_path))
            .collect())
    }

    /// Auto-flushes every `BarrierSync` object-store mount attached to `sandbox_id`
    /// (invoked automatically before sandbox `Pause` and `Destroy`; ADR-015 §3.2).
    ///
    /// Ephemeral `CoW` OCI image overlays (`oci://`) are intentionally skipped
    /// because their writes are sandbox-ephemeral and never pushed to a registry.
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
                    .filter(|e| {
                        let cfg = e.engine.config();
                        cfg.sync_mode == VfsSyncMode::BarrierSync
                            && !cfg.endpoint.starts_with("oci://")
                    })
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

    /// Detaches one named mount (quiescing host `/dev/fuse` and `lisafs` first
    /// so no guest writes slip in, auto-flushing non-`oci://` `BarrierSync`
    /// mounts, and cleaning staging files).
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
        // Tear down guest transports BEFORE final `flush()` so no guest writes
        // can race between flush and unmount. Keep the mount registered until
        // flush succeeds so failed flushes remain inspectable via `/diff` or `/rollback`.
        let (engine, host_fuse, lisafs_server) = {
            let mut guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let entry = guard
                .get_mut(sandbox_id)
                .and_then(|mounts| mounts.get_mut(mount_name))
                .ok_or_else(|| {
                    VfsError::NotFound(format!(
                        "VFS mount {mount_name:?} not found on sandbox {sandbox_id:?}"
                    ))
                })?;
            (
                Arc::clone(&entry.engine),
                entry.host_fuse.take(),
                entry.lisafs_server.take(),
            )
        };
        drop(host_fuse);
        drop(lisafs_server);

        let cfg = engine.config();
        if cfg.sync_mode == VfsSyncMode::BarrierSync && !cfg.endpoint.starts_with("oci://") {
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
            drop(entry.lisafs_server);
            let _ = fs::remove_dir_all(&entry.staging_dir);
        }
        Ok(())
    }

    /// Tears down all VFS mounts for `sandbox_id` (quiescing host `/dev/fuse`
    /// and `lisafs` transports before best-effort auto-flush of `BarrierSync`
    /// mounts if `fence_token` is supplied, and cleaning sandbox VFS work directories).
    pub fn teardown_sandbox(&self, sandbox_id: &str, fence_token: Option<u64>) {
        // Stop guest transports before final flush so no concurrent writes slip in.
        let transports: Vec<(Option<HostFuseMount>, Option<LisafsUnixServer>)> = {
            let mut guard = self
                .sandboxes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.get_mut(sandbox_id).map_or_default(|mounts| {
                mounts
                    .values_mut()
                    .map(|entry| (entry.host_fuse.take(), entry.lisafs_server.take()))
                    .collect()
            })
        };
        drop(transports);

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
                drop(entry.lisafs_server);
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

    #[test]
    fn detach_skips_oci_barrier_flush_and_duplicate_attach_fails_cleanly() {
        let dir =
            std::env::temp_dir().join(format!("mabox-vfs-mgr-detach-oci-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mgr = SandboxVfsManager::new(&dir, OutboundEndpointPolicy::default()).unwrap();

        let oci_store = Arc::new(InMemoryObjectStore::new("oci://ghcr.io/org/img", "img"));
        let oci_mount = MountSpec {
            name: "oci-data".into(),
            mount_path: "/opt/model".into(),
            kind: MountKind::ObjectStore,
            object_store: Some(ObjectStoreMountConfig {
                endpoint: "oci://ghcr.io/org/img".into(),
                bucket: "img".into(),
                permissions: ObjectStorePermissions {
                    allow_create: true,
                    ..ObjectStorePermissions::default()
                },
                sync_mode: VfsSyncMode::BarrierSync,
                ..ObjectStoreMountConfig::default()
            }),
            ..MountSpec::default()
        };

        mgr.attach_object_store_with_backend(
            "sb-oci",
            "t1",
            10,
            &oci_mount,
            oci_store.clone(),
            false,
        )
        .unwrap();
        // Duplicate mount name is rejected before mounting.
        let dup = mgr.attach_object_store_with_backend(
            "sb-oci",
            "t1",
            10,
            &oci_mount,
            oci_store.clone(),
            false,
        );
        assert!(matches!(dup, Err(VfsError::AlreadyExists(_))));

        // Ephemeral CoW write staged in BarrierSync is NOT flushed to `oci://` on detach.
        let eng = mgr.get_engine("sb-oci", "oci-data").unwrap();
        eng.direct_write_file("scratch.tmp", b"ephemeral", false)
            .unwrap();
        mgr.detach_mount("sb-oci", "oci-data", 999).unwrap();
        assert!(oci_store.get_raw("scratch.tmp").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn bind_lisafs_mounts_preserves_read_only_order_and_reuses_sockets() {
        let dir = std::env::temp_dir().join(format!("mabox-vfs-mgr-lisafs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mgr = SandboxVfsManager::new(&dir, OutboundEndpointPolicy::default()).unwrap();

        let writable_store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "rw"));
        let readonly_store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "ro"));
        let writable_mount = MountSpec {
            name: "z-rw".into(),
            mount_path: "/mnt/rw".into(),
            kind: MountKind::ObjectStore,
            read_only: false,
            object_store: Some(ObjectStoreMountConfig {
                endpoint: "https://oss.example.com".into(),
                bucket: "rw".into(),
                permissions: ObjectStorePermissions {
                    allow_create: true,
                    ..ObjectStorePermissions::default()
                },
                ..ObjectStoreMountConfig::default()
            }),
            ..MountSpec::default()
        };
        let readonly_mount = MountSpec {
            name: "a-ro".into(),
            mount_path: "/mnt/ro".into(),
            kind: MountKind::ObjectStore,
            read_only: true,
            object_store: Some(ObjectStoreMountConfig {
                endpoint: "https://oss.example.com".into(),
                bucket: "ro".into(),
                permissions: ObjectStorePermissions {
                    allow_create: true,
                    ..ObjectStorePermissions::default()
                },
                ..ObjectStoreMountConfig::default()
            }),
            ..MountSpec::default()
        };

        mgr.attach_object_store_with_backend(
            "sb-l",
            "t1",
            1,
            &writable_mount,
            writable_store,
            false,
        )
        .unwrap();
        mgr.attach_object_store_with_backend(
            "sb-l",
            "t1",
            1,
            &readonly_mount,
            readonly_store,
            false,
        )
        .unwrap();

        let sock_dir = dir.join("lisafs");
        let mounts = mgr.bind_lisafs_mounts("sb-l", &sock_dir).unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].mount_name, "a-ro");
        assert_eq!(mounts[0].guest_mount_path, "/mnt/ro");
        assert!(mounts[0].read_only);
        assert!(mounts[0].socket_path.exists());
        assert_eq!(mounts[1].mount_name, "z-rw");
        assert_eq!(mounts[1].guest_mount_path, "/mnt/rw");
        assert!(!mounts[1].read_only);
        assert!(mounts[1].socket_path.exists());

        // Repeat bind reuses existing sockets and tuple helper matches identically.
        let tuples = mgr.bind_lisafs_sockets("sb-l", &sock_dir).unwrap();
        assert_eq!(tuples.len(), 2);
        assert_eq!(tuples[0].0, "a-ro");
        assert_eq!(tuples[0].1, "/mnt/ro");
        assert_eq!(tuples[0].2, mounts[0].socket_path);
        assert_eq!(tuples[1].0, "z-rw");
        assert_eq!(tuples[1].1, "/mnt/rw");
        assert_eq!(tuples[1].2, mounts[1].socket_path);

        // Unknown sandbox returns empty without error.
        assert_eq!(
            mgr.bind_lisafs_mounts("missing", &sock_dir).unwrap(),
            Vec::new()
        );

        let sock0 = mounts[0].socket_path.clone();
        mgr.teardown_sandbox("sb-l", None);
        assert!(!sock0.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
