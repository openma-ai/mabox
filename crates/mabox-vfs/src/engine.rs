//! Core host-managed VFS engine (`MaboxVfsEngine`, ADR-015).
//!
//! Implements:
//! - Virtual `InodeTable` bounded by `quotas.max_inodes` (`-ENOSPC`)
//! - Explicit default-deny [`mabox_control::ObjectStorePermissions`] (`-EROFS` / `-EACCES`)
//! - Strict ban on in-place random writes (`-EOPNOTSUPP`)
//! - Zero-disk streaming Multipart sequential writes (`8 MiB` default host buffer)
//! - User-controlled `max_append_bytes` for small-file `O_APPEND`
//! - Agent-friendly atomic-save `rename(session_tmp, existing_dst)`
//! - Dual sync modes: `WriteThrough` (default) and `BarrierSync` (`diff`,
//!   `rollback`, fenced `flush`, Commit Guard, `soft_delete_prefix`, `If-Match`)
//! - Four hard quotas mapped directly to POSIX `statfs` / `df`
//! - In-process direct file RPCs for zero-compute `Dormant` sandboxes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{
    MAX_OBJECT_KEY_BYTES, ObjectStoreMountConfig, VfsDiffEntry, VfsDiffKind, VfsDiffReport,
    VfsFlushReport, VfsInvalidateReport, VfsRollbackReport, VfsSyncMode,
};
use serde::{Deserialize, Serialize};

use crate::VfsError;
use crate::backend::{MultipartUploadHandle, ObjectMeta, UploadedPart, VfsObjectStore};
use crate::cache::{CachedMetadata, TenantChunkKey, TenantReadCache, hash_endpoint};

type PendingMultipartBatch = (String, Option<MultipartUploadHandle>, Vec<(u32, Vec<u8>)>);

/// Canonical FUSE root inode number.
pub const ROOT_INO: u64 = 1;
/// Default streaming Multipart part threshold (`8 MiB`, safely above S3's 5 MiB minimum).
pub const DEFAULT_STREAMING_PART_BYTES: usize = 8 * 1024 * 1024;
/// Logical block size reported by `statfs`.
pub const STATFS_BLOCK_SIZE: u32 = 4096;

/// POSIX file open flags normalized for [`MaboxVfsEngine::open_file`].
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
    pub exclusive: bool,
}

impl OpenFlags {
    /// Decodes Linux POSIX `O_*` flags into [`OpenFlags`].
    #[must_use]
    pub const fn from_posix(flags: u32) -> Self {
        const O_WRONLY: u32 = 1;
        const O_RDWR: u32 = 2;
        const O_CREAT: u32 = 0o100;
        const O_EXCL: u32 = 0o200;
        const O_TRUNC: u32 = 0o1000;
        const O_APPEND: u32 = 0o2000;
        let access = flags & 0b11;
        Self {
            read: access == 0 || access == O_RDWR,
            write: access == O_WRONLY || access == O_RDWR,
            create: (flags & O_CREAT) != 0,
            truncate: (flags & O_TRUNC) != 0,
            append: (flags & O_APPEND) != 0,
            exclusive: (flags & O_EXCL) != 0,
        }
    }

    /// Read-only open flags.
    #[must_use]
    pub const fn read_only() -> Self {
        Self {
            read: true,
            write: false,
            create: false,
            truncate: false,
            append: false,
            exclusive: false,
        }
    }
}

/// POSIX file/directory attributes returned by `getattr` / `lookup`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsAttr {
    pub ino: u64,
    pub size: u64,
    pub is_dir: bool,
    pub mode: u32,
    pub nlink: u32,
    pub mtime_secs: u64,
    pub etag: Option<String>,
}

/// Directory entry returned by `readdir` / `readdirplus`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsDirEntry {
    pub ino: u64,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// POSIX `statvfs` / `statfs` view reflecting active mount quotas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VfsStatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
}

/// Metadata returned when opening a file handle (including optional cached
/// local `NVMe` file path eligible for Linux 6.9+ `FUSE_PASSTHROUGH`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenFileResult {
    pub fh: u64,
    pub attr: VfsAttr,
    pub passthrough_backing_path: Option<PathBuf>,
}

/// Serializable entry in a persisted virtual `InodeTable` (`vfs_state.json`,
/// ADR-015 Phase 2) so open guest FDs survive Pause/Resume/Fork/Cross-Node Restore.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsInodeSnapshotEntry {
    pub ino: u64,
    pub rel_path: String,
    pub is_dir: bool,
    #[serde(default)]
    pub created_in_session: bool,
}

/// Serializable snapshot of one [`MaboxVfsEngine`]'s virtual inode mapping and
/// metadata for cross-node Firecracker checkpoint/restore (`vfs_state.json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VfsEngineSnapshot {
    pub mount_name: String,
    pub tenant_id: String,
    pub mount_path: String,
    pub config: ObjectStoreMountConfig,
    pub active_fence_token: u64,
    pub next_ino: u64,
    pub inodes: Vec<VfsInodeSnapshotEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_dirs: Vec<String>,
}

/// Initialization options for [`MaboxVfsEngine`].
#[derive(Clone, Debug)]
pub struct VfsEngineOptions {
    pub mount_name: String,
    pub tenant_id: String,
    pub mount_path: String,
    pub staging_dir: PathBuf,
    pub active_fence_token: u64,
    pub config: ObjectStoreMountConfig,
    /// Streaming Multipart chunk flush threshold (default `8 MiB`; overridable in tests).
    pub streaming_part_bytes: usize,
}

impl VfsEngineOptions {
    /// Creates standard engine options for one mounted object store.
    #[must_use]
    pub fn new(
        mount_name: impl Into<String>,
        tenant_id: impl Into<String>,
        mount_path: impl Into<String>,
        staging_dir: impl Into<PathBuf>,
        active_fence_token: u64,
        config: ObjectStoreMountConfig,
    ) -> Self {
        Self {
            mount_name: mount_name.into(),
            tenant_id: tenant_id.into(),
            mount_path: mount_path.into(),
            staging_dir: staging_dir.into(),
            active_fence_token,
            config,
            streaming_part_bytes: DEFAULT_STREAMING_PART_BYTES,
        }
    }
}

#[derive(Clone, Debug)]
struct InodeRecord {
    rel_path: String,
    is_dir: bool,
}

#[derive(Debug)]
enum StagedMutation {
    Write {
        kind: VfsDiffKind,
        staging_file: PathBuf,
        size_bytes: u64,
        base_etag: Option<String>,
        created_in_session: bool,
        mtime_secs: u64,
        mutation_seq: u64,
    },
    Delete {
        base_etag: Option<String>,
        mutation_seq: u64,
    },
}

impl StagedMutation {
    const fn mutation_seq(&self) -> u64 {
        match self {
            Self::Write { mutation_seq, .. } | Self::Delete { mutation_seq, .. } => *mutation_seq,
        }
    }
}

#[derive(Debug)]
enum OpenHandle {
    Read { rel_path: String },
    Write(Box<ActiveWriteHandle>),
}

#[derive(Debug)]
struct ActiveWriteHandle {
    rel_path: String,
    full_key: String,
    kind: VfsDiffKind,
    base_etag: Option<String>,
    created_in_session: bool,
    write_pos: u64,
    /// In `WriteThrough`: sliding memory buffer bounded by `streaming_part_bytes`.
    buffer: Vec<u8>,
    /// Bytes currently charged against `used_staging_bytes` for this open handle.
    charged_staging_bytes: u64,
    /// Active multipart upload handle once `WriteThrough` exceeds one part.
    multipart: Option<MultipartUploadHandle>,
    next_part_number: u32,
    uploaded_parts: Vec<UploadedPart>,
    /// Serializes per-handle streaming MPU uploads and `finalize_handle` so
    /// `finalize_handle` always waits for any in-flight `start_multipart` / `upload_part`.
    upload_lock: Arc<Mutex<()>>,
    /// In `BarrierSync`: isolated staging file path on local host disk.
    staging_file: Option<PathBuf>,
    finalized: bool,
    failed: bool,
}

#[derive(Debug)]
struct EngineState {
    next_ino: u64,
    next_fh: u64,
    next_mutation_seq: u64,
    ino_to_node: HashMap<u64, InodeRecord>,
    path_to_ino: HashMap<String, u64>,
    /// Paths created by this sandbox session (eligible for agent atomic-save
    /// `rename(.tmp, dst)` without requiring `allow_delete`).
    session_created_paths: HashSet<String>,
    /// Local virtual empty directories created via `mkdir`.
    local_dirs: BTreeSet<String>,
    /// Active open file handles (`fh -> OpenHandle`).
    handles: HashMap<u64, OpenHandle>,
    /// Uncommitted `BarrierSync` mutations (`rel_path -> StagedMutation`).
    staged: BTreeMap<String, StagedMutation>,
    /// Total bytes currently held in open write buffers + `BarrierSync` staging.
    used_staging_bytes: u64,
    /// Recent remote upload completion timestamps for `max_uploads_per_minute`.
    upload_timestamps: VecDeque<Instant>,
    /// Authoritative pure Sans-I/O mount fence state (`VfsFenceFsm`, `INV-S7`).
    fence: mabox_control::fsm::vfs::VfsFenceState,
    /// Whether this mount's backend access has been verified for private cache reads.
    auth_verified: bool,
    /// Peak in-memory buffer observed (useful for streaming telemetry/tests).
    peak_write_buffer_bytes: usize,
}

impl EngineState {
    fn step_fence(&mut self, event: mabox_control::fsm::vfs::VfsFenceEvent) {
        if let Ok(outcome) =
            <mabox_control::fsm::vfs::VfsFenceFsm as mabox_control::fsm::PureStateMachine>::step(
                &self.fence,
                &event,
            )
        {
            assert!(
                <mabox_control::fsm::vfs::VfsFenceFsm as mabox_control::fsm::PureStateMachine>::check_invariants(
                    &outcome.state
                )
                .is_ok(),
                "VfsFenceFsm violated FenceTokenMonotonic after {event:?}"
            );
            self.fence = outcome.state;
        }
    }

    fn ensure_not_fenced(&self) -> Result<(), VfsError> {
        self.fence.check_active().map_err(|err| match err {
            mabox_control::fsm::vfs::VfsFsmError::FencedOut { expected }
            | mabox_control::fsm::vfs::VfsFsmError::StaleFence { expected, .. } => {
                VfsError::StaleFence {
                    expected,
                    actual: 0,
                }
            }
            mabox_control::fsm::vfs::VfsFsmError::NothingStaged => VfsError::StaleFence {
                expected: self.fence.active_fence_token,
                actual: 0,
            },
        })
    }

    fn ensure_fence_token(&self, incoming: u64) -> Result<(), VfsError> {
        self.fence.check_token(incoming).map_err(|err| match err {
            mabox_control::fsm::vfs::VfsFsmError::FencedOut { expected }
            | mabox_control::fsm::vfs::VfsFsmError::StaleFence { expected, .. } => {
                VfsError::StaleFence {
                    expected,
                    actual: incoming,
                }
            }
            mabox_control::fsm::vfs::VfsFsmError::NothingStaged => VfsError::StaleFence {
                expected: self.fence.active_fence_token,
                actual: incoming,
            },
        })
    }
}

/// Host-managed VFS engine backing Dormant direct RPCs, L1 `crun`, L2 `gVisor`,
/// and (in Phase 2) L3 Firecracker `FUSE-over-vsock`.
pub struct MaboxVfsEngine {
    options: VfsEngineOptions,
    endpoint_hash: String,
    normalized_prefix: String,
    backend: Arc<dyn VfsObjectStore>,
    cache: Arc<TenantReadCache>,
    next_stage_seq: AtomicU64,
    /// Serializes concurrent `BarrierSync::flush()` calls (always acquired before `state`).
    flush_lock: Mutex<()>,
    state: Mutex<EngineState>,
}

impl std::fmt::Debug for MaboxVfsEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaboxVfsEngine")
            .field("mount_name", &self.options.mount_name)
            .field("tenant_id", &self.options.tenant_id)
            .field("mount_path", &self.options.mount_path)
            .field("bucket", &self.options.config.bucket)
            .finish_non_exhaustive()
    }
}

impl MaboxVfsEngine {
    /// Creates a new [`MaboxVfsEngine`] over `backend` and shared `cache`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if the staging directory cannot be initialized.
    pub fn new(
        options: VfsEngineOptions,
        backend: Arc<dyn VfsObjectStore>,
        cache: Arc<TenantReadCache>,
    ) -> Result<Self, VfsError> {
        fs::create_dir_all(&options.staging_dir)?;
        let endpoint_hash = match options
            .config
            .credential_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(cred_ref) => hash_endpoint(&format!("{}|cred:{cred_ref}", backend.endpoint_id())),
            None => hash_endpoint(backend.endpoint_id()),
        };
        let normalized_prefix = normalize_prefix(&options.config.prefix);

        let mut ino_to_node = HashMap::new();
        let mut path_to_ino = HashMap::new();
        ino_to_node.insert(
            ROOT_INO,
            InodeRecord {
                rel_path: String::new(),
                is_dir: true,
            },
        );
        path_to_ino.insert(String::new(), ROOT_INO);

        let active_fence_token = options.active_fence_token;
        Ok(Self {
            options,
            endpoint_hash,
            normalized_prefix,
            backend,
            cache,
            next_stage_seq: AtomicU64::new(1),
            flush_lock: Mutex::new(()),
            state: Mutex::new(EngineState {
                next_ino: ROOT_INO + 1,
                next_fh: 1,
                next_mutation_seq: 1,
                ino_to_node,
                path_to_ino,
                session_created_paths: HashSet::new(),
                local_dirs: BTreeSet::new(),
                handles: HashMap::new(),
                staged: BTreeMap::new(),
                used_staging_bytes: 0,
                upload_timestamps: VecDeque::new(),
                fence: mabox_control::fsm::vfs::VfsFenceState::new(active_fence_token),
                auth_verified: false,
                peak_write_buffer_bytes: 0,
            }),
        })
    }

    /// Mount identifier (`MountSpec::name`).
    #[must_use]
    pub fn mount_name(&self) -> &str {
        &self.options.mount_name
    }

    /// Guest mount path (`MountSpec::mount_path`).
    #[must_use]
    pub fn mount_path(&self) -> &str {
        &self.options.mount_path
    }

    /// Active mount configuration.
    #[must_use]
    pub const fn config(&self) -> &ObjectStoreMountConfig {
        &self.options.config
    }

    /// Captures a deterministic [`VfsEngineSnapshot`] of the virtual inode table
    /// and local virtual directories for `vfs_state.json` checkpoint/restore.
    #[must_use]
    pub fn snapshot_state(&self) -> VfsEngineSnapshot {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut inodes: Vec<VfsInodeSnapshotEntry> = guard
            .ino_to_node
            .iter()
            .map(|(&ino, rec)| VfsInodeSnapshotEntry {
                ino,
                rel_path: rec.rel_path.clone(),
                is_dir: rec.is_dir,
                created_in_session: guard.session_created_paths.contains(&rec.rel_path),
            })
            .collect();
        inodes.sort_by_key(|e| e.ino);
        VfsEngineSnapshot {
            mount_name: self.options.mount_name.clone(),
            tenant_id: self.options.tenant_id.clone(),
            mount_path: self.options.mount_path.clone(),
            config: self.options.config.clone(),
            active_fence_token: guard.fence.active_fence_token,
            next_ino: guard.next_ino,
            inodes,
            local_dirs: guard.local_dirs.iter().cloned().collect(),
        }
    }

    /// Reconstructs a [`MaboxVfsEngine`] from a persisted [`VfsEngineSnapshot`]
    /// so every surviving guest inode number resolves identically after restore.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if `staging_dir` cannot be initialized.
    pub fn restore_from_snapshot(
        snapshot: VfsEngineSnapshot,
        staging_dir: impl Into<PathBuf>,
        backend: Arc<dyn VfsObjectStore>,
        cache: Arc<TenantReadCache>,
    ) -> Result<Self, VfsError> {
        let opts = VfsEngineOptions::new(
            snapshot.mount_name,
            snapshot.tenant_id,
            snapshot.mount_path,
            staging_dir,
            snapshot.active_fence_token,
            snapshot.config,
        );
        let engine = Self::new(opts, backend, cache)?;
        {
            let mut guard = engine.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.ino_to_node.clear();
            guard.path_to_ino.clear();
            guard.session_created_paths.clear();
            guard.local_dirs.clear();
            let mut max_entry_ino = ROOT_INO;
            for entry in snapshot.inodes {
                max_entry_ino = max_entry_ino.max(entry.ino);
                guard.path_to_ino.insert(entry.rel_path.clone(), entry.ino);
                if entry.created_in_session {
                    guard.session_created_paths.insert(entry.rel_path.clone());
                }
                guard.ino_to_node.insert(
                    entry.ino,
                    InodeRecord {
                        rel_path: entry.rel_path,
                        is_dir: entry.is_dir,
                    },
                );
            }
            guard.next_ino = snapshot
                .next_ino
                .max(max_entry_ino.saturating_add(1))
                .max(ROOT_INO + 1);
            if let std::collections::hash_map::Entry::Vacant(vacant) =
                guard.ino_to_node.entry(ROOT_INO)
            {
                vacant.insert(InodeRecord {
                    rel_path: String::new(),
                    is_dir: true,
                });
                guard.path_to_ino.insert(String::new(), ROOT_INO);
            }
            for dir in snapshot.local_dirs {
                guard.local_dirs.insert(dir);
            }
        }
        Ok(engine)
    }

    /// Creates an O(1) `CoW` fork of this engine for a child Firecracker VM
    /// sharing the immutable read cache and backend while preserving every live
    /// inode number and giving the child an isolated staging directory and fence.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::Io`] if `child_staging_dir` cannot be initialized.
    pub fn fork_cow(
        &self,
        child_staging_dir: impl Into<PathBuf>,
        child_fence_token: u64,
    ) -> Result<Self, VfsError> {
        let mut snap = self.snapshot_state();
        snap.active_fence_token = child_fence_token;
        let forked = Self::restore_from_snapshot(
            snap,
            child_staging_dir,
            Arc::clone(&self.backend),
            Arc::clone(&self.cache),
        )?;
        Ok(forked)
    }

    /// Updates the active fence token monotonically (e.g. after sandbox resume / wake).
    ///
    /// Stale or regressive tokens are ignored: while fenced out, only a strictly
    /// newer token (`new_fence_token > active_fence_token`) can clear `fenced_out`.
    pub fn update_fence_token(&self, new_fence_token: u64) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.step_fence(mabox_control::fsm::vfs::VfsFenceEvent::UpdateFence {
            new_fence: new_fence_token,
        });
    }

    /// Marks this mount as fenced out so subsequent remote writes fail with
    /// [`VfsError::StaleFence`] (`-EACCES`).
    pub fn fence_out(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.step_fence(mabox_control::fsm::vfs::VfsFenceEvent::FenceOut);
    }

    /// Returns the peak in-memory write buffer size observed across streaming writes.
    #[must_use]
    pub fn peak_write_buffer_bytes(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peak_write_buffer_bytes
    }

    /// Verifies backend credentials once per engine (auth gate for private tenant read cache).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::PermissionDenied`] or [`VfsError::BackendIo`].
    pub fn ensure_authorized(&self) -> Result<(), VfsError> {
        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.auth_verified {
                return Ok(());
            }
        }
        if self.backend.requires_auth_gate() {
            self.backend.verify_access(&self.normalized_prefix)?;
            self.cache.mark_prefix_scope_authorized(
                &self.options.tenant_id,
                &self.endpoint_hash,
                self.backend.bucket_name(),
                &self.normalized_prefix,
            );
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.auth_verified = true;
        Ok(())
    }

    fn full_key(&self, rel_path: &str) -> Result<String, VfsError> {
        let clean = normalize_rel_path(rel_path)?;
        let full = if self.normalized_prefix.is_empty() {
            clean
        } else if clean.is_empty() {
            self.normalized_prefix.clone()
        } else {
            format!("{}{clean}", self.normalized_prefix)
        };
        if full.len() > MAX_OBJECT_KEY_BYTES {
            return Err(VfsError::NameTooLong(format!(
                "object key length {} exceeds maximum {MAX_OBJECT_KEY_BYTES} bytes",
                full.len()
            )));
        }
        Ok(full)
    }

    fn check_not_read_only(&self) -> Result<(), VfsError> {
        if self.options.config.permissions.is_read_only() {
            return Err(VfsError::ReadOnlyFs(format!(
                "mount {:?} is strictly read-only (all ObjectStorePermissions disabled)",
                self.options.mount_name
            )));
        }
        Ok(())
    }

    fn check_not_fenced(&self) -> Result<(), VfsError> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ensure_not_fenced()
    }

    fn reclaim_inode_locked(guard: &mut EngineState, rel_path: &str) {
        if rel_path.is_empty() {
            return;
        }
        let has_open_handle = guard.handles.values().any(|h| match h {
            OpenHandle::Read { rel_path: p } => p == rel_path,
            OpenHandle::Write(w) => w.rel_path == rel_path,
        });
        if has_open_handle {
            return;
        }
        if let Some(ino) = guard.path_to_ino.remove(rel_path)
            && ino != ROOT_INO
        {
            guard.ino_to_node.remove(&ino);
        }
    }

    fn update_inodes_on_rename_locked(
        &self,
        guard: &mut EngineState,
        src_rel: &str,
        dst_rel: &str,
    ) -> Result<(), VfsError> {
        Self::reclaim_inode_locked(guard, dst_rel);
        let src_has_open = guard.handles.values().any(|h| match h {
            OpenHandle::Read { rel_path: p } => p == src_rel,
            OpenHandle::Write(w) => w.rel_path == src_rel,
        });
        if !src_has_open
            && let Some(src_ino) = guard.path_to_ino.remove(src_rel)
            && src_ino != ROOT_INO
        {
            if let Some(rec) = guard.ino_to_node.get_mut(&src_ino) {
                dst_rel.clone_into(&mut rec.rel_path);
                rec.is_dir = false;
            }
            guard.path_to_ino.insert(dst_rel.to_owned(), src_ino);
            return Ok(());
        }
        let _ = self.ensure_inode_locked(guard, dst_rel, false)?;
        Ok(())
    }

    fn next_mutation_seq_locked(guard: &mut EngineState) -> u64 {
        let seq = guard.next_mutation_seq;
        guard.next_mutation_seq = guard.next_mutation_seq.saturating_add(1);
        seq
    }

    fn ensure_inode_locked(
        &self,
        guard: &mut EngineState,
        rel_path: &str,
        is_dir: bool,
    ) -> Result<u64, VfsError> {
        if let Some(&ino) = guard.path_to_ino.get(rel_path) {
            if let Some(rec) = guard.ino_to_node.get_mut(&ino) {
                rec.is_dir = is_dir;
            }
            return Ok(ino);
        }
        let current_count = u64::try_from(guard.ino_to_node.len()).unwrap_or(u64::MAX);
        if current_count >= self.options.config.quotas.max_inodes {
            return Err(VfsError::NoSpace(format!(
                "inode quota exceeded ({current_count} >= {})",
                self.options.config.quotas.max_inodes
            )));
        }
        let ino = guard.next_ino;
        guard.next_ino = guard.next_ino.saturating_add(1);
        guard.path_to_ino.insert(rel_path.to_owned(), ino);
        guard.ino_to_node.insert(
            ino,
            InodeRecord {
                rel_path: rel_path.to_owned(),
                is_dir,
            },
        );
        Ok(ino)
    }

    /// Resolves an inode number back to its mount-relative path.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if the inode is unknown.
    pub fn path_for_inode(&self, ino: u64) -> Result<String, VfsError> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .ino_to_node
            .get(&ino)
            .map(|rec| rec.rel_path.clone())
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))
    }

    /// Looks up child `name` under directory `parent_ino`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::NotADirectory`], or backend/quota errors.
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<VfsAttr, VfsError> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err(VfsError::InvalidInput(format!(
                "invalid directory entry name {name:?}"
            )));
        }
        let parent_path = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let parent = guard
                .ino_to_node
                .get(&parent_ino)
                .ok_or_else(|| VfsError::NotFound(format!("parent inode {parent_ino}")))?;
            if !parent.is_dir {
                return Err(VfsError::NotADirectory(parent.rel_path.clone()));
            }
            parent.rel_path.clone()
        };
        let child_rel = join_rel(&parent_path, name);
        self.getattr_by_path(&child_rel)
    }

    /// Fetches POSIX attributes for `ino`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] or backend errors.
    pub fn getattr(&self, ino: u64) -> Result<VfsAttr, VfsError> {
        let rel_path = self.path_for_inode(ino)?;
        self.getattr_by_path(&rel_path)
    }

    /// Fetches POSIX attributes for a mount-relative path.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::NameTooLong`], or backend errors.
    #[allow(clippy::too_many_lines)]
    pub fn getattr_by_path(&self, raw_rel_path: &str) -> Result<VfsAttr, VfsError> {
        let rel_path = normalize_rel_path(raw_rel_path)?;
        if rel_path.is_empty() {
            return Ok(VfsAttr {
                ino: ROOT_INO,
                size: 0,
                is_dir: true,
                mode: 0o040_755,
                nlink: 2,
                mtime_secs: 0,
                etag: None,
            });
        }
        let full_key = self.full_key(&rel_path)?;

        // 1) Check in-progress or staged mutations and local virtual directories first.
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(staged) = guard.staged.get(&rel_path) {
                return match staged {
                    StagedMutation::Delete { .. } => Err(VfsError::NotFound(rel_path)),
                    StagedMutation::Write {
                        size_bytes,
                        mtime_secs,
                        base_etag,
                        ..
                    } => {
                        let size = *size_bytes;
                        let mtime = *mtime_secs;
                        let etag = base_etag.clone();
                        let ino = self.ensure_inode_locked(&mut guard, &rel_path, false)?;
                        Ok(VfsAttr {
                            ino,
                            size,
                            is_dir: false,
                            mode: 0o100_644,
                            nlink: 1,
                            mtime_secs: mtime,
                            etag,
                        })
                    }
                };
            }
            // If an active write handle is currently open on this path, report its live size.
            if let Some(live_size) = guard.handles.values().find_map(|h| match h {
                OpenHandle::Write(w) if w.rel_path == rel_path && !w.failed => Some(w.write_pos),
                _ => None,
            }) {
                let ino = self.ensure_inode_locked(&mut guard, &rel_path, false)?;
                return Ok(VfsAttr {
                    ino,
                    size: live_size,
                    is_dir: false,
                    mode: 0o100_644,
                    nlink: 1,
                    mtime_secs: unix_now_secs(),
                    etag: None,
                });
            }
            if guard.local_dirs.contains(&rel_path)
                || Self::has_staged_descendant_locked(&guard, &rel_path)
            {
                let ino = self.ensure_inode_locked(&mut guard, &rel_path, true)?;
                return Ok(VfsAttr {
                    ino,
                    size: 0,
                    is_dir: true,
                    mode: 0o040_755,
                    nlink: 2,
                    mtime_secs: 0,
                    etag: None,
                });
            }
        }

        self.ensure_authorized()?;

        // 2) Check metadata / negative dentry cache honoring per-mount `cache_ttl_ms`
        // (`0` always revalidates with remote OSS while retaining ETag-verified NVMe chunk hits).
        if let Some(cached) = self.cache.get_metadata_with_ttl(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            &full_key,
            Duration::from_millis(self.options.config.cache_ttl_ms),
        ) {
            return match cached {
                CachedMetadata::Negative => Err(VfsError::NotFound(rel_path)),
                CachedMetadata::Directory => {
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let ino = self.ensure_inode_locked(&mut guard, &rel_path, true)?;
                    Ok(VfsAttr {
                        ino,
                        size: 0,
                        is_dir: true,
                        mode: 0o040_755,
                        nlink: 2,
                        mtime_secs: 0,
                        etag: None,
                    })
                }
                CachedMetadata::Object {
                    size_bytes,
                    etag,
                    mtime_secs,
                } => {
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let ino = self.ensure_inode_locked(&mut guard, &rel_path, false)?;
                    Ok(VfsAttr {
                        ino,
                        size: size_bytes,
                        is_dir: false,
                        mode: 0o100_644,
                        nlink: 1,
                        mtime_secs,
                        etag: Some(etag),
                    })
                }
            };
        }

        // 3) Query remote object store. Wild-bucket rule: directory wins over
        // same-name file deterministically (ADR-015 §4.1).
        let dir_prefix = format!("{full_key}/");
        let dir_probe = self.backend.list_prefix(&dir_prefix, Some("/"), None, 1)?;
        let is_remote_dir = !dir_probe.objects.is_empty() || !dir_probe.common_prefixes.is_empty();
        let file_meta = self.backend.head_object(&full_key)?;

        if is_remote_dir {
            if file_meta.is_some() {
                tracing::warn!(
                    mount = %self.options.mount_name,
                    key = %full_key,
                    "wild-bucket collision: both file and directory prefix exist; directory wins"
                );
            }
            self.cache.put_metadata(
                &self.options.tenant_id,
                &self.endpoint_hash,
                self.backend.bucket_name(),
                &full_key,
                CachedMetadata::Directory,
            );
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let ino = self.ensure_inode_locked(&mut guard, &rel_path, true)?;
            return Ok(VfsAttr {
                ino,
                size: 0,
                is_dir: true,
                mode: 0o040_755,
                nlink: 2,
                mtime_secs: 0,
                etag: None,
            });
        }

        if let Some(meta) = file_meta {
            self.cache.put_metadata(
                &self.options.tenant_id,
                &self.endpoint_hash,
                self.backend.bucket_name(),
                &full_key,
                CachedMetadata::Object {
                    size_bytes: meta.size_bytes,
                    etag: meta.etag.clone(),
                    mtime_secs: meta.last_modified_unix_secs,
                },
            );
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let ino = self.ensure_inode_locked(&mut guard, &rel_path, false)?;
            return Ok(VfsAttr {
                ino,
                size: meta.size_bytes,
                is_dir: false,
                mode: 0o100_644,
                nlink: 1,
                mtime_secs: meta.last_modified_unix_secs,
                etag: Some(meta.etag),
            });
        }

        // Cache negative dentry to prevent repeated 404 HEAD storms.
        self.cache.put_metadata(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            &full_key,
            CachedMetadata::Negative,
        );
        Err(VfsError::NotFound(rel_path))
    }

    fn has_staged_descendant_locked(guard: &EngineState, dir_rel: &str) -> bool {
        let prefix = format!("{dir_rel}/");
        guard.staged.iter().any(|(path, mutation)| {
            path.starts_with(&prefix) && matches!(mutation, StagedMutation::Write { .. })
        }) || guard.local_dirs.iter().any(|d| d.starts_with(&prefix))
    }

    /// Lists merged directory entries at `dir_ino` (paginated remote
    /// `CommonPrefixes` + objects merged with local staged writes/deletes).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::NotADirectory`], or backend/quota errors.
    pub fn readdir(&self, dir_ino: u64) -> Result<Vec<VfsDirEntry>, VfsError> {
        let rel_path = self.path_for_inode(dir_ino)?;
        self.readdir_by_path(&rel_path)
    }

    /// Lists merged directory entries at mount-relative path `raw_rel_path`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::NotADirectory`], or backend/quota errors.
    #[allow(clippy::too_many_lines)]
    pub fn readdir_by_path(&self, raw_rel_path: &str) -> Result<Vec<VfsDirEntry>, VfsError> {
        let rel_path = normalize_rel_path(raw_rel_path)?;
        if !rel_path.is_empty() {
            let attr = self.getattr_by_path(&rel_path)?;
            if !attr.is_dir {
                return Err(VfsError::NotADirectory(rel_path));
            }
        }
        self.ensure_authorized()?;

        let list_prefix = if rel_path.is_empty() {
            self.normalized_prefix.clone()
        } else {
            format!("{}/", self.full_key(&rel_path)?)
        };

        // Paginate across all remote pages.
        let mut entries_map: BTreeMap<String, (bool, u64, Option<ObjectMeta>)> = BTreeMap::new();
        let mut continuation: Option<String> = None;
        loop {
            let page =
                self.backend
                    .list_prefix(&list_prefix, Some("/"), continuation.as_deref(), 1000)?;
            for obj in page.objects {
                if obj.key == list_prefix {
                    continue;
                }
                let Some(name) = obj.key.strip_prefix(&list_prefix) else {
                    continue;
                };
                if name.is_empty() || name.contains('/') {
                    continue;
                }
                entries_map
                    .entry(name.to_owned())
                    .or_insert((false, obj.size_bytes, Some(obj)));
            }
            for cp in page.common_prefixes {
                let Some(rest) = cp.strip_prefix(&list_prefix) else {
                    continue;
                };
                let name = rest.trim_end_matches('/');
                if name.is_empty() || name.contains('/') {
                    continue;
                }
                // Wild-bucket rule: directory overrides same-name file.
                if let Some((was_dir, _, _)) = entries_map.get(name)
                    && !was_dir
                {
                    tracing::warn!(
                        mount = %self.options.mount_name,
                        entry = %name,
                        "wild-bucket collision during readdir: directory overrides file"
                    );
                }
                entries_map.insert(name.to_owned(), (true, 0, None));
            }
            if let Some(next_tok) = page.next_continuation_token {
                continuation = Some(next_tok);
            } else {
                break;
            }
        }

        // Overlay local directories and BarrierSync staged creates/overwrites/deletes.
        let child_prefix = if rel_path.is_empty() {
            String::new()
        } else {
            format!("{rel_path}/")
        };
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for local_dir in &guard.local_dirs {
            if let Some(rest) = local_dir.strip_prefix(&child_prefix)
                && !rest.is_empty()
            {
                let first = rest.split('/').next().unwrap_or("");
                if !first.is_empty() {
                    entries_map.insert(first.to_owned(), (true, 0, None));
                }
            }
        }
        for (staged_path, mutation) in &guard.staged {
            let Some(rest) = staged_path.strip_prefix(&child_prefix) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            if let Some((subdir, _)) = rest.split_once('/') {
                if matches!(mutation, StagedMutation::Write { .. }) {
                    entries_map.insert(subdir.to_owned(), (true, 0, None));
                }
                continue;
            }
            match mutation {
                StagedMutation::Write { size_bytes, .. } => {
                    entries_map.insert(rest.to_owned(), (false, *size_bytes, None));
                }
                StagedMutation::Delete { .. } => {
                    entries_map.remove(rest);
                }
            }
        }

        let mut out = Vec::with_capacity(entries_map.len());
        for (name, (is_dir, size_bytes, maybe_meta)) in entries_map {
            let child_rel = join_rel(&rel_path, &name);
            let ino = self.ensure_inode_locked(&mut guard, &child_rel, is_dir)?;
            if let Some(meta) = maybe_meta {
                self.cache.put_metadata(
                    &self.options.tenant_id,
                    &self.endpoint_hash,
                    self.backend.bucket_name(),
                    &meta.key,
                    CachedMetadata::Object {
                        size_bytes: meta.size_bytes,
                        etag: meta.etag,
                        mtime_secs: meta.last_modified_unix_secs,
                    },
                );
            }
            out.push(VfsDirEntry {
                ino,
                name,
                is_dir,
                size_bytes,
                mode: if is_dir { 0o040_755 } else { 0o100_644 },
            });
        }
        Ok(out)
    }

    /// Opens an existing or newly created file according to [`mabox_control::ObjectStorePermissions`]
    /// and returns a handle id + attributes.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`VfsError::ReadOnlyFs`] (`-EROFS`) when all write permissions are disabled
    /// - [`VfsError::PermissionDenied`] (`-EACCES`) when `allow_create` or `allow_overwrite` is disabled
    /// - [`VfsError::NotSupported`] (`-EOPNOTSUPP`) on in-place random write open or disallowed `O_APPEND`
    /// - [`VfsError::DiskQuota`] (`-EDQUOT`) on `max_dirty_files` / `max_pending_uploads` / rate limit
    /// - [`VfsError::NoSpace`] (`-ENOSPC`) on `max_inodes` / `max_staging_bytes`.
    #[allow(clippy::too_many_lines)]
    pub fn open_file(
        &self,
        raw_rel_path: &str,
        flags: OpenFlags,
    ) -> Result<OpenFileResult, VfsError> {
        let rel_path = normalize_rel_path(raw_rel_path)?;
        if rel_path.is_empty() {
            return Err(VfsError::IsADirectory("/".into()));
        }
        let full_key = self.full_key(&rel_path)?;

        if !flags.write {
            let attr = self.getattr_by_path(&rel_path)?;
            if attr.is_dir {
                return Err(VfsError::IsADirectory(rel_path));
            }
            let passthrough_backing_path = self.try_passthrough_path(&rel_path, &full_key, &attr);
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let fh = guard.next_fh;
            guard.next_fh = guard.next_fh.saturating_add(1);
            guard.handles.insert(fh, OpenHandle::Read { rel_path });
            return Ok(OpenFileResult {
                fh,
                attr,
                passthrough_backing_path,
            });
        }

        // Mutating open path.
        self.check_not_read_only()?;
        self.ensure_authorized()?;

        let existing = match self.getattr_by_path(&rel_path) {
            Ok(attr) => {
                if attr.is_dir {
                    return Err(VfsError::IsADirectory(rel_path));
                }
                Some(attr)
            }
            Err(VfsError::NotFound(_)) => None,
            Err(err) => return Err(err),
        };

        let (existing_session_created, existing_uncommitted_create, staged_delete_etag) = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let in_session = guard.session_created_paths.contains(&rel_path);
            let uncommitted_create = matches!(
                guard.staged.get(&rel_path),
                Some(StagedMutation::Write {
                    kind: VfsDiffKind::Create,
                    created_in_session: true,
                    ..
                })
            );
            let del_etag = match guard.staged.get(&rel_path) {
                Some(StagedMutation::Delete { base_etag, .. }) => Some(base_etag.clone()),
                _ => None,
            };
            (in_session, uncommitted_create, del_etag)
        };

        let perms = self.options.config.permissions;
        let (kind, base_etag, created_in_session, preload_bytes) = match existing {
            None => {
                if !flags.create {
                    return Err(VfsError::NotFound(rel_path));
                }
                if let Some(del_etag) = staged_delete_etag {
                    if !perms.allow_overwrite {
                        return Err(VfsError::PermissionDenied(format!(
                            "mount {:?} forbids overwriting deleted remote file {:?} (allow_overwrite=false)",
                            self.options.mount_name, rel_path
                        )));
                    }
                    (VfsDiffKind::Overwrite, del_etag, false, Vec::new())
                } else {
                    if !perms.allow_create {
                        return Err(VfsError::PermissionDenied(format!(
                            "mount {:?} forbids creating new files (allow_create=false)",
                            self.options.mount_name
                        )));
                    }
                    (VfsDiffKind::Create, None, true, Vec::new())
                }
            }
            Some(attr) => {
                if flags.create && flags.exclusive {
                    return Err(VfsError::AlreadyExists(rel_path));
                }
                if flags.truncate {
                    if !perms.allow_overwrite {
                        return Err(VfsError::PermissionDenied(format!(
                            "mount {:?} forbids overwriting existing file {:?} (allow_overwrite=false)",
                            self.options.mount_name, rel_path
                        )));
                    }
                    if existing_uncommitted_create {
                        (VfsDiffKind::Create, None, true, Vec::new())
                    } else {
                        (
                            VfsDiffKind::Overwrite,
                            attr.etag,
                            existing_session_created,
                            Vec::new(),
                        )
                    }
                } else if flags.append {
                    if perms.max_append_bytes == 0 {
                        return Err(VfsError::NotSupported(format!(
                            "O_APPEND is disabled on mount {:?} (set permissions.max_append_bytes > 0 to enable small-file append)",
                            self.options.mount_name
                        )));
                    }
                    if attr.size > perms.max_append_bytes {
                        return Err(VfsError::NotSupported(format!(
                            "O_APPEND refused for {:?}: existing size {} exceeds max_append_bytes {}",
                            rel_path, attr.size, perms.max_append_bytes
                        )));
                    }
                    let existing_data = self.read_full_bytes(&rel_path)?;
                    if existing_uncommitted_create {
                        (VfsDiffKind::Create, None, true, existing_data)
                    } else {
                        (
                            VfsDiffKind::Append,
                            attr.etag,
                            existing_session_created,
                            existing_data,
                        )
                    }
                } else if attr.size == 0 && perms.allow_overwrite {
                    if existing_uncommitted_create {
                        (VfsDiffKind::Create, None, true, Vec::new())
                    } else {
                        (
                            VfsDiffKind::Overwrite,
                            attr.etag,
                            existing_session_created,
                            Vec::new(),
                        )
                    }
                } else {
                    return Err(VfsError::NotSupported(format!(
                        "in-place random write to existing object {rel_path:?} is forbidden on ObjectStore mounts; use O_TRUNC full overwrite or sandbox local rootfs"
                    )));
                }
            }
        };

        let preload_len = u64::try_from(preload_bytes.len()).unwrap_or(u64::MAX);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ensure_not_fenced()?;

        // Enforce `max_pending_uploads` (concurrent active write handles).
        let active_writers = guard
            .handles
            .values()
            .filter(|h| matches!(h, OpenHandle::Write(w) if !w.finalized))
            .count();
        if active_writers >= self.options.config.quotas.max_pending_uploads as usize {
            return Err(VfsError::DiskQuota(format!(
                "max_pending_uploads quota reached ({active_writers} >= {})",
                self.options.config.quotas.max_pending_uploads
            )));
        }

        // Enforce `max_uploads_per_minute` sliding rate cap when configured.
        if let Some(rpm) = self.options.config.quotas.max_uploads_per_minute {
            let cutoff = Instant::now().checked_sub(Duration::from_secs(60));
            if let Some(cutoff) = cutoff {
                while guard.upload_timestamps.front().is_some_and(|t| *t < cutoff) {
                    guard.upload_timestamps.pop_front();
                }
            }
            if guard.upload_timestamps.len() >= rpm as usize {
                return Err(VfsError::DiskQuota(format!(
                    "max_uploads_per_minute rate limit reached ({rpm}/min)"
                )));
            }
        }

        // Enforce `max_dirty_files` in BarrierSync mode.
        if self.options.config.sync_mode == VfsSyncMode::BarrierSync
            && !guard.staged.contains_key(&rel_path)
            && u64::try_from(guard.staged.len()).unwrap_or(u64::MAX)
                >= self.options.config.quotas.max_dirty_files
        {
            return Err(VfsError::DiskQuota(format!(
                "max_dirty_files quota exceeded ({} >= {})",
                guard.staged.len(),
                self.options.config.quotas.max_dirty_files
            )));
        }

        // Enforce `max_staging_bytes` for preloaded append bytes.
        if guard.used_staging_bytes.saturating_add(preload_len)
            > self.options.config.quotas.max_staging_bytes
        {
            return Err(VfsError::NoSpace(format!(
                "max_staging_bytes quota exceeded ({} + {} > {})",
                guard.used_staging_bytes, preload_len, self.options.config.quotas.max_staging_bytes
            )));
        }

        let ino = self.ensure_inode_locked(&mut guard, &rel_path, false)?;
        let fh = guard.next_fh;
        guard.next_fh = guard.next_fh.saturating_add(1);

        let (staging_file, buffer) = if self.options.config.sync_mode == VfsSyncMode::BarrierSync {
            let seq = self.next_stage_seq.fetch_add(1, Ordering::Relaxed);
            let path = self.options.staging_dir.join(format!("stage-{seq}.bin"));
            fs::write(&path, &preload_bytes)?;
            (Some(path), Vec::new())
        } else {
            (None, preload_bytes)
        };
        guard.used_staging_bytes = guard.used_staging_bytes.saturating_add(preload_len);
        guard.peak_write_buffer_bytes = guard.peak_write_buffer_bytes.max(buffer.len());

        guard.handles.insert(
            fh,
            OpenHandle::Write(Box::new(ActiveWriteHandle {
                rel_path,
                full_key,
                kind,
                base_etag,
                created_in_session,
                write_pos: preload_len,
                buffer,
                charged_staging_bytes: preload_len,
                multipart: None,
                next_part_number: 1,
                uploaded_parts: Vec::new(),
                upload_lock: Arc::new(Mutex::new(())),
                staging_file,
                finalized: false,
                failed: false,
            })),
        );

        Ok(OpenFileResult {
            fh,
            attr: VfsAttr {
                ino,
                size: preload_len,
                is_dir: false,
                mode: 0o100_644,
                nlink: 1,
                mtime_secs: unix_now_secs(),
                etag: None,
            },
            passthrough_backing_path: None,
        })
    }

    fn try_passthrough_path(
        &self,
        rel_path: &str,
        full_key: &str,
        attr: &VfsAttr,
    ) -> Option<PathBuf> {
        // Only single-chunk immutable remote objects qualify for direct chunk passthrough.
        if attr.size == 0
            || attr.size > u64::try_from(self.cache.chunk_size_bytes()).unwrap_or(u64::MAX)
        {
            return None;
        }
        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.staged.contains_key(rel_path) {
                return None;
            }
        }
        let etag = attr.etag.as_deref()?;
        let chunk_key = TenantChunkKey {
            tenant_id: self.options.tenant_id.clone(),
            endpoint_hash: self.endpoint_hash.clone(),
            bucket: self.backend.bucket_name().to_owned(),
            object_key: full_key.to_owned(),
            etag: etag.to_owned(),
            chunk_idx: 0,
        };
        self.cache
            .chunk_path_if_authorized(&chunk_key, self.backend.requires_auth_gate())
    }

    /// Reads bytes from an open file handle `fh` at `offset` (served from
    /// staging if uncommitted, else tenant-isolated `NVMe` 256 KiB chunk cache,
    /// else remote `Range-GET`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::InvalidInput`], or backend I/O errors.
    pub fn read(&self, fh: u64, offset: u64, size: usize) -> Result<Vec<u8>, VfsError> {
        let rel_path = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.handles.get(&fh) {
                Some(OpenHandle::Read { rel_path }) => rel_path.clone(),
                Some(OpenHandle::Write(w)) => w.rel_path.clone(),
                None => return Err(VfsError::InvalidInput(format!("unknown file handle {fh}"))),
            }
        };
        self.read_range_by_path(&rel_path, offset, size)
    }

    /// Reads `[offset, offset + size)` from `raw_rel_path` via staging or
    /// tenant-isolated 256 KiB `NVMe` chunk cache.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] or backend I/O errors.
    pub fn read_range_by_path(
        &self,
        raw_rel_path: &str,
        offset: u64,
        size: usize,
    ) -> Result<Vec<u8>, VfsError> {
        if size == 0 {
            return Ok(Vec::new());
        }
        let rel_path = normalize_rel_path(raw_rel_path)?;

        // 1) Serve uncommitted BarrierSync staged files directly from staging disk.
        let staged_path = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.staged.get(&rel_path) {
                Some(StagedMutation::Delete { .. }) => return Err(VfsError::NotFound(rel_path)),
                Some(StagedMutation::Write { staging_file, .. }) => Some(staging_file.clone()),
                None => None,
            }
        };
        if let Some(file_path) = staged_path {
            let mut file = File::open(&file_path)?;
            let total = file.metadata()?.len();
            if offset >= total {
                return Ok(Vec::new());
            }
            file.seek(SeekFrom::Start(offset))?;
            let to_read = usize::try_from((total - offset).min(size as u64)).unwrap_or(size);
            let mut buf = vec![0_u8; to_read];
            file.read_exact(&mut buf)?;
            return Ok(buf);
        }

        // 2) Serve remote object through tenant-isolated 256 KiB chunk cache.
        let attr = self.getattr_by_path(&rel_path)?;
        if attr.is_dir {
            return Err(VfsError::IsADirectory(rel_path));
        }
        if offset >= attr.size {
            return Ok(Vec::new());
        }
        let full_key = self.full_key(&rel_path)?;
        let chunk_size = u64::try_from(self.cache.chunk_size_bytes()).unwrap_or(256 * 1024);
        let max_readable = (attr.size - offset).min(u64::try_from(size).unwrap_or(u64::MAX));
        let end_exclusive = offset.saturating_add(max_readable);
        let etag = attr.etag.clone().unwrap_or_default();
        let require_auth = self.backend.requires_auth_gate();

        let mut out =
            Vec::with_capacity(usize::try_from(max_readable).unwrap_or(0).min(256 * 1024));
        let mut cursor = offset;
        while cursor < end_exclusive {
            let chunk_idx = cursor / chunk_size;
            let chunk_start = chunk_idx * chunk_size;
            let chunk_key = TenantChunkKey {
                tenant_id: self.options.tenant_id.clone(),
                endpoint_hash: self.endpoint_hash.clone(),
                bucket: self.backend.bucket_name().to_owned(),
                object_key: full_key.clone(),
                etag: etag.clone(),
                chunk_idx,
            };
            let chunk_bytes = if let Some(hit) = self.cache.get_chunk(&chunk_key, require_auth) {
                hit
            } else {
                let fetch_len = usize::try_from((attr.size - chunk_start).min(chunk_size))
                    .unwrap_or(self.cache.chunk_size_bytes());
                let (fetched, meta) = self.backend.get_range(&full_key, chunk_start, fetch_len)?;
                let store_key = if !meta.etag.is_empty() && meta.etag != etag {
                    TenantChunkKey {
                        etag: meta.etag,
                        ..chunk_key
                    }
                } else {
                    chunk_key
                };
                let _ = self.cache.put_chunk(&store_key, &fetched);
                fetched
            };
            let in_chunk_start = usize::try_from(cursor - chunk_start).unwrap_or(0);
            if in_chunk_start >= chunk_bytes.len() {
                break;
            }
            let remaining = usize::try_from(end_exclusive - cursor).unwrap_or(0);
            let copy_len = remaining.min(chunk_bytes.len() - in_chunk_start);
            out.extend_from_slice(&chunk_bytes[in_chunk_start..in_chunk_start + copy_len]);
            cursor = cursor.saturating_add(u64::try_from(copy_len).unwrap_or(0));
        }
        Ok(out)
    }

    fn read_full_bytes(&self, rel_path: &str) -> Result<Vec<u8>, VfsError> {
        let attr = self.getattr_by_path(rel_path)?;
        let len = usize::try_from(attr.size).unwrap_or(usize::MAX);
        self.read_range_by_path(rel_path, 0, len)
    }

    /// Writes sequential bytes to an open writable file handle `fh`.
    ///
    /// Strictly rejects non-sequential random write offsets (`offset != write_pos`)
    /// with [`VfsError::NotSupported`] (`-EOPNOTSUPP`). In `WriteThrough` mode,
    /// streams `streaming_part_bytes` chunks immediately to Multipart Upload so
    /// host memory and disk remain bounded even for multi-GB writes.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotSupported`] (`-EOPNOTSUPP`), [`VfsError::NoSpace`]
    /// (`-ENOSPC`), [`VfsError::BackendIo`] (`-EIO`), or [`VfsError::InvalidInput`].
    #[allow(clippy::too_many_lines)]
    pub fn write(&self, fh: u64, offset: u64, data: &[u8]) -> Result<usize, VfsError> {
        if data.is_empty() {
            return Ok(0);
        }
        let add_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let part_threshold = self.options.streaming_part_bytes.max(1);

        // Serialize per-handle MPU uploads and `finalize_handle` (lock order:
        // `upload_lock` -> `self.state`).
        let upload_lock = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.handles.get(&fh) {
                Some(OpenHandle::Write(w)) => Arc::clone(&w.upload_lock),
                Some(OpenHandle::Read { .. }) => {
                    return Err(VfsError::PermissionDenied(
                        "handle was opened read-only".into(),
                    ));
                }
                None => return Err(VfsError::InvalidInput(format!("unknown file handle {fh}"))),
            }
        };
        let _upload_guard = upload_lock.lock().unwrap_or_else(PoisonError::into_inner);

        // Step 1: Validate sequential offset, quotas, and buffer/stage locally.
        let mut flush_batch: Option<PendingMultipartBatch> = None;
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.ensure_not_fenced()?;
            let used_before = guard.used_staging_bytes;
            let Some(handle) = guard.handles.get_mut(&fh) else {
                return Err(VfsError::InvalidInput(format!("unknown file handle {fh}")));
            };
            let OpenHandle::Write(writer) = handle else {
                return Err(VfsError::PermissionDenied(
                    "handle was opened read-only".into(),
                ));
            };
            if writer.failed {
                return Err(VfsError::BackendIo(
                    "write handle previously failed and cannot accept further writes".into(),
                ));
            }
            if writer.finalized {
                return Err(VfsError::NotSupported(
                    "cannot write to an already-finalized handle on an ObjectStore mount; open a new handle instead".into(),
                ));
            }
            if offset != writer.write_pos {
                let expected_pos = writer.write_pos;
                let abort_mpu = writer.multipart.take();
                writer.failed = true;
                drop(guard);
                if let Some(mpu) = abort_mpu {
                    let _ = self.backend.abort_multipart(&mpu);
                }
                return Err(VfsError::NotSupported(format!(
                    "non-sequential random write at offset {offset} (expected {expected_pos}) is forbidden on ObjectStore mounts"
                )));
            }
            if writer.kind == VfsDiffKind::Append
                && writer.write_pos.saturating_add(add_bytes)
                    > self.options.config.permissions.max_append_bytes
            {
                return Err(VfsError::NotSupported(format!(
                    "append write exceeds max_append_bytes ({})",
                    self.options.config.permissions.max_append_bytes
                )));
            }
            if used_before.saturating_add(add_bytes) > self.options.config.quotas.max_staging_bytes
            {
                return Err(VfsError::NoSpace(format!(
                    "max_staging_bytes quota exceeded ({used_before} + {add_bytes} > {})",
                    self.options.config.quotas.max_staging_bytes
                )));
            }

            if let Some(staging_path) = &writer.staging_file {
                let mut f = OpenOptions::new().append(true).open(staging_path)?;
                f.write_all(data)?;
                writer.write_pos = writer.write_pos.saturating_add(add_bytes);
                writer.charged_staging_bytes =
                    writer.charged_staging_bytes.saturating_add(add_bytes);
                guard.used_staging_bytes = guard.used_staging_bytes.saturating_add(add_bytes);
                return Ok(data.len());
            }

            // WriteThrough mode: append into bounded sliding buffer and drain
            // ALL full `part_threshold` chunks for streaming multipart upload.
            writer.buffer.extend_from_slice(data);
            writer.write_pos = writer.write_pos.saturating_add(add_bytes);
            writer.charged_staging_bytes = writer.charged_staging_bytes.saturating_add(add_bytes);
            let buf_len = writer.buffer.len();
            let mut drained_parts = Vec::new();
            while writer.buffer.len() >= part_threshold {
                let drained: Vec<u8> = writer.buffer.drain(..part_threshold).collect();
                let part_num = writer.next_part_number;
                writer.next_part_number = writer.next_part_number.saturating_add(1);
                drained_parts.push((part_num, drained));
            }
            if !drained_parts.is_empty() {
                flush_batch = Some((
                    writer.full_key.clone(),
                    writer.multipart.clone(),
                    drained_parts,
                ));
            }
            guard.used_staging_bytes = guard.used_staging_bytes.saturating_add(add_bytes);
            guard.peak_write_buffer_bytes = guard.peak_write_buffer_bytes.max(buf_len);
        }

        // Step 2: Stream drained parts sequentially to remote OSS while holding
        // `upload_lock` (blocking concurrent writes or `finalize_handle` on this fh).
        if let Some((full_key, existing_mpu, parts_to_upload)) = flush_batch {
            let mpu = match existing_mpu {
                Some(m) => m,
                None => match self.backend.start_multipart(&full_key) {
                    Ok(m) => m,
                    Err(err) => {
                        self.mark_write_handle_failed(fh);
                        return Err(err);
                    }
                },
            };
            let mut newly_uploaded = Vec::with_capacity(parts_to_upload.len());
            let mut uploaded_bytes = 0_u64;
            for (part_num, chunk) in parts_to_upload {
                let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                match self.backend.upload_part(&mpu, part_num, chunk) {
                    Ok(part) => {
                        newly_uploaded.push(part);
                        uploaded_bytes = uploaded_bytes.saturating_add(chunk_len);
                    }
                    Err(err) => {
                        let _ = self.backend.abort_multipart(&mpu);
                        self.mark_write_handle_failed(fh);
                        return Err(err);
                    }
                }
            }
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(OpenHandle::Write(writer)) = guard.handles.get_mut(&fh) {
                writer.multipart = Some(mpu);
                writer.uploaded_parts.extend(newly_uploaded);
                let release = writer.charged_staging_bytes.min(uploaded_bytes);
                writer.charged_staging_bytes = writer.charged_staging_bytes.saturating_sub(release);
                guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(release);
            }
        }

        Ok(data.len())
    }

    fn mark_write_handle_failed(&self, fh: u64) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut release = 0_u64;
        if let Some(OpenHandle::Write(writer)) = guard.handles.get_mut(&fh) {
            writer.failed = true;
            writer.buffer.clear();
            release = writer.charged_staging_bytes;
            writer.charged_staging_bytes = 0;
        }
        guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(release);
    }

    /// Flushes and commits an open file handle (idempotent if called by both
    /// `FUSE_FLUSH` / `FUSE_FSYNC` and `FUSE_RELEASE`).
    ///
    /// In `WriteThrough` mode, completes the upload and returns remote errors
    /// directly (`-EIO` on network outage, `-EACCES` on stale fence).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::BackendIo`], [`VfsError::StaleFence`], or [`VfsError::PreconditionFailed`].
    #[allow(clippy::too_many_lines)]
    pub fn finalize_handle(&self, fh: u64, remove_handle: bool) -> Result<(), VfsError> {
        enum PendingCommit {
            WriteThroughSingle {
                rel_path: String,
                full_key: String,
                data: Vec<u8>,
                if_match: Option<String>,
                created_in_session: bool,
                charged: u64,
            },
            WriteThroughMultipart {
                rel_path: String,
                full_key: String,
                mpu: MultipartUploadHandle,
                tail: Vec<u8>,
                next_part: u32,
                parts: Vec<UploadedPart>,
                if_match: Option<String>,
                created_in_session: bool,
                charged: u64,
            },
        }

        // Wait for any in-flight streaming MPU upload on `fh` before inspecting
        // or finalizing the write handle (lock order: `upload_lock` -> `self.state`).
        let upload_lock = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            match guard.handles.get(&fh) {
                Some(OpenHandle::Write(w)) => Some(Arc::clone(&w.upload_lock)),
                _ => None,
            }
        };
        let _upload_guard = upload_lock
            .as_ref()
            .map(|lock| lock.lock().unwrap_or_else(PoisonError::into_inner));

        let commit = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let is_fenced_out = guard.ensure_not_fenced().is_err();
            let expected_fence = guard.fence.active_fence_token;
            let Some(handle) = guard.handles.get_mut(&fh) else {
                return Ok(());
            };
            match handle {
                OpenHandle::Read { .. } => {
                    if remove_handle {
                        guard.handles.remove(&fh);
                    }
                    return Ok(());
                }
                OpenHandle::Write(writer) => {
                    if writer.finalized {
                        if remove_handle {
                            guard.handles.remove(&fh);
                        }
                        return Ok(());
                    }
                    if writer.failed {
                        let abort_mpu = writer.multipart.take();
                        let charged = writer.charged_staging_bytes;
                        writer.charged_staging_bytes = 0;
                        writer.finalized = true;
                        let stage_file = writer.staging_file.take();
                        if remove_handle {
                            guard.handles.remove(&fh);
                        }
                        guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(charged);
                        drop(guard);
                        if let Some(mpu) = abort_mpu {
                            let _ = self.backend.abort_multipart(&mpu);
                        }
                        if let Some(path) = stage_file {
                            let _ = fs::remove_file(path);
                        }
                        return Err(VfsError::BackendIo(
                            "write handle failed prior to close".into(),
                        ));
                    }
                    if is_fenced_out {
                        let abort_mpu = writer.multipart.take();
                        let charged = writer.charged_staging_bytes;
                        let stage_file = writer.staging_file.take();
                        writer.charged_staging_bytes = 0;
                        writer.finalized = true;
                        if remove_handle {
                            guard.handles.remove(&fh);
                        }
                        guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(charged);
                        drop(guard);
                        if let Some(mpu) = abort_mpu {
                            let _ = self.backend.abort_multipart(&mpu);
                        }
                        if let Some(path) = stage_file {
                            let _ = fs::remove_file(path);
                        }
                        return Err(VfsError::StaleFence {
                            expected: expected_fence,
                            actual: 0,
                        });
                    }

                    // BarrierSync: move completed temp file into staged map (no OSS call yet).
                    if let Some(staging_path) = writer.staging_file.take() {
                        let rel_path = writer.rel_path.clone();
                        let size_bytes = writer.write_pos;
                        let mut kind = writer.kind;
                        let mut base_etag = writer.base_etag.clone();
                        let mut created_in_session = writer.created_in_session;
                        writer.finalized = true;
                        writer.charged_staging_bytes = 0;
                        if remove_handle {
                            guard.handles.remove(&fh);
                        }
                        // Reclaim prior staged file or preserve remote delete provenance.
                        match guard.staged.remove(&rel_path) {
                            Some(StagedMutation::Write {
                                staging_file: old_file,
                                size_bytes: old_size,
                                created_in_session: old_created,
                                base_etag: old_etag,
                                ..
                            }) => {
                                let _ = fs::remove_file(old_file);
                                guard.used_staging_bytes =
                                    guard.used_staging_bytes.saturating_sub(old_size);
                                if old_created {
                                    created_in_session = true;
                                    kind = VfsDiffKind::Create;
                                    base_etag = None;
                                } else if base_etag.is_none() {
                                    base_etag = old_etag;
                                }
                            }
                            Some(StagedMutation::Delete {
                                base_etag: del_etag,
                                ..
                            }) => {
                                kind = VfsDiffKind::Overwrite;
                                if base_etag.is_none() {
                                    base_etag = del_etag;
                                }
                                created_in_session = false;
                            }
                            None => {}
                        }
                        if created_in_session {
                            guard.session_created_paths.insert(rel_path.clone());
                        }
                        let mutation_seq = Self::next_mutation_seq_locked(&mut guard);
                        guard.staged.insert(
                            rel_path,
                            StagedMutation::Write {
                                kind,
                                staging_file: staging_path,
                                size_bytes,
                                base_etag,
                                created_in_session,
                                mtime_secs: unix_now_secs(),
                                mutation_seq,
                            },
                        );
                        return Ok(());
                    }

                    // WriteThrough: extract payload to upload outside mutex.
                    let rel_path = writer.rel_path.clone();
                    let full_key = writer.full_key.clone();
                    let if_match = if self.options.config.use_if_match {
                        writer.base_etag.clone()
                    } else {
                        None
                    };
                    let created_in_session = writer.created_in_session;
                    let charged = writer.charged_staging_bytes;
                    writer.charged_staging_bytes = 0;
                    writer.finalized = true;
                    let commit = if let Some(mpu) = writer.multipart.take() {
                        PendingCommit::WriteThroughMultipart {
                            rel_path,
                            full_key,
                            mpu,
                            tail: std::mem::take(&mut writer.buffer),
                            next_part: writer.next_part_number,
                            parts: std::mem::take(&mut writer.uploaded_parts),
                            if_match,
                            created_in_session,
                            charged,
                        }
                    } else {
                        PendingCommit::WriteThroughSingle {
                            rel_path,
                            full_key,
                            data: std::mem::take(&mut writer.buffer),
                            if_match,
                            created_in_session,
                            charged,
                        }
                    };
                    if remove_handle {
                        guard.handles.remove(&fh);
                    }
                    commit
                }
            }
        };

        let (rel_path, full_key, created_in_session, charged, result) = match commit {
            PendingCommit::WriteThroughSingle {
                rel_path,
                full_key,
                data,
                if_match,
                created_in_session,
                charged,
            } => {
                let res = self
                    .backend
                    .put_object(&full_key, &data, if_match.as_deref());
                (rel_path, full_key, created_in_session, charged, res)
            }
            PendingCommit::WriteThroughMultipart {
                rel_path,
                full_key,
                mpu,
                tail,
                next_part,
                mut parts,
                if_match,
                created_in_session,
                charged,
            } => {
                let res = (|| -> Result<ObjectMeta, VfsError> {
                    if !tail.is_empty() {
                        let part = self.backend.upload_part(&mpu, next_part, tail)?;
                        parts.push(part);
                    }
                    self.backend
                        .complete_multipart(&mpu, &parts, if_match.as_deref())
                })();
                if res.is_err() {
                    let _ = self.backend.abort_multipart(&mpu);
                }
                (rel_path, full_key, created_in_session, charged, res)
            }
        };

        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(charged);

        match result {
            Ok(meta) => {
                guard.upload_timestamps.push_back(Instant::now());
                if created_in_session {
                    guard.session_created_paths.insert(rel_path);
                }
                self.cache.put_metadata(
                    &self.options.tenant_id,
                    &self.endpoint_hash,
                    self.backend.bucket_name(),
                    &full_key,
                    CachedMetadata::Object {
                        size_bytes: meta.size_bytes,
                        etag: meta.etag,
                        mtime_secs: meta.last_modified_unix_secs,
                    },
                );
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Creates a virtual directory inside the mount (requires `allow_create`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::ReadOnlyFs`], [`VfsError::PermissionDenied`],
    /// [`VfsError::AlreadyExists`], or [`VfsError::NoSpace`].
    pub fn mkdir(&self, raw_rel_path: &str) -> Result<VfsAttr, VfsError> {
        let rel_path = normalize_rel_path(raw_rel_path)?;
        if rel_path.is_empty() {
            return Err(VfsError::AlreadyExists("/".into()));
        }
        self.check_not_read_only()?;
        self.check_not_fenced()?;
        if !self.options.config.permissions.allow_create {
            return Err(VfsError::PermissionDenied(format!(
                "mount {:?} forbids creating directories (allow_create=false)",
                self.options.mount_name
            )));
        }
        let _ = self.full_key(&rel_path)?;
        if self.getattr_by_path(&rel_path).is_ok() {
            return Err(VfsError::AlreadyExists(rel_path));
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ensure_not_fenced()?;
        let ino = self.ensure_inode_locked(&mut guard, &rel_path, true)?;
        guard.local_dirs.insert(rel_path);
        Ok(VfsAttr {
            ino,
            size: 0,
            is_dir: true,
            mode: 0o040_755,
            nlink: 2,
            mtime_secs: unix_now_secs(),
            etag: None,
        })
    }

    /// Rejects creating non-persistent POSIX special nodes (Unix sockets, FIFOs,
    /// block/char device nodes) with [`VfsError::NotSupported`] (`-EOPNOTSUPP`).
    ///
    /// # Errors
    ///
    /// Always returns [`VfsError::NotSupported`] for non-regular special file types.
    pub fn mknod(&self, raw_rel_path: &str, mode: u32) -> Result<VfsAttr, VfsError> {
        const S_IFMT: u32 = 0o170_000;
        const S_IFREG: u32 = 0o100_000;
        let file_type = mode & S_IFMT;
        if file_type != 0 && file_type != S_IFREG {
            return Err(VfsError::NotSupported(format!(
                "special POSIX node (mode=0o{mode:o}) is not supported on ObjectStore mount {:?}",
                self.options.mount_name
            )));
        }
        let res = self.open_file(
            raw_rel_path,
            OpenFlags {
                read: false,
                write: true,
                create: true,
                truncate: false,
                append: false,
                exclusive: true,
            },
        )?;
        self.finalize_handle(res.fh, true)?;
        Ok(res.attr)
    }

    /// Deletes a regular file (honoring `allow_delete`, `soft_delete_prefix`, and
    /// `BarrierSync` staging).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::ReadOnlyFs`], [`VfsError::PermissionDenied`],
    /// [`VfsError::NotFound`], [`VfsError::IsADirectory`], or backend errors.
    #[allow(clippy::too_many_lines)]
    pub fn unlink(&self, raw_rel_path: &str) -> Result<(), VfsError> {
        let rel_path = normalize_rel_path(raw_rel_path)?;
        if rel_path.is_empty() {
            return Err(VfsError::IsADirectory("/".into()));
        }
        self.check_not_read_only()?;
        self.check_not_fenced()?;
        let full_key = self.full_key(&rel_path)?;

        // Check if file exists only as an uncommitted BarrierSync Create (never existed remotely).
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.ensure_not_fenced()?;
            if let Some(StagedMutation::Write {
                kind: VfsDiffKind::Create,
                staging_file,
                size_bytes,
                created_in_session: true,
                ..
            }) = guard.staged.get(&rel_path)
            {
                if !self.options.config.permissions.allow_delete {
                    return Err(VfsError::PermissionDenied(format!(
                        "mount {:?} forbids deleting files (allow_delete=false)",
                        self.options.mount_name
                    )));
                }
                let path = staging_file.clone();
                let reclaimed = *size_bytes;
                guard.staged.remove(&rel_path);
                guard.session_created_paths.remove(&rel_path);
                guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(reclaimed);
                Self::reclaim_inode_locked(&mut guard, &rel_path);
                let _ = fs::remove_file(path);
                return Ok(());
            }
        }

        if !self.options.config.permissions.allow_delete {
            return Err(VfsError::PermissionDenied(format!(
                "mount {:?} forbids deleting {:?} (allow_delete=false)",
                self.options.mount_name, rel_path
            )));
        }

        let attr = self.getattr_by_path(&rel_path)?;
        if attr.is_dir {
            return Err(VfsError::IsADirectory(rel_path));
        }

        if self.options.config.sync_mode == VfsSyncMode::BarrierSync {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.ensure_not_fenced()?;
            if !guard.staged.contains_key(&rel_path)
                && u64::try_from(guard.staged.len()).unwrap_or(u64::MAX)
                    >= self.options.config.quotas.max_dirty_files
            {
                return Err(VfsError::DiskQuota(format!(
                    "max_dirty_files quota exceeded ({})",
                    self.options.config.quotas.max_dirty_files
                )));
            }
            if let Some(StagedMutation::Write {
                staging_file,
                size_bytes,
                ..
            }) = guard.staged.remove(&rel_path)
            {
                let _ = fs::remove_file(staging_file);
                guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(size_bytes);
            }
            let mutation_seq = Self::next_mutation_seq_locked(&mut guard);
            guard.staged.insert(
                rel_path.clone(),
                StagedMutation::Delete {
                    base_etag: attr.etag,
                    mutation_seq,
                },
            );
            Self::reclaim_inode_locked(&mut guard, &rel_path);
            return Ok(());
        }

        self.check_not_fenced()?;
        // WriteThrough mode: optional soft-delete trash copy before remote delete.
        self.delete_remote_with_soft_delete(&full_key, attr.etag.as_deref())?;
        self.cache.put_metadata(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            &full_key,
            CachedMetadata::Negative,
        );
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.session_created_paths.remove(&rel_path);
        Self::reclaim_inode_locked(&mut guard, &rel_path);
        Ok(())
    }

    fn delete_remote_with_soft_delete(
        &self,
        full_key: &str,
        base_etag: Option<&str>,
    ) -> Result<bool, VfsError> {
        let mut soft_deleted = false;
        if let Some(prefix) = self.options.config.soft_delete_prefix.as_deref() {
            let clean_prefix = normalize_prefix(prefix);
            let trash_key = format!("{clean_prefix}{}-{full_key}", unix_now_secs());
            if trash_key.len() <= MAX_OBJECT_KEY_BYTES {
                self.backend.copy_object(full_key, &trash_key, None)?;
                soft_deleted = true;
            }
        }
        let if_match = if self.options.config.use_if_match {
            base_etag
        } else {
            None
        };
        self.backend.delete_object(full_key, if_match)?;
        Ok(soft_deleted)
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::ReadOnlyFs`], [`VfsError::PermissionDenied`],
    /// [`VfsError::DirectoryNotEmpty`], or [`VfsError::NotADirectory`].
    pub fn rmdir(&self, raw_rel_path: &str) -> Result<(), VfsError> {
        let rel_path = normalize_rel_path(raw_rel_path)?;
        if rel_path.is_empty() {
            return Err(VfsError::PermissionDenied("cannot rmdir mount root".into()));
        }
        self.check_not_read_only()?;
        self.check_not_fenced()?;
        if !self.options.config.permissions.allow_delete {
            return Err(VfsError::PermissionDenied(format!(
                "mount {:?} forbids removing directory {:?} (allow_delete=false)",
                self.options.mount_name, rel_path
            )));
        }
        let entries = self.readdir_by_path(&rel_path)?;
        if !entries.is_empty() {
            return Err(VfsError::DirectoryNotEmpty(rel_path));
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ensure_not_fenced()?;
        guard.local_dirs.remove(&rel_path);
        Self::reclaim_inode_locked(&mut guard, &rel_path);
        Ok(())
    }

    /// Renames `src` to `dst` enforcing ADR-015 §3.1 Agent atomic-save rules:
    /// - Overwriting an existing `dst` requires `allow_overwrite == true`.
    /// - Moving a **session-created file** (e.g. `.file.tmp -> file`) is allowed
    ///   when `allow_create == true` (and `allow_overwrite == true` if `dst`
    ///   exists), **without requiring `allow_delete == true`**.
    /// - Moving a **pre-existing bucket object** requires `allow_delete == true`.
    /// - Non-empty directory rename returns [`VfsError::NotSupported`] (`-EOPNOTSUPP`).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::ReadOnlyFs`], [`VfsError::PermissionDenied`],
    /// [`VfsError::NotSupported`], [`VfsError::NotFound`], or backend errors.
    #[allow(clippy::too_many_lines)]
    pub fn rename(&self, raw_src: &str, raw_dst: &str) -> Result<(), VfsError> {
        let src_rel = normalize_rel_path(raw_src)?;
        let dst_rel = normalize_rel_path(raw_dst)?;
        if src_rel.is_empty() || dst_rel.is_empty() {
            return Err(VfsError::InvalidInput("cannot rename mount root".into()));
        }
        if src_rel == dst_rel {
            return Ok(());
        }
        self.check_not_read_only()?;
        self.check_not_fenced()?;
        let src_key = self.full_key(&src_rel)?;
        let dst_key = self.full_key(&dst_rel)?;

        let src_attr = self.getattr_by_path(&src_rel)?;
        if src_attr.is_dir {
            return Err(VfsError::NotSupported(format!(
                "directory rename ({src_rel:?} -> {dst_rel:?}) is not supported on ObjectStore mounts"
            )));
        }

        let dst_existing = match self.getattr_by_path(&dst_rel) {
            Ok(attr) => {
                if attr.is_dir {
                    return Err(VfsError::IsADirectory(dst_rel));
                }
                Some(attr)
            }
            Err(VfsError::NotFound(_)) => None,
            Err(err) => return Err(err),
        };

        let dst_has_staged_delete = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            matches!(
                guard.staged.get(&dst_rel),
                Some(StagedMutation::Delete { .. })
            )
        };

        let perms = self.options.config.permissions;
        if (dst_existing.is_some() || dst_has_staged_delete) && !perms.allow_overwrite {
            return Err(VfsError::PermissionDenied(format!(
                "rename overwriting existing file {dst_rel:?} requires allow_overwrite=true"
            )));
        }
        if dst_existing.is_none() && !dst_has_staged_delete && !perms.allow_create {
            return Err(VfsError::PermissionDenied(format!(
                "rename creating {dst_rel:?} requires allow_create=true"
            )));
        }

        let src_created_in_session = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.session_created_paths.contains(&src_rel)
                || matches!(
                    guard.staged.get(&src_rel),
                    Some(StagedMutation::Write {
                        created_in_session: true,
                        ..
                    })
                )
        };
        if !src_created_in_session && !perms.allow_delete {
            return Err(VfsError::PermissionDenied(format!(
                "renaming pre-existing bucket object {src_rel:?} removes its source key and requires allow_delete=true"
            )));
        }

        // BarrierSync mode: pure local staging swap (zero OSS calls!).
        if self.options.config.sync_mode == VfsSyncMode::BarrierSync {
            let quotas = self.options.config.quotas;
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.ensure_not_fenced()?;

            let moved_mutation = match guard.staged.get(&src_rel) {
                Some(StagedMutation::Delete { .. }) => {
                    // Concurrent unlink deleted `src_rel` after our initial getattr().
                    return Err(VfsError::NotFound(src_rel));
                }
                Some(StagedMutation::Write {
                    created_in_session, ..
                }) => {
                    let src_keeps_entry = !*created_in_session;
                    let dst_already_staged = guard.staged.contains_key(&dst_rel);
                    let projected_dirty = guard.staged.len() + usize::from(!dst_already_staged)
                        - usize::from(!src_keeps_entry);
                    if projected_dirty > guard.staged.len()
                        && u64::try_from(projected_dirty).unwrap_or(u64::MAX)
                            > quotas.max_dirty_files
                    {
                        return Err(VfsError::DiskQuota(format!(
                            "max_dirty_files quota exceeded ({})",
                            quotas.max_dirty_files
                        )));
                    }
                    let Some(existing_staged) = guard.staged.remove(&src_rel) else {
                        return Err(VfsError::NotFound(src_rel));
                    };
                    // If `src_rel` was a staged overwrite/append of a pre-existing
                    // remote object (`created_in_session == false`), record a
                    // `StagedMutation::Delete` for `src_rel` so the old remote key
                    // is actually deleted on `flush()`.
                    if let StagedMutation::Write {
                        created_in_session: false,
                        ref base_etag,
                        ..
                    } = existing_staged
                    {
                        let del_seq = Self::next_mutation_seq_locked(&mut guard);
                        guard.staged.insert(
                            src_rel.clone(),
                            StagedMutation::Delete {
                                base_etag: base_etag.clone(),
                                mutation_seq: del_seq,
                            },
                        );
                    }
                    existing_staged
                }
                None => {
                    // Pre-existing remote object moved during BarrierSync: stage bytes at dst + delete src.
                    // Enforce both `max_staging_bytes` and `max_dirty_files` BEFORE downloading
                    // remote bytes, and re-verify under the lock after writing the staging file.
                    let dst_reclaim_bytes = match guard.staged.get(&dst_rel) {
                        Some(StagedMutation::Write { size_bytes, .. }) => *size_bytes,
                        _ => 0,
                    };
                    let pre_projected_bytes = guard
                        .used_staging_bytes
                        .saturating_sub(dst_reclaim_bytes)
                        .saturating_add(src_attr.size);
                    if pre_projected_bytes > quotas.max_staging_bytes {
                        return Err(VfsError::NoSpace(format!(
                            "staging quota exceeded: {pre_projected_bytes} > {} bytes",
                            quotas.max_staging_bytes
                        )));
                    }
                    let pre_projected_dirty =
                        guard.staged.len() + 1 + usize::from(!guard.staged.contains_key(&dst_rel));
                    if u64::try_from(pre_projected_dirty).unwrap_or(u64::MAX)
                        > quotas.max_dirty_files
                    {
                        return Err(VfsError::DiskQuota(format!(
                            "max_dirty_files quota exceeded ({})",
                            quotas.max_dirty_files
                        )));
                    }

                    drop(guard);
                    let bytes = self.read_full_bytes(&src_rel)?;
                    let seq = self.next_stage_seq.fetch_add(1, Ordering::Relaxed);
                    let stage_path = self.options.staging_dir.join(format!("stage-{seq}.bin"));
                    fs::write(&stage_path, &bytes)?;
                    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Err(err) = guard.ensure_not_fenced() {
                        let _ = fs::remove_file(&stage_path);
                        return Err(err);
                    }
                    match guard.staged.get(&src_rel) {
                        Some(StagedMutation::Delete { .. }) => {
                            let _ = fs::remove_file(&stage_path);
                            return Err(VfsError::NotFound(src_rel));
                        }
                        Some(StagedMutation::Write { .. }) => {
                            let _ = fs::remove_file(&stage_path);
                            return Err(VfsError::PreconditionFailed(format!(
                                "source file {src_rel:?} was concurrently modified during rename"
                            )));
                        }
                        None => {}
                    }
                    let dst_reclaim_now = match guard.staged.get(&dst_rel) {
                        Some(StagedMutation::Write { size_bytes, .. }) => *size_bytes,
                        _ => 0,
                    };
                    let projected_bytes = guard
                        .used_staging_bytes
                        .saturating_sub(dst_reclaim_now)
                        .saturating_add(len);
                    if projected_bytes > quotas.max_staging_bytes {
                        let _ = fs::remove_file(&stage_path);
                        return Err(VfsError::NoSpace(format!(
                            "staging quota exceeded: {projected_bytes} > {} bytes",
                            quotas.max_staging_bytes
                        )));
                    }
                    let projected_dirty =
                        guard.staged.len() + 1 + usize::from(!guard.staged.contains_key(&dst_rel));
                    if u64::try_from(projected_dirty).unwrap_or(u64::MAX) > quotas.max_dirty_files {
                        let _ = fs::remove_file(&stage_path);
                        return Err(VfsError::DiskQuota(format!(
                            "max_dirty_files quota exceeded ({})",
                            quotas.max_dirty_files
                        )));
                    }

                    guard.used_staging_bytes = guard.used_staging_bytes.saturating_add(len);
                    let del_seq = Self::next_mutation_seq_locked(&mut guard);
                    guard.staged.insert(
                        src_rel.clone(),
                        StagedMutation::Delete {
                            base_etag: src_attr.etag.clone(),
                            mutation_seq: del_seq,
                        },
                    );
                    let write_seq = Self::next_mutation_seq_locked(&mut guard);
                    StagedMutation::Write {
                        kind: if dst_existing.is_some() {
                            VfsDiffKind::Overwrite
                        } else {
                            VfsDiffKind::Create
                        },
                        staging_file: stage_path,
                        size_bytes: len,
                        base_etag: dst_existing.as_ref().and_then(|d| d.etag.clone()),
                        created_in_session: false,
                        mtime_secs: unix_now_secs(),
                        mutation_seq: write_seq,
                    }
                }
            };

            let (dst_had_remote, effective_dst_etag) = match guard.staged.remove(&dst_rel) {
                Some(StagedMutation::Delete { base_etag, .. }) => (true, base_etag),
                Some(StagedMutation::Write {
                    staging_file: old_dst_file,
                    size_bytes: old_dst_size,
                    base_etag,
                    created_in_session: old_dst_created,
                    ..
                }) => {
                    let _ = fs::remove_file(old_dst_file);
                    guard.used_staging_bytes =
                        guard.used_staging_bytes.saturating_sub(old_dst_size);
                    (!old_dst_created, base_etag)
                }
                None => {
                    let etag = dst_existing.as_ref().and_then(|d| d.etag.clone());
                    (dst_existing.is_some(), etag)
                }
            };

            if let StagedMutation::Write {
                staging_file,
                size_bytes,
                created_in_session,
                mtime_secs,
                ..
            } = moved_mutation
            {
                let dst_seq = Self::next_mutation_seq_locked(&mut guard);
                guard.staged.insert(
                    dst_rel.clone(),
                    StagedMutation::Write {
                        kind: if dst_had_remote {
                            VfsDiffKind::Overwrite
                        } else {
                            VfsDiffKind::Create
                        },
                        staging_file,
                        size_bytes,
                        base_etag: effective_dst_etag,
                        created_in_session: created_in_session && !dst_had_remote,
                        mtime_secs,
                        mutation_seq: dst_seq,
                    },
                );
                guard.session_created_paths.remove(&src_rel);
                if created_in_session && !dst_had_remote {
                    guard.session_created_paths.insert(dst_rel.clone());
                }
            }
            self.update_inodes_on_rename_locked(&mut guard, &src_rel, &dst_rel)?;
            return Ok(());
        }

        self.check_not_fenced()?;
        // WriteThrough mode: server-side CopyObject(If-Match on dst) + DeleteObject(src).
        let if_match_dst = if self.options.config.use_if_match {
            dst_existing.as_ref().and_then(|d| d.etag.as_deref())
        } else {
            None
        };
        let copied = self.backend.copy_object(&src_key, &dst_key, if_match_dst)?;
        self.backend.delete_object(&src_key, None)?;

        self.cache.put_metadata(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            &src_key,
            CachedMetadata::Negative,
        );
        self.cache.put_metadata(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            &dst_key,
            CachedMetadata::Object {
                size_bytes: copied.size_bytes,
                etag: copied.etag,
                mtime_secs: copied.last_modified_unix_secs,
            },
        );
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let was_session = guard.session_created_paths.remove(&src_rel);
        if was_session && dst_existing.is_none() {
            guard.session_created_paths.insert(dst_rel.clone());
        }
        self.update_inodes_on_rename_locked(&mut guard, &src_rel, &dst_rel)?;
        Ok(())
    }

    /// Returns POSIX `statfs` counters mapped directly from `quotas.max_staging_bytes`
    /// and `quotas.max_inodes` so `df -h` inside the sandbox reflects real quotas.
    #[must_use]
    pub fn statfs(&self) -> VfsStatFs {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let bsize_u64 = u64::from(STATFS_BLOCK_SIZE);
        let total_blocks = self
            .options
            .config
            .quotas
            .max_staging_bytes
            .div_ceil(bsize_u64);
        let used_blocks = guard.used_staging_bytes.div_ceil(bsize_u64);
        let free_blocks = total_blocks.saturating_sub(used_blocks);

        let total_files = self.options.config.quotas.max_inodes;
        let used_files = u64::try_from(guard.ino_to_node.len()).unwrap_or(total_files);
        let free_files = total_files.saturating_sub(used_files);

        VfsStatFs {
            blocks: total_blocks,
            bfree: free_blocks,
            bavail: free_blocks,
            files: total_files,
            ffree: free_files,
            bsize: STATFS_BLOCK_SIZE,
            namelen: u32::try_from(MAX_OBJECT_KEY_BYTES).unwrap_or(1023),
        }
    }

    /// Inspects all uncommitted staged mutations for `BarrierSync` (`GET .../diff`).
    #[must_use]
    pub fn diff(&self) -> VfsDiffReport {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut report = VfsDiffReport {
            mount_name: self.options.mount_name.clone(),
            sync_mode: self.options.config.sync_mode,
            staged_bytes: guard.used_staging_bytes,
            ..VfsDiffReport::default()
        };
        for (path, mutation) in &guard.staged {
            match mutation {
                StagedMutation::Write {
                    kind,
                    size_bytes,
                    base_etag,
                    ..
                } => {
                    match kind {
                        VfsDiffKind::Create => report.creates += 1,
                        VfsDiffKind::Overwrite => report.overwrites += 1,
                        VfsDiffKind::Append => report.appends += 1,
                        VfsDiffKind::Delete => report.deletes += 1,
                    }
                    report.entries.push(VfsDiffEntry {
                        path: format!("/{path}"),
                        kind: *kind,
                        size_bytes: *size_bytes,
                        base_etag: base_etag.clone(),
                    });
                }
                StagedMutation::Delete { base_etag, .. } => {
                    report.deletes += 1;
                    report.entries.push(VfsDiffEntry {
                        path: format!("/{path}"),
                        kind: VfsDiffKind::Delete,
                        size_bytes: 0,
                        base_etag: base_etag.clone(),
                    });
                }
            }
        }
        report
    }

    /// Discards all uncommitted `BarrierSync` mutations and reclaims staging space.
    #[must_use]
    pub fn rollback(&self) -> VfsRollbackReport {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let discarded = u64::try_from(guard.staged.len()).unwrap_or(u64::MAX);
        let mut reclaimed = 0_u64;
        let drained = std::mem::take(&mut guard.staged);
        for (path, mutation) in drained {
            if let StagedMutation::Write {
                staging_file,
                size_bytes,
                created_in_session,
                ..
            } = mutation
            {
                let _ = fs::remove_file(staging_file);
                reclaimed = reclaimed.saturating_add(size_bytes);
                if created_in_session {
                    guard.session_created_paths.remove(&path);
                    Self::reclaim_inode_locked(&mut guard, &path);
                }
            }
        }
        guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(reclaimed);
        VfsRollbackReport {
            mount_name: self.options.mount_name.clone(),
            discarded_entries: discarded,
            reclaimed_bytes: reclaimed,
        }
    }

    /// Commits all uncommitted `BarrierSync` mutations to the remote object store
    /// after verifying `fence_token` and evaluating [`mabox_control::VfsCommitGuard`].
    ///
    /// If `CommitGuard` trips (e.g. `deletes > max_deletes_per_flush`), the entire
    /// batch is rejected BEFORE mutating a single remote object, preserving staged
    /// files intact for inspection or `rollback()`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::StaleFence`], [`VfsError::CommitGuardTripped`],
    /// [`VfsError::PreconditionFailed`], or [`VfsError::BackendIo`].
    #[allow(clippy::too_many_lines)]
    pub fn flush(&self, fence_token: u64) -> Result<VfsFlushReport, VfsError> {
        // Snapshot & validate fence + Commit Guard before mutating OSS.
        enum PlannedOp {
            Upload {
                rel_path: String,
                full_key: String,
                staging_file: PathBuf,
                size_bytes: u64,
                if_match: Option<String>,
                mutation_seq: u64,
            },
            Delete {
                rel_path: String,
                full_key: String,
                base_etag: Option<String>,
                mutation_seq: u64,
            },
        }

        // Serialize concurrent `flush()` calls so two callers cannot double-upload
        // or double-delete the same staged batch.
        let _flush_guard = self
            .flush_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let plan: Vec<PlannedOp> = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.ensure_fence_token(fence_token)?;
            if guard.staged.is_empty() {
                return Ok(VfsFlushReport {
                    mount_name: self.options.mount_name.clone(),
                    fence_token,
                    ..VfsFlushReport::default()
                });
            }
            let mut delete_count = 0_u64;
            let mut overwrite_count = 0_u64;
            for mutation in guard.staged.values() {
                match mutation {
                    StagedMutation::Delete { .. } => delete_count += 1,
                    StagedMutation::Write {
                        kind: VfsDiffKind::Overwrite | VfsDiffKind::Append,
                        ..
                    } => overwrite_count += 1,
                    StagedMutation::Write { .. } => {}
                }
            }
            if delete_count > self.options.config.commit_guard.max_deletes_per_flush {
                return Err(VfsError::CommitGuardTripped(format!(
                    "batch contains {delete_count} deletions exceeding max_deletes_per_flush ({}); inspect with /diff or discard with /rollback",
                    self.options.config.commit_guard.max_deletes_per_flush
                )));
            }
            if let Some(max_ow) = self.options.config.commit_guard.max_overwrites_per_flush
                && overwrite_count > max_ow
            {
                return Err(VfsError::CommitGuardTripped(format!(
                    "batch contains {overwrite_count} overwrites exceeding max_overwrites_per_flush ({max_ow})"
                )));
            }

            let mut ops = Vec::with_capacity(guard.staged.len());
            for (rel_path, mutation) in &guard.staged {
                let full_key = self.full_key(rel_path)?;
                match mutation {
                    StagedMutation::Write {
                        staging_file,
                        size_bytes,
                        base_etag,
                        mutation_seq,
                        ..
                    } => {
                        ops.push(PlannedOp::Upload {
                            rel_path: rel_path.clone(),
                            full_key,
                            staging_file: staging_file.clone(),
                            size_bytes: *size_bytes,
                            if_match: if self.options.config.use_if_match {
                                base_etag.clone()
                            } else {
                                None
                            },
                            mutation_seq: *mutation_seq,
                        });
                    }
                    StagedMutation::Delete {
                        base_etag,
                        mutation_seq,
                    } => {
                        ops.push(PlannedOp::Delete {
                            rel_path: rel_path.clone(),
                            full_key,
                            base_etag: base_etag.clone(),
                            mutation_seq: *mutation_seq,
                        });
                    }
                }
            }
            ops
        };

        let mut report = VfsFlushReport {
            mount_name: self.options.mount_name.clone(),
            fence_token,
            ..VfsFlushReport::default()
        };
        let part_size = self.options.streaming_part_bytes.max(1);

        for op in plan {
            // Re-verify fence status before EACH remote mutation so a mid-flush
            // `fence_out()` immediately stops remaining remote ops.
            {
                let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.ensure_fence_token(fence_token)?;
            }

            match op {
                PlannedOp::Upload {
                    rel_path,
                    full_key,
                    staging_file,
                    size_bytes,
                    if_match,
                    mutation_seq,
                } => {
                    let meta = if usize::try_from(size_bytes).is_ok_and(|sz| sz < part_size) {
                        let bytes = fs::read(&staging_file)?;
                        self.backend
                            .put_object(&full_key, &bytes, if_match.as_deref())?
                    } else {
                        self.upload_file_streaming_multipart(
                            &full_key,
                            &staging_file,
                            part_size,
                            if_match.as_deref(),
                        )?
                    };
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let matches_seq = guard.staged.get(&rel_path).is_some_and(|cur| {
                        mabox_control::fsm::vfs::should_clear_staged_entry_after_flush(
                            mutation_seq,
                            cur.mutation_seq(),
                        )
                    });
                    if matches_seq {
                        if let Some(StagedMutation::Write {
                            staging_file: sf,
                            size_bytes: sb,
                            ..
                        }) = guard.staged.remove(&rel_path)
                        {
                            let _ = fs::remove_file(sf);
                            guard.used_staging_bytes = guard.used_staging_bytes.saturating_sub(sb);
                        }
                        self.cache.put_metadata(
                            &self.options.tenant_id,
                            &self.endpoint_hash,
                            self.backend.bucket_name(),
                            &full_key,
                            CachedMetadata::Object {
                                size_bytes: meta.size_bytes,
                                etag: meta.etag,
                                mtime_secs: meta.last_modified_unix_secs,
                            },
                        );
                    }
                    guard.upload_timestamps.push_back(Instant::now());
                    report.uploaded_files += 1;
                    report.uploaded_bytes = report.uploaded_bytes.saturating_add(size_bytes);
                }
                PlannedOp::Delete {
                    rel_path,
                    full_key,
                    base_etag,
                    mutation_seq,
                } => {
                    let soft =
                        self.delete_remote_with_soft_delete(&full_key, base_etag.as_deref())?;
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let matches_seq = guard.staged.get(&rel_path).is_some_and(|cur| {
                        mabox_control::fsm::vfs::should_clear_staged_entry_after_flush(
                            mutation_seq,
                            cur.mutation_seq(),
                        )
                    });
                    if matches_seq {
                        guard.staged.remove(&rel_path);
                        guard.session_created_paths.remove(&rel_path);
                        self.cache.put_metadata(
                            &self.options.tenant_id,
                            &self.endpoint_hash,
                            self.backend.bucket_name(),
                            &full_key,
                            CachedMetadata::Negative,
                        );
                    }
                    report.deleted_files += 1;
                    if soft {
                        report.soft_deleted_files += 1;
                    }
                }
            }
        }

        Ok(report)
    }

    fn upload_file_streaming_multipart(
        &self,
        full_key: &str,
        staging_file: &PathBuf,
        part_size: usize,
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        let mpu = self.backend.start_multipart(full_key)?;
        let res = (|| -> Result<ObjectMeta, VfsError> {
            let mut file = File::open(staging_file)?;
            let mut part_number = 1_u32;
            let mut parts = Vec::new();
            let mut buf = vec![0_u8; part_size];
            loop {
                let mut filled = 0_usize;
                while filled < part_size {
                    let n = file.read(&mut buf[filled..])?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                let uploaded =
                    self.backend
                        .upload_part(&mpu, part_number, buf[..filled].to_vec())?;
                parts.push(uploaded);
                part_number = part_number.saturating_add(1);
            }
            self.backend.complete_multipart(&mpu, &parts, if_match)
        })();
        if res.is_err() {
            let _ = self.backend.abort_multipart(&mpu);
        }
        res
    }

    /// Evicts cached metadata, negative dentries, and `NVMe` chunks for this mount
    /// (optionally scoped to `prefix`).
    #[must_use]
    pub fn invalidate(&self, prefix: Option<&str>) -> VfsInvalidateReport {
        let full_prefix = prefix.and_then(|p| {
            let trimmed = p.trim().trim_start_matches('/');
            if trimmed.is_empty() {
                None
            } else if self.normalized_prefix.is_empty() {
                Some(trimmed.to_owned())
            } else {
                Some(format!("{}{trimmed}", self.normalized_prefix))
            }
        });
        let effective_prefix = full_prefix
            .as_deref()
            .or((!self.normalized_prefix.is_empty()).then_some(self.normalized_prefix.as_str()));
        let (evicted_metadata_entries, evicted_chunk_entries) = self.cache.invalidate_prefix(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            effective_prefix,
        );
        VfsInvalidateReport {
            mount_name: self.options.mount_name.clone(),
            prefix: prefix.map(ToOwned::to_owned),
            evicted_metadata_entries,
            evicted_chunk_entries,
        }
    }

    // -------------------------------------------------------------------------
    // High-level direct RPC helpers (Dormant in-process & host-side FS RPCs)
    // -------------------------------------------------------------------------

    /// Direct whole-file read (up to `max_bytes`) for `DormantFsHandler` / host FS RPCs.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::IsADirectory`], or backend errors.
    pub fn direct_read_file(
        &self,
        rel_path: &str,
        max_bytes: Option<u64>,
    ) -> Result<(Vec<u8>, bool), VfsError> {
        let attr = self.getattr_by_path(rel_path)?;
        if attr.is_dir {
            return Err(VfsError::IsADirectory(rel_path.to_owned()));
        }
        let limit = max_bytes.unwrap_or(512 * 1024);
        let truncated = attr.size > limit;
        let to_read = usize::try_from(attr.size.min(limit)).unwrap_or(512 * 1024);
        let data = self.read_range_by_path(rel_path, 0, to_read)?;
        Ok((data, truncated))
    }

    /// Direct full-file write (`O_CREAT | O_TRUNC`) enforcing every
    /// [`mabox_control::ObjectStorePermissions`] and quota rule.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::ReadOnlyFs`], [`VfsError::PermissionDenied`],
    /// [`VfsError::NoSpace`], [`VfsError::DiskQuota`], or backend errors.
    pub fn direct_write_file(
        &self,
        rel_path: &str,
        data: &[u8],
        create_parents: bool,
    ) -> Result<u64, VfsError> {
        let clean = normalize_rel_path(rel_path)?;
        if create_parents
            && let Some((parent, _)) = clean.rsplit_once('/')
            && !parent.is_empty()
        {
            let mut acc = String::new();
            for seg in parent.split('/') {
                if !acc.is_empty() {
                    acc.push('/');
                }
                acc.push_str(seg);
                let _ = self.mkdir(&acc);
            }
        }
        let open = self.open_file(
            &clean,
            OpenFlags {
                read: false,
                write: true,
                create: true,
                truncate: true,
                append: false,
                exclusive: false,
            },
        )?;
        let write_res = self.write(open.fh, 0, data);
        let fin_res = self.finalize_handle(open.fh, true);
        write_res?;
        fin_res?;
        Ok(u64::try_from(data.len()).unwrap_or(u64::MAX))
    }
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

fn normalize_rel_path(raw: &str) -> Result<String, VfsError> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\0') {
            return Err(VfsError::InvalidInput(format!(
                "invalid relative VFS path {raw:?}"
            )));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

fn join_rel(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_owned()
    } else {
        format!("{parent}/{child}")
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::InMemoryObjectStore;
    use crate::cache::VfsCacheConfig;
    use mabox_control::{ObjectStorePermissions, VfsCommitGuard, VfsMountQuotas};

    fn test_dirs(name: &str) -> (PathBuf, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("mabox-vfs-engine-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        (root.join("cache"), root.join("stage"))
    }

    fn build_engine(
        name: &str,
        config: ObjectStoreMountConfig,
        part_bytes: usize,
    ) -> (Arc<InMemoryObjectStore>, MaboxVfsEngine, PathBuf) {
        let (cache_dir, stage_dir) = test_dirs(name);
        let root = cache_dir.parent().unwrap().to_path_buf();
        let store = Arc::new(InMemoryObjectStore::new(
            "https://oss.example.com",
            "bucket-a",
        ));
        let cache = Arc::new(TenantReadCache::new(VfsCacheConfig::new(&cache_dir)).unwrap());
        let mut opts =
            VfsEngineOptions::new("oss-data", "tenant-acme", "/mnt/oss", &stage_dir, 7, config);
        opts.streaming_part_bytes = part_bytes;
        let engine = MaboxVfsEngine::new(opts, store.clone(), cache).unwrap();
        (store, engine, root)
    }

    #[test]
    fn default_mount_is_strictly_read_only_and_supports_chunked_reads() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            prefix: "datasets".into(),
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("ro", cfg, 64 * 1024);
        store.seed_object("datasets/hello.txt", b"hello mabox vfs!".to_vec());
        store.seed_object("datasets/sub/file.bin", vec![0xAB; 600_000]);

        let entries = engine.readdir(ROOT_INO).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.name == "hello.txt" && !e.is_dir));
        assert!(entries.iter().any(|e| e.name == "sub" && e.is_dir));

        // Chunked read populates cache; second read makes 0 extra backend get_range calls.
        let data1 = engine
            .read_range_by_path("sub/file.bin", 1000, 300_000)
            .unwrap();
        assert_eq!(data1.len(), 300_000);
        assert!(data1.iter().all(|&b| b == 0xAB));
        let calls_after_first = store.stats().get_range_calls;
        let data2 = engine
            .read_range_by_path("sub/file.bin", 1000, 300_000)
            .unwrap();
        assert_eq!(data2, data1);
        assert_eq!(store.stats().get_range_calls, calls_after_first);

        // Any mutation fails with EROFS.
        let err = engine
            .direct_write_file("new.txt", b"x", false)
            .unwrap_err();
        assert!(matches!(err, VfsError::ReadOnlyFs(_)));
        assert_eq!(err.errno(), crate::posix_errno::EROFS);

        let err_del = engine.unlink("hello.txt").unwrap_err();
        assert!(matches!(err_del, VfsError::ReadOnlyFs(_)));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn streaming_multipart_write_keeps_host_buffer_bounded_and_blocks_random_write() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: false,
                allow_delete: false,
                max_append_bytes: 0,
            },
            ..ObjectStoreMountConfig::default()
        };
        // Use 64 KiB streaming parts to test >5 parts streaming cleanly.
        let (store, engine, root) = build_engine("stream", cfg, 64 * 1024);

        let open = engine
            .open_file(
                "big.bin",
                OpenFlags {
                    read: false,
                    write: true,
                    create: true,
                    truncate: true,
                    append: false,
                    exclusive: false,
                },
            )
            .unwrap();
        let chunk = vec![0x42_u8; 32 * 1024];
        for i in 0..12_u64 {
            engine.write(open.fh, i * 32 * 1024, &chunk).unwrap();
        }
        engine.finalize_handle(open.fh, true).unwrap();

        let stats = store.stats();
        assert_eq!(stats.multipart_starts, 1);
        assert_eq!(stats.multipart_completes, 1);
        assert!(stats.multipart_parts >= 6);
        assert_eq!(store.get_raw("big.bin").unwrap().len(), 12 * 32 * 1024);
        // Host sliding buffer stayed bounded to <= part_size (64 KiB), never holding all 384 KiB!
        assert!(engine.peak_write_buffer_bytes() <= 64 * 1024);

        // Overwrite blocked because allow_overwrite=false.
        let err_ow = engine
            .open_file(
                "big.bin",
                OpenFlags {
                    write: true,
                    truncate: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err_ow, VfsError::PermissionDenied(_)));

        // Non-sequential random write inside a fresh handle returns EOPNOTSUPP.
        let open2 = engine
            .open_file(
                "random.bin",
                OpenFlags {
                    write: true,
                    create: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap();
        engine.write(open2.fh, 0, b"abcd").unwrap();
        let err_rand = engine.write(open2.fh, 2, b"zz").unwrap_err();
        assert!(matches!(err_rand, VfsError::NotSupported(_)));
        assert_eq!(err_rand.errno(), crate::posix_errno::EOPNOTSUPP);

        // In-place write open without O_TRUNC/O_APPEND on existing object returns EOPNOTSUPP.
        let err_in_place = engine
            .open_file(
                "big.bin",
                OpenFlags {
                    read: true,
                    write: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err_in_place, VfsError::NotSupported(_)));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn user_controlled_max_append_bytes_and_agent_atomic_save_rename() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: false, // rm -rf blocked, but atomic save via session tmp allowed!
                max_append_bytes: 32,
            },
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("append-rename", cfg, 64 * 1024);
        store.seed_object("notes.md", b"line1\n".to_vec());
        store.seed_object("large.log", vec![b'x'; 64]);

        // Small file append succeeds.
        let fh = engine
            .open_file(
                "notes.md",
                OpenFlags {
                    write: true,
                    append: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap()
            .fh;
        engine.write(fh, 6, b"line2\n").unwrap();
        engine.finalize_handle(fh, true).unwrap();
        assert_eq!(store.get_raw("notes.md").unwrap(), b"line1\nline2\n");

        // Large file (> max_append_bytes) append fails with EOPNOTSUPP.
        let err_big = engine
            .open_file(
                "large.log",
                OpenFlags {
                    write: true,
                    append: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap_err();
        assert!(matches!(err_big, VfsError::NotSupported(_)));

        // Agent atomic save: write `.notes.md.tmp` -> close -> rename onto `notes.md`
        // succeeds even though `allow_delete == false`!
        engine
            .direct_write_file(".notes.md.tmp", b"atomic v3\n", false)
            .unwrap();
        engine.rename(".notes.md.tmp", "notes.md").unwrap();
        assert_eq!(store.get_raw("notes.md").unwrap(), b"atomic v3\n");
        assert!(store.get_raw(".notes.md.tmp").is_none());

        // Moving a PRE-EXISTING bucket file still fails when allow_delete == false!
        let err_mv = engine.rename("large.log", "moved.log").unwrap_err();
        assert!(matches!(err_mv, VfsError::PermissionDenied(_)));

        // Direct unlink still fails when allow_delete == false!
        let err_rm = engine.unlink("notes.md").unwrap_err();
        assert!(matches!(err_rm, VfsError::PermissionDenied(_)));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn write_through_offline_returns_eio_and_barrier_sync_diff_rollback_commit_guard_work() {
        // 1) WriteThrough offline surfaces -EIO on close().
        let wt_cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                ..ObjectStorePermissions::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let (wt_store, wt_engine, wt_root) = build_engine("wt-offline", wt_cfg, 64 * 1024);
        wt_engine.ensure_authorized().unwrap();
        wt_store.set_offline(true);
        let err = wt_engine
            .direct_write_file("out.txt", b"hello", false)
            .unwrap_err();
        assert!(matches!(err, VfsError::BackendIo(_)));
        assert_eq!(err.errno(), crate::posix_errno::EIO);
        let _ = fs::remove_dir_all(wt_root);

        // 2) BarrierSync: diff -> rollback -> commit guard -> fenced flush + soft delete.
        let bs_cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                max_append_bytes: 0,
            },
            sync_mode: VfsSyncMode::BarrierSync,
            commit_guard: VfsCommitGuard {
                max_deletes_per_flush: 2,
                max_overwrites_per_flush: None,
            },
            soft_delete_prefix: Some(".trash".into()),
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("barrier", bs_cfg, 64 * 1024);
        store.seed_object("a.txt", b"a".to_vec());
        store.seed_object("b.txt", b"b".to_vec());
        store.seed_object("c.txt", b"c".to_vec());

        engine
            .direct_write_file("draft.md", b"staged content", false)
            .unwrap();
        // Remote OSS NOT polluted yet!
        assert!(store.get_raw("draft.md").is_none());
        let diff = engine.diff();
        assert_eq!(diff.creates, 1);
        assert_eq!(diff.staged_bytes, 14);

        // Rollback cleanly discards staged draft.
        let rb = engine.rollback();
        assert_eq!(rb.discarded_entries, 1);
        assert_eq!(rb.reclaimed_bytes, 14);
        assert_eq!(engine.diff().entries.len(), 0);

        // Trigger Commit Guard with 3 deletes (> max_deletes_per_flush = 2).
        engine.unlink("a.txt").unwrap();
        engine.unlink("b.txt").unwrap();
        engine.unlink("c.txt").unwrap();
        let guard_err = engine.flush(7).unwrap_err();
        assert!(matches!(guard_err, VfsError::CommitGuardTripped(_)));
        // All 3 objects MUST still exist remotely!
        assert!(store.get_raw("a.txt").is_some());
        assert!(store.get_raw("b.txt").is_some());
        assert!(store.get_raw("c.txt").is_some());

        // Rollback the accidental mass delete, do 1 legit delete + 1 create.
        let _ = engine.rollback();
        engine.direct_write_file("ok.txt", b"saved", false).unwrap();
        engine.unlink("a.txt").unwrap();

        // Stale fence token rejected with E_STALE_FENCE.
        let stale_err = engine.flush(6).unwrap_err();
        assert!(matches!(
            stale_err,
            VfsError::StaleFence {
                expected: 7,
                actual: 6
            }
        ));

        // Valid fence token flushes cleanly + copies deleted object to .trash/.
        let flushed = engine.flush(7).unwrap();
        assert_eq!(flushed.uploaded_files, 1);
        assert_eq!(flushed.deleted_files, 1);
        assert_eq!(flushed.soft_deleted_files, 1);
        assert_eq!(store.get_raw("ok.txt").unwrap(), b"saved");
        assert!(store.get_raw("a.txt").is_none());
        assert!(store.all_keys().iter().any(|k| k.starts_with(".trash/")));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn hard_quotas_enforce_enospc_edquot_and_map_to_statfs() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                ..ObjectStorePermissions::default()
            },
            sync_mode: VfsSyncMode::BarrierSync,
            quotas: VfsMountQuotas {
                max_staging_bytes: 16,
                max_dirty_files: 2,
                max_inodes: 4,
                max_pending_uploads: 2,
                max_uploads_per_minute: None,
            },
            ..ObjectStoreMountConfig::default()
        };
        let (_store, engine, root) = build_engine("quotas", cfg, 64 * 1024);

        let sf0 = engine.statfs();
        assert_eq!(sf0.files, 4);
        assert_eq!(sf0.ffree, 3); // root inode occupies 1

        engine.direct_write_file("f1", b"12345678", false).unwrap();
        engine.direct_write_file("f2", b"1234", false).unwrap();

        // 3rd dirty file trips max_dirty_files -> EDQUOT.
        let err_files = engine.direct_write_file("f3", b"x", false).unwrap_err();
        assert!(matches!(err_files, VfsError::DiskQuota(_)));
        assert_eq!(err_files.errno(), crate::posix_errno::EDQUOT);

        // Over-staging bytes trips max_staging_bytes -> ENOSPC.
        let _ = engine.rollback();
        let err_bytes = engine
            .direct_write_file("huge", &[0_u8; 32], false)
            .unwrap_err();
        assert!(matches!(err_bytes, VfsError::NoSpace(_)));
        assert_eq!(err_bytes.errno(), crate::posix_errno::ENOSPC);

        // Non-persistent Unix socket returns EOPNOTSUPP.
        let err_sock = engine.mknod("app.sock", 0o140_755).unwrap_err();
        assert!(matches!(err_sock, VfsError::NotSupported(_)));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn zero_cache_ttl_always_revalidates_external_mutations() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            cache_ttl_ms: 0,
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("ttl-zero", cfg, 64 * 1024);
        store.seed_object("live.txt", b"v1".to_vec());
        assert_eq!(engine.direct_read_file("live.txt", None).unwrap().0, b"v1");

        // External pipeline updates the object in OSS without calling `/invalidate`.
        store.seed_object("live.txt", b"v2-fresh".to_vec());
        assert_eq!(
            engine.direct_read_file("live.txt", None).unwrap().0,
            b"v2-fresh"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn fence_token_is_monotonic_and_gates_mkdir_unlink_rmdir_rename() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                max_append_bytes: 0,
            },
            sync_mode: VfsSyncMode::BarrierSync,
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("fence-monotonic", cfg, 64 * 1024);
        store.seed_object("pre.txt", b"seed".to_vec());

        // Downgrade while active is ignored.
        engine.update_fence_token(3);
        assert_eq!(engine.snapshot_state().active_fence_token, 7);

        // Once fenced out, same or older token cannot clear `fenced_out`.
        engine.fence_out();
        engine.update_fence_token(7);
        engine.update_fence_token(6);
        assert!(matches!(
            engine.mkdir("d"),
            Err(VfsError::StaleFence { .. })
        ));
        assert!(matches!(
            engine.unlink("pre.txt"),
            Err(VfsError::StaleFence { .. })
        ));
        assert!(matches!(
            engine.rmdir("d"),
            Err(VfsError::StaleFence { .. })
        ));
        assert!(matches!(
            engine.rename("pre.txt", "dst.txt"),
            Err(VfsError::StaleFence { .. })
        ));

        // Strictly newer token unfences and updates `active_fence_token`.
        engine.update_fence_token(8);
        engine.mkdir("d").unwrap();
        engine.rmdir("d").unwrap();
        assert_eq!(engine.snapshot_state().active_fence_token, 8);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn post_finalize_write_is_rejected_and_large_write_streams_multiple_parts() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                max_append_bytes: 0,
            },
            sync_mode: VfsSyncMode::BarrierSync,
            ..ObjectStoreMountConfig::default()
        };
        let (_store, engine, root) = build_engine("post-fin-bs", cfg, 16 * 1024);
        let open = engine
            .open_file(
                "file.txt",
                OpenFlags {
                    write: true,
                    create: true,
                    truncate: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap();
        engine.write(open.fh, 0, b"hello").unwrap();
        engine.finalize_handle(open.fh, false).unwrap();
        let err = engine.write(open.fh, 5, b"more").unwrap_err();
        assert!(matches!(err, VfsError::NotSupported(_)));
        engine.finalize_handle(open.fh, true).unwrap();
        let _ = fs::remove_dir_all(root);

        // Single write > 3x part_threshold in WriteThrough drains all full parts cleanly.
        let wt_cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                ..ObjectStorePermissions::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let (wt_store, wt_engine, wt_root) = build_engine("multi-chunk-single-write", wt_cfg, 1024);
        let payload = vec![0x5A_u8; 3500];
        wt_engine
            .direct_write_file("burst.bin", &payload, false)
            .unwrap();
        assert_eq!(wt_store.get_raw("burst.bin").unwrap(), payload);
        assert_eq!(wt_store.stats().multipart_starts, 1);
        assert_eq!(wt_store.stats().multipart_parts, 4);
        let _ = fs::remove_dir_all(wt_root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn barrier_sync_rename_unlink_append_guard_and_inode_reclamation_are_consistent() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                max_append_bytes: 1024,
            },
            sync_mode: VfsSyncMode::BarrierSync,
            use_if_match: true,
            commit_guard: VfsCommitGuard {
                max_deletes_per_flush: 10,
                max_overwrites_per_flush: Some(1),
            },
            quotas: VfsMountQuotas {
                max_inodes: 8,
                ..VfsMountQuotas::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("barrier-consistency", cfg, 64 * 1024);
        store.seed_object("old.txt", b"remote-old".to_vec());
        store.seed_object("target.txt", b"remote-target".to_vec());
        store.seed_object("log.txt", b"line1\n".to_vec());

        // 1) Overwriting an uncommitted Create and then unlinking it produces NO remote delete.
        engine.direct_write_file("ephem.txt", b"v1", false).unwrap();
        engine.direct_write_file("ephem.txt", b"v2", false).unwrap();
        engine.unlink("ephem.txt").unwrap();
        assert_eq!(engine.diff().entries.len(), 0);

        // 2) Renaming a staged overwrite of a pre-existing remote object deletes the old key on flush.
        engine
            .direct_write_file("old.txt", b"updated-old", false)
            .unwrap();
        engine.rename("old.txt", "moved.txt").unwrap();
        let flushed = engine.flush(7).unwrap();
        assert_eq!(flushed.uploaded_files, 1);
        assert_eq!(flushed.deleted_files, 1);
        assert!(store.get_raw("old.txt").is_none());
        assert_eq!(store.get_raw("moved.txt").unwrap(), b"updated-old");

        // 3) `unlink(dst)` + `rename(src, dst)` in BarrierSync preserves `Overwrite` + `base_etag`
        //    and counts alongside `Append` against `max_overwrites_per_flush = Some(1)`.
        engine
            .direct_write_file("src.txt", b"replacement", false)
            .unwrap();
        engine.unlink("target.txt").unwrap();
        engine.rename("src.txt", "target.txt").unwrap();
        let diff = engine.diff();
        assert_eq!(diff.overwrites, 1);
        assert!(diff.entries.iter().any(|e| e.path == "/target.txt"
            && e.kind == VfsDiffKind::Overwrite
            && e.base_etag.is_some()));

        let fh = engine
            .open_file(
                "log.txt",
                OpenFlags {
                    write: true,
                    append: true,
                    ..OpenFlags::default()
                },
            )
            .unwrap()
            .fh;
        engine.write(fh, 6, b"line2\n").unwrap();
        engine.finalize_handle(fh, true).unwrap();
        // 1 Overwrite (target.txt) + 1 Append (log.txt) = 2 > max_overwrites_per_flush (1)!
        assert!(matches!(
            engine.flush(7),
            Err(VfsError::CommitGuardTripped(_))
        ));

        // 4) `restore_from_snapshot` clamps `next_ino` above max entry inode even if snapshot was stale.
        let mut snap = engine.snapshot_state();
        let max_ino = snap.inodes.iter().map(|e| e.ino).max().unwrap_or(ROOT_INO);
        snap.next_ino = ROOT_INO + 1;
        let restored = MaboxVfsEngine::restore_from_snapshot(
            snap,
            root.join("restored-stage"),
            store.clone(),
            Arc::clone(&engine.cache),
        )
        .unwrap();
        assert!(restored.snapshot_state().next_ino > max_ino);

        // 5) Repeated create + unlink reclaims inodes without exhausting `max_inodes = 8`.
        let _ = engine.rollback();
        for i in 0..20 {
            let name = format!("churn-{i}.txt");
            engine.direct_write_file(&name, b"x", false).unwrap();
            engine.unlink(&name).unwrap();
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn barrier_sync_rename_enforces_staging_bytes_and_dirty_files_quotas() {
        let root =
            std::env::temp_dir().join(format!("mabox-vfs-rename-quota-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "q"));
        store.seed_object("big.bin", vec![0xAB_u8; 4096]);
        store.seed_object("small.bin", b"ok");
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let mut cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".to_owned(),
            bucket: "q".to_owned(),
            sync_mode: VfsSyncMode::BarrierSync,
            ..ObjectStoreMountConfig::default()
        };
        cfg.permissions.allow_create = true;
        cfg.permissions.allow_overwrite = true;
        cfg.permissions.allow_delete = true;
        cfg.quotas.max_staging_bytes = 512;
        cfg.quotas.max_dirty_files = 1;
        let engine = MaboxVfsEngine::new(
            VfsEngineOptions::new("q", "tenant-q", "/mnt/q", root.join("stage"), 1, cfg),
            store,
            cache,
        )
        .unwrap();

        // Bug #7a: renaming a 4096-byte remote object when max_staging_bytes=512 MUST fail with NoSpace!
        let err = engine
            .rename("big.bin", "big-moved.bin")
            .expect_err("rename exceeding max_staging_bytes must be rejected");
        assert!(
            matches!(err, VfsError::NoSpace(_)),
            "expected NoSpace(-ENOSPC), got {err:?}"
        );
        assert_eq!(engine.diff().staged_bytes, 0);

        // Bug #7a (part 2): renaming a remote object creates 2 staged entries (Delete src + Write dst),
        // which exceeds max_dirty_files=1 and MUST fail with DiskQuota(-EDQUOT)!
        let err2 = engine
            .rename("small.bin", "small-moved.bin")
            .expect_err("rename exceeding max_dirty_files must be rejected");
        assert!(
            matches!(err2, VfsError::DiskQuota(_)),
            "expected DiskQuota(-EDQUOT), got {err2:?}"
        );
        assert_eq!(engine.diff().staged_bytes, 0);
        assert_eq!(engine.diff().entries.len(), 0);

        let _ = fs::remove_dir_all(root);
    }
}
