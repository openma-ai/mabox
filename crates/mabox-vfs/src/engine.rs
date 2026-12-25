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

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::fsm::vfs::{
    InodePinState, InodeTableError, InodeTableState, PureStagedEntry, PureVfsDiffKind,
    VfsStagingError, VfsStagingState, WriteHandleError, WriteHandleFinalizeAction,
    WriteHandlePhase,
};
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

/// Default S3/OSS `ListObjectsV2` page size used by streaming directory cursors.
pub const DEFAULT_LIST_PAGE_KEYS: usize = 1000;

/// One lightweight directory entry yielded by [`OpenDirCursor`] without forcing
/// eager inode table allocation on plain `FUSE_READDIR`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Streaming paginated directory cursor (`opendir` / `readdir` / `readdirplus` / `getdents64`).
///
/// Opening a cursor validates directory existence and authorization without
/// draining any remote `ListObjectsV2` pages. Remote pages are fetched
/// incrementally on demand (at most one page at a time), already-consumed
/// entries are dropped as the guest's read offset advances so host RAM stays
/// `O(page_size)`, and plain `FUSE_READDIR` avoids inode table pressure.
#[derive(Clone, Debug)]
pub struct OpenDirCursor {
    dir_ino: u64,
    rel_path: String,
    list_prefix: String,
    next_continuation_token: Option<String>,
    remote_started: bool,
    remote_exhausted: bool,
    local_overlay: BTreeMap<String, (bool, u64)>,
    staged_deletes: BTreeSet<String>,
    local_overlay_drained: bool,
    base_offset: usize,
    buffered: VecDeque<StreamDirEntry>,
    last_remote_name: Option<String>,
}

impl OpenDirCursor {
    /// Directory inode associated with this cursor.
    #[must_use]
    pub const fn dir_ino(&self) -> u64 {
        self.dir_ino
    }

    /// Mount-relative path of the open directory.
    #[must_use]
    pub fn rel_path(&self) -> &str {
        &self.rel_path
    }
}

/// Deterministic non-zero synthetic inode for plain `FUSE_READDIR` entries that
/// are not currently resident in the bounded `InodeTable`. Bit 63 is set so
/// synthetic hashes never collide with sequential real inodes (`1..2^63`).
#[must_use]
pub fn synthetic_readdir_ino(rel_path: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in rel_path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let masked = (hash & 0x7fff_ffff_ffff_ffff).max(2);
    (1_u64 << 63) | masked
}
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

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(v: &u64) -> bool {
    *v == 0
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
    /// Whether this inode held an active pin when snapshotted (preserved across
    /// pause/resume so live guest FDs/dentries are never prematurely evicted).
    #[serde(default, skip_serializing_if = "is_false")]
    pub pinned: bool,
    /// Kernel FUSE lookup refcount preserved across pause/resume snapshots.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub nlookup: u64,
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

const fn to_pure_diff_kind(kind: VfsDiffKind) -> PureVfsDiffKind {
    match kind {
        VfsDiffKind::Create => PureVfsDiffKind::Create,
        VfsDiffKind::Overwrite => PureVfsDiffKind::Overwrite,
        VfsDiffKind::Append => PureVfsDiffKind::Append,
        VfsDiffKind::Delete => PureVfsDiffKind::Delete,
    }
}

const fn from_pure_diff_kind(kind: PureVfsDiffKind) -> VfsDiffKind {
    match kind {
        PureVfsDiffKind::Create => VfsDiffKind::Create,
        PureVfsDiffKind::Overwrite => VfsDiffKind::Overwrite,
        PureVfsDiffKind::Append => VfsDiffKind::Append,
        PureVfsDiffKind::Delete => VfsDiffKind::Delete,
    }
}

fn map_staging_error(err: VfsStagingError, src_rel: &str) -> VfsError {
    match err {
        VfsStagingError::StagingBytesQuotaExceeded { attempted, limit } => VfsError::NoSpace(
            format!("max_staging_bytes quota exceeded ({attempted} > {limit} bytes)"),
        ),
        VfsStagingError::DirtyFilesQuotaExceeded { limit } => {
            VfsError::DiskQuota(format!("max_dirty_files quota exceeded ({limit})"))
        }
        VfsStagingError::SourceNotFound => VfsError::NotFound(src_rel.to_owned()),
        VfsStagingError::SourceConcurrentlyModified => VfsError::PreconditionFailed(format!(
            "source file {src_rel:?} was concurrently modified during rename"
        )),
        VfsStagingError::CommitGuardDeletesExceeded { deletes, limit } => {
            VfsError::CommitGuardTripped(format!(
                "batch contains {deletes} deletions exceeding max_deletes_per_flush ({limit}); inspect with /diff or discard with /rollback"
            ))
        }
        VfsStagingError::CommitGuardOverwritesExceeded { overwrites, limit } => {
            VfsError::CommitGuardTripped(format!(
                "batch contains {overwrites} overwrites exceeding max_overwrites_per_flush ({limit})"
            ))
        }
    }
}

#[derive(Debug)]
enum OpenHandle {
    Read { ino: u64, rel_path: String },
    Write(Box<ActiveWriteHandle>),
}

#[derive(Debug)]
struct ActiveWriteHandle {
    ino: u64,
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
    /// Authoritative pure Sans-I/O handle lifecycle phase (`WriteHandleFsm`).
    phase: WriteHandlePhase,
}

#[derive(Debug)]
struct EngineState {
    next_ino: u64,
    next_fh: u64,
    ino_to_node: HashMap<u64, InodeRecord>,
    path_to_ino: HashMap<String, u64>,
    /// Authoritative pure Sans-I/O bounded inode pin/refcount/LRU eviction FSM (`INV-S30`).
    inode_table: InodeTableState,
    /// Local virtual empty directories created via `mkdir`.
    local_dirs: BTreeSet<String>,
    /// Active open file handles (`fh -> OpenHandle`).
    handles: HashMap<u64, OpenHandle>,
    /// Authoritative pure Sans-I/O `BarrierSync` staging, byte/file quota,
    /// rename, sequence-checked flush ack, and rollback FSM (`VfsStagingFsm`).
    staging: VfsStagingState<String, PathBuf>,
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
        let max_staging_bytes = options.config.quotas.max_staging_bytes;
        let max_dirty_files = options.config.quotas.max_dirty_files;
        let max_inodes = usize::try_from(options.config.quotas.max_inodes)
            .unwrap_or(usize::MAX)
            .max(1);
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
                ino_to_node,
                path_to_ino,
                inode_table: InodeTableState::new(max_inodes),
                local_dirs: BTreeSet::new(),
                handles: HashMap::new(),
                staging: VfsStagingState::new(max_staging_bytes, max_dirty_files),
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

    /// Owning tenant / trust-domain identifier bound to this mount.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.options.tenant_id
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
            .map(|(&ino, rec)| {
                let pin_state = guard.inode_table.pin_state(ino).unwrap_or_default();
                VfsInodeSnapshotEntry {
                    ino,
                    rel_path: rec.rel_path.clone(),
                    is_dir: rec.is_dir,
                    created_in_session: guard.staging.session_created_paths.contains(&rec.rel_path),
                    pinned: ino != ROOT_INO && pin_state.is_pinned(),
                    nlookup: pin_state.nlookup,
                }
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
            guard.staging.session_created_paths.clear();
            guard.local_dirs.clear();
            let configured_max = usize::try_from(engine.options.config.quotas.max_inodes)
                .unwrap_or(usize::MAX)
                .max(1);
            guard.inode_table =
                InodeTableState::new(configured_max.max(snapshot.inodes.len().max(1)));
            let mut max_entry_ino = ROOT_INO;
            for entry in snapshot.inodes {
                max_entry_ino = max_entry_ino.max(entry.ino);
                guard.path_to_ino.insert(entry.rel_path.clone(), entry.ino);
                if entry.created_in_session {
                    guard
                        .staging
                        .session_created_paths
                        .insert(entry.rel_path.clone());
                }
                guard.ino_to_node.insert(
                    entry.ino,
                    InodeRecord {
                        rel_path: entry.rel_path,
                        is_dir: entry.is_dir,
                    },
                );
                if entry.ino != ROOT_INO {
                    let initial = InodePinState {
                        nlookup: entry.nlookup,
                        snapshot_pinned: entry.pinned && entry.nlookup == 0,
                        ..InodePinState::default()
                    };
                    let _ = guard.inode_table.admit(entry.ino, initial);
                }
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

    fn purge_evicted_inode_locked(guard: &mut EngineState, evicted_ino: u64) {
        if evicted_ino == ROOT_INO {
            return;
        }
        if let Some(rec) = guard.ino_to_node.remove(&evicted_ino)
            && guard.path_to_ino.get(&rec.rel_path).copied() == Some(evicted_ino)
        {
            guard.path_to_ino.remove(&rec.rel_path);
        }
    }

    fn remove_handle_locked(guard: &mut EngineState, fh: u64) {
        let Some(handle) = guard.handles.remove(&fh) else {
            return;
        };
        let ino = match handle {
            OpenHandle::Read { ino, .. } => ino,
            OpenHandle::Write(w) => w.ino,
        };
        if let Ok(Some(reclaimed)) = guard.inode_table.dec_open_handle(ino) {
            Self::purge_evicted_inode_locked(guard, reclaimed);
        }
    }

    fn set_staged_dirty_by_path_locked(guard: &mut EngineState, rel_path: &str, dirty: bool) {
        let Some(&ino) = guard.path_to_ino.get(rel_path) else {
            return;
        };
        if let Some(reclaimed) = guard.inode_table.set_staged_dirty(ino, dirty) {
            Self::purge_evicted_inode_locked(guard, reclaimed);
        }
    }

    fn record_upload_timestamp_locked(
        guard: &mut EngineState,
        max_uploads_per_minute: Option<u32>,
    ) {
        if max_uploads_per_minute.is_none() {
            guard.upload_timestamps.clear();
            return;
        }
        let now = Instant::now();
        if let Some(cutoff) = now.checked_sub(Duration::from_secs(60)) {
            while guard.upload_timestamps.front().is_some_and(|t| *t < cutoff) {
                guard.upload_timestamps.pop_front();
            }
        }
        guard.upload_timestamps.push_back(now);
    }

    fn reclaim_inode_locked(guard: &mut EngineState, rel_path: &str) {
        if rel_path.is_empty() {
            return;
        }
        if let Some(ino) = guard.path_to_ino.remove(rel_path)
            && ino != ROOT_INO
            && let Some(reclaimed) = guard.inode_table.mark_unlinked(ino)
        {
            guard.ino_to_node.remove(&reclaimed);
        }
    }

    fn update_inodes_on_rename_locked(
        guard: &mut EngineState,
        src_rel: &str,
        dst_rel: &str,
    ) -> Result<(), VfsError> {
        Self::reclaim_inode_locked(guard, dst_rel);
        let src_has_open = guard.handles.values().any(|h| match h {
            OpenHandle::Read { rel_path: p, .. } => p == src_rel,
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
            guard.inode_table.touch(src_ino);
            return Ok(());
        }
        let _ = Self::ensure_inode_locked(guard, dst_rel, false)?;
        Ok(())
    }

    fn ensure_inode_locked(
        guard: &mut EngineState,
        rel_path: &str,
        is_dir: bool,
    ) -> Result<u64, VfsError> {
        if let Some(&ino) = guard.path_to_ino.get(rel_path) {
            if let Some(rec) = guard.ino_to_node.get_mut(&ino) {
                rec.is_dir = is_dir;
            }
            guard.inode_table.touch(ino);
            return Ok(ino);
        }
        let ino = guard.next_ino;
        match guard.inode_table.admit(ino, InodePinState::default()) {
            Ok(Some(evicted_ino)) => {
                Self::purge_evicted_inode_locked(guard, evicted_ino);
            }
            Ok(None) => {}
            Err(InodeTableError::NoSpaceAllPinned) => {
                return Err(VfsError::NoSpace(format!(
                    "inode quota exceeded: all {} resident inodes are pinned",
                    guard.inode_table.max_inodes()
                )));
            }
            Err(err) => {
                return Err(VfsError::InvalidInput(format!(
                    "inode admission failed: {err:?}"
                )));
            }
        }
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

    /// Increments the FUSE kernel lookup refcount (`nlookup`) on `ino`.
    pub fn inc_nlookup(&self, ino: u64, delta: u64) {
        if ino == ROOT_INO || delta == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = guard.inode_table.inc_nlookup(ino, delta);
    }

    /// Decrements `nlookup` on `ino` (`FUSE_FORGET`) and immediately reclaims
    /// the inode if it was unlinked and all pins have dropped to zero.
    pub fn forget(&self, ino: u64, nlookup: u64) {
        if ino == ROOT_INO || nlookup == 0 {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(reclaimed) = guard.inode_table.forget(ino, nlookup) {
            Self::purge_evicted_inode_locked(&mut guard, reclaimed);
        }
    }

    /// Applies `FUSE_BATCH_FORGET` over `(ino, nlookup)` pairs.
    pub fn batch_forget(&self, items: &[(u64, u64)]) {
        if items.is_empty() {
            return;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for reclaimed in guard.inode_table.batch_forget(items) {
            Self::purge_evicted_inode_locked(&mut guard, reclaimed);
        }
    }

    /// Pins an open handle (e.g. open directory handle) on `ino`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if `ino` is not resident.
    pub fn pin_open_handle(&self, ino: u64) -> Result<(), VfsError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .inode_table
            .inc_open_handle(ino)
            .map_err(|_| VfsError::NotFound(format!("inode {ino}")))
    }

    /// Unpins an open handle (e.g. closed directory handle) on `ino`.
    pub fn unpin_open_handle(&self, ino: u64) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Ok(Some(reclaimed)) = guard.inode_table.dec_open_handle(ino) {
            Self::purge_evicted_inode_locked(&mut guard, reclaimed);
        }
    }

    /// Acquires a Linux 6.9+ `FUSE_PASSTHROUGH` backing-fd pin on `ino` (#101).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if `ino` has no active open handle.
    pub fn pin_backing_fd(&self, ino: u64) -> Result<(), VfsError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.inode_table.inc_backing_pin(ino).map_err(|_| {
            VfsError::NotFound(format!("backing pin requires open handle on inode {ino}"))
        })
    }

    /// Releases a `FUSE_PASSTHROUGH` backing-fd pin on `ino`.
    pub fn unpin_backing_fd(&self, ino: u64) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Ok(Some(reclaimed)) = guard.inode_table.dec_backing_pin(ino) {
            Self::purge_evicted_inode_locked(&mut guard, reclaimed);
        }
    }

    /// Acquires a `lisafs` control-fd / walk pin on `ino`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`] if `ino` is not resident.
    pub fn pin_lisafs(&self, ino: u64) -> Result<(), VfsError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .inode_table
            .inc_lisafs_pin(ino)
            .map_err(|_| VfsError::NotFound(format!("inode {ino}")))
    }

    /// Releases a `lisafs` control-fd / walk pin on `ino`.
    pub fn unpin_lisafs(&self, ino: u64) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Ok(Some(reclaimed)) = guard.inode_table.dec_lisafs_pin(ino) {
            Self::purge_evicted_inode_locked(&mut guard, reclaimed);
        }
    }

    /// Returns the number of currently resident inodes (including `ROOT_INO`).
    #[must_use]
    pub fn resident_inode_count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.inode_table.len()
    }

    /// Returns the current [`InodePinState`] for `ino`, if resident.
    #[must_use]
    pub fn inode_pin_state(&self, ino: u64) -> Option<InodePinState> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.inode_table.pin_state(ino)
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
            if let Some(staged) = guard.staging.staged.get(&rel_path) {
                return match staged {
                    PureStagedEntry::Delete { .. } => Err(VfsError::NotFound(rel_path)),
                    PureStagedEntry::Write {
                        size_bytes,
                        mtime_secs,
                        base_etag,
                        ..
                    } => {
                        let size = *size_bytes;
                        let mtime = *mtime_secs;
                        let etag = base_etag.clone();
                        let ino = Self::ensure_inode_locked(&mut guard, &rel_path, false)?;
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
                OpenHandle::Write(w) if w.rel_path == rel_path && w.phase.reports_live_size() => {
                    Some(w.write_pos)
                }
                _ => None,
            }) {
                let ino = Self::ensure_inode_locked(&mut guard, &rel_path, false)?;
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
                let ino = Self::ensure_inode_locked(&mut guard, &rel_path, true)?;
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

        // 2) Check local metadata / negative dentry cache (and optional Tier-2 HRW peer)
        // honoring per-mount `cache_ttl_ms` (`0` always revalidates with remote OSS).
        let ttl = Duration::from_millis(self.options.config.cache_ttl_ms);
        let cached = self
            .cache
            .get_metadata_with_ttl(
                &self.options.tenant_id,
                &self.endpoint_hash,
                self.backend.bucket_name(),
                &full_key,
                ttl,
            )
            .or_else(|| {
                self.cache.try_fetch_peer_metadata(
                    &self.options.tenant_id,
                    &self.endpoint_hash,
                    self.backend.bucket_name(),
                    &full_key,
                    ttl,
                    self.backend.requires_auth_gate(),
                )
            });
        if let Some(cached) = cached {
            return match cached {
                CachedMetadata::Negative => Err(VfsError::NotFound(rel_path)),
                CachedMetadata::Directory => {
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    let ino = Self::ensure_inode_locked(&mut guard, &rel_path, true)?;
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
                    let ino = Self::ensure_inode_locked(&mut guard, &rel_path, false)?;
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
            let ino = Self::ensure_inode_locked(&mut guard, &rel_path, true)?;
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
            let ino = Self::ensure_inode_locked(&mut guard, &rel_path, false)?;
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
        guard.staging.staged.iter().any(|(path, mutation)| {
            path.starts_with(&prefix) && matches!(mutation, PureStagedEntry::Write { .. })
        }) || guard.local_dirs.iter().any(|d| d.starts_with(&prefix))
    }

    fn list_prefix_for_dir(&self, dir_rel: &str) -> Result<String, VfsError> {
        if dir_rel.is_empty() {
            Ok(self.normalized_prefix.clone())
        } else {
            Ok(format!("{}/", self.full_key(dir_rel)?))
        }
    }

    fn invalidate_parent_list_pages(&self, rel_path: &str) {
        let parent_rel = rel_path.rsplit_once('/').map_or("", |(p, _)| p);
        if let Ok(list_prefix) = self.list_prefix_for_dir(parent_rel) {
            let _ = self.cache.invalidate_list_pages_for_prefix(
                &self.options.tenant_id,
                &self.endpoint_hash,
                self.backend.bucket_name(),
                &list_prefix,
            );
        }
    }

    fn invalidate_dir_list_pages(&self, dir_rel: &str) {
        if let Ok(list_prefix) = self.list_prefix_for_dir(dir_rel) {
            let _ = self.cache.invalidate_list_pages_for_prefix(
                &self.options.tenant_id,
                &self.endpoint_hash,
                self.backend.bucket_name(),
                &list_prefix,
            );
        }
    }

    fn fetch_list_page_cached(
        &self,
        list_prefix: &str,
        continuation: Option<&str>,
    ) -> Result<crate::backend::ListPage, VfsError> {
        let ttl = Duration::from_millis(self.options.config.cache_ttl_ms);
        if let Some(page) = self.cache.get_list_page_with_ttl(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            list_prefix,
            continuation,
            ttl,
        ) {
            return Ok(page);
        }
        if let Some(page) = self.cache.try_fetch_peer_list_page(
            &self.options.tenant_id,
            &self.endpoint_hash,
            self.backend.bucket_name(),
            list_prefix,
            continuation,
            ttl,
            self.backend.requires_auth_gate(),
        ) {
            return Ok(page);
        }

        let page = self.backend.list_prefix(
            list_prefix,
            Some("/"),
            continuation,
            DEFAULT_LIST_PAGE_KEYS,
        )?;
        if !ttl.is_zero() {
            self.cache.put_list_page(
                &self.options.tenant_id,
                &self.endpoint_hash,
                self.backend.bucket_name(),
                list_prefix,
                continuation,
                page.clone(),
            );
            for obj in &page.objects {
                if obj.key == list_prefix {
                    continue;
                }
                self.cache.put_metadata(
                    &self.options.tenant_id,
                    &self.endpoint_hash,
                    self.backend.bucket_name(),
                    &obj.key,
                    CachedMetadata::Object {
                        size_bytes: obj.size_bytes,
                        etag: obj.etag.clone(),
                        mtime_secs: obj.last_modified_unix_secs,
                    },
                );
            }
        }
        Ok(page)
    }

    fn snapshot_dir_local_overlay(
        &self,
        rel_path: &str,
    ) -> (BTreeMap<String, (bool, u64)>, BTreeSet<String>) {
        let child_prefix = if rel_path.is_empty() {
            String::new()
        } else {
            format!("{rel_path}/")
        };
        let mut local_overlay: BTreeMap<String, (bool, u64)> = BTreeMap::new();
        let mut staged_deletes: BTreeSet<String> = BTreeSet::new();
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for local_dir in &guard.local_dirs {
            if let Some(rest) = local_dir.strip_prefix(&child_prefix)
                && !rest.is_empty()
            {
                let first = rest.split('/').next().unwrap_or("");
                if !first.is_empty() {
                    local_overlay.insert(first.to_owned(), (true, 0));
                }
            }
        }
        for (staged_path, mutation) in &guard.staging.staged {
            let Some(rest) = staged_path.strip_prefix(&child_prefix) else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            if let Some((subdir, _)) = rest.split_once('/') {
                if matches!(mutation, PureStagedEntry::Write { .. }) {
                    local_overlay.insert(subdir.to_owned(), (true, 0));
                }
                continue;
            }
            match mutation {
                PureStagedEntry::Write { size_bytes, .. } => {
                    staged_deletes.remove(rest);
                    local_overlay.insert(rest.to_owned(), (false, *size_bytes));
                }
                PureStagedEntry::Delete { .. } => {
                    local_overlay.remove(rest);
                    staged_deletes.insert(rest.to_owned());
                }
            }
        }
        (local_overlay, staged_deletes)
    }

    /// Opens a streaming paginated [`OpenDirCursor`] for `dir_ino` without
    /// draining any remote `ListObjectsV2` pages.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NotFound`], [`VfsError::NotADirectory`], or authorization errors.
    pub fn open_dir_cursor(&self, dir_ino: u64) -> Result<OpenDirCursor, VfsError> {
        let rel_path = self.path_for_inode(dir_ino)?;
        self.open_dir_cursor_by_path(dir_ino, &rel_path)
    }

    fn open_dir_cursor_by_path(
        &self,
        dir_ino: u64,
        raw_rel_path: &str,
    ) -> Result<OpenDirCursor, VfsError> {
        let rel_path = normalize_rel_path(raw_rel_path)?;
        if !rel_path.is_empty() {
            let attr = self.getattr_by_path(&rel_path)?;
            if !attr.is_dir {
                return Err(VfsError::NotADirectory(rel_path));
            }
        }
        self.ensure_authorized()?;
        let list_prefix = self.list_prefix_for_dir(&rel_path)?;
        let (local_overlay, staged_deletes) = self.snapshot_dir_local_overlay(&rel_path);
        Ok(OpenDirCursor {
            dir_ino,
            rel_path,
            list_prefix,
            next_continuation_token: None,
            remote_started: false,
            remote_exhausted: false,
            local_overlay,
            staged_deletes,
            local_overlay_drained: false,
            base_offset: 0,
            buffered: VecDeque::new(),
            last_remote_name: None,
        })
    }

    fn reset_dir_cursor(&self, cursor: &mut OpenDirCursor) {
        let (local_overlay, staged_deletes) = self.snapshot_dir_local_overlay(&cursor.rel_path);
        cursor.next_continuation_token = None;
        cursor.remote_started = false;
        cursor.remote_exhausted = false;
        cursor.local_overlay = local_overlay;
        cursor.staged_deletes = staged_deletes;
        cursor.local_overlay_drained = false;
        cursor.base_offset = 0;
        cursor.buffered.clear();
        cursor.last_remote_name = None;
    }

    fn advance_dir_cursor_page(&self, cursor: &mut OpenDirCursor) -> Result<bool, VfsError> {
        if !cursor.remote_exhausted {
            let token = if cursor.remote_started {
                cursor.next_continuation_token.as_deref()
            } else {
                None
            };
            cursor.remote_started = true;
            let page = self.fetch_list_page_cached(&cursor.list_prefix, token)?;
            cursor.next_continuation_token = page.next_continuation_token;
            if cursor.next_continuation_token.is_none() {
                cursor.remote_exhausted = true;
            }

            let mut page_entries: BTreeMap<String, (bool, u64)> = BTreeMap::new();
            for obj in page.objects {
                if obj.key == cursor.list_prefix {
                    continue;
                }
                let Some(name) = obj.key.strip_prefix(&cursor.list_prefix) else {
                    continue;
                };
                if name.is_empty() || name.contains('/') {
                    continue;
                }
                page_entries
                    .entry(name.to_owned())
                    .or_insert((false, obj.size_bytes));
            }
            for cp in page.common_prefixes {
                let Some(rest) = cp.strip_prefix(&cursor.list_prefix) else {
                    continue;
                };
                let name = rest.trim_end_matches('/');
                if name.is_empty() || name.contains('/') {
                    continue;
                }
                if let Some((was_dir, _)) = page_entries.get(name)
                    && !was_dir
                {
                    tracing::warn!(
                        mount = %self.options.mount_name,
                        entry = %name,
                        "wild-bucket collision during readdir: directory overrides file"
                    );
                }
                page_entries.insert(name.to_owned(), (true, 0));
            }

            for (name, (mut is_dir, mut size_bytes)) in page_entries {
                if cursor.last_remote_name.as_deref() == Some(name.as_str()) {
                    if is_dir
                        && let Some(prev) = cursor.buffered.back_mut()
                        && prev.name == name
                    {
                        prev.is_dir = true;
                        prev.size_bytes = 0;
                        prev.mode = 0o040_755;
                    }
                    continue;
                }
                if cursor.staged_deletes.contains(&name) {
                    continue;
                }
                if let Some((ov_dir, ov_size)) = cursor.local_overlay.remove(&name) {
                    is_dir = ov_dir;
                    size_bytes = ov_size;
                }
                cursor.last_remote_name = Some(name.clone());
                cursor.buffered.push_back(StreamDirEntry {
                    name,
                    is_dir,
                    size_bytes,
                    mode: if is_dir { 0o040_755 } else { 0o100_644 },
                });
            }
            return Ok(true);
        }

        if !cursor.local_overlay_drained {
            cursor.local_overlay_drained = true;
            let remaining = std::mem::take(&mut cursor.local_overlay);
            for (name, (is_dir, size_bytes)) in remaining {
                cursor.buffered.push_back(StreamDirEntry {
                    name,
                    is_dir,
                    size_bytes,
                    mode: if is_dir { 0o040_755 } else { 0o100_644 },
                });
            }
            return Ok(!cursor.buffered.is_empty());
        }

        Ok(false)
    }

    /// Peeks the logical directory entry at `offset` on `cursor`, fetching remote
    /// `ListObjectsV2` pages lazily on demand and dropping entries strictly prior
    /// to `offset` so host memory remains bounded by `O(page_size)`.
    ///
    /// # Errors
    ///
    /// Returns backend errors if fetching the next remote page fails.
    pub fn read_dir_cursor_entry<'a>(
        &self,
        cursor: &'a mut OpenDirCursor,
        offset: usize,
    ) -> Result<Option<&'a StreamDirEntry>, VfsError> {
        if offset < cursor.base_offset {
            self.reset_dir_cursor(cursor);
        }
        let drop_count = offset
            .saturating_sub(cursor.base_offset)
            .min(cursor.buffered.len());
        if drop_count > 0 {
            cursor.buffered.drain(..drop_count);
            cursor.base_offset = cursor.base_offset.saturating_add(drop_count);
        }

        while offset >= cursor.base_offset.saturating_add(cursor.buffered.len()) {
            let made_progress = self.advance_dir_cursor_page(cursor)?;
            let skip = offset
                .saturating_sub(cursor.base_offset)
                .min(cursor.buffered.len());
            if skip > 0 {
                cursor.buffered.drain(..skip);
                cursor.base_offset = cursor.base_offset.saturating_add(skip);
            }
            if !made_progress && offset >= cursor.base_offset.saturating_add(cursor.buffered.len())
            {
                return Ok(None);
            }
        }

        Ok(cursor.buffered.get(offset - cursor.base_offset))
    }

    /// Resolves an inode number for plain `FUSE_READDIR` / `lisafs GETDENTS64`
    /// WITHOUT allocating or pinning a new `InodeTable` entry when absent.
    #[must_use]
    pub fn readdir_ino_without_alloc(&self, parent_rel: &str, name: &str) -> u64 {
        let child_rel = join_rel(parent_rel, name);
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .path_to_ino
            .get(&child_rel)
            .copied()
            .unwrap_or_else(|| synthetic_readdir_ino(&child_rel))
    }

    /// Ensures a real resident inode exists for `(parent_rel, name)` AND
    /// atomically increments `nlookup += 1` (used strictly for serialized
    /// `FUSE_READDIRPLUS` entries).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::NoSpace`] if every resident non-root inode is pinned.
    pub fn ensure_child_inode_with_nlookup(
        &self,
        parent_rel: &str,
        name: &str,
        is_dir: bool,
    ) -> Result<u64, VfsError> {
        let child_rel = join_rel(parent_rel, name);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ino = Self::ensure_inode_locked(&mut guard, &child_rel, is_dir)?;
        let _ = guard.inode_table.inc_nlookup(ino, 1);
        Ok(ino)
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
    pub fn readdir_by_path(&self, raw_rel_path: &str) -> Result<Vec<VfsDirEntry>, VfsError> {
        let mut cursor = self.open_dir_cursor_by_path(ROOT_INO, raw_rel_path)?;
        let rel_path = cursor.rel_path.clone();
        let mut raw_entries = Vec::new();
        let mut idx = 0usize;
        while let Some(entry) = self.read_dir_cursor_entry(&mut cursor, idx)? {
            raw_entries.push(entry.clone());
            idx += 1;
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            let child_rel = join_rel(&rel_path, &entry.name);
            let ino = Self::ensure_inode_locked(&mut guard, &child_rel, entry.is_dir)?;
            out.push(VfsDirEntry {
                ino,
                name: entry.name,
                is_dir: entry.is_dir,
                size_bytes: entry.size_bytes,
                mode: entry.mode,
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
            let mut attr = self.getattr_by_path(&rel_path)?;
            if attr.is_dir {
                return Err(VfsError::IsADirectory(rel_path));
            }
            let passthrough_backing_path = self.try_passthrough_path(&rel_path, &full_key, &attr);
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let ino = Self::ensure_inode_locked(&mut guard, &rel_path, false)?;
            attr.ino = ino;
            let _ = guard.inode_table.inc_open_handle(ino);
            let fh = guard.next_fh;
            guard.next_fh = guard.next_fh.saturating_add(1);
            guard.handles.insert(fh, OpenHandle::Read { ino, rel_path });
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
            let in_session = guard.staging.session_created_paths.contains(&rel_path);
            let uncommitted_create = matches!(
                guard.staging.staged.get(&rel_path),
                Some(PureStagedEntry::Write {
                    kind: PureVfsDiffKind::Create,
                    created_in_session: true,
                    ..
                })
            );
            let del_etag = match guard.staging.staged.get(&rel_path) {
                Some(PureStagedEntry::Delete { base_etag, .. }) => Some(base_etag.clone()),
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
            .filter(|h| matches!(h, OpenHandle::Write(w) if w.phase.counts_as_active_writer()))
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
        if self.options.config.sync_mode == VfsSyncMode::BarrierSync {
            guard
                .staging
                .check_can_stage_path(&rel_path)
                .map_err(|err| map_staging_error(err, &rel_path))?;
        }

        // Enforce `max_staging_bytes` for preloaded append bytes.
        guard
            .staging
            .charge_open_handle_bytes(preload_len)
            .map_err(|err| map_staging_error(err, &rel_path))?;

        let ino = match Self::ensure_inode_locked(&mut guard, &rel_path, false) {
            Ok(ino) => ino,
            Err(err) => {
                guard.staging.release_open_handle_bytes(preload_len);
                return Err(err);
            }
        };
        let fh = guard.next_fh;
        guard.next_fh = guard.next_fh.saturating_add(1);

        let (staging_file, buffer) = if self.options.config.sync_mode == VfsSyncMode::BarrierSync {
            let seq = self.next_stage_seq.fetch_add(1, Ordering::Relaxed);
            let path = self.options.staging_dir.join(format!("stage-{seq}.bin"));
            if let Err(err) = fs::write(&path, &preload_bytes) {
                guard.staging.release_open_handle_bytes(preload_len);
                return Err(err.into());
            }
            (Some(path), Vec::new())
        } else {
            (None, preload_bytes)
        };
        guard.peak_write_buffer_bytes = guard.peak_write_buffer_bytes.max(buffer.len());

        let _ = guard.inode_table.inc_open_handle(ino);
        guard.handles.insert(
            fh,
            OpenHandle::Write(Box::new(ActiveWriteHandle {
                ino,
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
                phase: WriteHandlePhase::Open,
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
        if attr.size == 0 {
            return None;
        }
        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.staging.staged.contains_key(rel_path) {
                return None;
            }
        }
        let require_auth = self.backend.requires_auth_gate();
        // 1) Direct immutable local NVMe backing file (e.g. unpacked CAS OCI layer):
        //    eligible for Linux 6.9+ FUSE_PASSTHROUGH on first open at any file size.
        if let Some(backing_path) = self.backend.local_backing_path(full_key) {
            let authorized = !require_auth
                || self.cache.is_prefix_scope_authorized(
                    &self.options.tenant_id,
                    &self.endpoint_hash,
                    self.backend.bucket_name(),
                    full_key,
                );
            if authorized && backing_path.is_file() {
                return Some(backing_path);
            }
            return None;
        }
        // 2) Single-chunk cached remote object in TenantReadCache.
        if attr.size > u64::try_from(self.cache.chunk_size_bytes()).unwrap_or(u64::MAX) {
            return None;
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
            .chunk_path_if_authorized(&chunk_key, require_auth)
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
                Some(OpenHandle::Read { rel_path, .. }) => rel_path.clone(),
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
            match guard.staging.staged.get(&rel_path) {
                Some(PureStagedEntry::Delete { .. }) => return Err(VfsError::NotFound(rel_path)),
                Some(PureStagedEntry::Write { staging_ref, .. }) => Some(staging_ref.clone()),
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
                let cas_digest_hint = self.backend.immutable_cas_digest(&full_key);
                if let Some(peer_hit) = self.cache.try_fetch_peer_chunk(
                    &chunk_key,
                    chunk_start,
                    fetch_len,
                    cas_digest_hint.as_deref(),
                    require_auth,
                ) {
                    peer_hit
                } else {
                    let (fetched, meta) =
                        self.backend.get_range(&full_key, chunk_start, fetch_len)?;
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
                }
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
            let used_before = guard.staging.used_staging_bytes();
            let Some(handle) = guard.handles.get_mut(&fh) else {
                return Err(VfsError::InvalidInput(format!("unknown file handle {fh}")));
            };
            let OpenHandle::Write(writer) = handle else {
                return Err(VfsError::PermissionDenied(
                    "handle was opened read-only".into(),
                ));
            };
            if let Err(err) = writer.phase.check_writable() {
                return match err {
                    WriteHandleError::PreviouslyFailed => Err(VfsError::BackendIo(
                        "write handle previously failed and cannot accept further writes".into(),
                    )),
                    WriteHandleError::AlreadyFinalized => Err(VfsError::NotSupported(
                        "cannot write to an already-finalized handle on an ObjectStore mount; open a new handle instead".into(),
                    )),
                };
            }
            if offset != writer.write_pos {
                let expected_pos = writer.write_pos;
                let abort_mpu = writer.multipart.take();
                writer.phase.mark_failed();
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
                guard
                    .staging
                    .charge_open_handle_bytes(add_bytes)
                    .map_err(|err| map_staging_error(err, ""))?;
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
            guard
                .staging
                .charge_open_handle_bytes(add_bytes)
                .map_err(|err| map_staging_error(err, ""))?;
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
                guard.staging.release_open_handle_bytes(release);
            }
        }

        Ok(data.len())
    }

    fn mark_write_handle_failed(&self, fh: u64) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut release = 0_u64;
        if let Some(OpenHandle::Write(writer)) = guard.handles.get_mut(&fh) {
            writer.phase.mark_failed();
            writer.buffer.clear();
            release = writer.charged_staging_bytes;
            writer.charged_staging_bytes = 0;
        }
        guard.staging.release_open_handle_bytes(release);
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
                        Self::remove_handle_locked(&mut guard, fh);
                    }
                    return Ok(());
                }
                OpenHandle::Write(writer) => {
                    match writer.phase.begin_finalize(is_fenced_out) {
                        WriteHandleFinalizeAction::AlreadyFinalizedNoOp => {
                            if remove_handle {
                                Self::remove_handle_locked(&mut guard, fh);
                            }
                            return Ok(());
                        }
                        WriteHandleFinalizeAction::AbortFailed => {
                            let abort_mpu = writer.multipart.take();
                            let charged = writer.charged_staging_bytes;
                            writer.charged_staging_bytes = 0;
                            let stage_file = writer.staging_file.take();
                            if remove_handle {
                                Self::remove_handle_locked(&mut guard, fh);
                            }
                            guard.staging.release_open_handle_bytes(charged);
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
                        WriteHandleFinalizeAction::AbortStaleFence => {
                            let abort_mpu = writer.multipart.take();
                            let charged = writer.charged_staging_bytes;
                            let stage_file = writer.staging_file.take();
                            writer.charged_staging_bytes = 0;
                            if remove_handle {
                                Self::remove_handle_locked(&mut guard, fh);
                            }
                            guard.staging.release_open_handle_bytes(charged);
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
                        WriteHandleFinalizeAction::Commit => {}
                    }

                    // BarrierSync: move completed temp file into staged map (no OSS call yet).
                    if let Some(staging_path) = writer.staging_file.take() {
                        let rel_path = writer.rel_path.clone();
                        let size_bytes = writer.write_pos;
                        let charged = writer.charged_staging_bytes;
                        let kind = to_pure_diff_kind(writer.kind);
                        let base_etag = writer.base_etag.clone();
                        let created_in_session = writer.created_in_session;
                        writer.charged_staging_bytes = 0;
                        let stage_path_for_cleanup = staging_path.clone();
                        let commit_res = guard.staging.commit_write_handle(
                            rel_path.clone(),
                            kind,
                            staging_path,
                            size_bytes,
                            charged,
                            base_etag,
                            created_in_session,
                            unix_now_secs(),
                        );
                        match commit_res {
                            Ok(old_file) => {
                                Self::set_staged_dirty_by_path_locked(&mut guard, &rel_path, true);
                                if remove_handle {
                                    Self::remove_handle_locked(&mut guard, fh);
                                }
                                if let Some(old_path) = old_file {
                                    let _ = fs::remove_file(old_path);
                                }
                                return Ok(());
                            }
                            Err(err) => {
                                if remove_handle {
                                    Self::remove_handle_locked(&mut guard, fh);
                                }
                                guard.staging.release_open_handle_bytes(charged);
                                drop(guard);
                                let _ = fs::remove_file(stage_path_for_cleanup);
                                return Err(map_staging_error(err, &rel_path));
                            }
                        }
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
                        Self::remove_handle_locked(&mut guard, fh);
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
        guard.staging.release_open_handle_bytes(charged);

        match result {
            Ok(meta) => {
                Self::record_upload_timestamp_locked(
                    &mut guard,
                    self.options.config.quotas.max_uploads_per_minute,
                );
                if created_in_session {
                    guard.staging.session_created_paths.insert(rel_path.clone());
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
                self.invalidate_parent_list_pages(&rel_path);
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
        let ino = Self::ensure_inode_locked(&mut guard, &rel_path, true)?;
        guard.local_dirs.insert(rel_path.clone());
        self.invalidate_parent_list_pages(&rel_path);
        self.invalidate_dir_list_pages(&rel_path);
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
            let is_local_create = matches!(
                guard.staging.staged.get(&rel_path),
                Some(PureStagedEntry::Write {
                    kind: PureVfsDiffKind::Create,
                    created_in_session: true,
                    ..
                })
            );
            if is_local_create {
                if !self.options.config.permissions.allow_delete {
                    return Err(VfsError::PermissionDenied(format!(
                        "mount {:?} forbids deleting files (allow_delete=false)",
                        self.options.mount_name
                    )));
                }
                if let Some(path) = guard.staging.discard_uncommitted_create(&rel_path) {
                    Self::set_staged_dirty_by_path_locked(&mut guard, &rel_path, false);
                    Self::reclaim_inode_locked(&mut guard, &rel_path);
                    let _ = fs::remove_file(path);
                    return Ok(());
                }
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
            let replaced = guard
                .staging
                .stage_delete(rel_path.clone(), attr.etag)
                .map_err(|err| map_staging_error(err, &rel_path))?;
            if let Some(staging_file) = replaced {
                let _ = fs::remove_file(staging_file);
            }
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
        self.invalidate_parent_list_pages(&rel_path);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.staging.session_created_paths.remove(&rel_path);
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
        let mut cursor = self.open_dir_cursor_by_path(ROOT_INO, &rel_path)?;
        if self.read_dir_cursor_entry(&mut cursor, 0)?.is_some() {
            return Err(VfsError::DirectoryNotEmpty(rel_path));
        }
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.ensure_not_fenced()?;
        guard.local_dirs.remove(&rel_path);
        Self::reclaim_inode_locked(&mut guard, &rel_path);
        self.invalidate_parent_list_pages(&rel_path);
        self.invalidate_dir_list_pages(&rel_path);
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
                guard.staging.staged.get(&dst_rel),
                Some(PureStagedEntry::Delete { .. })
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
            guard.staging.session_created_paths.contains(&src_rel)
                || matches!(
                    guard.staging.staged.get(&src_rel),
                    Some(PureStagedEntry::Write {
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

        // BarrierSync mode: pure local staging swap delegated to `VfsStagingState` (zero OSS calls!).
        if self.options.config.sync_mode == VfsSyncMode::BarrierSync {
            let dst_remote_exists = dst_existing.is_some();
            let dst_remote_etag = dst_existing.as_ref().and_then(|d| d.etag.clone());
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.ensure_not_fenced()?;

            let replaced_dst_file = if guard.staging.staged.contains_key(&src_rel) {
                guard
                    .staging
                    .stage_rename_staged_source(
                        &src_rel,
                        dst_rel.clone(),
                        dst_remote_exists,
                        dst_remote_etag,
                    )
                    .map_err(|err| map_staging_error(err, &src_rel))?
            } else {
                guard
                    .staging
                    .preflight_rename_remote_source(&dst_rel, src_attr.size)
                    .map_err(|err| map_staging_error(err, &src_rel))?;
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
                let cleanup_path = stage_path.clone();
                match guard.staging.stage_rename_remote_source(
                    src_rel.clone(),
                    src_attr.etag.clone(),
                    dst_rel.clone(),
                    stage_path,
                    len,
                    dst_remote_exists,
                    dst_remote_etag,
                    unix_now_secs(),
                ) {
                    Ok(old_dst) => old_dst,
                    Err(err) => {
                        let _ = fs::remove_file(cleanup_path);
                        return Err(map_staging_error(err, &src_rel));
                    }
                }
            };
            if let Some(old_dst_file) = replaced_dst_file {
                let _ = fs::remove_file(old_dst_file);
            }
            Self::update_inodes_on_rename_locked(&mut guard, &src_rel, &dst_rel)?;
            Self::set_staged_dirty_by_path_locked(&mut guard, &dst_rel, true);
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
        self.invalidate_parent_list_pages(&src_rel);
        self.invalidate_parent_list_pages(&dst_rel);
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let was_session = guard.staging.session_created_paths.remove(&src_rel);
        if was_session && dst_existing.is_none() {
            guard.staging.session_created_paths.insert(dst_rel.clone());
        }
        Self::update_inodes_on_rename_locked(&mut guard, &src_rel, &dst_rel)?;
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
        let used_blocks = guard.staging.used_staging_bytes().div_ceil(bsize_u64);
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
            staged_bytes: guard.staging.used_staging_bytes(),
            ..VfsDiffReport::default()
        };
        for (path, mutation) in &guard.staging.staged {
            match mutation {
                PureStagedEntry::Write {
                    kind,
                    size_bytes,
                    base_etag,
                    ..
                } => {
                    let api_kind = from_pure_diff_kind(*kind);
                    match api_kind {
                        VfsDiffKind::Create => report.creates += 1,
                        VfsDiffKind::Overwrite => report.overwrites += 1,
                        VfsDiffKind::Append => report.appends += 1,
                        VfsDiffKind::Delete => report.deletes += 1,
                    }
                    report.entries.push(VfsDiffEntry {
                        path: format!("/{path}"),
                        kind: api_kind,
                        size_bytes: *size_bytes,
                        base_etag: base_etag.clone(),
                    });
                }
                PureStagedEntry::Delete { base_etag, .. } => {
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
        let staged_paths: Vec<String> = guard.staging.staged.keys().cloned().collect();
        let outcome = guard.staging.rollback_all();
        for staging_file in outcome.removed_files {
            let _ = fs::remove_file(staging_file);
        }
        for path in staged_paths {
            Self::set_staged_dirty_by_path_locked(&mut guard, &path, false);
        }
        for path in outcome.reclaimed_session_paths {
            Self::reclaim_inode_locked(&mut guard, &path);
        }
        VfsRollbackReport {
            mount_name: self.options.mount_name.clone(),
            discarded_entries: outcome.discarded_entries,
            reclaimed_bytes: outcome.reclaimed_bytes,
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
            if guard.staging.staged.is_empty() {
                return Ok(VfsFlushReport {
                    mount_name: self.options.mount_name.clone(),
                    fence_token,
                    ..VfsFlushReport::default()
                });
            }
            guard
                .staging
                .evaluate_commit_guard(
                    self.options.config.commit_guard.max_deletes_per_flush,
                    self.options.config.commit_guard.max_overwrites_per_flush,
                )
                .map_err(|err| map_staging_error(err, ""))?;

            let mut ops = Vec::with_capacity(guard.staging.staged.len());
            for (rel_path, mutation) in &guard.staging.staged {
                let full_key = self.full_key(rel_path)?;
                match mutation {
                    PureStagedEntry::Write {
                        staging_ref,
                        size_bytes,
                        base_etag,
                        mutation_seq,
                        ..
                    } => {
                        ops.push(PlannedOp::Upload {
                            rel_path: rel_path.clone(),
                            full_key,
                            staging_file: staging_ref.clone(),
                            size_bytes: *size_bytes,
                            if_match: if self.options.config.use_if_match {
                                base_etag.clone()
                            } else {
                                None
                            },
                            mutation_seq: *mutation_seq,
                        });
                    }
                    PureStagedEntry::Delete {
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
                    if let Some(maybe_file) =
                        guard.staging.ack_flushed_entry(&rel_path, mutation_seq)
                    {
                        if let Some(sf) = maybe_file {
                            let _ = fs::remove_file(sf);
                        }
                        Self::set_staged_dirty_by_path_locked(&mut guard, &rel_path, false);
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
                        self.invalidate_parent_list_pages(&rel_path);
                    }
                    Self::record_upload_timestamp_locked(
                        &mut guard,
                        self.options.config.quotas.max_uploads_per_minute,
                    );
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
                    if guard
                        .staging
                        .ack_flushed_entry(&rel_path, mutation_seq)
                        .is_some()
                    {
                        Self::set_staged_dirty_by_path_locked(&mut guard, &rel_path, false);
                        self.cache.put_metadata(
                            &self.options.tenant_id,
                            &self.endpoint_hash,
                            self.backend.bucket_name(),
                            &full_key,
                            CachedMetadata::Negative,
                        );
                        self.invalidate_parent_list_pages(&rel_path);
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
    fn bounded_inode_table_lru_evicts_clean_unpinned_and_upload_timestamps_bounded() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-a".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                ..ObjectStorePermissions::default()
            },
            sync_mode: VfsSyncMode::WriteThrough,
            quotas: VfsMountQuotas {
                max_inodes: 16,
                max_uploads_per_minute: None,
                ..VfsMountQuotas::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("inode-lru-evict", cfg, 64 * 1024);

        // 1) Seed 100 objects and look them up + forget them under `max_inodes = 16`: zero ENOSPC!
        for i in 0..100_u32 {
            store.seed_object(format!("obj-{i:03}.txt"), b"hello".to_vec());
        }
        for i in 0..100_u32 {
            let attr = engine.lookup(ROOT_INO, &format!("obj-{i:03}.txt")).unwrap();
            engine.inc_nlookup(attr.ino, 1);
            engine.forget(attr.ino, 1);
            assert!(
                engine.resident_inode_count() <= 16,
                "resident inodes {} must never exceed max_inodes=16",
                engine.resident_inode_count()
            );
        }

        // 2) Pin all 15 non-root slots -> 16th distinct lookup MUST fail deterministically with -ENOSPC.
        let mut pinned_inos = Vec::new();
        for i in 0..15_u32 {
            let attr = engine.lookup(ROOT_INO, &format!("obj-{i:03}.txt")).unwrap();
            engine.inc_nlookup(attr.ino, 1);
            pinned_inos.push(attr.ino);
        }
        assert_eq!(engine.resident_inode_count(), 16);
        let err = engine.lookup(ROOT_INO, "obj-099.txt").unwrap_err();
        assert!(matches!(err, VfsError::NoSpace(_)));
        assert_eq!(err.errno(), crate::posix_errno::ENOSPC);

        // Releasing 1 pin immediately unblocks the next lookup via LRU eviction.
        engine.forget(pinned_inos[0], 1);
        let recovered = engine.lookup(ROOT_INO, "obj-099.txt").unwrap();
        assert!(recovered.ino > ROOT_INO);
        for ino in pinned_inos.into_iter().skip(1) {
            engine.forget(ino, 1);
        }

        // 3) `upload_timestamps` must remain empty (zero unbounded growth) when `max_uploads_per_minute == None`.
        for i in 0..40_u32 {
            engine
                .direct_write_file(&format!("up-{i:02}.bin"), b"data", false)
                .unwrap();
        }
        let ts_len = engine
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upload_timestamps
            .len();
        assert_eq!(
            ts_len, 0,
            "upload_timestamps must not accumulate when max_uploads_per_minute is None"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn streaming_readdir_10k_objects_stays_bounded_with_small_max_inodes_and_merges_overlays() {
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".into(),
            bucket: "bucket-large".into(),
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                allow_delete: true,
                ..ObjectStorePermissions::default()
            },
            sync_mode: VfsSyncMode::BarrierSync,
            cache_ttl_ms: 60_000,
            quotas: VfsMountQuotas {
                max_inodes: 32,
                ..VfsMountQuotas::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let (store, engine, root) = build_engine("stream-10k", cfg, 64 * 1024);

        for i in 0..10_000_u32 {
            store.seed_object(format!("f-{i:05}.bin"), b"x".to_vec());
        }
        let lists_before = store.stats().list_calls;

        // `open_dir_cursor` MUST NOT drain any remote `ListObjectsV2` pages!
        let mut cursor = engine.open_dir_cursor(ROOT_INO).unwrap();
        assert_eq!(
            store.stats().list_calls,
            lists_before,
            "opendir must not eagerly fetch remote ListObjectsV2 pages"
        );
        assert_eq!(engine.resident_inode_count(), 1);

        // Stream all 10,000 entries lazily with `max_inodes = 32` -> resident inodes stay at 1!
        let mut seen = 0usize;
        let parent_rel = cursor.rel_path().to_owned();
        while let Some(entry) = engine.read_dir_cursor_entry(&mut cursor, seen).unwrap() {
            let _ino = engine.readdir_ino_without_alloc(&parent_rel, &entry.name);
            seen += 1;
        }
        assert_eq!(seen, 10_000);
        assert_eq!(
            engine.resident_inode_count(),
            1,
            "streaming readdir without allocation must keep inode table at ROOT_INO only"
        );
        let lists_after_first_pass = store.stats().list_calls;
        assert!(
            lists_after_first_pass >= 10,
            "expected >= 10 paginated ListObjectsV2 calls for 10k objects, got {lists_after_first_pass}"
        );

        // Second pass hits cached `ListPage` entries in `TenantReadCache` (zero new remote lists!).
        let mut cursor2 = engine.open_dir_cursor(ROOT_INO).unwrap();
        let mut seen2 = 0usize;
        while engine
            .read_dir_cursor_entry(&mut cursor2, seen2)
            .unwrap()
            .is_some()
        {
            seen2 += 1;
        }
        assert_eq!(seen2, 10_000);
        assert_eq!(
            store.stats().list_calls,
            lists_after_first_pass,
            "second readdir pass within TTL must be served entirely from cached ListPages"
        );

        // Staged write + staged delete + mkdir overlay merges cleanly across streaming pages.
        engine
            .direct_write_file("zzz-new.txt", b"overlay", false)
            .unwrap();
        engine.unlink("f-00000.bin").unwrap();
        engine.mkdir("sub-empty").unwrap();
        let mut cursor3 = engine.open_dir_cursor(ROOT_INO).unwrap();
        let mut has_new = false;
        let mut has_deleted = false;
        let mut has_dir = false;
        let mut idx = 0usize;
        while let Some(entry) = engine.read_dir_cursor_entry(&mut cursor3, idx).unwrap() {
            if entry.name == "zzz-new.txt" {
                has_new = true;
            }
            if entry.name == "f-00000.bin" {
                has_deleted = true;
            }
            if entry.name == "sub-empty" && entry.is_dir {
                has_dir = true;
            }
            idx += 1;
        }
        assert!(has_new);
        assert!(!has_deleted);
        assert!(has_dir);

        // `rmdir` on a non-empty directory fails fast on the first page (1 list call, not all pages).
        for i in 0..2_500_u32 {
            store.seed_object(format!("bigdir/k-{i:04}.txt"), b"v".to_vec());
        }
        let lists_before_rmdir = store.stats().list_calls;
        let err = engine.rmdir("bigdir").unwrap_err();
        assert!(matches!(err, VfsError::DirectoryNotEmpty(_)));
        assert!(
            store.stats().list_calls - lists_before_rmdir <= 2,
            "rmdir emptiness check must short-circuit after first page"
        );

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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn passthrough_path_supports_arbitrary_size_local_backing_with_auth_and_staging_guards() {
        struct LocalBackingStore {
            inner: InMemoryObjectStore,
            require_auth: bool,
            local_files: HashMap<String, PathBuf>,
        }
        impl VfsObjectStore for LocalBackingStore {
            fn endpoint_id(&self) -> &str {
                self.inner.endpoint_id()
            }
            fn bucket_name(&self) -> &str {
                self.inner.bucket_name()
            }
            fn requires_auth_gate(&self) -> bool {
                self.require_auth
            }
            fn local_backing_path(&self, key: &str) -> Option<PathBuf> {
                self.local_files.get(key).cloned()
            }
            fn verify_access(&self, prefix: &str) -> Result<(), VfsError> {
                self.inner.verify_access(prefix)
            }
            fn head_object(&self, key: &str) -> Result<Option<crate::ObjectMeta>, VfsError> {
                self.inner.head_object(key)
            }
            fn list_prefix(
                &self,
                prefix: &str,
                delimiter: Option<&str>,
                continuation_token: Option<&str>,
                max_keys: usize,
            ) -> Result<crate::ListPage, VfsError> {
                self.inner
                    .list_prefix(prefix, delimiter, continuation_token, max_keys)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: usize,
            ) -> Result<(Vec<u8>, crate::ObjectMeta), VfsError> {
                self.inner.get_range(key, offset, len)
            }
            fn put_object(
                &self,
                key: &str,
                data: &[u8],
                if_match: Option<&str>,
            ) -> Result<crate::ObjectMeta, VfsError> {
                self.inner.put_object(key, data, if_match)
            }
            fn start_multipart(&self, key: &str) -> Result<crate::MultipartUploadHandle, VfsError> {
                self.inner.start_multipart(key)
            }
            fn upload_part(
                &self,
                handle: &crate::MultipartUploadHandle,
                part_number: u32,
                data: Vec<u8>,
            ) -> Result<crate::UploadedPart, VfsError> {
                self.inner.upload_part(handle, part_number, data)
            }
            fn complete_multipart(
                &self,
                handle: &crate::MultipartUploadHandle,
                parts: &[crate::UploadedPart],
                if_match: Option<&str>,
            ) -> Result<crate::ObjectMeta, VfsError> {
                self.inner.complete_multipart(handle, parts, if_match)
            }
            fn abort_multipart(
                &self,
                handle: &crate::MultipartUploadHandle,
            ) -> Result<(), VfsError> {
                self.inner.abort_multipart(handle)
            }
            fn copy_object(
                &self,
                src_key: &str,
                dst_key: &str,
                if_match_dst: Option<&str>,
            ) -> Result<crate::ObjectMeta, VfsError> {
                self.inner.copy_object(src_key, dst_key, if_match_dst)
            }
            fn delete_object(&self, key: &str, if_match: Option<&str>) -> Result<(), VfsError> {
                self.inner.delete_object(key, if_match)
            }
        }

        let root =
            std::env::temp_dir().join(format!("mabox-vfs-pt-local-backing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // >256 KiB file proves local_backing_path bypasses the single-chunk size ceiling.
        let big_bytes = vec![0x77_u8; 300 * 1024];
        let big_disk = root.join("weights.bin");
        fs::write(&big_disk, &big_bytes).unwrap();
        let empty_disk = root.join("empty.bin");
        fs::write(&empty_disk, b"").unwrap();
        let dir_path = root.join("not-a-file");
        fs::create_dir_all(&dir_path).unwrap();

        let inner = InMemoryObjectStore::new("https://oss.example.com", "b-pt");
        inner.seed_object("weights.bin", big_bytes);
        inner.seed_object("empty.bin", Vec::new());
        inner.seed_object("dir.bin", b"placeholder".to_vec());

        let mut local_files = HashMap::new();
        local_files.insert("weights.bin".to_owned(), big_disk.clone());
        local_files.insert("empty.bin".to_owned(), empty_disk);
        local_files.insert("dir.bin".to_owned(), dir_path);

        let store = Arc::new(LocalBackingStore {
            inner,
            require_auth: true,
            local_files,
        });
        let cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache"))).unwrap());
        let cfg = ObjectStoreMountConfig {
            endpoint: "https://oss.example.com".to_owned(),
            bucket: "b-pt".to_owned(),
            sync_mode: VfsSyncMode::BarrierSync,
            permissions: ObjectStorePermissions {
                allow_create: true,
                allow_overwrite: true,
                ..ObjectStorePermissions::default()
            },
            ..ObjectStoreMountConfig::default()
        };
        let engine = MaboxVfsEngine::new(
            VfsEngineOptions::new("b-pt", "t1", "/mnt/b-pt", root.join("stage"), 1, cfg),
            store,
            cache,
        )
        .unwrap();

        let ro = OpenFlags {
            read: true,
            write: false,
            create: false,
            truncate: false,
            append: false,
            exclusive: false,
        };

        // 1) Unauthorized tenant does NOT receive local_backing_path when require_auth=true.
        let dummy_attr = VfsAttr {
            ino: 42,
            size: 300 * 1024,
            is_dir: false,
            mode: 0o100_644,
            nlink: 1,
            mtime_secs: 0,
            etag: Some("etag-w".to_owned()),
        };
        assert_eq!(
            engine.try_passthrough_path("weights.bin", "weights.bin", &dummy_attr),
            None
        );

        // 2) After authorization, >256 KiB file gets local_backing_path on first open!
        let authed = engine.open_file("weights.bin", ro).unwrap();
        assert_eq!(authed.passthrough_backing_path, Some(big_disk));
        engine.finalize_handle(authed.fh, true).unwrap();

        // 3) Zero-byte file and non-regular directory path never return passthrough backing.
        let zero = engine.open_file("empty.bin", ro).unwrap();
        assert_eq!(zero.passthrough_backing_path, None);
        engine.finalize_handle(zero.fh, true).unwrap();

        let non_file = engine.open_file("dir.bin", ro).unwrap();
        assert_eq!(non_file.passthrough_backing_path, None);
        engine.finalize_handle(non_file.fh, true).unwrap();

        // 4) Staged overwrite disables passthrough so reads see uncommitted staged bytes.
        engine
            .direct_write_file("weights.bin", b"staged-override", true)
            .unwrap();
        let staged = engine.open_file("weights.bin", ro).unwrap();
        assert_eq!(staged.passthrough_backing_path, None);
        engine.finalize_handle(staged.fh, true).unwrap();

        // 5) Public backend (`requires_auth_gate() == false`) grants local_backing_path
        //    without prior prefix authorization (e.g. already-authorized OciVfsBackend).
        let pub_disk = root.join("public.bin");
        fs::write(&pub_disk, vec![0x99_u8; 300 * 1024]).unwrap();
        let pub_inner = InMemoryObjectStore::new("https://public.example.com", "b-pub");
        pub_inner.seed_object("public.bin", vec![0x99_u8; 300 * 1024]);
        let mut pub_files = HashMap::new();
        pub_files.insert("public.bin".to_owned(), pub_disk.clone());
        let pub_store = Arc::new(LocalBackingStore {
            inner: pub_inner,
            require_auth: false,
            local_files: pub_files,
        });
        let pub_cache =
            Arc::new(TenantReadCache::new(VfsCacheConfig::new(root.join("cache-pub"))).unwrap());
        let pub_engine = MaboxVfsEngine::new(
            VfsEngineOptions::new(
                "b-pub",
                "t-pub",
                "/mnt/b-pub",
                root.join("stage-pub"),
                1,
                ObjectStoreMountConfig {
                    endpoint: "https://public.example.com".to_owned(),
                    bucket: "b-pub".to_owned(),
                    ..ObjectStoreMountConfig::default()
                },
            ),
            pub_store,
            pub_cache,
        )
        .unwrap();
        assert_eq!(
            pub_engine.try_passthrough_path("public.bin", "public.bin", &dummy_attr),
            Some(pub_disk)
        );

        // 6) Default `VfsObjectStore::local_backing_path` returns None and single-chunk
        //    remote objects follow exact boundary: `size == chunk_size` qualifies,
        //    while `size == chunk_size + 1` does not.
        let chunk_bytes = crate::cache::MIN_CACHE_CHUNK_BYTES;
        let plain_store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "b-sz"));
        plain_store.seed_object("exact.bin", vec![0x11_u8; chunk_bytes]);
        plain_store.seed_object("over.bin", vec![0x22_u8; chunk_bytes + 1]);
        assert_eq!(plain_store.local_backing_path("exact.bin"), None);
        let mut sz_cache_cfg = VfsCacheConfig::new(root.join("cache-sz"));
        sz_cache_cfg.chunk_size_bytes = chunk_bytes;
        let sz_cache = Arc::new(TenantReadCache::new(sz_cache_cfg).unwrap());
        let sz_engine = MaboxVfsEngine::new(
            VfsEngineOptions::new(
                "b-sz",
                "t-sz",
                "/mnt/b-sz",
                root.join("stage-sz"),
                1,
                ObjectStoreMountConfig {
                    endpoint: "https://oss.example.com".to_owned(),
                    bucket: "b-sz".to_owned(),
                    ..ObjectStoreMountConfig::default()
                },
            ),
            plain_store,
            sz_cache,
        )
        .unwrap();
        assert_eq!(
            sz_engine
                .direct_read_file("exact.bin", None)
                .unwrap()
                .0
                .len(),
            chunk_bytes
        );
        assert_eq!(
            sz_engine
                .direct_read_file("over.bin", None)
                .unwrap()
                .0
                .len(),
            chunk_bytes + 1
        );
        let exact_open = sz_engine.open_file("exact.bin", ro).unwrap();
        assert!(exact_open.passthrough_backing_path.is_some());
        sz_engine.finalize_handle(exact_open.fh, true).unwrap();
        let over_open = sz_engine.open_file("over.bin", ro).unwrap();
        assert_eq!(over_open.passthrough_backing_path, None);
        sz_engine.finalize_handle(over_open.fh, true).unwrap();

        let _ = fs::remove_dir_all(&root);
    }
}
