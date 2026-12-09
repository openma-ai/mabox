//! Host-side whole-rootfs `Dormant` filesystem handler and wake/quiesce gate
//! (ADR-014 Decision 4).
//!
//! Coordinates zero-compute whole-rootfs reads/writes for sandboxes in
//! [`mabox_core::SandboxState::Dormant`] while strictly enforcing:
//!
//! - **Fencing (`E_STALE_FENCE`)**: every dormant read, write, or wake must
//!   present the active `fence_token` so stale/split-brain clients cannot
//!   mutate an older generation.
//! - **Exclusive `Waking` barrier**: once [`DormantFsHandler::begin_wake`]
//!   starts, concurrent dormant filesystem operations fail with
//!   [`DormantHandlerError::WakingInProgress`] so no edits are lost during
//!   snapshot restore or `dormant_upper/` flush.
//! - **Wake strategy selection**:
//!   - `Directory` backings (`gVisor`, `LinuxNamespace`, `crun`) use
//!     [`WakeStrategy::DirectoryDirectFlush`].
//!   - `Ext4Image` backings (`Firecracker`, `AppleVz`) use
//!     [`WakeStrategy::GoldenSnapshotPlusFlush`] on the first wake and
//!     [`WakeStrategy::CleanColdBootPlusFlush`] on subsequent wakes after a
//!     live `Running` session mutated the sandbox `.ext4` image.
//! - **Lifecycle invariants**: forbids `Paused -> Dormant` directly
//!   ([`DormantHandlerError::PausedCannotDirectlyDormant`]) and refuses
//!   `Running -> Dormant` while background guest processes exist
//!   ([`DormantHandlerError::BackgroundProcessesActive`]).
//! - **Spot preemption durability**: [`DormantFsHandler::flush_upper_to_cas`]
//!   and [`DormantFsHandler::hydrate_upper_from_cas`] serialize `dormant_upper/`
//!   (including OCI `.wh.*` whiteouts) into [`LayerStore`] CAS so a peer node
//!   can resume serving the exact same dormant rootfs within seconds.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mabox_core::fsm::node::dormant::{
    DormantLifecycleError, DormantLifecycleState, PureDormantBacking, PureDormantState,
    PureWakeStrategy,
};
use mabox_protocol::{DirEntry, Frame, GrepMatch, MAX_FRAME_BYTES, Payload, WalkEntry};
use mabox_proxy::ingress_tunnel::DormantAgentConnector;
use mabox_storage::{
    Digest, DormantCloneStats, DormantFileRangeData, DormantFlushStats, DormantFsError,
    DormantGrepOptions, DormantGrepResult, DormantRootfsBacking, DormantRootfsStore,
    DormantWalkOptions, DormantWalkResult, LayerStore, StorageError,
};
use mabox_vfs::{MaboxVfsEngine, SandboxVfsManager, VfsError};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

use crate::{GuestDirEntry, GuestFileData, GuestPathStat};

/// Node-local lifecycle state tracked by [`DormantFsHandler`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DormantLocalState {
    Dormant,
    Waking,
    Running,
    Paused,
    Stopped,
}

/// Strategy selected when waking a `Dormant` sandbox into `Running`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WakeStrategy {
    /// Directory-backed runtime (`gVisor` / `LinuxNamespace` / `crun`): apply
    /// `dormant_upper/` directly onto the sandbox `CoW` rootfs directory before
    /// starting the runtime process.
    DirectoryDirectFlush,
    /// First wake of an `ext4`-backed `MicroVM` whose `.ext4` has not yet been
    /// mutated by a live guest kernel: restore from the template's Golden
    /// Snapshot and stream `pending_upper_tar` into the guest kernel via vsock.
    GoldenSnapshotPlusFlush,
    /// Second or later wake of an `ext4`-backed `MicroVM` after a previous
    /// live session wrote to its `.ext4` image: perform a clean cold boot over
    /// the persisted `.ext4` (preventing stale page-cache divergence) and
    /// stream `pending_upper_tar` via vsock.
    CleanColdBootPlusFlush,
}

/// Action plan returned by [`DormantFsHandler::begin_wake`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DormantWakePlan {
    pub strategy: WakeStrategy,
    /// Deterministic `tar` stream of `dormant_upper/` (including OCI `.wh.*`
    /// whiteouts) when pending mutations exist; `None` when upper is clean.
    pub pending_upper_tar: Option<Vec<u8>>,
    pub has_pending_changes: bool,
}

/// Read-only status snapshot for one tracked sandbox.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DormantSandboxSnapshot {
    pub sandbox_id: String,
    pub tenant: String,
    pub state: DormantLocalState,
    pub fence_token: u64,
    pub dirty_since_last_wake: bool,
    pub upper_usage_bytes: u64,
    pub has_pending_upper_changes: bool,
}

/// Errors returned by [`DormantFsHandler`].
#[derive(Debug)]
pub enum DormantHandlerError {
    NotFound(String),
    /// Caller presented an outdated `fence_token` (`E_STALE_FENCE`).
    StaleFence {
        sandbox_id: String,
        expected: u64,
        actual: u64,
    },
    /// Sandbox is currently waking; caller should wait for `Running` and route
    /// via live guest agent / runtime FS.
    WakingInProgress(String),
    /// Operation requires `Dormant` state but sandbox is in another state.
    NotDormant {
        sandbox_id: String,
        state: DormantLocalState,
    },
    /// Path or write quota cannot be satisfied in `Dormant` mode (e.g.
    /// `/proc`, `/sys`, `/dev`, `/run`, or `dormant_upper/` quota exceeded);
    /// caller should wake compute and retry against the live guest kernel.
    WakeRequired {
        sandbox_id: String,
        reason: String,
    },
    /// Sandbox still has running background processes and must fall back to
    /// `Paused` instead of quiescing to `Dormant`.
    BackgroundProcessesActive(String),
    /// Direct `Paused -> Dormant` transition is strictly forbidden because
    /// `Paused` holds live guest RAM pages in its checkpoint.
    PausedCannotDirectlyDormant(String),
    /// Invalid node-local state transition.
    InvalidTransition {
        sandbox_id: String,
        from: DormantLocalState,
        to: DormantLocalState,
    },
    /// Optimistic CAS `WriteFile(expected_sha256)` failed due to digest mismatch.
    CasConflict {
        sandbox_id: String,
        path: String,
        expected_sha256: String,
        actual_sha256: Option<String>,
    },
    Fs(DormantFsError),
    Storage(StorageError),
}

impl fmt::Display for DormantHandlerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(formatter, "dormant sandbox {id:?} not found"),
            Self::StaleFence {
                sandbox_id,
                expected,
                actual,
            } => write!(
                formatter,
                "E_STALE_FENCE for dormant sandbox {sandbox_id:?}: expected fence_token={expected}, got {actual}"
            ),
            Self::WakingInProgress(id) => {
                write!(formatter, "dormant sandbox {id:?} is currently waking")
            }
            Self::NotDormant { sandbox_id, state } => write!(
                formatter,
                "sandbox {sandbox_id:?} is in state {state:?}, not Dormant"
            ),
            Self::WakeRequired { sandbox_id, reason } => write!(
                formatter,
                "dormant sandbox {sandbox_id:?} requires live compute wake: {reason}"
            ),
            Self::BackgroundProcessesActive(id) => write!(
                formatter,
                "sandbox {id:?} has active background processes; fall back to Paused instead of Dormant"
            ),
            Self::PausedCannotDirectlyDormant(id) => write!(
                formatter,
                "sandbox {id:?} cannot transition directly from Paused to Dormant"
            ),
            Self::InvalidTransition {
                sandbox_id,
                from,
                to,
            } => write!(
                formatter,
                "invalid dormant lifecycle transition for {sandbox_id:?}: {from:?} -> {to:?}"
            ),
            Self::CasConflict {
                sandbox_id,
                path,
                expected_sha256,
                actual_sha256,
            } => write!(
                formatter,
                "CAS digest mismatch for dormant sandbox {sandbox_id:?} path {path:?}: expected sha256={expected_sha256}, actual={}",
                actual_sha256.as_deref().unwrap_or("<missing>")
            ),
            Self::Fs(err) => write!(formatter, "dormant fs error: {err}"),
            Self::Storage(err) => write!(formatter, "dormant CAS storage error: {err}"),
        }
    }
}

impl std::error::Error for DormantHandlerError {}

impl From<StorageError> for DormantHandlerError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

const fn from_pure_dormant_state(state: PureDormantState) -> DormantLocalState {
    match state {
        PureDormantState::Dormant => DormantLocalState::Dormant,
        PureDormantState::Waking => DormantLocalState::Waking,
        PureDormantState::Running => DormantLocalState::Running,
        PureDormantState::Paused => DormantLocalState::Paused,
        PureDormantState::Stopped => DormantLocalState::Stopped,
    }
}

const fn from_pure_wake_strategy(strategy: PureWakeStrategy) -> WakeStrategy {
    match strategy {
        PureWakeStrategy::DirectoryDirectFlush => WakeStrategy::DirectoryDirectFlush,
        PureWakeStrategy::GoldenSnapshotPlusFlush => WakeStrategy::GoldenSnapshotPlusFlush,
        PureWakeStrategy::CleanColdBootPlusFlush => WakeStrategy::CleanColdBootPlusFlush,
    }
}

fn map_dormant_fsm_error(sandbox_id: &str, err: DormantLifecycleError) -> DormantHandlerError {
    match err {
        DormantLifecycleError::StaleFence { expected, actual } => DormantHandlerError::StaleFence {
            sandbox_id: sandbox_id.to_owned(),
            expected,
            actual,
        },
        DormantLifecycleError::WakingInProgress => {
            DormantHandlerError::WakingInProgress(sandbox_id.to_owned())
        }
        DormantLifecycleError::NotDormant { state } => DormantHandlerError::NotDormant {
            sandbox_id: sandbox_id.to_owned(),
            state: from_pure_dormant_state(state),
        },
        DormantLifecycleError::BackgroundProcessesActive => {
            DormantHandlerError::BackgroundProcessesActive(sandbox_id.to_owned())
        }
        DormantLifecycleError::PausedCannotDirectlyDormant => {
            DormantHandlerError::PausedCannotDirectlyDormant(sandbox_id.to_owned())
        }
        DormantLifecycleError::InvalidTransition { from, to } => {
            DormantHandlerError::InvalidTransition {
                sandbox_id: sandbox_id.to_owned(),
                from: from_pure_dormant_state(from),
                to: from_pure_dormant_state(to),
            }
        }
    }
}

#[derive(Debug)]
struct DormantEntry {
    tenant: String,
    /// Authoritative pure Sans-I/O dormant/wake/quiesce FSM (`DormantLifecycleFsm`).
    fsm: DormantLifecycleState,
    store: DormantRootfsStore,
}

/// Thread-safe node coordinator for `Dormant` whole-rootfs file RPCs,
/// `fence_token` validation, exclusive `Waking` locks, and CAS flush/hydration.
#[derive(Debug, Default)]
pub struct DormantFsHandler {
    entries: Mutex<HashMap<String, DormantEntry>>,
    vfs_manager: Mutex<Option<Arc<SandboxVfsManager>>>,
}

impl DormantFsHandler {
    /// Creates an empty [`DormantFsHandler`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a node-wide [`SandboxVfsManager`] so paths under host-managed
    /// VFS mounts (`ObjectStore`, `OciImage`, `VirtualFs`) dispatch in-process
    /// with zero compute (ADR-015 §5.1).
    #[must_use]
    pub fn with_vfs_manager(self, manager: Arc<SandboxVfsManager>) -> Self {
        self.set_vfs_manager(manager);
        self
    }

    /// Installs or replaces the node-wide [`SandboxVfsManager`].
    pub fn set_vfs_manager(&self, manager: Arc<SandboxVfsManager>) {
        let mut guard = self
            .vfs_manager
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(manager);
    }

    fn resolve_vfs_mount(
        &self,
        sandbox_id: &str,
        guest_path: &str,
    ) -> Option<(Arc<MaboxVfsEngine>, String)> {
        let manager = self
            .vfs_manager
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        manager.resolve_mount_for_path(sandbox_id, guest_path)
    }

    /// Registers a sandbox in `Dormant` state with its backing store and active
    /// `fence_token`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::InvalidTransition`] if the sandbox is
    /// already tracked in `Waking` state.
    pub fn register_dormant(
        &self,
        sandbox_id: impl Into<String>,
        tenant: impl Into<String>,
        fence_token: u64,
        store: DormantRootfsStore,
    ) -> Result<(), DormantHandlerError> {
        let sandbox_id = sandbox_id.into();
        let mut guard = self.lock_entries();
        if let Some(existing) = guard.get(&sandbox_id)
            && existing.fsm.state == PureDormantState::Waking
        {
            return Err(DormantHandlerError::WakingInProgress(sandbox_id));
        }
        let backing = match store.backing() {
            DormantRootfsBacking::Directory(_) => PureDormantBacking::Directory,
            DormantRootfsBacking::Ext4Image(_) => PureDormantBacking::Ext4Image,
        };
        guard.insert(
            sandbox_id,
            DormantEntry {
                tenant: tenant.into(),
                fsm: DormantLifecycleState::new_dormant(backing, fence_token),
                store,
            },
        );
        Ok(())
    }

    /// Returns a status snapshot for `sandbox_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::NotFound`] or [`DormantHandlerError::Fs`].
    pub fn status(&self, sandbox_id: &str) -> Result<DormantSandboxSnapshot, DormantHandlerError> {
        let guard = self.lock_entries();
        let entry = guard
            .get(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        let upper_usage_bytes = entry
            .store
            .upper_usage_bytes()
            .map_err(DormantHandlerError::Fs)?;
        let has_pending_upper_changes = entry
            .store
            .has_pending_upper_changes()
            .map_err(DormantHandlerError::Fs)?;
        Ok(DormantSandboxSnapshot {
            sandbox_id: sandbox_id.to_owned(),
            tenant: entry.tenant.clone(),
            state: from_pure_dormant_state(entry.fsm.state),
            fence_token: entry.fsm.fence_token,
            dirty_since_last_wake: entry.fsm.dirty_since_last_wake,
            upper_usage_bytes,
            has_pending_upper_changes,
        })
    }

    /// Resolves the host directory backing `workdir` for a `Dormant` sandbox
    /// (zero VM boot), checking fence token and state fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on missing sandbox, stale fence,
    /// non-`Dormant` state, or invalid workdir path.
    pub fn resolve_dormant_workdir(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        workdir: &str,
    ) -> Result<std::path::PathBuf, DormantHandlerError> {
        let guard = self.lock_entries();
        let entry = guard
            .get(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        if entry.fsm.state == PureDormantState::Waking {
            return Err(DormantHandlerError::WakingInProgress(sandbox_id.to_owned()));
        }
        if entry.fsm.state != PureDormantState::Dormant {
            return Err(DormantHandlerError::NotDormant {
                sandbox_id: sandbox_id.to_owned(),
                state: from_pure_dormant_state(entry.fsm.state),
            });
        }
        if fence_token != 0 && fence_token < entry.fsm.fence_token {
            return Err(DormantHandlerError::StaleFence {
                sandbox_id: sandbox_id.to_owned(),
                expected: entry.fsm.fence_token,
                actual: fence_token,
            });
        }
        let rel = workdir.trim_start_matches('/');
        if rel.split('/').any(|seg| seg == "..") || rel.contains('\0') {
            return Err(DormantHandlerError::WakeRequired {
                sandbox_id: sandbox_id.to_owned(),
                reason: format!("invalid dormant workdir path {workdir:?}"),
            });
        }
        let upper_ws = if rel.is_empty() {
            entry.store.upper_dir().to_path_buf()
        } else {
            entry.store.upper_dir().join(rel)
        };
        if upper_ws.is_dir() {
            return Ok(upper_ws);
        }
        if let DormantRootfsBacking::Directory(base_dir) = entry.store.backing() {
            let base_ws = if rel.is_empty() {
                base_dir.clone()
            } else {
                base_dir.join(rel)
            };
            if base_ws.is_dir() {
                return Ok(base_ws);
            }
        }
        Ok(upper_ws)
    }

    /// Reads a file from a `Dormant` sandbox rootfs (`0` vCPU / `0` RAM).
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::StaleFence`], [`DormantHandlerError::WakingInProgress`],
    /// [`DormantHandlerError::NotDormant`], [`DormantHandlerError::WakeRequired`],
    /// or [`DormantHandlerError::Fs`].
    pub fn read_file(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<GuestFileData, DormantHandlerError> {
        {
            let guard = self.lock_entries();
            let _ = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        }
        if let Some((engine, rel_path)) = self.resolve_vfs_mount(sandbox_id, path) {
            let (data, truncated) = engine
                .direct_read_file(&rel_path, max_bytes)
                .map_err(map_vfs_error)?;
            return Ok(GuestFileData { data, truncated });
        }
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        let file = entry
            .store
            .read_file(path, max_bytes)
            .map_err(|err| map_fs_error(sandbox_id, err))?;
        Ok(GuestFileData {
            data: file.data,
            truncated: file.truncated,
        })
    }

    /// Reads a byte range `[offset, offset + max_bytes)` from a `Dormant`
    /// sandbox rootfs without waking the VM or loading the full file into RAM.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress,
    /// kernel pseudo-path, or filesystem error.
    pub fn read_file_range(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
        offset: u64,
        max_bytes: Option<u64>,
    ) -> Result<DormantFileRangeData, DormantHandlerError> {
        {
            let guard = self.lock_entries();
            let _ = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        }
        if let Some((engine, rel_path)) = self.resolve_vfs_mount(sandbox_id, path) {
            let cap = max_bytes.map(|m| offset.saturating_add(m));
            let (full, full_trunc) = engine
                .direct_read_file(&rel_path, cap)
                .map_err(map_vfs_error)?;
            let total_size_bytes = u64::try_from(full.len()).unwrap_or(u64::MAX);
            let off_usize = usize::try_from(offset).unwrap_or(usize::MAX);
            if off_usize >= full.len() {
                return Ok(DormantFileRangeData {
                    data: Vec::new(),
                    truncated: full_trunc,
                    total_size_bytes,
                    offset,
                });
            }
            let slice = &full[off_usize..];
            let limit = max_bytes
                .and_then(|m| usize::try_from(m).ok())
                .unwrap_or(usize::MAX);
            let truncated = full_trunc || slice.len() > limit;
            let data = slice[..slice.len().min(limit)].to_vec();
            return Ok(DormantFileRangeData {
                data,
                truncated,
                total_size_bytes,
                offset,
            });
        }
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .read_file_range(path, offset, max_bytes)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Computes the lowercase hex SHA-256 digest of a merged file in a `Dormant`
    /// sandbox, returning `Ok(None)` when absent.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress, or FS error.
    pub fn file_sha256(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
    ) -> Result<Option<String>, DormantHandlerError> {
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .file_sha256(path)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Writes a file into `dormant_upper/` (`0` vCPU / `0` RAM, never mutating
    /// lower `.ext4` blocks), or directly into a matched host-managed VFS mount.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::StaleFence`], [`DormantHandlerError::WakingInProgress`],
    /// [`DormantHandlerError::WakeRequired`] (on `/proc`/`/sys`/`/dev`/`/run` or
    /// quota breach), or [`DormantHandlerError::Fs`].
    pub fn write_file(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        create_parents: bool,
    ) -> Result<u64, DormantHandlerError> {
        self.write_file_cas(
            sandbox_id,
            fence_token,
            path,
            data,
            mode,
            create_parents,
            None,
        )
    }

    /// Writes a file into `dormant_upper/` with an optional optimistic CAS
    /// `expected_sha256` precondition, returning [`DormantHandlerError::CasConflict`]
    /// on digest mismatch.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::CasConflict`], [`DormantHandlerError::StaleFence`],
    /// [`DormantHandlerError::WakingInProgress`], [`DormantHandlerError::WakeRequired`],
    /// or [`DormantHandlerError::Fs`].
    #[allow(clippy::too_many_arguments)]
    pub fn write_file_cas(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        create_parents: bool,
        expected_sha256: Option<&str>,
    ) -> Result<u64, DormantHandlerError> {
        {
            let guard = self.lock_entries();
            let _ = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        }
        if let Some((engine, rel_path)) = self.resolve_vfs_mount(sandbox_id, path) {
            if let Some(expected) = expected_sha256 {
                return Err(DormantHandlerError::CasConflict {
                    sandbox_id: sandbox_id.to_owned(),
                    path: path.to_owned(),
                    expected_sha256: expected.to_owned(),
                    actual_sha256: None,
                });
            }
            return engine
                .direct_write_file(&rel_path, data, create_parents)
                .map_err(map_vfs_error);
        }
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .write_file_cas(path, data, mode, create_parents, expected_sha256)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Performs a bounded recursive walk / glob search over the merged
    /// `lower + upper` tree of a `Dormant` sandbox at `0` vCPU / `0` RAM.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress,
    /// kernel pseudo-path, or filesystem error.
    pub fn walk_glob(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        root_path: &str,
        opts: &DormantWalkOptions,
    ) -> Result<DormantWalkResult, DormantHandlerError> {
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .walk_glob(root_path, opts)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Performs a bounded text `grep` over the merged `lower + upper` tree of a
    /// `Dormant` sandbox at `0` vCPU / `0` RAM.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress,
    /// kernel pseudo-path, or filesystem error.
    pub fn grep(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        root_path: &str,
        opts: &DormantGrepOptions,
    ) -> Result<DormantGrepResult, DormantHandlerError> {
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .grep(root_path, opts)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Performs an O(1) `CoW` fork of a tracked `Dormant` sandbox by cloning its
    /// `dormant_upper/` (via reflink/copy) and registering the child in
    /// `Dormant` state with `child_fence_token` without booting any VM.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] if the source sandbox is missing, not
    /// `Dormant`, tenant-mismatched, fence-mismatched, or the child cannot be cloned.
    #[allow(clippy::too_many_arguments)]
    pub fn fork_dormant(
        &self,
        source_sandbox_id: &str,
        source_fence_token: Option<u64>,
        child_sandbox_id: impl Into<String>,
        child_tenant: impl Into<String>,
        child_fence_token: u64,
        child_upper_dir: impl Into<PathBuf>,
    ) -> Result<DormantCloneStats, DormantHandlerError> {
        let child_sandbox_id = child_sandbox_id.into();
        let child_tenant = child_tenant.into();
        let child_upper_dir = child_upper_dir.into();
        let mut guard = self.lock_entries();
        if let Some(existing) = guard.get(&child_sandbox_id)
            && existing.fsm.state == PureDormantState::Waking
        {
            return Err(DormantHandlerError::WakingInProgress(child_sandbox_id));
        }
        let source = guard
            .get(source_sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(source_sandbox_id.to_owned()))?;
        if let Some(ft) = source_fence_token {
            check_dormant_and_fenced(source_sandbox_id, source, ft)?;
        } else if source.fsm.state == PureDormantState::Waking {
            return Err(DormantHandlerError::WakingInProgress(
                source_sandbox_id.to_owned(),
            ));
        } else if source.fsm.state != PureDormantState::Dormant {
            return Err(DormantHandlerError::NotDormant {
                sandbox_id: source_sandbox_id.to_owned(),
                state: from_pure_dormant_state(source.fsm.state),
            });
        }
        if !source.tenant.is_empty() && !child_tenant.is_empty() && source.tenant != child_tenant {
            return Err(DormantHandlerError::Fs(DormantFsError::InvalidPath(
                format!(
                    "cross-tenant dormant fork forbidden: source tenant {:?} != child tenant {:?}",
                    source.tenant, child_tenant
                ),
            )));
        }
        let stats = source
            .store
            .clone_upper_to(&child_upper_dir)
            .map_err(|err| map_fs_error(source_sandbox_id, err))?;
        let child_store = DormantRootfsStore::open(source.store.backing().clone(), child_upper_dir)
            .map_err(|err| map_fs_error(&child_sandbox_id, err))?;
        let backing = match child_store.backing() {
            DormantRootfsBacking::Directory(_) => PureDormantBacking::Directory,
            DormantRootfsBacking::Ext4Image(_) => PureDormantBacking::Ext4Image,
        };
        guard.insert(
            child_sandbox_id,
            DormantEntry {
                tenant: child_tenant,
                fsm: DormantLifecycleState::new_dormant(backing, child_fence_token),
                store: child_store,
            },
        );
        Ok(stats)
    }

    /// Stats a path in the merged dormant rootfs or matched host-managed VFS mount.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress,
    /// kernel pseudo-path, or filesystem error.
    pub fn stat_path(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
    ) -> Result<GuestPathStat, DormantHandlerError> {
        {
            let guard = self.lock_entries();
            let _ = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        }
        if let Some((engine, rel_path)) = self.resolve_vfs_mount(sandbox_id, path) {
            return match engine.getattr_by_path(&rel_path) {
                Ok(attr) => Ok(GuestPathStat {
                    exists: true,
                    is_dir: attr.is_dir,
                    is_file: !attr.is_dir,
                    size_bytes: attr.size,
                    mode: attr.mode,
                }),
                Err(VfsError::NotFound(_)) => Ok(GuestPathStat::default()),
                Err(err) => Err(map_vfs_error(err)),
            };
        }
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        let st = entry
            .store
            .stat(path)
            .map_err(|err| map_fs_error(sandbox_id, err))?;
        Ok(GuestPathStat {
            exists: st.exists,
            is_dir: st.is_dir,
            is_file: st.is_file,
            size_bytes: st.size_bytes,
            mode: st.mode,
        })
    }

    /// Lists merged directory entries in the dormant rootfs or matched VFS mount.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress,
    /// kernel pseudo-path, or filesystem error.
    pub fn list_dir(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
    ) -> Result<Vec<GuestDirEntry>, DormantHandlerError> {
        {
            let guard = self.lock_entries();
            let _ = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        }
        if let Some((engine, rel_path)) = self.resolve_vfs_mount(sandbox_id, path) {
            let entries = engine.readdir_by_path(&rel_path).map_err(map_vfs_error)?;
            return Ok(entries
                .into_iter()
                .map(|item| GuestDirEntry {
                    name: item.name,
                    is_dir: item.is_dir,
                    is_file: !item.is_dir,
                    size_bytes: item.size_bytes,
                    mode: item.mode,
                })
                .collect());
        }
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        let entries = entry
            .store
            .list_dir(path)
            .map_err(|err| map_fs_error(sandbox_id, err))?;
        Ok(entries
            .into_iter()
            .map(|item| GuestDirEntry {
                name: item.name,
                is_dir: item.is_dir,
                is_file: item.is_file,
                size_bytes: item.size_bytes,
                mode: item.mode,
            })
            .collect())
    }

    /// Creates a directory inside `dormant_upper/` or matched host-managed VFS mount.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress,
    /// kernel pseudo-path, or filesystem error.
    pub fn mkdir(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
        create_parents: bool,
    ) -> Result<(), DormantHandlerError> {
        {
            let guard = self.lock_entries();
            let _ = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        }
        if let Some((engine, rel_path)) = self.resolve_vfs_mount(sandbox_id, path) {
            if create_parents {
                let mut acc = String::new();
                for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
                    if !acc.is_empty() {
                        acc.push('/');
                    }
                    acc.push_str(seg);
                    match engine.mkdir(&acc) {
                        Ok(_) | Err(VfsError::AlreadyExists(_)) => {}
                        Err(err) => return Err(map_vfs_error(err)),
                    }
                }
                return Ok(());
            }
            return engine.mkdir(&rel_path).map(|_| ()).map_err(map_vfs_error);
        }
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .mkdir(path, create_parents)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Deletes a file or directory from the merged dormant view or matched VFS mount.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] on fence mismatch, wake in progress,
    /// kernel pseudo-path, or filesystem error.
    pub fn remove(
        &self,
        sandbox_id: &str,
        fence_token: u64,
        path: &str,
        recursive: bool,
    ) -> Result<bool, DormantHandlerError> {
        {
            let guard = self.lock_entries();
            let _ = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        }
        if let Some((engine, rel_path)) = self.resolve_vfs_mount(sandbox_id, path) {
            let attr = match engine.getattr_by_path(&rel_path) {
                Ok(a) => a,
                Err(VfsError::NotFound(_)) => return Ok(false),
                Err(err) => return Err(map_vfs_error(err)),
            };
            if attr.is_dir {
                engine.rmdir(&rel_path).map_err(map_vfs_error)?;
            } else {
                engine.unlink(&rel_path).map_err(map_vfs_error)?;
            }
            return Ok(true);
        }
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .remove(path, recursive)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Acquires the exclusive `Waking` lock (`Dormant -> Waking`), chooses the
    /// appropriate [`WakeStrategy`], and snapshots `dormant_upper/` into a
    /// deterministic `tar` payload if pending mutations exist.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::StaleFence`], [`DormantHandlerError::WakingInProgress`],
    /// [`DormantHandlerError::NotDormant`], or [`DormantHandlerError::Fs`].
    pub fn begin_wake(
        &self,
        sandbox_id: &str,
        expected_fence_token: u64,
    ) -> Result<DormantWakePlan, DormantHandlerError> {
        let mut guard = self.lock_entries();
        let entry = require_dormant_and_fenced_mut(&mut guard, sandbox_id, expected_fence_token)?;
        let has_pending_changes = entry
            .store
            .has_pending_upper_changes()
            .map_err(DormantHandlerError::Fs)?;
        let pending_upper_tar = if has_pending_changes {
            Some(
                entry
                    .store
                    .export_upper_tar()
                    .map_err(DormantHandlerError::Fs)?,
            )
        } else {
            None
        };
        let strategy = from_pure_wake_strategy(
            entry
                .fsm
                .begin_wake(expected_fence_token)
                .map_err(|err| map_dormant_fsm_error(sandbox_id, err))?,
        );
        Ok(DormantWakePlan {
            strategy,
            pending_upper_tar,
            has_pending_changes,
        })
    }

    /// Flushes `dormant_upper/` directly onto `target_rootfs` during a
    /// [`WakeStrategy::DirectoryDirectFlush`] wake (`state == Waking`).
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::InvalidTransition`] if the sandbox is not
    /// currently `Waking`, or [`DormantHandlerError::Fs`] on flush failure.
    pub fn flush_to_directory_during_wake(
        &self,
        sandbox_id: &str,
        target_rootfs: &Path,
    ) -> Result<DormantFlushStats, DormantHandlerError> {
        let guard = self.lock_entries();
        let entry = guard
            .get(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        entry
            .fsm
            .verify_waking()
            .map_err(|err| map_dormant_fsm_error(sandbox_id, err))?;
        entry
            .store
            .apply_upper_to_dir(target_rootfs)
            .map_err(DormantHandlerError::Fs)
    }

    /// Completes a wake (`Waking -> Running`), updates `fence_token`, clears
    /// flushed `dormant_upper/` contents, and marks `Ext4Image` backings as
    /// dirty so future wakes use [`WakeStrategy::CleanColdBootPlusFlush`].
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::NotFound`],
    /// [`DormantHandlerError::InvalidTransition`], or [`DormantHandlerError::Fs`].
    pub fn finish_wake(
        &self,
        sandbox_id: &str,
        new_fence_token: u64,
    ) -> Result<(), DormantHandlerError> {
        let mut guard = self.lock_entries();
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        let mut next_fsm = entry.fsm;
        next_fsm
            .finish_wake(new_fence_token)
            .map_err(|err| map_dormant_fsm_error(sandbox_id, err))?;
        entry.store.clear_upper().map_err(DormantHandlerError::Fs)?;
        entry.fsm = next_fsm;
        Ok(())
    }

    /// Rolls back a failed wake (`Waking -> Dormant`), preserving
    /// `dormant_upper/` intact.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::NotFound`] or
    /// [`DormantHandlerError::InvalidTransition`].
    pub fn abort_wake(&self, sandbox_id: &str) -> Result<(), DormantHandlerError> {
        let mut guard = self.lock_entries();
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        entry
            .fsm
            .abort_wake()
            .map_err(|err| map_dormant_fsm_error(sandbox_id, err))
    }

    /// Marks a `Running` sandbox as `Paused` (live guest RAM checkpoint active).
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::NotFound`] or
    /// [`DormantHandlerError::InvalidTransition`].
    pub fn mark_paused(&self, sandbox_id: &str) -> Result<(), DormantHandlerError> {
        let mut guard = self.lock_entries();
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        entry
            .fsm
            .mark_paused()
            .map_err(|err| map_dormant_fsm_error(sandbox_id, err))
    }

    /// Marks a `Paused` sandbox as `Running` again with `new_fence_token`.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::NotFound`] or
    /// [`DormantHandlerError::InvalidTransition`].
    pub fn mark_resumed(
        &self,
        sandbox_id: &str,
        new_fence_token: u64,
    ) -> Result<(), DormantHandlerError> {
        let mut guard = self.lock_entries();
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        entry
            .fsm
            .mark_resumed(new_fence_token)
            .map_err(|err| map_dormant_fsm_error(sandbox_id, err))
    }

    /// Quiesces a `Running` sandbox back to `Dormant` once idle, strictly
    /// enforcing ADR-014 invariants:
    ///
    /// - Rejects `Paused` sandboxes with
    ///   [`DormantHandlerError::PausedCannotDirectlyDormant`].
    /// - Rejects sandboxes with active background processes via
    ///   [`DormantHandlerError::BackgroundProcessesActive`] so the caller falls
    ///   back to `Paused` instead of killing background tasks.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError`] when invariants are violated.
    pub fn enter_dormant_from_running(
        &self,
        sandbox_id: &str,
        new_fence_token: u64,
        has_background_processes: bool,
    ) -> Result<(), DormantHandlerError> {
        let mut guard = self.lock_entries();
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        entry
            .fsm
            .enter_dormant_from_running(new_fence_token, has_background_processes)
            .map_err(|err| map_dormant_fsm_error(sandbox_id, err))
    }

    /// Exports `dormant_upper/` into [`LayerStore`] CAS (and its configured
    /// remote object store, if any) for Spot preemption durability or cross-node
    /// migration. Returns `Ok(None)` when `dormant_upper/` has no pending edits.
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::NotFound`], [`DormantHandlerError::Fs`],
    /// or [`DormantHandlerError::Storage`].
    pub fn flush_upper_to_cas(
        &self,
        sandbox_id: &str,
        layer_store: &LayerStore,
    ) -> Result<Option<Digest>, DormantHandlerError> {
        let tar_bytes = {
            let guard = self.lock_entries();
            let entry = guard
                .get(sandbox_id)
                .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
            if !entry
                .store
                .has_pending_upper_changes()
                .map_err(DormantHandlerError::Fs)?
            {
                return Ok(None);
            }
            entry
                .store
                .export_upper_tar()
                .map_err(DormantHandlerError::Fs)?
        };
        let blob = layer_store.put_bytes(&tar_bytes)?;
        Ok(Some(blob.digest))
    }

    /// Hydrates a dormant sandbox's `dormant_upper/` from a CAS `tar` blob
    /// previously committed by [`Self::flush_upper_to_cas`].
    ///
    /// # Errors
    ///
    /// Returns [`DormantHandlerError::NotFound`], [`DormantHandlerError::NotDormant`],
    /// [`DormantHandlerError::Storage`], or [`DormantHandlerError::Fs`].
    pub fn hydrate_upper_from_cas(
        &self,
        sandbox_id: &str,
        layer_store: &LayerStore,
        digest: &Digest,
    ) -> Result<u64, DormantHandlerError> {
        let (_blob, path) = layer_store.ensure_blob_local(digest)?;
        let tar_bytes = fs::read(&path).map_err(|err| DormantHandlerError::Fs(err.into()))?;
        let guard = self.lock_entries();
        let entry = guard
            .get(sandbox_id)
            .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
        if entry.fsm.state != PureDormantState::Dormant {
            return Err(DormantHandlerError::NotDormant {
                sandbox_id: sandbox_id.to_owned(),
                state: from_pure_dormant_state(entry.fsm.state),
            });
        }
        entry
            .store
            .import_upper_tar(&tar_bytes)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Removes a sandbox from tracking (typically on `Destroy`).
    pub fn unregister(&self, sandbox_id: &str) -> Option<DormantLocalState> {
        self.lock_entries()
            .remove(sandbox_id)
            .map(|entry| from_pure_dormant_state(entry.fsm.state))
    }

    /// Lists all sandboxes currently tracked in `DormantLocalState::Dormant`.
    #[must_use]
    pub fn dormant_sandbox_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .lock_entries()
            .iter()
            .filter(|(_, entry)| entry.fsm.state == PureDormantState::Dormant)
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Flushes every tracked dormant sandbox's pending `dormant_upper/` diff
    /// into `layer_store` CAS (used on graceful drain and Spot 60s preemption).
    #[must_use]
    pub fn flush_all_uppers_to_cas(
        &self,
        layer_store: &LayerStore,
    ) -> Vec<(String, Result<Option<Digest>, DormantHandlerError>)> {
        let ids = self.dormant_sandbox_ids();
        ids.into_iter()
            .map(|id| {
                let res = self.flush_upper_to_cas(&id, layer_store);
                (id, res)
            })
            .collect()
    }

    /// Dispatches one `mabox-protocol` [`Frame`] against a `Dormant` sandbox
    /// without booting any VM/container (`~1ms`, 0 vCPU/RAM).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn handle_protocol_frame(&self, sandbox_id: &str, fence_token: u64, frame: Frame) -> Frame {
        let req_id = frame.request_id;
        match frame.payload {
            Payload::Status => match self.status(sandbox_id) {
                Ok(snap) => {
                    let state = match snap.state {
                        DormantLocalState::Dormant => "dormant",
                        DormantLocalState::Waking => "waking",
                        DormantLocalState::Running => "running",
                        DormantLocalState::Paused => "paused",
                        DormantLocalState::Stopped => "stopped",
                    };
                    Frame::new(
                        req_id,
                        Payload::StatusReport {
                            state: state.to_owned(),
                        },
                    )
                }
                Err(err) => protocol_error_frame(req_id, &err),
            },
            Payload::ReadFile {
                path,
                max_bytes,
                offset,
            } => {
                let effective_offset = offset.unwrap_or(0);
                match self.read_file_range(
                    sandbox_id,
                    fence_token,
                    &path,
                    effective_offset,
                    max_bytes,
                ) {
                    Ok(file) => {
                        let sha256 = if effective_offset == 0 && !file.truncated {
                            self.file_sha256(sandbox_id, fence_token, &path)
                                .ok()
                                .flatten()
                        } else {
                            None
                        };
                        Frame::new(
                            req_id,
                            Payload::FileData {
                                data: file.data,
                                truncated: file.truncated,
                                total_size_bytes: Some(file.total_size_bytes),
                                sha256,
                            },
                        )
                    }
                    Err(err) => protocol_error_frame(req_id, &err),
                }
            }
            Payload::WriteFile {
                path,
                data,
                mode,
                create_parents,
                expected_sha256,
            } => match self.write_file_cas(
                sandbox_id,
                fence_token,
                &path,
                &data,
                mode,
                create_parents,
                expected_sha256.as_deref(),
            ) {
                Ok(bytes) => Frame::new(req_id, Payload::FileWritten { bytes }),
                Err(err) => protocol_error_frame(req_id, &err),
            },
            Payload::WalkGlob {
                path,
                glob,
                max_entries,
                max_depth,
                max_duration_ms,
            } => {
                let mut opts = DormantWalkOptions {
                    glob,
                    ..DormantWalkOptions::default()
                };
                if let Some(v) = max_entries {
                    opts.max_entries = v;
                }
                if let Some(v) = max_depth {
                    opts.max_depth = v;
                }
                if let Some(v) = max_duration_ms {
                    opts.max_duration_ms = v;
                }
                match self.walk_glob(sandbox_id, fence_token, &path, &opts) {
                    Ok(res) => Frame::new(
                        req_id,
                        Payload::WalkEntries {
                            entries: res
                                .entries
                                .into_iter()
                                .map(|e| WalkEntry {
                                    path: e.path,
                                    is_dir: e.is_dir,
                                    is_file: e.is_file,
                                    size_bytes: e.size_bytes,
                                    mode: e.mode,
                                })
                                .collect(),
                            truncated: res.truncated,
                        },
                    ),
                    Err(err) => protocol_error_frame(req_id, &err),
                }
            }
            Payload::Grep {
                path,
                pattern,
                case_insensitive,
                glob,
                max_matches,
                max_output_bytes,
                max_file_bytes,
                max_depth,
                max_duration_ms,
            } => {
                let mut opts = DormantGrepOptions::new(pattern);
                opts.case_insensitive = case_insensitive;
                opts.glob = glob;
                if let Some(v) = max_matches {
                    opts.max_matches = v;
                }
                if let Some(v) = max_output_bytes {
                    opts.max_output_bytes = v;
                }
                if let Some(v) = max_file_bytes {
                    opts.max_file_bytes = v;
                }
                if let Some(v) = max_depth {
                    opts.max_depth = v;
                }
                if let Some(v) = max_duration_ms {
                    opts.max_duration_ms = v;
                }
                match self.grep(sandbox_id, fence_token, &path, &opts) {
                    Ok(res) => Frame::new(
                        req_id,
                        Payload::GrepMatches {
                            matches: res
                                .matches
                                .into_iter()
                                .map(|m| GrepMatch {
                                    path: m.path,
                                    line_number: m.line_number,
                                    line: m.line,
                                })
                                .collect(),
                            files_searched: res.files_searched,
                            truncated: res.truncated,
                        },
                    ),
                    Err(err) => protocol_error_frame(req_id, &err),
                }
            }
            Payload::StatPath { path } => match self.stat_path(sandbox_id, fence_token, &path) {
                Ok(st) => Frame::new(
                    req_id,
                    Payload::PathStat {
                        exists: st.exists,
                        is_dir: st.is_dir,
                        is_file: st.is_file,
                        size_bytes: st.size_bytes,
                        mode: st.mode,
                    },
                ),
                Err(err) => protocol_error_frame(req_id, &err),
            },
            Payload::ListDir { path } => match self.list_dir(sandbox_id, fence_token, &path) {
                Ok(entries) => Frame::new(
                    req_id,
                    Payload::DirEntries {
                        entries: entries
                            .into_iter()
                            .map(|e| DirEntry {
                                name: e.name,
                                is_dir: e.is_dir,
                                is_file: e.is_file,
                                size_bytes: e.size_bytes,
                                mode: e.mode,
                            })
                            .collect(),
                    },
                ),
                Err(err) => protocol_error_frame(req_id, &err),
            },
            Payload::Exec { .. }
            | Payload::InteractiveStart { .. }
            | Payload::StartServiceProcess { .. }
            | Payload::GetServiceProcessStatus { .. }
            | Payload::StopServiceProcess { .. } => Frame::new(
                req_id,
                Payload::Error {
                    code: "wake_required".to_owned(),
                    message: format!(
                        "sandbox {sandbox_id:?} is dormant; compute wake is required for live process execution"
                    ),
                },
            ),
            _ => Frame::new(
                req_id,
                Payload::Error {
                    code: "dormant_unsupported".to_owned(),
                    message: format!(
                        "RPC is not supported while sandbox {sandbox_id:?} is in Dormant state"
                    ),
                },
            ),
        }
    }

    /// Builds a zero-socket in-process [`DormantAgentConnector`] for
    /// [`mabox_proxy::ingress_tunnel::WorkerIngressRegistry::set_dormant_agent_connector`].
    #[must_use]
    pub fn mux_connector(self: &Arc<Self>) -> DormantAgentConnector {
        let handler = Arc::clone(self);
        Arc::new(move |sandbox_id: String, fence_token: u64| {
            // Fast pre-flight fence & state validation before accepting stream.
            let snap = handler.status(&sandbox_id).map_err(|err| err.to_string())?;
            if snap.state == DormantLocalState::Waking {
                return Err(format!("WAKING: sandbox {sandbox_id} is waking"));
            }
            if snap.state != DormantLocalState::Dormant {
                return Err(format!(
                    "WAKE_REQUIRED: sandbox {sandbox_id} is in state {:?}",
                    snap.state
                ));
            }
            if snap.fence_token != fence_token {
                return Err(format!(
                    "E_STALE_FENCE: expected fence_token={}, got {fence_token}",
                    snap.fence_token
                ));
            }
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let _ =
                    serve_dormant_protocol_duplex(h, sandbox_id, fence_token, server_side).await;
            });
            Ok(client_side)
        })
    }

    fn lock_entries(&self) -> std::sync::MutexGuard<'_, HashMap<String, DormantEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn protocol_error_frame(request_id: u64, err: &DormantHandlerError) -> Frame {
    let code = match err {
        DormantHandlerError::StaleFence { .. } => "E_STALE_FENCE",
        DormantHandlerError::WakingInProgress(_) => "waking_in_progress",
        DormantHandlerError::WakeRequired { .. } => "wake_required",
        DormantHandlerError::NotDormant { .. } => "not_dormant",
        DormantHandlerError::NotFound(_) => "not_found",
        DormantHandlerError::CasConflict { .. } => "cas_conflict",
        _ => "dormant_fs_error",
    };
    Frame::new(
        request_id,
        Payload::Error {
            code: code.to_owned(),
            message: err.to_string(),
        },
    )
}

async fn serve_dormant_protocol_duplex(
    handler: Arc<DormantFsHandler>,
    sandbox_id: String,
    fence_token: u64,
    mut stream: DuplexStream,
) -> io::Result<()> {
    loop {
        let mut len_buf = [0_u8; 4];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(err) => return Err(err),
        }
        let len = u32::from_be_bytes(len_buf);
        if len > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dormant protocol frame exceeds MAX_FRAME_BYTES",
            ));
        }
        let mut payload = vec![0_u8; len as usize];
        stream.read_exact(&mut payload).await?;
        let frame: Frame = serde_json::from_slice(&payload)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let response = handler.handle_protocol_frame(&sandbox_id, fence_token, frame);
        let encoded = serde_json::to_vec(&response)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let out_len = u32::try_from(encoded.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response too large"))?;
        stream.write_all(&out_len.to_be_bytes()).await?;
        stream.write_all(&encoded).await?;
        stream.flush().await?;
    }
}

fn require_dormant_and_fenced<'a>(
    map: &'a HashMap<String, DormantEntry>,
    sandbox_id: &str,
    fence_token: u64,
) -> Result<&'a DormantEntry, DormantHandlerError> {
    let entry = map
        .get(sandbox_id)
        .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
    check_dormant_and_fenced(sandbox_id, entry, fence_token)?;
    Ok(entry)
}

fn require_dormant_and_fenced_mut<'a>(
    map: &'a mut HashMap<String, DormantEntry>,
    sandbox_id: &str,
    fence_token: u64,
) -> Result<&'a mut DormantEntry, DormantHandlerError> {
    let entry = map
        .get_mut(sandbox_id)
        .ok_or_else(|| DormantHandlerError::NotFound(sandbox_id.to_owned()))?;
    check_dormant_and_fenced(sandbox_id, entry, fence_token)?;
    Ok(entry)
}

fn check_dormant_and_fenced(
    sandbox_id: &str,
    entry: &DormantEntry,
    fence_token: u64,
) -> Result<(), DormantHandlerError> {
    entry
        .fsm
        .check_dormant_access(fence_token)
        .map_err(|err| map_dormant_fsm_error(sandbox_id, err))
}

fn map_fs_error(sandbox_id: &str, err: DormantFsError) -> DormantHandlerError {
    match err {
        DormantFsError::RequiresLiveKernel(path) => DormantHandlerError::WakeRequired {
            sandbox_id: sandbox_id.to_owned(),
            reason: format!("kernel pseudo-path {path:?} requires live kernel"),
        },
        DormantFsError::UpperQuotaExceeded {
            current_bytes,
            attempted_bytes,
            limit_bytes,
        } => DormantHandlerError::WakeRequired {
            sandbox_id: sandbox_id.to_owned(),
            reason: format!(
                "dormant_upper quota exceeded (current={current_bytes}, attempted={attempted_bytes}, limit={limit_bytes})"
            ),
        },
        DormantFsError::CasMismatch {
            path,
            expected_sha256,
            actual_sha256,
        } => DormantHandlerError::CasConflict {
            sandbox_id: sandbox_id.to_owned(),
            path,
            expected_sha256,
            actual_sha256,
        },
        other => DormantHandlerError::Fs(other),
    }
}

fn map_vfs_error(err: VfsError) -> DormantHandlerError {
    match err {
        VfsError::StaleFence { expected, actual } => DormantHandlerError::StaleFence {
            sandbox_id: String::new(),
            expected,
            actual,
        },
        other => DormantHandlerError::Fs(DormantFsError::Io(io::Error::other(other.to_string()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-dormant-node-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn directory_backing_fencing_waking_lock_and_direct_flush() {
        let tmp = unique_temp_dir("dir");
        let lower = tmp.join("rootfs");
        let upper = tmp.join("upper");
        fs::create_dir_all(lower.join("etc")).expect("mkdir etc");
        fs::write(lower.join("etc/os-release"), b"ID=alpine\n").expect("write os-release");
        fs::write(lower.join("etc/remove-me.txt"), b"obsolete").expect("write obsolete");

        let store = DormantRootfsStore::open(DormantRootfsBacking::Directory(lower.clone()), upper)
            .expect("open store")
            .with_max_upper_bytes(64);
        let handler = DormantFsHandler::new();
        handler
            .register_dormant("sb-1", "t1", 7, store)
            .expect("register");

        // Stale fence token must be rejected with E_STALE_FENCE.
        assert!(matches!(
            handler.read_file("sb-1", 6, "/etc/os-release", None),
            Err(DormantHandlerError::StaleFence {
                expected: 7,
                actual: 6,
                ..
            })
        ));

        // Valid fence reads lower rootfs and writes/deletes into upper.
        let os_rel = handler
            .read_file("sb-1", 7, "/etc/os-release", None)
            .expect("read lower");
        assert_eq!(os_rel.data, b"ID=alpine\n");

        handler
            .write_file("sb-1", 7, "/workspace/app.py", b"print(42)\n", None, true)
            .expect("write upper");
        assert!(
            handler
                .remove("sb-1", 7, "/etc/remove-me.txt", false)
                .expect("remove lower")
        );
        assert!(
            !handler
                .stat_path("sb-1", 7, "/etc/remove-me.txt")
                .expect("stat deleted")
                .exists
        );

        // Pseudo-filesystem and quota breach map cleanly to WakeRequired.
        assert!(matches!(
            handler.read_file("sb-1", 7, "/proc/cpuinfo", None),
            Err(DormantHandlerError::WakeRequired { .. })
        ));
        assert!(matches!(
            handler.write_file("sb-1", 7, "/workspace/big.bin", &[b'x'; 128], None, true),
            Err(DormantHandlerError::WakeRequired { .. })
        ));

        // Begin wake acquires exclusive Waking barrier and chooses DirectoryDirectFlush.
        let plan = handler.begin_wake("sb-1", 7).expect("begin wake");
        assert_eq!(plan.strategy, WakeStrategy::DirectoryDirectFlush);
        assert!(plan.has_pending_changes);
        assert!(plan.pending_upper_tar.is_some());

        // Concurrent dormant writes while Waking must fail with WakingInProgress.
        assert!(matches!(
            handler.write_file("sb-1", 7, "/workspace/race.txt", b"no", None, true),
            Err(DormantHandlerError::WakingInProgress(_))
        ));

        // Abort wake rolls back cleanly to Dormant, then re-begin wake and flush.
        handler.abort_wake("sb-1").expect("abort wake");
        let plan2 = handler.begin_wake("sb-1", 7).expect("re-begin wake");
        assert_eq!(plan2.strategy, WakeStrategy::DirectoryDirectFlush);

        let stats = handler
            .flush_to_directory_during_wake("sb-1", &lower)
            .expect("direct flush");
        assert_eq!(stats.files_written, 1);
        assert_eq!(stats.entries_deleted, 1);
        assert_eq!(
            fs::read(lower.join("workspace/app.py")).expect("flushed file"),
            b"print(42)\n"
        );
        assert!(!lower.join("etc/remove-me.txt").exists());

        handler.finish_wake("sb-1", 8).expect("finish wake");
        let snap = handler.status("sb-1").expect("status");
        assert_eq!(snap.state, DormantLocalState::Running);
        assert_eq!(snap.fence_token, 8);
        assert!(!snap.has_pending_upper_changes);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ext4_wake_strategy_transitions_and_lifecycle_invariants() {
        let tmp = unique_temp_dir("ext4-life");
        let fake_ext4 = tmp.join("rootfs.ext4");
        fs::write(&fake_ext4, b"placeholder").expect("create ext4 placeholder");
        let upper = tmp.join("upper");

        let store = DormantRootfsStore::open(DormantRootfsBacking::Ext4Image(fake_ext4), upper)
            .expect("open ext4 store");
        let handler = DormantFsHandler::new();
        handler
            .register_dormant("sb-ext4", "t1", 1, store)
            .expect("register");

        // 1st wake chooses GoldenSnapshotPlusFlush.
        let wake1 = handler.begin_wake("sb-ext4", 1).expect("wake 1");
        assert_eq!(wake1.strategy, WakeStrategy::GoldenSnapshotPlusFlush);
        assert!(!wake1.has_pending_changes);
        assert!(wake1.pending_upper_tar.is_none());
        handler.finish_wake("sb-ext4", 2).expect("finish wake 1");

        // Active background processes block Running -> Dormant (caller falls back to Paused).
        assert!(matches!(
            handler.enter_dormant_from_running("sb-ext4", 3, true),
            Err(DormantHandlerError::BackgroundProcessesActive(_))
        ));

        // Paused -> Dormant must be strictly forbidden!
        handler.mark_paused("sb-ext4").expect("pause");
        assert!(matches!(
            handler.enter_dormant_from_running("sb-ext4", 3, false),
            Err(DormantHandlerError::PausedCannotDirectlyDormant(_))
        ));

        // Resume -> Running -> Dormant (no background processes) succeeds.
        handler.mark_resumed("sb-ext4", 3).expect("resume");
        handler
            .enter_dormant_from_running("sb-ext4", 4, false)
            .expect("enter dormant");

        // 2nd wake after live run MUST choose CleanColdBootPlusFlush to prevent
        // Golden Snapshot page-cache mismatch against the mutated `.ext4`.
        let wake2 = handler.begin_wake("sb-ext4", 4).expect("wake 2");
        assert_eq!(wake2.strategy, WakeStrategy::CleanColdBootPlusFlush);
        handler.finish_wake("sb-ext4", 5).expect("finish wake 2");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn spot_preemption_cas_flush_and_peer_hydration_round_trip() {
        let tmp = unique_temp_dir("cas");
        let lower = tmp.join("lower");
        fs::create_dir_all(lower.join("app")).expect("mkdir app");
        fs::write(lower.join("app/base.txt"), b"from-base").expect("base");
        fs::write(lower.join("app/old.txt"), b"to-delete").expect("old");

        let layer_store = LayerStore::new(tmp.join("cas-store"));

        // Node A serves dormant edits, then receives Spot 60s preemption notice
        // and flushes dormant_upper/ to LayerStore CAS.
        let store_a = DormantRootfsStore::open(
            DormantRootfsBacking::Directory(lower.clone()),
            tmp.join("upper-a"),
        )
        .expect("store a");
        let node_a = DormantFsHandler::new();
        node_a
            .register_dormant("sb-spot", "t1", 10, store_a)
            .expect("reg a");
        node_a
            .write_file("sb-spot", 10, "/app/new.rs", b"fn main() {}\n", None, true)
            .expect("write new");
        node_a
            .remove("sb-spot", 10, "/app/old.txt", false)
            .expect("delete old");

        let digest = node_a
            .flush_upper_to_cas("sb-spot", &layer_store)
            .expect("cas flush")
            .expect("digest present");

        // Peer Node B hydrates dormant_upper/ from CAS with incremented fence_token.
        let store_b =
            DormantRootfsStore::open(DormantRootfsBacking::Directory(lower), tmp.join("upper-b"))
                .expect("store b");
        let node_b = DormantFsHandler::new();
        node_b
            .register_dormant("sb-spot", "t1", 11, store_b)
            .expect("reg b");
        let restored = node_b
            .hydrate_upper_from_cas("sb-spot", &layer_store, &digest)
            .expect("hydrate");
        assert!(restored >= 2);

        assert_eq!(
            node_b
                .read_file("sb-spot", 11, "/app/new.rs", None)
                .expect("read hydrated")
                .data,
            b"fn main() {}\n"
        );
        assert_eq!(
            node_b
                .read_file("sb-spot", 11, "/app/base.txt", None)
                .expect("read base")
                .data,
            b"from-base"
        );
        assert!(
            !node_b
                .stat_path("sb-spot", 11, "/app/old.txt")
                .expect("stat whiteout")
                .exists
        );
        let listing = node_b.list_dir("sb-spot", 11, "/app").expect("list");
        let names: Vec<&str> = listing.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["base.txt", "new.rs"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dormant_mux_port_zero_serves_fs_frames_enforces_fence_and_rejects_live_ports() {
        use mabox_proxy::ingress_tunnel::{
            EdgeTunnelRegistry, MUX_OPEN_ERR_STALE_FENCE_PREFIX, MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX,
            SandboxIngressTarget, WorkerIngressRegistry, WorkerTunnelPoolHandle,
        };
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn rpc(stream: &mut mabox_proxy::ingress_tunnel::MuxStream, frame: &Frame) -> Frame {
            let encoded = serde_json::to_vec(frame).expect("encode frame");
            let len = u32::try_from(encoded.len()).expect("len u32");
            stream
                .write_all(&len.to_be_bytes())
                .await
                .expect("write len");
            stream.write_all(&encoded).await.expect("write payload");
            stream.flush().await.expect("flush");
            let mut hdr = [0_u8; 4];
            stream.read_exact(&mut hdr).await.expect("read resp len");
            let rlen = u32::from_be_bytes(hdr) as usize;
            let mut rbuf = vec![0_u8; rlen];
            stream
                .read_exact(&mut rbuf)
                .await
                .expect("read resp payload");
            serde_json::from_slice(&rbuf).expect("decode resp frame")
        }

        let tmp = unique_temp_dir("mux");
        let lower = tmp.join("lower");
        fs::create_dir_all(lower.join("app")).expect("mkdir lower");
        fs::write(lower.join("app/hello.txt"), b"from-lower").expect("write lower");

        let handler = Arc::new(DormantFsHandler::new());
        let store =
            DormantRootfsStore::open(DormantRootfsBacking::Directory(lower), tmp.join("upper"))
                .expect("open dormant store");
        handler
            .register_dormant("sb-dormant-mux", "tenant-a", 7, store)
            .expect("register dormant");

        let worker_registry = Arc::new(WorkerIngressRegistry::new());
        worker_registry.set_dormant_agent_connector(handler.mux_connector());
        worker_registry.register(
            "sb-dormant-mux".to_owned(),
            SandboxIngressTarget::DormantLocal { fence_token: 7 },
        );

        let edge_registry = Arc::new(EdgeTunnelRegistry::new());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind edge mux");
        let addr = listener.local_addr().expect("edge addr");
        let edge_clone = Arc::clone(&edge_registry);
        let accept_task = tokio::spawn(async move {
            if let Ok((sock, _)) = listener.accept().await {
                let _ = edge_clone
                    .accept_worker_stream(sock, Some("tok"), Some("default"))
                    .await;
            }
        });

        let pool = WorkerTunnelPoolHandle::spawn(
            vec![addr.to_string()],
            "node-dormant-1".to_owned(),
            "default".to_owned(),
            "tok".to_owned(),
            std::time::Duration::from_millis(50),
            Arc::clone(&worker_registry),
        )
        .expect("spawn worker tunnel");

        for _ in 0..50 {
            if edge_registry.get("node-dormant-1").is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(edge_registry.get("node-dormant-1").is_some());

        // 1. Business port 8080 must fail pre-first-byte with WAKE_REQUIRED:
        let err_port = edge_registry
            .get("node-dormant-1")
            .expect("worker session")
            .open_stream("sb-dormant-mux", 8080)
            .await
            .expect_err("port 8080 must require wake");
        assert!(
            err_port
                .to_string()
                .contains(MUX_OPEN_ERR_WAKE_REQUIRED_PREFIX),
            "unexpected err: {err_port}"
        );

        // 2. Stale fence_token must fail pre-first-byte with E_STALE_FENCE:
        let err_fence = edge_registry
            .open_agent_stream_with_fence("node-dormant-1", "sb-dormant-mux", Some(6))
            .await
            .expect_err("stale fence must be rejected");
        assert!(
            err_fence
                .to_string()
                .contains(MUX_OPEN_ERR_STALE_FENCE_PREFIX),
            "unexpected err: {err_fence}"
        );

        // 3. Matching fence_token opens port 0 and serves zero-compute FS frames!
        let mut mux = edge_registry
            .open_agent_stream_with_fence("node-dormant-1", "sb-dormant-mux", Some(7))
            .await
            .expect("open dormant port 0");

        let status = rpc(&mut mux, &Frame::new(1, Payload::Status)).await;
        assert_eq!(
            status.payload,
            Payload::StatusReport {
                state: "dormant".to_owned()
            }
        );

        let read_lower = rpc(
            &mut mux,
            &Frame::new(
                2,
                Payload::ReadFile {
                    path: "/app/hello.txt".to_owned(),
                    max_bytes: None,
                    offset: None,
                },
            ),
        )
        .await;
        assert!(matches!(
            &read_lower.payload,
            Payload::FileData {
                data,
                truncated: false,
                total_size_bytes: Some(10),
                sha256: Some(_),
            } if data == b"from-lower"
        ));

        let written = rpc(
            &mut mux,
            &Frame::new(
                3,
                Payload::WriteFile {
                    path: "/app/created.txt".to_owned(),
                    data: b"zero-compute-write".to_vec(),
                    mode: Some(0o644),
                    create_parents: true,
                    expected_sha256: None,
                },
            ),
        )
        .await;
        assert_eq!(written.payload, Payload::FileWritten { bytes: 18 });

        let read_upper = rpc(
            &mut mux,
            &Frame::new(
                4,
                Payload::ReadFile {
                    path: "/app/created.txt".to_owned(),
                    max_bytes: None,
                    offset: None,
                },
            ),
        )
        .await;
        assert!(matches!(
            &read_upper.payload,
            Payload::FileData {
                data,
                truncated: false,
                total_size_bytes: Some(18),
                sha256: Some(_),
            } if data == b"zero-compute-write"
        ));

        // 4. Kernel pseudo-path & Exec both emit structured wake_required errors.
        let proc_err = rpc(
            &mut mux,
            &Frame::new(
                5,
                Payload::ReadFile {
                    path: "/proc/cpuinfo".to_owned(),
                    max_bytes: None,
                    offset: None,
                },
            ),
        )
        .await;
        assert!(matches!(
            proc_err.payload,
            Payload::Error { ref code, .. } if code == "wake_required"
        ));

        let exec_err = rpc(
            &mut mux,
            &Frame::new(
                6,
                Payload::Exec {
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), "echo hi".to_owned()],
                    cwd: None,
                    env: std::collections::BTreeMap::new(),
                    timeout_ms: None,
                    exec_id: None,
                },
            ),
        )
        .await;
        assert!(matches!(
            exec_err.payload,
            Payload::Error { ref code, .. } if code == "wake_required"
        ));

        drop(mux);
        drop(pool);
        accept_task.abort();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dormant_vfs_prefix_routing_enforces_permissions_and_barrier_flush() {
        use mabox_control::{
            MountKind, MountSpec, ObjectStoreMountConfig, ObjectStorePermissions, VfsSyncMode,
        };
        use mabox_vfs::{InMemoryObjectStore, OutboundEndpointPolicy, SandboxVfsManager};

        let tmp =
            std::env::temp_dir().join(format!("mabox-dormant-vfs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let lower = tmp.join("lower");
        let upper = tmp.join("upper");
        fs::create_dir_all(&lower).unwrap();
        fs::write(lower.join("rootfs.txt"), b"from-rootfs").unwrap();

        let vfs_mgr = Arc::new(
            SandboxVfsManager::new(tmp.join("vfs"), OutboundEndpointPolicy::default()).unwrap(),
        );
        let ro_store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "ro-b"));
        ro_store.seed_object("doc.txt", b"zero-compute-oss-read".to_vec());
        let ro_mount = MountSpec {
            name: "inputs".into(),
            mount_path: "/mnt/inputs".into(),
            kind: MountKind::ObjectStore,
            object_store: Some(ObjectStoreMountConfig {
                endpoint: "https://oss.example.com".into(),
                bucket: "ro-b".into(),
                ..ObjectStoreMountConfig::default()
            }),
            ..MountSpec::default()
        };
        vfs_mgr
            .attach_object_store_with_backend("sb-dorm-vfs", "t1", 9, &ro_mount, ro_store, false)
            .unwrap();

        let memory_store = Arc::new(InMemoryObjectStore::new("https://oss.example.com", "rw-b"));
        let memory_mount = MountSpec {
            name: "memory".into(),
            mount_path: "/mnt/memory".into(),
            kind: MountKind::ObjectStore,
            object_store: Some(ObjectStoreMountConfig {
                endpoint: "https://oss.example.com".into(),
                bucket: "rw-b".into(),
                permissions: ObjectStorePermissions {
                    allow_create: true,
                    allow_overwrite: true,
                    allow_delete: false,
                    max_append_bytes: 0,
                },
                sync_mode: VfsSyncMode::BarrierSync,
                ..ObjectStoreMountConfig::default()
            }),
            ..MountSpec::default()
        };
        vfs_mgr
            .attach_object_store_with_backend(
                "sb-dorm-vfs",
                "t1",
                9,
                &memory_mount,
                memory_store.clone(),
                false,
            )
            .unwrap();

        let handler = DormantFsHandler::new().with_vfs_manager(Arc::clone(&vfs_mgr));
        let store =
            DormantRootfsStore::open(DormantRootfsBacking::Directory(lower), upper).unwrap();
        handler
            .register_dormant("sb-dorm-vfs", "t1", 9, store)
            .unwrap();

        // Rootfs path still serves DormantRootfsStore.
        let rf = handler
            .read_file("sb-dorm-vfs", 9, "/rootfs.txt", None)
            .unwrap();
        assert_eq!(rf.data, b"from-rootfs");

        // Mounted read-only OSS path serves zero-compute in-process VFS read & rejects writes!
        let oss_data = handler
            .read_file("sb-dorm-vfs", 9, "/mnt/inputs/doc.txt", None)
            .unwrap();
        assert_eq!(oss_data.data, b"zero-compute-oss-read");
        assert!(
            handler
                .write_file("sb-dorm-vfs", 9, "/mnt/inputs/hack.txt", b"x", None, false)
                .is_err()
        );

        // Mounted BarrierSync OSS path stages writes in-process without touching OSS until flush(9).
        handler
            .write_file(
                "sb-dorm-vfs",
                9,
                "/mnt/memory/note.md",
                b"remembered",
                None,
                false,
            )
            .unwrap();
        assert!(memory_store.get_raw("note.md").is_none());
        let diff = vfs_mgr.diff_mount("sb-dorm-vfs", "memory").unwrap();
        assert_eq!(diff.creates, 1);
        let flushed = vfs_mgr.flush_mount("sb-dorm-vfs", "memory", 9).unwrap();
        assert_eq!(flushed.uploaded_files, 1);
        assert_eq!(memory_store.get_raw("note.md").unwrap(), b"remembered");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn finish_wake_rejects_stale_fence_and_preserves_upper() {
        let tmp = unique_temp_dir("stale-finish-wake");
        let lower = tmp.join("lower");
        let upper = tmp.join("upper");
        fs::create_dir_all(&lower).expect("mkdir lower");
        let store = DormantRootfsStore::open(DormantRootfsBacking::Directory(lower), upper)
            .expect("open store");
        let handler = DormantFsHandler::new();
        handler
            .register_dormant("sb-stale-wake", "t1", 5, store)
            .expect("register");
        handler
            .write_file(
                "sb-stale-wake",
                5,
                "/workspace/keep.txt",
                b"safe",
                None,
                true,
            )
            .expect("write dormant");

        let plan = handler.begin_wake("sb-stale-wake", 5).expect("begin wake");
        assert!(plan.pending_upper_tar.is_some());

        // Stale finish_wake with fence < 5 must fail AND preserve dormant_upper/.
        assert!(matches!(
            handler.finish_wake("sb-stale-wake", 4),
            Err(DormantHandlerError::StaleFence {
                expected: 5,
                actual: 4,
                ..
            })
        ));
        handler.abort_wake("sb-stale-wake").expect("abort wake");
        let read_back = handler
            .read_file("sb-stale-wake", 5, "/workspace/keep.txt", None)
            .expect("read preserved upper");
        assert_eq!(read_back.data, b"safe");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dormant_handler_pushdown_protocol_frames_and_o1_fork_isolation() {
        let tmp = unique_temp_dir("stage-c-handler");
        let lower = tmp.join("lower");
        fs::create_dir_all(lower.join("workspace/src")).expect("mkdir lower");
        fs::write(
            lower.join("workspace/src/app.rs"),
            b"fn one() {}\nfn two() {}\nfn three() {}\n",
        )
        .expect("write app.rs");

        let store = DormantRootfsStore::open(
            DormantRootfsBacking::Directory(lower),
            tmp.join("upper-parent"),
        )
        .expect("open parent");
        let handler = DormantFsHandler::new();
        handler
            .register_dormant("sb-parent", "acme", 3, store)
            .expect("register parent");

        // 1) Range ReadFile via protocol frame.
        let r_frame = handler.handle_protocol_frame(
            "sb-parent",
            3,
            Frame::new(
                10,
                Payload::ReadFile {
                    path: "/workspace/src/app.rs".to_owned(),
                    max_bytes: Some(12),
                    offset: Some(12),
                },
            ),
        );
        assert_eq!(
            r_frame.payload,
            Payload::FileData {
                data: b"fn two() {}\n".to_vec(),
                truncated: true,
                total_size_bytes: Some(38),
                sha256: None,
            }
        );

        // 2) Full ReadFile returns SHA-256; CAS WriteFile fails on mismatch and succeeds on match.
        let full_frame = handler.handle_protocol_frame(
            "sb-parent",
            3,
            Frame::new(
                11,
                Payload::ReadFile {
                    path: "/workspace/src/app.rs".to_owned(),
                    max_bytes: None,
                    offset: None,
                },
            ),
        );
        let digest = match full_frame.payload {
            Payload::FileData {
                sha256: Some(d), ..
            } => d,
            other => panic!("expected sha256, got {other:?}"),
        };
        let conflict = handler.handle_protocol_frame(
            "sb-parent",
            3,
            Frame::new(
                12,
                Payload::WriteFile {
                    path: "/workspace/src/app.rs".to_owned(),
                    data: b"bad".to_vec(),
                    mode: None,
                    create_parents: false,
                    expected_sha256: Some("0".repeat(64)),
                },
            ),
        );
        assert!(matches!(
            conflict.payload,
            Payload::Error { ref code, .. } if code == "cas_conflict"
        ));
        let ok_write = handler.handle_protocol_frame(
            "sb-parent",
            3,
            Frame::new(
                13,
                Payload::WriteFile {
                    path: "/workspace/src/app.rs".to_owned(),
                    data: b"fn updated_parent() {}\n".to_vec(),
                    mode: Some(0o644),
                    create_parents: false,
                    expected_sha256: Some(digest),
                },
            ),
        );
        assert_eq!(ok_write.payload, Payload::FileWritten { bytes: 23 });

        // 3) WalkGlob & Grep via protocol frames at 0 vCPU / 0 RAM.
        let walked = handler.handle_protocol_frame(
            "sb-parent",
            3,
            Frame::new(
                14,
                Payload::WalkGlob {
                    path: "/workspace".to_owned(),
                    glob: Some("**/*.rs".to_owned()),
                    max_entries: Some(10),
                    max_depth: Some(4),
                    max_duration_ms: Some(1_000),
                },
            ),
        );
        assert!(matches!(
            walked.payload,
            Payload::WalkEntries { ref entries, truncated: false }
                if entries.len() == 1 && entries[0].path == "/workspace/src/app.rs"
        ));

        let grepped = handler.handle_protocol_frame(
            "sb-parent",
            3,
            Frame::new(
                15,
                Payload::Grep {
                    path: "/workspace".to_owned(),
                    pattern: "updated_parent".to_owned(),
                    case_insensitive: false,
                    glob: Some("*.rs".to_owned()),
                    max_matches: Some(10),
                    max_output_bytes: Some(4096),
                    max_file_bytes: Some(1024 * 1024),
                    max_depth: Some(4),
                    max_duration_ms: Some(1_000),
                },
            ),
        );
        assert!(matches!(
            grepped.payload,
            Payload::GrepMatches { ref matches, files_searched: 1, truncated: false }
                if matches.len() == 1 && matches[0].line_number == 1
        ));

        // 4) O(1) Dormant fork clones dormant_upper/ without booting a VM and isolates writes!
        let stats = handler
            .fork_dormant(
                "sb-parent",
                Some(3),
                "sb-child",
                "acme",
                1,
                tmp.join("upper-child"),
            )
            .expect("fork dormant");
        assert_eq!(stats.files_cloned, 1);
        assert_eq!(
            handler
                .read_file("sb-child", 1, "/workspace/src/app.rs", None)
                .expect("child sees parent edit")
                .data,
            b"fn updated_parent() {}\n"
        );
        // Cross-tenant fork is rejected.
        assert!(
            handler
                .fork_dormant(
                    "sb-parent",
                    Some(3),
                    "sb-evil",
                    "other-tenant",
                    1,
                    tmp.join("upper-evil"),
                )
                .is_err()
        );
        // Child edits never mutate parent's dormant_upper/.
        handler
            .write_file(
                "sb-child",
                1,
                "/workspace/src/app.rs",
                b"fn child_branch() {}\n",
                None,
                false,
            )
            .expect("child edit");
        assert_eq!(
            handler
                .read_file("sb-parent", 3, "/workspace/src/app.rs", None)
                .expect("parent unaffected")
                .data,
            b"fn updated_parent() {}\n"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
