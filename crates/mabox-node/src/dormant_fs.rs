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
use std::path::Path;
use std::sync::Mutex;

use mabox_storage::{
    Digest, DormantFlushStats, DormantFsError, DormantRootfsBacking, DormantRootfsStore,
    LayerStore, StorageError,
};
use serde::{Deserialize, Serialize};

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

#[derive(Debug)]
struct DormantEntry {
    tenant: String,
    state: DormantLocalState,
    fence_token: u64,
    dirty_since_last_wake: bool,
    store: DormantRootfsStore,
}

/// Thread-safe node coordinator for `Dormant` whole-rootfs file RPCs,
/// `fence_token` validation, exclusive `Waking` locks, and CAS flush/hydration.
#[derive(Debug, Default)]
pub struct DormantFsHandler {
    entries: Mutex<HashMap<String, DormantEntry>>,
}

impl DormantFsHandler {
    /// Creates an empty [`DormantFsHandler`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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
            && existing.state == DormantLocalState::Waking
        {
            return Err(DormantHandlerError::WakingInProgress(sandbox_id));
        }
        guard.insert(
            sandbox_id,
            DormantEntry {
                tenant: tenant.into(),
                state: DormantLocalState::Dormant,
                fence_token,
                dirty_since_last_wake: false,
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
            state: entry.state,
            fence_token: entry.fence_token,
            dirty_since_last_wake: entry.dirty_since_last_wake,
            upper_usage_bytes,
            has_pending_upper_changes,
        })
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

    /// Writes a file into `dormant_upper/` (`0` vCPU / `0` RAM, never mutating
    /// lower `.ext4` blocks).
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
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .write_file(path, data, mode, create_parents)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Stats a path in the merged dormant rootfs.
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

    /// Lists merged directory entries in the dormant rootfs.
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

    /// Creates a directory inside `dormant_upper/`.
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
        let guard = self.lock_entries();
        let entry = require_dormant_and_fenced(&guard, sandbox_id, fence_token)?;
        entry
            .store
            .mkdir(path, create_parents)
            .map_err(|err| map_fs_error(sandbox_id, err))
    }

    /// Deletes a file or directory from the merged dormant view (emitting OCI
    /// whiteouts for lower-layer entries).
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
        let strategy = match entry.store.backing() {
            DormantRootfsBacking::Directory(_) => WakeStrategy::DirectoryDirectFlush,
            DormantRootfsBacking::Ext4Image(_) => {
                if entry.dirty_since_last_wake {
                    WakeStrategy::CleanColdBootPlusFlush
                } else {
                    WakeStrategy::GoldenSnapshotPlusFlush
                }
            }
        };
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
        entry.state = DormantLocalState::Waking;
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
        if entry.state != DormantLocalState::Waking {
            return Err(DormantHandlerError::InvalidTransition {
                sandbox_id: sandbox_id.to_owned(),
                from: entry.state,
                to: DormantLocalState::Waking,
            });
        }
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
        if entry.state != DormantLocalState::Waking {
            return Err(DormantHandlerError::InvalidTransition {
                sandbox_id: sandbox_id.to_owned(),
                from: entry.state,
                to: DormantLocalState::Running,
            });
        }
        entry.store.clear_upper().map_err(DormantHandlerError::Fs)?;
        if matches!(entry.store.backing(), DormantRootfsBacking::Ext4Image(_)) {
            entry.dirty_since_last_wake = true;
        }
        entry.fence_token = new_fence_token;
        entry.state = DormantLocalState::Running;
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
        if entry.state != DormantLocalState::Waking {
            return Err(DormantHandlerError::InvalidTransition {
                sandbox_id: sandbox_id.to_owned(),
                from: entry.state,
                to: DormantLocalState::Dormant,
            });
        }
        entry.state = DormantLocalState::Dormant;
        Ok(())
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
        if entry.state != DormantLocalState::Running {
            return Err(DormantHandlerError::InvalidTransition {
                sandbox_id: sandbox_id.to_owned(),
                from: entry.state,
                to: DormantLocalState::Paused,
            });
        }
        entry.state = DormantLocalState::Paused;
        Ok(())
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
        if entry.state != DormantLocalState::Paused {
            return Err(DormantHandlerError::InvalidTransition {
                sandbox_id: sandbox_id.to_owned(),
                from: entry.state,
                to: DormantLocalState::Running,
            });
        }
        entry.fence_token = new_fence_token;
        entry.state = DormantLocalState::Running;
        Ok(())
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
        if entry.state == DormantLocalState::Paused {
            return Err(DormantHandlerError::PausedCannotDirectlyDormant(
                sandbox_id.to_owned(),
            ));
        }
        if entry.state != DormantLocalState::Running {
            return Err(DormantHandlerError::InvalidTransition {
                sandbox_id: sandbox_id.to_owned(),
                from: entry.state,
                to: DormantLocalState::Dormant,
            });
        }
        if has_background_processes {
            return Err(DormantHandlerError::BackgroundProcessesActive(
                sandbox_id.to_owned(),
            ));
        }
        entry.fence_token = new_fence_token;
        entry.state = DormantLocalState::Dormant;
        Ok(())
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
        if entry.state != DormantLocalState::Dormant {
            return Err(DormantHandlerError::NotDormant {
                sandbox_id: sandbox_id.to_owned(),
                state: entry.state,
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
            .map(|entry| entry.state)
    }

    fn lock_entries(&self) -> std::sync::MutexGuard<'_, HashMap<String, DormantEntry>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
    if entry.state == DormantLocalState::Waking {
        return Err(DormantHandlerError::WakingInProgress(sandbox_id.to_owned()));
    }
    if entry.state != DormantLocalState::Dormant {
        return Err(DormantHandlerError::NotDormant {
            sandbox_id: sandbox_id.to_owned(),
            state: entry.state,
        });
    }
    if entry.fence_token != fence_token {
        return Err(DormantHandlerError::StaleFence {
            sandbox_id: sandbox_id.to_owned(),
            expected: entry.fence_token,
            actual: fence_token,
        });
    }
    Ok(())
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
        other => DormantHandlerError::Fs(other),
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
}
