//! Pure Sans-I/O `BarrierSync` Staging, Quota, Rename, Commit Guard & Flush-Ack FSM
//! (`mabox-vfs/src/engine.rs`, `INV-S7`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::fence::should_clear_staged_entry_after_flush;
use crate::fsm::{PureStateMachine, StepOutcome};

// ---------------------------------------------------------------------------
// Production-Embedded BarrierSync Staging, Quota & Rename FSM (`MaboxVfsEngine`)
// ---------------------------------------------------------------------------

/// Pure mirror of `VfsDiffKind` inside `mabox-core::fsm::vfs`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PureVfsDiffKind {
    Create,
    Overwrite,
    Append,
    Delete,
}

/// Pure staged mutation entry managed by [`VfsStagingState`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PureStagedEntry<F> {
    Write {
        kind: PureVfsDiffKind,
        staging_ref: F,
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

impl<F> PureStagedEntry<F> {
    /// Returns the monotonic mutation sequence number of this staged entry.
    #[must_use]
    pub const fn mutation_seq(&self) -> u64 {
        match self {
            Self::Write { mutation_seq, .. } | Self::Delete { mutation_seq, .. } => *mutation_seq,
        }
    }
}

/// Deterministic quota / concurrency error returned by [`VfsStagingState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VfsStagingError {
    StagingBytesQuotaExceeded { attempted: u64, limit: u64 },
    DirtyFilesQuotaExceeded { limit: u64 },
    SourceNotFound,
    SourceConcurrentlyModified,
    CommitGuardDeletesExceeded { deletes: u64, limit: u64 },
    CommitGuardOverwritesExceeded { overwrites: u64, limit: u64 },
}

/// Outcome of staging a `BarrierSync` unlink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StagedUnlinkOutcome<F> {
    /// Unlinking an uncommitted session-created file cancelled the staged `Create`.
    DiscardedLocalCreate { removed_file: F },
    /// Recorded a staged `Delete` for a remote-backed object.
    StagedDelete { removed_file: Option<F> },
}

/// Outcome of rolling back all uncommitted `BarrierSync` mutations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsRollbackOutcome<K, F> {
    pub discarded_entries: u64,
    pub reclaimed_bytes: u64,
    pub removed_files: Vec<F>,
    pub reclaimed_session_paths: Vec<K>,
}

/// Pure Sans-I/O `BarrierSync` staging, byte/file quota, atomic rename,
/// sequence-checked flush acknowledgement, and rollback state embedded directly
/// inside `crates/mabox-vfs/src/engine.rs` (`MaboxVfsEngine`).
///
/// Guarantees by construction:
/// 1. `staged_bytes` equals the exact sum of `size_bytes` across all staged writes.
/// 2. `open_handle_bytes + staged_bytes <= max_staging_bytes` at all times.
/// 3. `staged.len() <= max_dirty_files` at all times (including across `rename`).
/// 4. Every staged entry carries a strictly monotonic `mutation_seq` (`1..next_mutation_seq`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct VfsStagingState<K: Ord, F> {
    pub max_staging_bytes: u64,
    pub max_dirty_files: u64,
    pub next_mutation_seq: u64,
    pub open_handle_bytes: u64,
    pub staged_bytes: u64,
    pub staged: BTreeMap<K, PureStagedEntry<F>>,
    pub session_created_paths: BTreeSet<K>,
}

impl<K: Clone + Ord, F> VfsStagingState<K, F> {
    /// Creates an empty staging table bounded by `(max_staging_bytes, max_dirty_files)`.
    #[must_use]
    pub const fn new(max_staging_bytes: u64, max_dirty_files: u64) -> Self {
        Self {
            max_staging_bytes,
            max_dirty_files,
            next_mutation_seq: 1,
            open_handle_bytes: 0,
            staged_bytes: 0,
            staged: BTreeMap::new(),
            session_created_paths: BTreeSet::new(),
        }
    }

    /// Total bytes currently held by open write buffers + committed `BarrierSync` staged files.
    #[must_use]
    pub const fn used_staging_bytes(&self) -> u64 {
        self.open_handle_bytes.saturating_add(self.staged_bytes)
    }

    const fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_mutation_seq;
        self.next_mutation_seq = self.next_mutation_seq.saturating_add(1);
        seq
    }

    /// Reserves `add_bytes` against `max_staging_bytes` for an open write handle.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError::StagingBytesQuotaExceeded`] when exceeding quota.
    pub fn charge_open_handle_bytes(&mut self, add_bytes: u64) -> Result<(), VfsStagingError> {
        let attempted = self.used_staging_bytes().saturating_add(add_bytes);
        if attempted > self.max_staging_bytes {
            return Err(VfsStagingError::StagingBytesQuotaExceeded {
                attempted,
                limit: self.max_staging_bytes,
            });
        }
        self.open_handle_bytes = self.open_handle_bytes.saturating_add(add_bytes);
        Ok(())
    }

    /// Releases previously charged bytes from an open write handle.
    pub const fn release_open_handle_bytes(&mut self, bytes: u64) {
        self.open_handle_bytes = self.open_handle_bytes.saturating_sub(bytes);
    }

    /// Checks whether staging a new entry at `path` fits within `max_dirty_files`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError::DirtyFilesQuotaExceeded`] if full and `path` is not already staged.
    pub fn check_can_stage_path(&self, path: &K) -> Result<(), VfsStagingError> {
        if !self.staged.contains_key(path)
            && u64::try_from(self.staged.len()).unwrap_or(u64::MAX) >= self.max_dirty_files
        {
            return Err(VfsStagingError::DirtyFilesQuotaExceeded {
                limit: self.max_dirty_files,
            });
        }
        Ok(())
    }

    /// Evaluates `VfsCommitGuard` delete and overwrite thresholds over `staged`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError::CommitGuardDeletesExceeded`] or
    /// [`VfsStagingError::CommitGuardOverwritesExceeded`].
    pub fn evaluate_commit_guard(
        &self,
        max_deletes: u64,
        max_overwrites: Option<u64>,
    ) -> Result<(), VfsStagingError> {
        let mut deletes = 0_u64;
        let mut overwrites = 0_u64;
        for entry in self.staged.values() {
            match entry {
                PureStagedEntry::Delete { .. } => deletes += 1,
                PureStagedEntry::Write {
                    kind: PureVfsDiffKind::Overwrite | PureVfsDiffKind::Append,
                    ..
                } => overwrites += 1,
                PureStagedEntry::Write { .. } => {}
            }
        }
        if deletes > max_deletes {
            return Err(VfsStagingError::CommitGuardDeletesExceeded {
                deletes,
                limit: max_deletes,
            });
        }
        if let Some(limit) = max_overwrites
            && overwrites > limit
        {
            return Err(VfsStagingError::CommitGuardOverwritesExceeded { overwrites, limit });
        }
        Ok(())
    }

    /// Commits a finalized `BarrierSync` write handle into `staged`, reclaiming
    /// any prior staged file at `path` and transferring `charged_handle_bytes`
    /// into `staged_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError::DirtyFilesQuotaExceeded`] or
    /// [`VfsStagingError::StagingBytesQuotaExceeded`].
    #[allow(clippy::too_many_arguments)]
    pub fn commit_write_handle(
        &mut self,
        path: K,
        mut kind: PureVfsDiffKind,
        staging_ref: F,
        size_bytes: u64,
        charged_handle_bytes: u64,
        mut base_etag: Option<String>,
        mut created_in_session: bool,
        mtime_secs: u64,
    ) -> Result<Option<F>, VfsStagingError> {
        self.check_can_stage_path(&path)?;
        let old_write_bytes = match self.staged.get(&path) {
            Some(PureStagedEntry::Write { size_bytes: sz, .. }) => *sz,
            _ => 0,
        };
        let projected = self
            .open_handle_bytes
            .saturating_sub(charged_handle_bytes)
            .saturating_add(self.staged_bytes.saturating_sub(old_write_bytes))
            .saturating_add(size_bytes);
        if projected > self.max_staging_bytes {
            return Err(VfsStagingError::StagingBytesQuotaExceeded {
                attempted: projected,
                limit: self.max_staging_bytes,
            });
        }

        self.open_handle_bytes = self.open_handle_bytes.saturating_sub(charged_handle_bytes);
        let replaced_file = match self.staged.remove(&path) {
            Some(PureStagedEntry::Write {
                staging_ref: old_file,
                size_bytes: old_size,
                created_in_session: old_created,
                base_etag: old_etag,
                ..
            }) => {
                self.staged_bytes = self.staged_bytes.saturating_sub(old_size);
                if old_created {
                    created_in_session = true;
                    kind = PureVfsDiffKind::Create;
                    base_etag = None;
                } else if base_etag.is_none() {
                    base_etag = old_etag;
                }
                Some(old_file)
            }
            Some(PureStagedEntry::Delete {
                base_etag: del_etag,
                ..
            }) => {
                kind = PureVfsDiffKind::Overwrite;
                if base_etag.is_none() {
                    base_etag = del_etag;
                }
                created_in_session = false;
                None
            }
            None => None,
        };
        if created_in_session {
            self.session_created_paths.insert(path.clone());
        }
        let mutation_seq = self.alloc_seq();
        self.staged_bytes = self.staged_bytes.saturating_add(size_bytes);
        self.staged.insert(
            path,
            PureStagedEntry::Write {
                kind,
                staging_ref,
                size_bytes,
                base_etag,
                created_in_session,
                mtime_secs,
                mutation_seq,
            },
        );
        Ok(replaced_file)
    }

    /// Cancels an uncommitted session-created `Create` entry on unlink, if present.
    pub fn discard_uncommitted_create(&mut self, path: &K) -> Option<F> {
        let is_local_create = matches!(
            self.staged.get(path),
            Some(PureStagedEntry::Write {
                kind: PureVfsDiffKind::Create,
                created_in_session: true,
                ..
            })
        );
        if !is_local_create {
            return None;
        }
        if let Some(PureStagedEntry::Write {
            staging_ref,
            size_bytes,
            ..
        }) = self.staged.remove(path)
        {
            self.staged_bytes = self.staged_bytes.saturating_sub(size_bytes);
            self.session_created_paths.remove(path);
            Some(staging_ref)
        } else {
            None
        }
    }

    /// Stages a `BarrierSync` delete for a remote-backed file, checking
    /// `max_dirty_files` and reclaiming any prior staged write at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError::DirtyFilesQuotaExceeded`] when full.
    pub fn stage_delete(
        &mut self,
        path: K,
        base_etag: Option<String>,
    ) -> Result<Option<F>, VfsStagingError> {
        self.check_can_stage_path(&path)?;
        let replaced_file = if let Some(PureStagedEntry::Write {
            staging_ref,
            size_bytes,
            ..
        }) = self.staged.remove(&path)
        {
            self.staged_bytes = self.staged_bytes.saturating_sub(size_bytes);
            Some(staging_ref)
        } else {
            None
        };
        let mutation_seq = self.alloc_seq();
        self.staged.insert(
            path,
            PureStagedEntry::Delete {
                base_etag,
                mutation_seq,
            },
        );
        Ok(replaced_file)
    }

    /// Pre-flight quota check before downloading a remote object for `BarrierSync::rename`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError`] if staging byte or dirty-file quota would be exceeded.
    pub fn preflight_rename_remote_source(
        &self,
        dst: &K,
        src_size_bytes: u64,
    ) -> Result<(), VfsStagingError> {
        let dst_reclaim = match self.staged.get(dst) {
            Some(PureStagedEntry::Write { size_bytes, .. }) => *size_bytes,
            _ => 0,
        };
        let attempted = self
            .used_staging_bytes()
            .saturating_sub(dst_reclaim)
            .saturating_add(src_size_bytes);
        if attempted > self.max_staging_bytes {
            return Err(VfsStagingError::StagingBytesQuotaExceeded {
                attempted,
                limit: self.max_staging_bytes,
            });
        }
        let projected_dirty = self.staged.len() + 1 + usize::from(!self.staged.contains_key(dst));
        if u64::try_from(projected_dirty).unwrap_or(u64::MAX) > self.max_dirty_files {
            return Err(VfsStagingError::DirtyFilesQuotaExceeded {
                limit: self.max_dirty_files,
            });
        }
        Ok(())
    }

    /// Atomically renames a staged source entry (`src -> dst`) under `BarrierSync`
    /// while strictly enforcing `max_dirty_files` and concurrent-unlink safety.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError::SourceNotFound`] or [`VfsStagingError::DirtyFilesQuotaExceeded`].
    pub fn stage_rename_staged_source(
        &mut self,
        src: &K,
        dst: K,
        dst_remote_exists: bool,
        dst_remote_etag: Option<String>,
    ) -> Result<Option<F>, VfsStagingError> {
        let src_keeps_entry = match self.staged.get(src) {
            Some(PureStagedEntry::Write {
                created_in_session, ..
            }) => !*created_in_session,
            Some(PureStagedEntry::Delete { .. }) | None => {
                return Err(VfsStagingError::SourceNotFound);
            }
        };
        let dst_already_staged = self.staged.contains_key(&dst);
        let projected_dirty =
            self.staged.len() + usize::from(!dst_already_staged) - usize::from(!src_keeps_entry);
        if u64::try_from(projected_dirty).unwrap_or(u64::MAX) > self.max_dirty_files {
            return Err(VfsStagingError::DirtyFilesQuotaExceeded {
                limit: self.max_dirty_files,
            });
        }

        let Some(PureStagedEntry::Write {
            staging_ref,
            size_bytes,
            base_etag: src_base_etag,
            created_in_session: src_created,
            mtime_secs,
            ..
        }) = self.staged.remove(src)
        else {
            return Err(VfsStagingError::SourceNotFound);
        };
        if !src_created {
            let del_seq = self.alloc_seq();
            self.staged.insert(
                src.clone(),
                PureStagedEntry::Delete {
                    base_etag: src_base_etag,
                    mutation_seq: del_seq,
                },
            );
        }

        let (replaced_dst_file, dst_had_remote, effective_dst_etag) =
            self.reclaim_dst_for_rename(&dst, dst_remote_exists, dst_remote_etag);
        let dst_seq = self.alloc_seq();
        let dst_created = src_created && !dst_had_remote;
        self.staged.insert(
            dst.clone(),
            PureStagedEntry::Write {
                kind: if dst_had_remote {
                    PureVfsDiffKind::Overwrite
                } else {
                    PureVfsDiffKind::Create
                },
                staging_ref,
                size_bytes,
                base_etag: effective_dst_etag,
                created_in_session: dst_created,
                mtime_secs,
                mutation_seq: dst_seq,
            },
        );
        self.session_created_paths.remove(src);
        if dst_created {
            self.session_created_paths.insert(dst);
        }
        Ok(replaced_dst_file)
    }

    /// Atomically commits a renamed remote-backed source (`src -> dst`) under
    /// `BarrierSync`, re-checking concurrent unlink/modification and quotas.
    ///
    /// # Errors
    ///
    /// Returns [`VfsStagingError`] on concurrent mutation or quota breach.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_rename_remote_source(
        &mut self,
        src: K,
        src_remote_etag: Option<String>,
        dst: K,
        dst_staging_ref: F,
        dst_size_bytes: u64,
        dst_remote_exists: bool,
        dst_remote_etag: Option<String>,
        mtime_secs: u64,
    ) -> Result<Option<F>, VfsStagingError> {
        match self.staged.get(&src) {
            Some(PureStagedEntry::Delete { .. }) => return Err(VfsStagingError::SourceNotFound),
            Some(PureStagedEntry::Write { .. }) => {
                return Err(VfsStagingError::SourceConcurrentlyModified);
            }
            None => {}
        }
        self.preflight_rename_remote_source(&dst, dst_size_bytes)?;

        let (replaced_dst_file, dst_had_remote, effective_dst_etag) =
            self.reclaim_dst_for_rename(&dst, dst_remote_exists, dst_remote_etag);

        self.session_created_paths.remove(&src);
        let del_seq = self.alloc_seq();
        self.staged.insert(
            src,
            PureStagedEntry::Delete {
                base_etag: src_remote_etag,
                mutation_seq: del_seq,
            },
        );
        let dst_seq = self.alloc_seq();
        self.staged_bytes = self.staged_bytes.saturating_add(dst_size_bytes);
        self.staged.insert(
            dst,
            PureStagedEntry::Write {
                kind: if dst_had_remote {
                    PureVfsDiffKind::Overwrite
                } else {
                    PureVfsDiffKind::Create
                },
                staging_ref: dst_staging_ref,
                size_bytes: dst_size_bytes,
                base_etag: effective_dst_etag,
                created_in_session: false,
                mtime_secs,
                mutation_seq: dst_seq,
            },
        );
        Ok(replaced_dst_file)
    }

    fn reclaim_dst_for_rename(
        &mut self,
        dst: &K,
        dst_remote_exists: bool,
        dst_remote_etag: Option<String>,
    ) -> (Option<F>, bool, Option<String>) {
        match self.staged.remove(dst) {
            Some(PureStagedEntry::Delete { base_etag, .. }) => (None, true, base_etag),
            Some(PureStagedEntry::Write {
                staging_ref,
                size_bytes,
                base_etag,
                created_in_session,
                ..
            }) => {
                self.staged_bytes = self.staged_bytes.saturating_sub(size_bytes);
                (Some(staging_ref), !created_in_session, base_etag)
            }
            None => (None, dst_remote_exists, dst_remote_etag),
        }
    }

    /// Acknowledges a flushed staged entry iff no newer concurrent mutation
    /// superseded `captured_seq`. Returns `Some(Option<F>)` when cleared (with
    /// the staging file handle for a cleared write), or `None` if superseded.
    pub fn ack_flushed_entry(&mut self, path: &K, captured_seq: u64) -> Option<Option<F>> {
        let matches = self.staged.get(path).is_some_and(|cur| {
            should_clear_staged_entry_after_flush(captured_seq, cur.mutation_seq())
        });
        if !matches {
            return None;
        }
        match self.staged.remove(path) {
            Some(PureStagedEntry::Write {
                staging_ref,
                size_bytes,
                ..
            }) => {
                self.staged_bytes = self.staged_bytes.saturating_sub(size_bytes);
                Some(Some(staging_ref))
            }
            Some(PureStagedEntry::Delete { .. }) => {
                self.session_created_paths.remove(path);
                Some(None)
            }
            None => None,
        }
    }

    /// Discards all staged `BarrierSync` mutations and returns files/paths to clean up.
    pub fn rollback_all(&mut self) -> VfsRollbackOutcome<K, F> {
        let discarded_entries = u64::try_from(self.staged.len()).unwrap_or(u64::MAX);
        let mut reclaimed_bytes = 0_u64;
        let mut removed_files = Vec::new();
        let mut reclaimed_session_paths = Vec::new();
        let drained = std::mem::take(&mut self.staged);
        for (path, entry) in drained {
            if let PureStagedEntry::Write {
                staging_ref,
                size_bytes,
                created_in_session,
                ..
            } = entry
            {
                reclaimed_bytes = reclaimed_bytes.saturating_add(size_bytes);
                removed_files.push(staging_ref);
                if created_in_session {
                    self.session_created_paths.remove(&path);
                    reclaimed_session_paths.push(path);
                }
            }
        }
        self.staged_bytes = self.staged_bytes.saturating_sub(reclaimed_bytes);
        VfsRollbackOutcome {
            discarded_entries,
            reclaimed_bytes,
            removed_files,
            reclaimed_session_paths,
        }
    }

    /// Verifies exact staged-byte conservation, byte/file quota limits, and
    /// strictly monotonic mutation sequences.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name when any safety property fails.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        let expected_staged: u64 = self
            .staged
            .values()
            .map(|entry| match entry {
                PureStagedEntry::Write { size_bytes, .. } => *size_bytes,
                PureStagedEntry::Delete { .. } => 0,
            })
            .fold(0_u64, u64::saturating_add);
        if self.staged_bytes != expected_staged {
            return Err("ExactStagedBytesAccounting");
        }
        if self.used_staging_bytes() > self.max_staging_bytes {
            return Err("BoundedStagingBytesQuota");
        }
        if u64::try_from(self.staged.len()).unwrap_or(u64::MAX) > self.max_dirty_files {
            return Err("BoundedDirtyFilesQuota");
        }
        for entry in self.staged.values() {
            let seq = entry.mutation_seq();
            if seq == 0 || seq >= self.next_mutation_seq {
                return Err("MonotonicMutationSeq");
            }
        }
        Ok(())
    }
}

/// Input events driving [`VfsStagingFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VfsStagingEvent {
    CommitWrite {
        path: u8,
        size_bytes: u64,
        created_in_session: bool,
    },
    DiscardOrDelete {
        path: u8,
    },
    RenameStaged {
        src: u8,
        dst: u8,
        dst_remote_exists: bool,
    },
    RenameRemote {
        src: u8,
        dst: u8,
        size_bytes: u64,
        dst_remote_exists: bool,
    },
    AckFlushed {
        path: u8,
        captured_seq: u64,
    },
    Rollback,
}

/// Pure Sans-I/O `BarrierSync` staging & quota state machine (`INV-S7`).
pub struct VfsStagingFsm;

impl PureStateMachine for VfsStagingFsm {
    type State = VfsStagingState<u8, u8>;
    type Event = VfsStagingEvent;
    type Effect = ();
    type Error = VfsStagingError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            VfsStagingEvent::CommitWrite {
                path,
                size_bytes,
                created_in_session,
            } => {
                let kind = if created_in_session {
                    PureVfsDiffKind::Create
                } else {
                    PureVfsDiffKind::Overwrite
                };
                let _ = next.commit_write_handle(
                    path,
                    kind,
                    path,
                    size_bytes,
                    0,
                    None,
                    created_in_session,
                    0,
                )?;
            }
            VfsStagingEvent::DiscardOrDelete { path } => {
                if next.discard_uncommitted_create(&path).is_none() {
                    let _ = next.stage_delete(path, None)?;
                }
            }
            VfsStagingEvent::RenameStaged {
                src,
                dst,
                dst_remote_exists,
            } => {
                if src == dst {
                    return Err(VfsStagingError::SourceNotFound);
                }
                let _ = next.stage_rename_staged_source(&src, dst, dst_remote_exists, None)?;
            }
            VfsStagingEvent::RenameRemote {
                src,
                dst,
                size_bytes,
                dst_remote_exists,
            } => {
                if src == dst {
                    return Err(VfsStagingError::SourceNotFound);
                }
                let _ = next.stage_rename_remote_source(
                    src,
                    None,
                    dst,
                    dst,
                    size_bytes,
                    dst_remote_exists,
                    None,
                    0,
                )?;
            }
            VfsStagingEvent::AckFlushed { path, captured_seq } => {
                let _ = next.ack_flushed_entry(&path, captured_seq);
            }
            VfsStagingEvent::Rollback => {
                let _ = next.rollback_all();
            }
        }
        Ok(StepOutcome {
            state: next,
            effects: Vec::new(),
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

// ---------------------------------------------------------------------------
// Open Writable Handle Lifecycle FSM (`ActiveWriteHandle` in `mabox-vfs`)
// ---------------------------------------------------------------------------

/// Explicit lifecycle phase of one open writable VFS handle (`ActiveWriteHandle`).
///
/// Replaces the implicit `(finalized: bool, failed: bool)` boolean pair so
/// terminal states are absorbing and idempotent across `FUSE_FLUSH` + `FUSE_RELEASE`.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum WriteHandlePhase {
    /// Accepting sequential writes and contributing to active writer quota and live size.
    #[default]
    Open,
    /// Encountered a fatal write/upload error; rejects further writes and awaits
    /// cleanup + error reporting on the first `finalize_handle`.
    Failed,
    /// Successfully committed/dispatched on `finalize_handle`; subsequent
    /// `FUSE_RELEASE` is an idempotent no-op.
    Finalized,
    /// Failed or fenced-out handle already cleaned up on `finalize_handle`;
    /// subsequent `FUSE_RELEASE` is an idempotent no-op and never reports live size.
    Aborted,
}

/// Pure rejection error for writing to a non-open [`WriteHandlePhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WriteHandleError {
    PreviouslyFailed,
    AlreadyFinalized,
}

/// Deterministic action emitted when `finalize_handle` runs on a [`WriteHandlePhase`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WriteHandleFinalizeAction {
    /// Already finalized or aborted on an earlier `FUSE_FLUSH`; idempotent `Ok(())`.
    AlreadyFinalizedNoOp,
    /// Handle previously failed; clean up staging/MPU resources and return `-EIO`.
    AbortFailed,
    /// Mount was fenced out; clean up staging/MPU resources and return `StaleFence`.
    AbortStaleFence,
    /// Handle is healthy and unfenced; commit to staging or remote backend.
    Commit,
}

impl WriteHandlePhase {
    /// Returns `true` iff this handle counts toward `max_pending_uploads`.
    #[must_use]
    pub const fn counts_as_active_writer(self) -> bool {
        matches!(self, Self::Open | Self::Failed)
    }

    /// Returns `true` iff `getattr` should report this handle's live `write_pos`.
    #[must_use]
    pub const fn reports_live_size(self) -> bool {
        matches!(self, Self::Open | Self::Finalized)
    }

    /// Validates whether this handle may accept a sequential write.
    ///
    /// # Errors
    ///
    /// Returns [`WriteHandleError::PreviouslyFailed`] or [`WriteHandleError::AlreadyFinalized`].
    pub const fn check_writable(self) -> Result<(), WriteHandleError> {
        match self {
            Self::Open => Ok(()),
            Self::Failed | Self::Aborted => Err(WriteHandleError::PreviouslyFailed),
            Self::Finalized => Err(WriteHandleError::AlreadyFinalized),
        }
    }

    /// Marks an `Open` handle as `Failed`; terminal states (`Finalized`/`Aborted`) stay immutable.
    pub const fn mark_failed(&mut self) {
        if matches!(*self, Self::Open) {
            *self = Self::Failed;
        }
    }

    /// Executes the atomic `finalize_handle` state transition (`FUSE_FLUSH` / `FUSE_RELEASE`).
    #[must_use]
    pub const fn begin_finalize(&mut self, is_fenced_out: bool) -> WriteHandleFinalizeAction {
        match *self {
            Self::Finalized | Self::Aborted => WriteHandleFinalizeAction::AlreadyFinalizedNoOp,
            Self::Failed => {
                *self = Self::Aborted;
                WriteHandleFinalizeAction::AbortFailed
            }
            Self::Open if is_fenced_out => {
                *self = Self::Aborted;
                WriteHandleFinalizeAction::AbortStaleFence
            }
            Self::Open => {
                *self = Self::Finalized;
                WriteHandleFinalizeAction::Commit
            }
        }
    }
}

/// Input events driving [`WriteHandleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WriteHandleEvent {
    Write,
    MarkFailed,
    Finalize { is_fenced_out: bool },
}

/// Pure Sans-I/O open write-handle lifecycle FSM (`INV-S7`).
pub struct WriteHandleFsm;

impl PureStateMachine for WriteHandleFsm {
    type State = WriteHandlePhase;
    type Event = WriteHandleEvent;
    type Effect = WriteHandleFinalizeAction;
    type Error = WriteHandleError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let mut effects = Vec::new();
        match *event {
            WriteHandleEvent::Write => {
                next.check_writable()?;
            }
            WriteHandleEvent::MarkFailed => {
                next.mark_failed();
            }
            WriteHandleEvent::Finalize { is_fenced_out } => {
                effects.push(next.begin_finalize(is_fenced_out));
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(_state: &Self::State) -> Result<(), &'static str> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn vfs_staging_fsm_exhaustive_bfs_and_all_quota_rename_flush_boundaries() {
        // Exhaustive BFS proving quota bounds, exact staged byte conservation,
        // and monotonic mutation_seq across arbitrary writes, unlinks, renames,
        // sequence-checked flush acks, and rollbacks.
        let init = VfsStagingState::<u8, u8>::new(12, 2);
        let report = bfs_verify::<VfsStagingFsm, _>(
            init,
            |s| {
                let mut acts = vec![
                    VfsStagingEvent::CommitWrite {
                        path: 1,
                        size_bytes: 6,
                        created_in_session: true,
                    },
                    VfsStagingEvent::CommitWrite {
                        path: 2,
                        size_bytes: 8,
                        created_in_session: false,
                    },
                    VfsStagingEvent::DiscardOrDelete { path: 1 },
                    VfsStagingEvent::DiscardOrDelete { path: 2 },
                    VfsStagingEvent::RenameStaged {
                        src: 1,
                        dst: 2,
                        dst_remote_exists: true,
                    },
                    VfsStagingEvent::RenameStaged {
                        src: 2,
                        dst: 1,
                        dst_remote_exists: false,
                    },
                    VfsStagingEvent::RenameRemote {
                        src: 1,
                        dst: 2,
                        size_bytes: 6,
                        dst_remote_exists: false,
                    },
                    VfsStagingEvent::Rollback,
                ];
                for (&p, entry) in &s.staged {
                    acts.push(VfsStagingEvent::AckFlushed {
                        path: p,
                        captured_seq: entry.mutation_seq(),
                    });
                }
                acts
            },
            1_500,
        )
        .expect("VfsStagingFsm must uphold all byte/file quota and conservation invariants");
        assert!(report.states_explored >= 40);

        // Detailed boundary & mutation-killing unit coverage.
        let mut st = VfsStagingState::<u8, u8>::new(10, 2);
        assert_eq!(st.used_staging_bytes(), 0);
        assert_eq!(st.charge_open_handle_bytes(6), Ok(()));
        assert_eq!(st.used_staging_bytes(), 6);
        assert_eq!(
            st.charge_open_handle_bytes(5),
            Err(VfsStagingError::StagingBytesQuotaExceeded {
                attempted: 11,
                limit: 10,
            })
        );
        // Exact boundary fits (6 + 4 == 10).
        assert_eq!(st.charge_open_handle_bytes(4), Ok(()));
        st.release_open_handle_bytes(4);
        assert_eq!(st.open_handle_bytes, 6);

        // Commit write handle transfers charged bytes from open_handle_bytes -> staged_bytes.
        assert_eq!(
            st.commit_write_handle(1, PureVfsDiffKind::Create, 11, 6, 6, None, true, 100),
            Ok(None)
        );
        assert_eq!(st.open_handle_bytes, 0);
        assert_eq!(st.staged_bytes, 6);
        assert!(st.session_created_paths.contains(&1));

        // Overwriting a session-created entry preserves Create & clears base_etag, returning old file.
        assert_eq!(
            st.commit_write_handle(
                1,
                PureVfsDiffKind::Overwrite,
                12,
                5,
                0,
                Some("e1".to_owned()),
                false,
                101,
            ),
            Ok(Some(11))
        );
        assert_eq!(st.staged_bytes, 5);
        assert!(matches!(
            st.staged.get(&1),
            Some(PureStagedEntry::Write {
                kind: PureVfsDiffKind::Create,
                base_etag: None,
                created_in_session: true,
                ..
            })
        ));

        // Reject commit that would exceed max_staging_bytes (5 + 6 > 10).
        assert_eq!(
            st.commit_write_handle(2, PureVfsDiffKind::Overwrite, 20, 6, 0, None, false, 102),
            Err(VfsStagingError::StagingBytesQuotaExceeded {
                attempted: 11,
                limit: 10,
            })
        );
        // Commit second entry at exact byte & dirty-file cap (5 + 5 == 10, len == 2).
        assert_eq!(
            st.commit_write_handle(
                2,
                PureVfsDiffKind::Overwrite,
                20,
                5,
                0,
                Some("e2".to_owned()),
                false,
                102,
            ),
            Ok(None)
        );
        // Third path violates max_dirty_files.
        assert_eq!(
            st.check_can_stage_path(&3),
            Err(VfsStagingError::DirtyFilesQuotaExceeded { limit: 2 })
        );
        // Overwriting existing non-session-created entry preserves old base_etag if new is None.
        assert_eq!(
            st.commit_write_handle(2, PureVfsDiffKind::Append, 21, 4, 0, None, false, 103),
            Ok(Some(20))
        );
        assert!(matches!(
            st.staged.get(&2),
            Some(PureStagedEntry::Write {
                base_etag: Some(etag),
                ..
            }) if etag == "e2"
        ));

        // Commit guard checks both overwrite and delete caps.
        assert_eq!(
            st.evaluate_commit_guard(0, Some(0)),
            Err(VfsStagingError::CommitGuardOverwritesExceeded {
                overwrites: 1,
                limit: 0,
            })
        );
        assert_eq!(st.evaluate_commit_guard(0, Some(1)), Ok(()));

        // Stage delete on key 2 reclaims staged file 21 and records Delete.
        assert_eq!(st.stage_delete(2, Some("e2".to_owned())), Ok(Some(21)));
        assert_eq!(st.staged_bytes, 5);
        assert_eq!(
            st.evaluate_commit_guard(0, None),
            Err(VfsStagingError::CommitGuardDeletesExceeded {
                deletes: 1,
                limit: 0,
            })
        );
        assert_eq!(st.evaluate_commit_guard(1, None), Ok(()));

        // Writing over a staged Delete converts to Overwrite preserving delete's base_etag.
        assert_eq!(
            st.commit_write_handle(2, PureVfsDiffKind::Create, 22, 3, 0, None, true, 104),
            Ok(None)
        );
        assert!(matches!(
            st.staged.get(&2),
            Some(PureStagedEntry::Write {
                kind: PureVfsDiffKind::Overwrite,
                base_etag: Some(etag),
                created_in_session: false,
                ..
            }) if etag == "e2"
        ));

        // Rename staged non-session source (2 -> 3) fails max_dirty_files (would need 3 entries).
        assert_eq!(
            st.stage_rename_staged_source(&2, 3, false, None),
            Err(VfsStagingError::DirtyFilesQuotaExceeded { limit: 2 })
        );
        // Rename staged session-created source (1 -> 2) succeeds (reclaims dst file 22!).
        assert_eq!(
            st.stage_rename_staged_source(&1, 2, false, None),
            Ok(Some(22))
        );
        assert!(!st.staged.contains_key(&1));
        assert!(!st.session_created_paths.contains(&1));
        assert_eq!(st.staged_bytes, 5);
        // Now key 2 is non-session-created Overwrite (because old dst 2 was remote-backed);
        // renaming 2 -> 1 leaves Delete at 2 and Write at 1 (2 entries <= max_dirty_files).
        assert_eq!(st.stage_rename_staged_source(&2, 1, false, None), Ok(None));
        assert!(matches!(
            st.staged.get(&2),
            Some(PureStagedEntry::Delete { .. })
        ));
        // Renaming a deleted source returns SourceNotFound.
        assert_eq!(
            st.stage_rename_staged_source(&2, 3, false, None),
            Err(VfsStagingError::SourceNotFound)
        );

        // Flush ack: stale seq ignored, exact seq clears Write and Delete entries cleanly.
        let seq1 = st.staged.get(&1).unwrap().mutation_seq();
        assert_eq!(st.ack_flushed_entry(&1, seq1 - 1), None);
        assert_eq!(st.ack_flushed_entry(&1, seq1), Some(Some(12)));
        assert_eq!(st.staged_bytes, 0);
        let seq2 = st.staged.get(&2).unwrap().mutation_seq();
        assert_eq!(st.ack_flushed_entry(&2, seq2), Some(None));
        assert!(st.staged.is_empty());

        // Remote-source rename enforces quotas and concurrent unlink/modify races.
        assert_eq!(
            st.stage_rename_remote_source(1, Some("sr".to_owned()), 2, 30, 11, false, None, 200,),
            Err(VfsStagingError::StagingBytesQuotaExceeded {
                attempted: 11,
                limit: 10,
            })
        );
        assert_eq!(
            st.stage_rename_remote_source(
                1,
                Some("sr".to_owned()),
                2,
                30,
                6,
                true,
                Some("de".to_owned()),
                200,
            ),
            Ok(None)
        );
        assert_eq!(st.staged_bytes, 6);
        assert_eq!(
            st.stage_rename_remote_source(1, None, 3, 31, 1, false, None, 201),
            Err(VfsStagingError::SourceNotFound)
        );
        assert_eq!(
            st.stage_rename_remote_source(2, None, 3, 31, 1, false, None, 201),
            Err(VfsStagingError::SourceConcurrentlyModified)
        );
        // Preflight dirty-files check when dst is new and staging is full.
        assert_eq!(
            st.preflight_rename_remote_source(&3, 1),
            Err(VfsStagingError::DirtyFilesQuotaExceeded { limit: 2 })
        );
        // Rollback clears all staged entries, bytes, and session-created paths.
        let rb = st.rollback_all();
        assert_eq!(rb.discarded_entries, 2);
        assert_eq!(rb.reclaimed_bytes, 6);
        assert_eq!(rb.removed_files, vec![30]);
        assert!(st.staged.is_empty());
        assert_eq!(st.staged_bytes, 0);

        // Discard uncommitted local create vs non-local entry + Rollback reclaiming session path.
        assert_eq!(
            st.commit_write_handle(5, PureVfsDiffKind::Create, 50, 4, 0, None, true, 300),
            Ok(None)
        );
        assert_eq!(st.discard_uncommitted_create(&5), Some(50));
        assert_eq!(st.discard_uncommitted_create(&5), None);
        assert_eq!(st.staged_bytes, 0);
        assert_eq!(
            st.commit_write_handle(6, PureVfsDiffKind::Create, 60, 4, 0, None, true, 301),
            Ok(None)
        );
        let rb2 = st.rollback_all();
        assert_eq!(rb2.reclaimed_session_paths, vec![6]);
        assert!(!st.session_created_paths.contains(&6));

        // Preflight exact byte-reclaim & dirty-file boundary checks (empty + existing staged dst).
        let pre = VfsStagingState::<u8, u8>::new(10, 1);
        assert_eq!(
            pre.preflight_rename_remote_source(&2, 5),
            Err(VfsStagingError::DirtyFilesQuotaExceeded { limit: 1 })
        );
        let mut pre2 = VfsStagingState::<u8, u8>::new(10, 2);
        assert_eq!(
            pre2.commit_write_handle(2, PureVfsDiffKind::Create, 20, 6, 0, None, true, 100),
            Ok(None)
        );
        // Reclaiming dst's 6 bytes allows src of size 10 (`6 - 6 + 10 == 10 <= 10`) and
        // `staged.len() (1) + 1 + 0 (dst already staged) == 2 <= 2`!
        assert_eq!(pre2.preflight_rename_remote_source(&2, 10), Ok(()));
        // Even 1 byte over reclaimed limit (`11 > 10`) fails.
        assert_eq!(
            pre2.preflight_rename_remote_source(&2, 11),
            Err(VfsStagingError::StagingBytesQuotaExceeded {
                attempted: 11,
                limit: 10,
            })
        );
        // When dst is NOT staged (`1 + 1 + 1 = 3 > 2`), dirty-files quota rejects.
        assert_eq!(
            pre2.preflight_rename_remote_source(&3, 2),
            Err(VfsStagingError::DirtyFilesQuotaExceeded { limit: 2 })
        );
        // Verify mutation_seq > 1 and ack_flushed_entry with seq > 1.
        assert_eq!(
            pre2.commit_write_handle(2, PureVfsDiffKind::Overwrite, 21, 4, 0, None, false, 101),
            Ok(Some(20))
        );
        let seq2 = pre2.staged.get(&2).unwrap().mutation_seq();
        assert_eq!(seq2, 2);
        assert_eq!(pre2.ack_flushed_entry(&2, 1), None);
        assert_eq!(pre2.ack_flushed_entry(&2, 2), Some(Some(21)));

        // Direct VfsStagingFsm::step RenameStaged (src != dst succeeds, src == dst rejected).
        let mut step_st = VfsStagingState::<u8, u8>::new(10, 2);
        assert_eq!(
            step_st.commit_write_handle(1, PureVfsDiffKind::Create, 1, 4, 0, None, true, 100),
            Ok(None)
        );
        let renamed = VfsStagingFsm::step(
            &step_st,
            &VfsStagingEvent::RenameStaged {
                src: 1,
                dst: 2,
                dst_remote_exists: false,
            },
        )
        .unwrap();
        assert!(renamed.state.staged.contains_key(&2));
        assert!(!renamed.state.staged.contains_key(&1));

        // Same-path rename rejection in VfsStagingFsm::step.
        assert_eq!(
            VfsStagingFsm::step(
                &st,
                &VfsStagingEvent::RenameStaged {
                    src: 1,
                    dst: 1,
                    dst_remote_exists: false,
                }
            ),
            Err(VfsStagingError::SourceNotFound)
        );
        assert_eq!(
            VfsStagingFsm::step(
                &st,
                &VfsStagingEvent::RenameRemote {
                    src: 1,
                    dst: 1,
                    size_bytes: 1,
                    dst_remote_exists: false,
                }
            ),
            Err(VfsStagingError::SourceNotFound)
        );

        // Anti-vacuity checks on all 4 VfsStagingFsm invariants.
        assert_eq!(
            st.commit_write_handle(7, PureVfsDiffKind::Create, 70, 4, 0, None, true, 302),
            Ok(None)
        );
        assert!(VfsStagingFsm::check_invariants(&st).is_ok());

        let mut bad_staged = st.clone();
        bad_staged.staged_bytes = 99;
        assert_eq!(
            VfsStagingFsm::check_invariants(&bad_staged),
            Err("ExactStagedBytesAccounting")
        );

        let mut bad_quota = st.clone();
        bad_quota.open_handle_bytes = 99;
        assert_eq!(
            VfsStagingFsm::check_invariants(&bad_quota),
            Err("BoundedStagingBytesQuota")
        );

        let mut bad_dirty = st.clone();
        bad_dirty.max_dirty_files = 0;
        assert_eq!(
            VfsStagingFsm::check_invariants(&bad_dirty),
            Err("BoundedDirtyFilesQuota")
        );

        let mut bad_seq = st;
        bad_seq.next_mutation_seq = 1;
        assert_eq!(
            VfsStagingFsm::check_invariants(&bad_seq),
            Err("MonotonicMutationSeq")
        );
    }

    #[test]
    fn write_handle_fsm_exhaustive_bfs_and_all_phase_transitions() {
        let report = bfs_verify::<WriteHandleFsm, _>(
            WriteHandlePhase::Open,
            |_| {
                vec![
                    WriteHandleEvent::Write,
                    WriteHandleEvent::MarkFailed,
                    WriteHandleEvent::Finalize {
                        is_fenced_out: false,
                    },
                    WriteHandleEvent::Finalize {
                        is_fenced_out: true,
                    },
                ]
            },
            32,
        )
        .expect("WriteHandleFsm invariants hold across all reachable phases");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 4);

        // Open: writable, active writer, reports live size.
        let mut phase = WriteHandlePhase::default();
        assert_eq!(phase, WriteHandlePhase::Open);
        assert!(phase.counts_as_active_writer());
        assert!(phase.reports_live_size());
        assert_eq!(phase.check_writable(), Ok(()));

        // Open -> Finalized via unfenced finalize; idempotent second finalize; mark_failed cannot revert.
        assert_eq!(
            phase.begin_finalize(false),
            WriteHandleFinalizeAction::Commit
        );
        assert_eq!(phase, WriteHandlePhase::Finalized);
        assert!(!phase.counts_as_active_writer());
        assert!(phase.reports_live_size());
        assert_eq!(
            phase.check_writable(),
            Err(WriteHandleError::AlreadyFinalized)
        );
        phase.mark_failed();
        assert_eq!(phase, WriteHandlePhase::Finalized);
        assert_eq!(
            phase.begin_finalize(true),
            WriteHandleFinalizeAction::AlreadyFinalizedNoOp
        );

        // Open -> Failed -> Aborted; never reports live size; second finalize is no-op.
        let mut failed = WriteHandlePhase::Open;
        failed.mark_failed();
        assert_eq!(failed, WriteHandlePhase::Failed);
        assert!(failed.counts_as_active_writer());
        assert!(!failed.reports_live_size());
        assert_eq!(
            failed.check_writable(),
            Err(WriteHandleError::PreviouslyFailed)
        );
        assert_eq!(
            failed.begin_finalize(false),
            WriteHandleFinalizeAction::AbortFailed
        );
        assert_eq!(failed, WriteHandlePhase::Aborted);
        assert!(!failed.counts_as_active_writer());
        assert!(!failed.reports_live_size());
        assert_eq!(
            failed.check_writable(),
            Err(WriteHandleError::PreviouslyFailed)
        );
        failed.mark_failed();
        assert_eq!(failed, WriteHandlePhase::Aborted);
        assert_eq!(
            failed.begin_finalize(false),
            WriteHandleFinalizeAction::AlreadyFinalizedNoOp
        );

        // Open -> Aborted when fenced out on finalize.
        let mut fenced = WriteHandlePhase::Open;
        assert_eq!(
            fenced.begin_finalize(true),
            WriteHandleFinalizeAction::AbortStaleFence
        );
        assert_eq!(fenced, WriteHandlePhase::Aborted);

        // Direct WriteHandleFsm::step checks.
        let s = WriteHandleFsm::step(&WriteHandlePhase::Open, &WriteHandleEvent::Write).unwrap();
        assert_eq!(s.state, WriteHandlePhase::Open);
        assert_eq!(s.effects, Vec::new());
        let f = WriteHandleFsm::step(
            &WriteHandlePhase::Open,
            &WriteHandleEvent::Finalize {
                is_fenced_out: false,
            },
        )
        .unwrap();
        assert_eq!(f.state, WriteHandlePhase::Finalized);
        assert_eq!(f.effects, vec![WriteHandleFinalizeAction::Commit]);
    }
}
