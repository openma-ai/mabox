//! Pure Sans-I/O VFS `InodeTable` Refcount, Pin Conservation, `FUSE_FORGET` /
//! `FUSE_BATCH_FORGET`, `FUSE_PASSTHROUGH` Backing-FD Pin, `lisafs` Pin,
//! `BarrierSync` Dirty Pin, and Bounded LRU Eviction FSM (`INV-S30`, `INV-L18`,
//! `formal/ilvm/vfs_inode_reclamation.ilvm`).

use std::collections::BTreeMap;

use crate::fsm::vfs::cache::IndexedLruQueue;
use crate::fsm::{PureStateMachine, StepOutcome};

/// Canonical FUSE / VFS root inode number (permanently resident, never evicted).
pub const VFS_ROOT_INO: u64 = 1;

/// Per-inode pin and lifecycle state tracked by [`InodeTableState`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct InodePinState {
    /// Kernel FUSE lookup refcount incremented on `LOOKUP`/`CREATE`/`MKDIR`/
    /// `SYMLINK`/`MKNOD`/`LINK` and strictly for serialized `READDIRPLUS`
    /// entries, decremented by `FUSE_FORGET` / `FUSE_BATCH_FORGET`.
    pub nlookup: u64,
    /// Number of currently open file/directory handles referencing this inode.
    pub open_handles: u64,
    /// Number of active Linux 6.9+ `FUSE_PASSTHROUGH` kernel backing-fd pins (`#101`).
    pub backing_pins: u64,
    /// Number of active `lisafs` control-fd / walk pins.
    pub lisafs_pins: u64,
    /// Whether this inode has staged `BarrierSync` dirty data or tombstones.
    pub staged_dirty: bool,
    /// Whether this inode is pinned across a pause/resume `vfs_state.json` snapshot.
    pub snapshot_pinned: bool,
    /// Whether this inode was unlinked while pinned (reclaimed as soon as all pins hit 0).
    pub unlinked: bool,
}

impl InodePinState {
    /// Returns `true` iff any pin currently prevents this inode from being evicted.
    #[must_use]
    pub const fn is_pinned(&self) -> bool {
        self.nlookup > 0
            || self.open_handles > 0
            || self.backing_pins > 0
            || self.lisafs_pins > 0
            || self.staged_dirty
            || self.snapshot_pinned
    }
}

/// Errors returned by pure [`InodeTableState`] operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum InodeTableError {
    /// Table is at `max_inodes` capacity and every resident non-root inode holds
    /// at least one active pin (maps to POSIX `-ENOSPC`).
    NoSpaceAllPinned,
    /// Operation referenced an inode not currently resident in the table.
    NotResident,
    /// Backing-fd pin requested without a live open handle on the inode.
    BackingRequiresOpenHandle,
    /// Protocol violation: attempted to unpin or release a non-existent pin.
    RefcountUnderflow,
}

/// Pure Sans-I/O bounded VFS inode table kernel maintaining `O(log N)` LRU
/// eviction of clean unreferenced inodes while enforcing pin conservation.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct InodeTableState {
    max_inodes: usize,
    entries: BTreeMap<u64, InodePinState>,
    evictable_lru: IndexedLruQueue<u64>,
    last_enospc: bool,
}

impl InodeTableState {
    /// Creates a new bounded inode table containing only [`VFS_ROOT_INO`].
    #[must_use]
    pub fn new(max_inodes: usize) -> Self {
        let mut entries = BTreeMap::new();
        entries.insert(VFS_ROOT_INO, InodePinState::default());
        Self {
            max_inodes: max_inodes.max(1),
            entries,
            evictable_lru: IndexedLruQueue::new(),
            last_enospc: false,
        }
    }

    /// Maximum number of resident inodes (including [`VFS_ROOT_INO`]).
    #[must_use]
    pub const fn max_inodes(&self) -> usize {
        self.max_inodes
    }

    /// Current number of resident inodes (including [`VFS_ROOT_INO`]).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` iff no inodes are resident (never true after [`Self::new`]).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of resident clean unpinned non-root inodes eligible for LRU eviction.
    #[must_use]
    pub const fn evictable_len(&self) -> usize {
        self.evictable_lru.len()
    }

    /// Returns `true` iff `ino` is currently resident.
    #[must_use]
    pub fn contains(&self, ino: u64) -> bool {
        self.entries.contains_key(&ino)
    }

    /// Returns the pin state for a resident inode, if present.
    #[must_use]
    pub fn pin_state(&self, ino: u64) -> Option<InodePinState> {
        self.entries.get(&ino).copied()
    }

    /// Returns `true` iff `ino` is permanently pinned ([`VFS_ROOT_INO`]) or holds
    /// at least one active pin.
    #[must_use]
    pub fn is_pinned(&self, ino: u64) -> bool {
        ino == VFS_ROOT_INO || self.entries.get(&ino).is_some_and(InodePinState::is_pinned)
    }

    /// Returns all currently pinned non-root resident inode numbers in ascending order.
    #[must_use]
    pub fn pinned_non_root_inodes(&self) -> Vec<u64> {
        self.entries
            .iter()
            .filter_map(|(&ino, state)| (ino != VFS_ROOT_INO && state.is_pinned()).then_some(ino))
            .collect()
    }

    /// Returns `true` iff the most recent admission returned [`InodeTableError::NoSpaceAllPinned`].
    #[must_use]
    pub const fn last_enospc(&self) -> bool {
        self.last_enospc
    }

    /// Admits `ino` into the table with `initial` pin state.
    ///
    /// If the table is at `max_inodes` capacity, evicts the oldest clean unpinned
    /// non-root inode from the LRU queue first and returns `Ok(Some(evicted_ino))`.
    /// Returns `Err(InodeTableError::NoSpaceAllPinned)` strictly when every resident
    /// non-root inode is pinned.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn admit(
        &mut self,
        ino: u64,
        initial: InodePinState,
    ) -> Result<Option<u64>, InodeTableError> {
        if ino == VFS_ROOT_INO {
            self.last_enospc = false;
            return Ok(None);
        }
        if let Some(existing) = self.entries.get_mut(&ino) {
            existing.nlookup = existing.nlookup.saturating_add(initial.nlookup);
            existing.open_handles = existing.open_handles.saturating_add(initial.open_handles);
            existing.backing_pins = existing.backing_pins.saturating_add(initial.backing_pins);
            existing.lisafs_pins = existing.lisafs_pins.saturating_add(initial.lisafs_pins);
            existing.staged_dirty |= initial.staged_dirty;
            existing.snapshot_pinned |= initial.snapshot_pinned;
            existing.unlinked = false;
            let pinned = existing.is_pinned();
            if pinned {
                self.evictable_lru.remove_key(&ino);
            } else {
                self.evictable_lru.touch_or_push_back(ino);
            }
            self.last_enospc = false;
            return Ok(None);
        }

        if initial.backing_pins > initial.open_handles {
            return Err(InodeTableError::BackingRequiresOpenHandle);
        }

        let evicted = if self.entries.len() >= self.max_inodes {
            let Some(victim) = self.evictable_lru.pop_front() else {
                self.last_enospc = true;
                return Err(InodeTableError::NoSpaceAllPinned);
            };
            self.entries.remove(&victim);
            Some(victim)
        } else {
            None
        };

        let mut st = initial;
        st.unlinked = false;
        let pinned = st.is_pinned();
        self.entries.insert(ino, st);
        if !pinned {
            self.evictable_lru.touch_or_push_back(ino);
        }
        self.last_enospc = false;
        Ok(evicted)
    }

    /// Promotes a clean unpinned non-root inode to the MRU tail on access.
    pub fn touch(&mut self, ino: u64) {
        if ino != VFS_ROOT_INO {
            self.evictable_lru.move_to_back(&ino);
        }
    }

    /// Explicitly evicts the oldest clean unpinned non-root inode, if any exists.
    pub fn evict_oldest_clean(&mut self) -> Option<u64> {
        let victim = self.evictable_lru.pop_front()?;
        self.entries.remove(&victim);
        self.last_enospc = false;
        Some(victim)
    }

    /// Increments `nlookup` for a resident inode (`LOOKUP`/`CREATE`/`MKDIR`/
    /// `READDIRPLUS` serialized entries).
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn inc_nlookup(&mut self, ino: u64, delta: u64) -> Result<(), InodeTableError> {
        if ino == VFS_ROOT_INO || delta == 0 {
            self.last_enospc = false;
            return Ok(());
        }
        let Some(entry) = self.entries.get_mut(&ino) else {
            return Err(InodeTableError::NotResident);
        };
        entry.nlookup = entry.nlookup.saturating_add(delta);
        self.evictable_lru.remove_key(&ino);
        self.last_enospc = false;
        Ok(())
    }

    /// Decrements `nlookup` by `nlookup_delta` (`FUSE_FORGET`), clamping safely at 0.
    ///
    /// Returns `Some(ino)` if `ino` was marked unlinked and all pins have now reached 0
    /// (causing immediate reclamation from the table).
    pub fn forget(&mut self, ino: u64, nlookup_delta: u64) -> Option<u64> {
        if ino == VFS_ROOT_INO || nlookup_delta == 0 {
            return None;
        }
        let entry = self.entries.get_mut(&ino)?;
        entry.nlookup = entry.nlookup.saturating_sub(nlookup_delta);
        self.reconcile_after_unpin(ino)
    }

    /// Applies `FUSE_BATCH_FORGET` over `(ino, nlookup)` pairs, returning all
    /// unlinked inodes immediately reclaimed when their final pin dropped.
    pub fn batch_forget(&mut self, items: &[(u64, u64)]) -> Vec<u64> {
        let mut reclaimed = Vec::new();
        for &(ino, nlookup) in items {
            if let Some(evicted) = self.forget(ino, nlookup) {
                reclaimed.push(evicted);
            }
        }
        reclaimed
    }

    /// Increments open handle count on `ino`.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn inc_open_handle(&mut self, ino: u64) -> Result<(), InodeTableError> {
        if ino == VFS_ROOT_INO {
            self.last_enospc = false;
            return Ok(());
        }
        let Some(entry) = self.entries.get_mut(&ino) else {
            return Err(InodeTableError::NotResident);
        };
        entry.open_handles = entry.open_handles.saturating_add(1);
        self.evictable_lru.remove_key(&ino);
        self.last_enospc = false;
        Ok(())
    }

    /// Decrements open handle count on `ino`.
    ///
    /// Returns `Some(ino)` if `ino` was unlinked and all pins have now reached 0.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn dec_open_handle(&mut self, ino: u64) -> Result<Option<u64>, InodeTableError> {
        if ino == VFS_ROOT_INO {
            self.last_enospc = false;
            return Ok(None);
        }
        let Some(entry) = self.entries.get_mut(&ino) else {
            return Ok(None);
        };
        if entry.open_handles == 0 {
            return Err(InodeTableError::RefcountUnderflow);
        }
        if entry.backing_pins > entry.open_handles - 1 {
            return Err(InodeTableError::BackingRequiresOpenHandle);
        }
        entry.open_handles -= 1;
        Ok(self.reconcile_after_unpin(ino))
    }

    /// Acquires a `FUSE_PASSTHROUGH` backing-fd pin on `ino` (requires an active
    /// open handle so live kernel backing IDs are never orphaned or evicted).
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn inc_backing_pin(&mut self, ino: u64) -> Result<(), InodeTableError> {
        if ino == VFS_ROOT_INO {
            return Err(InodeTableError::BackingRequiresOpenHandle);
        }
        let Some(entry) = self.entries.get_mut(&ino) else {
            return Err(InodeTableError::NotResident);
        };
        if entry.backing_pins >= entry.open_handles {
            return Err(InodeTableError::BackingRequiresOpenHandle);
        }
        entry.backing_pins += 1;
        self.evictable_lru.remove_key(&ino);
        self.last_enospc = false;
        Ok(())
    }

    /// Releases a `FUSE_PASSTHROUGH` backing-fd pin on `ino`.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn dec_backing_pin(&mut self, ino: u64) -> Result<Option<u64>, InodeTableError> {
        if ino == VFS_ROOT_INO {
            return Ok(None);
        }
        let Some(entry) = self.entries.get_mut(&ino) else {
            return Ok(None);
        };
        if entry.backing_pins == 0 {
            return Err(InodeTableError::RefcountUnderflow);
        }
        entry.backing_pins -= 1;
        Ok(self.reconcile_after_unpin(ino))
    }

    /// Acquires a `lisafs` control-fd / walk pin on `ino`.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn inc_lisafs_pin(&mut self, ino: u64) -> Result<(), InodeTableError> {
        if ino == VFS_ROOT_INO {
            self.last_enospc = false;
            return Ok(());
        }
        let Some(entry) = self.entries.get_mut(&ino) else {
            return Err(InodeTableError::NotResident);
        };
        entry.lisafs_pins = entry.lisafs_pins.saturating_add(1);
        self.evictable_lru.remove_key(&ino);
        self.last_enospc = false;
        Ok(())
    }

    /// Releases a `lisafs` control-fd / walk pin on `ino`.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn dec_lisafs_pin(&mut self, ino: u64) -> Result<Option<u64>, InodeTableError> {
        if ino == VFS_ROOT_INO {
            return Ok(None);
        }
        let Some(entry) = self.entries.get_mut(&ino) else {
            return Ok(None);
        };
        if entry.lisafs_pins == 0 {
            return Err(InodeTableError::RefcountUnderflow);
        }
        entry.lisafs_pins -= 1;
        Ok(self.reconcile_after_unpin(ino))
    }

    /// Sets or clears the `BarrierSync` staged-dirty pin on `ino`.
    pub fn set_staged_dirty(&mut self, ino: u64, dirty: bool) -> Option<u64> {
        if ino == VFS_ROOT_INO {
            return None;
        }
        let entry = self.entries.get_mut(&ino)?;
        entry.staged_dirty = dirty;
        if dirty {
            self.evictable_lru.remove_key(&ino);
            self.last_enospc = false;
            None
        } else {
            self.reconcile_after_unpin(ino)
        }
    }

    /// Sets or clears the pause/resume snapshot pin on `ino`.
    pub fn set_snapshot_pinned(&mut self, ino: u64, pinned: bool) -> Option<u64> {
        if ino == VFS_ROOT_INO {
            return None;
        }
        let entry = self.entries.get_mut(&ino)?;
        entry.snapshot_pinned = pinned;
        if pinned {
            self.evictable_lru.remove_key(&ino);
            self.last_enospc = false;
            None
        } else {
            self.reconcile_after_unpin(ino)
        }
    }

    /// Marks `ino` unlinked. If no pins are held, reclaims it immediately and returns
    /// `Some(ino)`; otherwise retains it until the final pin drops.
    pub fn mark_unlinked(&mut self, ino: u64) -> Option<u64> {
        if ino == VFS_ROOT_INO {
            return None;
        }
        let pinned = self.entries.get(&ino)?.is_pinned();
        if !pinned {
            self.evictable_lru.remove_key(&ino);
            self.entries.remove(&ino);
            self.last_enospc = false;
            return Some(ino);
        }
        if let Some(entry) = self.entries.get_mut(&ino) {
            entry.unlinked = true;
        }
        None
    }

    /// Removes `ino` unconditionally only if it is a non-root unpinned inode.
    /// Returns `true` iff the inode was removed.
    pub fn remove_if_unpinned(&mut self, ino: u64) -> bool {
        if ino == VFS_ROOT_INO {
            return false;
        }
        let Some(entry) = self.entries.get(&ino) else {
            return false;
        };
        if entry.is_pinned() {
            return false;
        }
        self.evictable_lru.remove_key(&ino);
        self.entries.remove(&ino);
        self.last_enospc = false;
        true
    }

    fn reconcile_after_unpin(&mut self, ino: u64) -> Option<u64> {
        let state = *self.entries.get(&ino)?;
        if state.is_pinned() {
            return None;
        }
        if state.unlinked {
            self.evictable_lru.remove_key(&ino);
            self.entries.remove(&ino);
            self.last_enospc = false;
            Some(ino)
        } else {
            self.evictable_lru.touch_or_push_back(ino);
            self.last_enospc = false;
            None
        }
    }

    /// Verifies all safety invariants (`INV-S30`) for this inode table state.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode table invariant or pin precondition fails.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if !self.entries.contains_key(&VFS_ROOT_INO) {
            return Err("INV-S30 violated: VFS_ROOT_INO missing from resident table");
        }
        if self.entries.len() > self.max_inodes {
            return Err("INV-S30 violated: resident count exceeds max_inodes");
        }
        if self.evictable_lru.contains(&VFS_ROOT_INO) {
            return Err("INV-S30 violated: VFS_ROOT_INO entered evictable LRU");
        }

        let mut expected_evictable = 0usize;
        for (&ino, st) in &self.entries {
            if st.backing_pins > st.open_handles {
                return Err("INV-S30 violated: backing_pins exceeds open_handles");
            }
            if st.unlinked {
                if ino == VFS_ROOT_INO {
                    return Err("INV-S30 violated: VFS_ROOT_INO marked unlinked");
                }
                if !st.is_pinned() {
                    return Err(
                        "INV-S30 violated: unlinked inode has zero pins but was not reclaimed",
                    );
                }
            }
            let in_lru = self.evictable_lru.contains(&ino);
            if ino == VFS_ROOT_INO {
                if in_lru {
                    return Err("INV-S30 violated: root in evictable LRU");
                }
            } else if st.is_pinned() {
                if in_lru {
                    return Err("INV-S30 violated: pinned inode present in evictable LRU");
                }
            } else {
                if !in_lru {
                    return Err(
                        "INV-S30 violated: clean unpinned inode missing from evictable LRU",
                    );
                }
                expected_evictable += 1;
            }
        }

        for &ino in &self.evictable_lru {
            if !self.entries.contains_key(&ino) {
                return Err("INV-S30 violated: evictable LRU references non-resident inode");
            }
        }
        if self.evictable_lru.len() != expected_evictable {
            return Err("INV-S30 violated: evictable LRU len mismatches clean unpinned count");
        }
        if self.last_enospc
            && (self.entries.len() < self.max_inodes || !self.evictable_lru.is_empty())
        {
            return Err(
                "INV-S30 violated: ENOSPC recorded while capacity remained or clean inode was evictable",
            );
        }
        Ok(())
    }
}

/// Pure Sans-I/O actions for [`InodeTableFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum InodeTableAction {
    /// Admit a clean inode (evicting oldest clean unpinned inode if at capacity).
    AdmitClean { ino: u64 },
    /// Admit or look up an inode with `nlookup += 1` (`LOOKUP`/`READDIRPLUS`).
    Lookup { ino: u64 },
    /// `FUSE_FORGET(ino, nlookup)`.
    Forget { ino: u64, nlookup: u64 },
    /// `FUSE_BATCH_FORGET` over two inodes.
    BatchForget2 {
        ino_a: u64,
        nlookup_a: u64,
        ino_b: u64,
        nlookup_b: u64,
    },
    /// `FUSE_OPEN` on `ino`.
    OpenHandle { ino: u64 },
    /// Bind Linux 6.9+ `FUSE_PASSTHROUGH` backing fd on `ino`.
    BindBacking { ino: u64 },
    /// Close `FUSE_PASSTHROUGH` backing fd on `ino`.
    CloseBacking { ino: u64 },
    /// `FUSE_RELEASE` on `ino`.
    ReleaseHandle { ino: u64 },
    /// Acquire `lisafs` control-fd pin on `ino`.
    PinLisafs { ino: u64 },
    /// Release `lisafs` control-fd pin on `ino`.
    UnpinLisafs { ino: u64 },
    /// Set/clear `BarrierSync` dirty pin on `ino`.
    SetStagedDirty { ino: u64, dirty: bool },
    /// Unlink `ino` (immediate reclaim if unpinned; deferred if pinned).
    Unlink { ino: u64 },
    /// Promote an unpinned inode to MRU tail.
    Touch { ino: u64 },
}

/// Deterministic effects emitted by [`InodeTableFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum InodeTableEffect {
    /// Evicted an older clean unpinned inode to make room for a new admission.
    EvictedInode(u64),
    /// Reclaimed an unlinked inode once its final pin reached zero.
    ReclaimedUnlinked(u64),
    /// Admission rejected with `-ENOSPC` because every non-root inode is pinned.
    ReturnedEnospc,
}

/// Pure Sans-I/O state machine wrapper for exhaustive BFS model checking
/// (`bfs_verify`) of [`InodeTableState`].
pub struct InodeTableFsm;

impl PureStateMachine for InodeTableFsm {
    type State = InodeTableState;
    type Event = InodeTableAction;
    type Effect = InodeTableEffect;
    type Error = InodeTableError;

    fn step(
        state: &Self::State,
        action: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match *action {
            InodeTableAction::AdmitClean { ino } => match next.admit(ino, InodePinState::default())
            {
                Ok(evicted) => {
                    if let Some(victim) = evicted {
                        effects.push(InodeTableEffect::EvictedInode(victim));
                    }
                }
                Err(InodeTableError::NoSpaceAllPinned) => {
                    effects.push(InodeTableEffect::ReturnedEnospc);
                }
                Err(err) => return Err(err),
            },
            InodeTableAction::Lookup { ino } => {
                if next.contains(ino) {
                    next.inc_nlookup(ino, 1)?;
                } else {
                    match next.admit(
                        ino,
                        InodePinState {
                            nlookup: 1,
                            ..InodePinState::default()
                        },
                    ) {
                        Ok(evicted) => {
                            if let Some(victim) = evicted {
                                effects.push(InodeTableEffect::EvictedInode(victim));
                            }
                        }
                        Err(InodeTableError::NoSpaceAllPinned) => {
                            effects.push(InodeTableEffect::ReturnedEnospc);
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            InodeTableAction::Forget { ino, nlookup } => {
                if let Some(reclaimed) = next.forget(ino, nlookup) {
                    effects.push(InodeTableEffect::ReclaimedUnlinked(reclaimed));
                }
            }
            InodeTableAction::BatchForget2 {
                ino_a,
                nlookup_a,
                ino_b,
                nlookup_b,
            } => {
                for reclaimed in next.batch_forget(&[(ino_a, nlookup_a), (ino_b, nlookup_b)]) {
                    effects.push(InodeTableEffect::ReclaimedUnlinked(reclaimed));
                }
            }
            InodeTableAction::OpenHandle { ino } => {
                next.inc_open_handle(ino)?;
            }
            InodeTableAction::BindBacking { ino } => {
                next.inc_backing_pin(ino)?;
            }
            InodeTableAction::CloseBacking { ino } => {
                if let Some(reclaimed) = next.dec_backing_pin(ino)? {
                    effects.push(InodeTableEffect::ReclaimedUnlinked(reclaimed));
                }
            }
            InodeTableAction::ReleaseHandle { ino } => {
                if let Some(reclaimed) = next.dec_open_handle(ino)? {
                    effects.push(InodeTableEffect::ReclaimedUnlinked(reclaimed));
                }
            }
            InodeTableAction::PinLisafs { ino } => {
                next.inc_lisafs_pin(ino)?;
            }
            InodeTableAction::UnpinLisafs { ino } => {
                if let Some(reclaimed) = next.dec_lisafs_pin(ino)? {
                    effects.push(InodeTableEffect::ReclaimedUnlinked(reclaimed));
                }
            }
            InodeTableAction::SetStagedDirty { ino, dirty } => {
                if let Some(reclaimed) = next.set_staged_dirty(ino, dirty) {
                    effects.push(InodeTableEffect::ReclaimedUnlinked(reclaimed));
                }
            }
            InodeTableAction::Unlink { ino } => {
                if let Some(reclaimed) = next.mark_unlinked(ino) {
                    effects.push(InodeTableEffect::ReclaimedUnlinked(reclaimed));
                }
            }
            InodeTableAction::Touch { ino } => {
                next.touch(ino);
            }
        }
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn bfs_verify_inode_table_reclamation_and_pin_conservation() {
        let initial = InodeTableState::new(3); // root + 2 user slots
        let report = bfs_verify::<InodeTableFsm, _>(
            initial,
            |state| {
                let mut actions = Vec::new();
                for ino in [2u64, 3, 4] {
                    let st = state.pin_state(ino);
                    if st.is_none() {
                        actions.push(InodeTableAction::AdmitClean { ino });
                        actions.push(InodeTableAction::Lookup { ino });
                    }
                    if let Some(pin) = st {
                        if pin.nlookup < 2 {
                            actions.push(InodeTableAction::Lookup { ino });
                        }
                        if pin.nlookup > 0 {
                            actions.push(InodeTableAction::Forget { ino, nlookup: 1 });
                        }
                        if pin.open_handles == 0 && !pin.unlinked {
                            actions.push(InodeTableAction::OpenHandle { ino });
                        }
                        if pin.open_handles > 0 && pin.backing_pins < pin.open_handles {
                            actions.push(InodeTableAction::BindBacking { ino });
                        }
                        if pin.backing_pins > 0 {
                            actions.push(InodeTableAction::CloseBacking { ino });
                        }
                        if pin.open_handles > 0 && pin.backing_pins == 0 {
                            actions.push(InodeTableAction::ReleaseHandle { ino });
                        }
                        if pin.lisafs_pins == 0 && ino == 3 {
                            actions.push(InodeTableAction::PinLisafs { ino });
                        }
                        if pin.lisafs_pins > 0 {
                            actions.push(InodeTableAction::UnpinLisafs { ino });
                        }
                        if !pin.staged_dirty && !pin.unlinked && ino == 2 {
                            actions.push(InodeTableAction::SetStagedDirty { ino, dirty: true });
                        }
                        if pin.staged_dirty {
                            actions.push(InodeTableAction::SetStagedDirty { ino, dirty: false });
                        }
                        if !pin.unlinked && ino == 2 {
                            actions.push(InodeTableAction::Unlink { ino });
                        }
                        if !pin.is_pinned() {
                            actions.push(InodeTableAction::Touch { ino });
                        }
                    }
                }
                if state.pin_state(2).is_some_and(|p| p.nlookup > 0)
                    && state.pin_state(3).is_some_and(|p| p.nlookup > 0)
                {
                    actions.push(InodeTableAction::BatchForget2 {
                        ino_a: 2,
                        nlookup_a: 1,
                        ino_b: 3,
                        nlookup_b: 1,
                    });
                }
                actions
            },
            25_000,
        )
        .expect("InodeTableFsm exhaustive BFS must satisfy all INV-S30 invariants");

        assert!(
            report.states_explored > 500,
            "expected rich reachable state space, explored {}",
            report.states_explored
        );
    }

    #[test]
    fn lru_evicts_oldest_clean_unreferenced_inode_and_never_root_or_pinned() {
        let mut tbl = InodeTableState::new(3); // root + 2 user inodes
        assert_eq!(tbl.admit(2, InodePinState::default()), Ok(None));
        assert_eq!(tbl.admit(3, InodePinState::default()), Ok(None));
        // Touch 2 so 3 becomes the oldest clean unreferenced inode.
        tbl.touch(2);
        assert_eq!(tbl.admit(4, InodePinState::default()), Ok(Some(3)));
        assert!(tbl.contains(VFS_ROOT_INO));
        assert!(tbl.contains(2));
        assert!(!tbl.contains(3));
        assert!(tbl.contains(4));

        // Pin both 2 (nlookup) and 4 (open_handle + backing_pin) -> 5 must return ENOSPC.
        tbl.inc_nlookup(2, 1).unwrap();
        tbl.inc_open_handle(4).unwrap();
        tbl.inc_backing_pin(4).unwrap();
        assert_eq!(
            tbl.admit(5, InodePinState::default()),
            Err(InodeTableError::NoSpaceAllPinned)
        );
        assert!(tbl.last_enospc());

        // Cannot release handle while backing pin is still active!
        assert_eq!(
            tbl.dec_open_handle(4),
            Err(InodeTableError::BackingRequiresOpenHandle)
        );
        // Close backing pin, release handle -> 4 becomes clean unpinned and is evicted for 5!
        assert_eq!(tbl.dec_backing_pin(4), Ok(None));
        assert_eq!(tbl.dec_open_handle(4), Ok(None));
        assert_eq!(tbl.admit(5, InodePinState::default()), Ok(Some(4)));
        assert!(tbl.contains(2));
        assert!(tbl.contains(5));
        assert!(!tbl.contains(4));

        // Unlink pinned inode 2 -> stays resident until FUSE_FORGET drops nlookup to 0.
        assert_eq!(tbl.mark_unlinked(2), None);
        assert!(tbl.contains(2));
        assert_eq!(tbl.forget(2, 1), Some(2));
        assert!(!tbl.contains(2));
        tbl.check_invariants().unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn inode_table_accessors_pins_fsm_and_anti_vacuity_invariants() {
        // Every individual pin field alone makes InodePinState::is_pinned() true.
        assert!(!InodePinState::default().is_pinned());
        assert!(
            InodePinState {
                nlookup: 1,
                ..InodePinState::default()
            }
            .is_pinned()
        );
        assert!(
            InodePinState {
                open_handles: 1,
                ..InodePinState::default()
            }
            .is_pinned()
        );
        assert!(
            InodePinState {
                backing_pins: 1,
                ..InodePinState::default()
            }
            .is_pinned()
        );
        assert!(
            InodePinState {
                lisafs_pins: 1,
                ..InodePinState::default()
            }
            .is_pinned()
        );
        assert!(
            InodePinState {
                staged_dirty: true,
                ..InodePinState::default()
            }
            .is_pinned()
        );
        assert!(
            InodePinState {
                snapshot_pinned: true,
                ..InodePinState::default()
            }
            .is_pinned()
        );

        // Basic accessors: max_inodes, len, is_empty, evictable_len, last_enospc, pin_state, is_pinned.
        assert_eq!(InodeTableState::new(0).max_inodes(), 1);
        let mut tbl = InodeTableState::new(6);
        assert_eq!(tbl.max_inodes(), 6);
        assert_eq!(tbl.len(), 1);
        assert!(!tbl.is_empty());
        assert_eq!(tbl.evictable_len(), 0);
        assert!(!tbl.last_enospc());
        assert_eq!(tbl.pin_state(999), None);
        assert!(tbl.is_pinned(VFS_ROOT_INO));
        assert!(!tbl.is_pinned(999));
        assert_eq!(tbl.pinned_non_root_inodes(), Vec::<u64>::new());

        // Admit clean and pinned inodes; verify admit() OR-merges staged_dirty & snapshot_pinned
        // and enforces backing_pins <= open_handles cleanly.
        assert_eq!(tbl.admit(2, InodePinState::default()), Ok(None));
        assert_eq!(
            tbl.admit(
                3,
                InodePinState {
                    open_handles: 1,
                    backing_pins: 0,
                    ..InodePinState::default()
                },
            ),
            Ok(None)
        );
        assert_eq!(
            tbl.admit(
                4,
                InodePinState {
                    open_handles: 0,
                    backing_pins: 1,
                    ..InodePinState::default()
                },
            ),
            Err(InodeTableError::BackingRequiresOpenHandle)
        );
        assert_eq!(tbl.len(), 3);
        assert_eq!(tbl.evictable_len(), 1);
        assert!(!tbl.is_pinned(2));
        assert!(tbl.is_pinned(3));
        assert_eq!(tbl.pinned_non_root_inodes(), vec![3]);

        // Re-admitting inode 2 with staged_dirty + snapshot_pinned OR-merges flags and pins it.
        assert_eq!(
            tbl.admit(
                2,
                InodePinState {
                    staged_dirty: true,
                    snapshot_pinned: true,
                    ..InodePinState::default()
                },
            ),
            Ok(None)
        );
        let st2 = tbl.pin_state(2).unwrap();
        assert!(st2.staged_dirty);
        assert!(st2.snapshot_pinned);
        assert!(tbl.is_pinned(2));
        assert_eq!(tbl.pinned_non_root_inodes(), vec![2, 3]);
        // Re-admitting with false flags preserves existing true flags (|=, not &=).
        assert_eq!(tbl.admit(2, InodePinState::default()), Ok(None));
        let st2_again = tbl.pin_state(2).unwrap();
        assert!(st2_again.staged_dirty);
        assert!(st2_again.snapshot_pinned);

        // Clear staged_dirty / snapshot_pinned on root (no-op) and on unlinked inode 2.
        assert_eq!(tbl.set_staged_dirty(VFS_ROOT_INO, true), None);
        assert!(!tbl.pin_state(VFS_ROOT_INO).unwrap().staged_dirty);
        assert_eq!(tbl.set_snapshot_pinned(VFS_ROOT_INO, true), None);
        assert!(!tbl.pin_state(VFS_ROOT_INO).unwrap().snapshot_pinned);
        assert_eq!(tbl.mark_unlinked(2), None);
        assert_eq!(tbl.set_staged_dirty(2, false), None);
        assert!(!tbl.pin_state(2).unwrap().staged_dirty);
        assert_eq!(tbl.set_snapshot_pinned(2, false), Some(2));
        assert!(!tbl.contains(2));

        // Direct set_staged_dirty(false) reclamation when it is the final pin.
        assert_eq!(tbl.admit(10, InodePinState::default()), Ok(None));
        assert_eq!(tbl.set_staged_dirty(10, true), None);
        assert!(tbl.pin_state(10).unwrap().staged_dirty);
        assert_eq!(tbl.mark_unlinked(10), None);
        assert_eq!(tbl.set_staged_dirty(10, false), Some(10));
        assert!(!tbl.contains(10));

        // inc_nlookup / forget root & zero-delta guards.
        assert_eq!(tbl.inc_nlookup(VFS_ROOT_INO, 2), Ok(()));
        assert_eq!(tbl.pin_state(VFS_ROOT_INO).unwrap().nlookup, 0);
        assert_eq!(tbl.inc_nlookup(999, 0), Ok(()));
        assert_eq!(tbl.forget(VFS_ROOT_INO, 1), None);
        tbl.check_invariants().unwrap();

        // forget with delta == 0 must not alter LRU order; evict_oldest_clean evicts oldest clean.
        assert_eq!(tbl.admit(11, InodePinState::default()), Ok(None));
        assert_eq!(tbl.admit(12, InodePinState::default()), Ok(None));
        assert_eq!(tbl.evictable_len(), 2);
        assert_eq!(tbl.forget(11, 0), None);
        assert_eq!(tbl.evict_oldest_clean(), Some(11));
        assert!(!tbl.contains(11));
        assert_eq!(tbl.evict_oldest_clean(), Some(12));
        assert_eq!(tbl.evict_oldest_clean(), None);

        // batch_forget reclaims multiple unlinked inodes in order.
        assert_eq!(
            tbl.admit(
                20,
                InodePinState {
                    nlookup: 1,
                    ..InodePinState::default()
                },
            ),
            Ok(None)
        );
        assert_eq!(
            tbl.admit(
                21,
                InodePinState {
                    nlookup: 1,
                    ..InodePinState::default()
                },
            ),
            Ok(None)
        );
        assert_eq!(tbl.mark_unlinked(20), None);
        assert_eq!(tbl.mark_unlinked(21), None);
        assert_eq!(tbl.batch_forget(&[(20, 1), (21, 1)]), vec![20, 21]);
        assert!(!tbl.contains(20));
        assert!(!tbl.contains(21));

        // inc_lisafs_pin & dec_lisafs_pin: root guard, missing inode, underflow, decrement, reclaim.
        assert_eq!(tbl.inc_lisafs_pin(VFS_ROOT_INO), Ok(()));
        assert_eq!(tbl.pin_state(VFS_ROOT_INO).unwrap().lisafs_pins, 0);
        assert_eq!(tbl.inc_lisafs_pin(999), Err(InodeTableError::NotResident));
        assert_eq!(tbl.dec_lisafs_pin(VFS_ROOT_INO), Ok(None));
        assert_eq!(tbl.dec_lisafs_pin(999), Ok(None));

        assert_eq!(tbl.admit(30, InodePinState::default()), Ok(None));
        assert_eq!(
            tbl.dec_lisafs_pin(30),
            Err(InodeTableError::RefcountUnderflow)
        );
        assert_eq!(tbl.inc_lisafs_pin(30), Ok(()));
        assert_eq!(tbl.inc_lisafs_pin(30), Ok(()));
        assert_eq!(tbl.pin_state(30).unwrap().lisafs_pins, 2);
        assert_eq!(tbl.mark_unlinked(30), None);
        assert_eq!(tbl.dec_lisafs_pin(30), Ok(None));
        assert_eq!(tbl.pin_state(30).unwrap().lisafs_pins, 1);
        assert_eq!(tbl.dec_lisafs_pin(30), Ok(Some(30)));
        assert!(!tbl.contains(30));

        // remove_if_unpinned: root=false, absent=false, pinned=false, clean=true.
        assert!(!tbl.remove_if_unpinned(VFS_ROOT_INO));
        assert!(tbl.contains(VFS_ROOT_INO));
        assert!(!tbl.remove_if_unpinned(999));
        assert!(!tbl.remove_if_unpinned(3));
        assert!(tbl.contains(3));
        assert_eq!(tbl.admit(40, InodePinState::default()), Ok(None));
        assert!(tbl.remove_if_unpinned(40));
        assert!(!tbl.contains(40));

        // InodeTableFsm::step(Lookup) on a new inode must set nlookup = 1.
        let lookup_step = InodeTableFsm::step(
            &InodeTableState::new(3),
            &InodeTableAction::Lookup { ino: 2 },
        )
        .unwrap();
        assert_eq!(lookup_step.state.pin_state(2).unwrap().nlookup, 1);
        assert!(lookup_step.state.is_pinned(2));
        assert_eq!(InodeTableFsm::check_invariants(&lookup_step.state), Ok(()));

        // Anti-vacuity checks on check_invariants() via both InodeTableState and InodeTableFsm.
        let mut empty = InodeTableState::new(3);
        empty.entries.clear();
        assert!(empty.is_empty());
        assert!(empty.check_invariants().is_err());
        assert!(InodeTableFsm::check_invariants(&empty).is_err());

        let mut enospc_with_free_slots = InodeTableState::new(3);
        enospc_with_free_slots.last_enospc = true;
        assert!(enospc_with_free_slots.check_invariants().is_err());
        assert!(InodeTableFsm::check_invariants(&enospc_with_free_slots).is_err());

        let mut enospc_with_evictable = InodeTableState::new(2);
        assert_eq!(
            enospc_with_evictable.admit(2, InodePinState::default()),
            Ok(None)
        );
        enospc_with_evictable.last_enospc = true;
        assert!(enospc_with_evictable.check_invariants().is_err());
        assert!(InodeTableFsm::check_invariants(&enospc_with_evictable).is_err());

        let mut valid_enospc = InodeTableState::new(2);
        assert_eq!(
            valid_enospc.admit(
                2,
                InodePinState {
                    nlookup: 1,
                    ..InodePinState::default()
                },
            ),
            Ok(None)
        );
        assert_eq!(
            valid_enospc.admit(3, InodePinState::default()),
            Err(InodeTableError::NoSpaceAllPinned)
        );
        assert!(valid_enospc.last_enospc());
        assert_eq!(valid_enospc.check_invariants(), Ok(()));
        assert_eq!(InodeTableFsm::check_invariants(&valid_enospc), Ok(()));
    }
}
