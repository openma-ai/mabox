//! Pure Sans-I/O Git unified-diff hunk parser, worktree sync/merge/rollback
//! lifecycle, and OCI layer symlink-containment / digest-pinning state machines
//! (`INV-S11`, `INV-SEC6`, `WorkspacePatchAndSync.tla` `W1`–`W5`).
//!
//! Zero I/O, zero wall clock, zero locks, zero `HashMap`/`HashSet`.

use std::collections::VecDeque;

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure hunk-tracking state embedded in `mabox-workspace::patch::validate_patch`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PatchHunkState {
    pub in_hunk: bool,
    pub old_rem: usize,
    pub new_rem: usize,
}

impl PatchHunkState {
    /// Returns the clean outside-of-hunk state (`in_hunk = false, 0, 0`).
    #[must_use]
    pub const fn outside() -> Self {
        Self {
            in_hunk: false,
            old_rem: 0,
            new_rem: 0,
        }
    }
}

/// Input event driving [`PatchHunkFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PatchHunkEvent {
    /// Parsed `@@ -a,old_len +b,new_len @@` hunk header outside of any hunk.
    EnterHunk { old_len: usize, new_len: usize },
    /// `\ No newline at end of file` marker inside a hunk (consumes 0 lines).
    HunkNoNewlineMarker,
    /// `+...` added line inside a hunk (consumes 1 `new_rem` line).
    HunkAddedLine,
    /// `-...` deleted line inside a hunk (consumes 1 `old_rem` line).
    HunkDeletedLine,
    /// `' ...'` or empty context line inside a hunk (consumes 1 `old_rem` and 1 `new_rem`).
    HunkContextLine,
    /// Unrecognized line prefix encountered before the hunk finished.
    HunkMalformedLine,
    /// `GIT binary patch` header encountered outside a hunk.
    ResetForBinaryPatch,
    /// End-of-file reached; fails closed if an unfinished hunk remains open.
    EndOfPatch,
}

/// Declarative accounting effect emitted by [`PatchHunkFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchHunkEffect {
    RecordInsertion,
    RecordDeletion,
}

/// Fail-closed rejection reason returned by [`PatchHunkFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchHunkError {
    NotInHunk,
    NestedHunk,
    UnexpectedAddedLine,
    UnexpectedDeletedLine,
    UnexpectedContextLine,
    MalformedLineInHunk { old_rem: usize, new_rem: usize },
    TruncatedHunk { old_rem: usize, new_rem: usize },
}

/// Classifies one body line inside an active unified-diff hunk into its
/// corresponding [`PatchHunkEvent`].
#[must_use]
pub fn classify_hunk_line(line: &str) -> PatchHunkEvent {
    if line.starts_with('\\') {
        PatchHunkEvent::HunkNoNewlineMarker
    } else if line.starts_with('+') {
        PatchHunkEvent::HunkAddedLine
    } else if line.starts_with('-') {
        PatchHunkEvent::HunkDeletedLine
    } else if line.starts_with(' ') || line.is_empty() {
        PatchHunkEvent::HunkContextLine
    } else {
        PatchHunkEvent::HunkMalformedLine
    }
}

/// Pure Sans-I/O unified-diff hunk counter state machine
/// (`WorkspacePatchAndSync.tla` `W1_NoPatchHiddenPathBypass`).
pub struct PatchHunkFsm;

impl PatchHunkFsm {
    /// Zero-allocation `const fn` transition used on every line of a patch.
    ///
    /// # Errors
    ///
    /// Returns [`PatchHunkError`] on malformed, over-length, or truncated hunks.
    pub const fn transition(
        state: PatchHunkState,
        event: PatchHunkEvent,
    ) -> Result<(PatchHunkState, Option<PatchHunkEffect>), PatchHunkError> {
        match event {
            PatchHunkEvent::EnterHunk { old_len, new_len } => {
                if state.in_hunk {
                    return Err(PatchHunkError::NestedHunk);
                }
                let next = PatchHunkState {
                    in_hunk: old_len > 0 || new_len > 0,
                    old_rem: old_len,
                    new_rem: new_len,
                };
                Ok((next, None))
            }
            PatchHunkEvent::HunkNoNewlineMarker => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                Ok((state, None))
            }
            PatchHunkEvent::HunkAddedLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                if state.new_rem == 0 {
                    return Err(PatchHunkError::UnexpectedAddedLine);
                }
                let new_rem = state.new_rem - 1;
                let next = PatchHunkState {
                    in_hunk: state.old_rem > 0 || new_rem > 0,
                    old_rem: state.old_rem,
                    new_rem,
                };
                Ok((next, Some(PatchHunkEffect::RecordInsertion)))
            }
            PatchHunkEvent::HunkDeletedLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                if state.old_rem == 0 {
                    return Err(PatchHunkError::UnexpectedDeletedLine);
                }
                let old_rem = state.old_rem - 1;
                let next = PatchHunkState {
                    in_hunk: old_rem > 0 || state.new_rem > 0,
                    old_rem,
                    new_rem: state.new_rem,
                };
                Ok((next, Some(PatchHunkEffect::RecordDeletion)))
            }
            PatchHunkEvent::HunkContextLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                if state.old_rem == 0 || state.new_rem == 0 {
                    return Err(PatchHunkError::UnexpectedContextLine);
                }
                let old_rem = state.old_rem - 1;
                let new_rem = state.new_rem - 1;
                let next = PatchHunkState {
                    in_hunk: old_rem > 0 || new_rem > 0,
                    old_rem,
                    new_rem,
                };
                Ok((next, None))
            }
            PatchHunkEvent::HunkMalformedLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                Err(PatchHunkError::MalformedLineInHunk {
                    old_rem: state.old_rem,
                    new_rem: state.new_rem,
                })
            }
            PatchHunkEvent::ResetForBinaryPatch => {
                if state.in_hunk {
                    return Err(PatchHunkError::NestedHunk);
                }
                Ok((PatchHunkState::outside(), None))
            }
            PatchHunkEvent::EndOfPatch => {
                if state.in_hunk {
                    return Err(PatchHunkError::TruncatedHunk {
                        old_rem: state.old_rem,
                        new_rem: state.new_rem,
                    });
                }
                Ok((PatchHunkState::outside(), None))
            }
        }
    }
}

impl PureStateMachine for PatchHunkFsm {
    type State = PatchHunkState;
    type Event = PatchHunkEvent;
    type Effect = PatchHunkEffect;
    type Error = PatchHunkError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let (next, effect) = Self::transition(*state, *event)?;
        Ok(StepOutcome {
            state: next,
            effects: effect.into_iter().collect(),
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        let has_remaining = state.old_rem > 0 || state.new_rem > 0;
        if state.in_hunk != has_remaining {
            return Err("HunkFlagMatchesRemainingLines");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Worktree Sync / Publish / Rollback / Merge / Remove (`W2`, `W3`, `W4`)
// ---------------------------------------------------------------------------

/// Pure mirror of `mabox_workspace::WorktreeState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PureWorktreeState {
    Staged,
    Running,
    Paused,
    Orphaned,
}

/// Pure outcome of inspecting a worktree for unpublished source changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorktreeDirtyCheck {
    Clean,
    Dirty,
    VerifyFailed,
}

/// Fail-closed denial returned by [`evaluate_worktree_remove_guard`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorktreeRemoveError {
    UnpublishedChanges,
    UnableToVerifyClean,
}

/// Evaluates whether removing a worktree is permitted (`remove` fails closed
/// when dirty or when dirtiness verification errors unless `force` is set or
/// the worktree is already `Orphaned`).
///
/// # Errors
///
/// Returns [`WorktreeRemoveError`] when removal is refused without `--force`.
pub const fn evaluate_worktree_remove_guard(
    state: PureWorktreeState,
    force: bool,
    dirty: WorktreeDirtyCheck,
) -> Result<(), WorktreeRemoveError> {
    if force || matches!(state, PureWorktreeState::Orphaned) {
        return Ok(());
    }
    match dirty {
        WorktreeDirtyCheck::Clean => Ok(()),
        WorktreeDirtyCheck::Dirty => Err(WorktreeRemoveError::UnpublishedChanges),
        WorktreeDirtyCheck::VerifyFailed => Err(WorktreeRemoveError::UnableToVerifyClean),
    }
}

/// Declarative shell action returned by [`evaluate_merge_apply_outcome`]
/// (`WorkspacePatchAndSync.tla` `W4_FailedMergeRolledBack`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorktreeMergeAction {
    RestoreSnapshotAndConflict,
    RestoreSnapshotAndVerifyFailed,
    StepAndCommitClean,
    RecordInlineCommitClean,
}

/// Evaluates the post-apply merge decision so failed `git apply` and failed
/// `--verify` runs ALWAYS restore the pre-merge snapshot cleanly (`W4`).
#[must_use]
pub fn evaluate_merge_apply_outcome(
    apply_exit_code: i32,
    verify: bool,
    verify_exit_code: Option<i32>,
) -> WorktreeMergeAction {
    if apply_exit_code != 0 {
        return WorktreeMergeAction::RestoreSnapshotAndConflict;
    }
    if verify {
        if verify_exit_code.is_some_and(|code| code != 0) {
            WorktreeMergeAction::RestoreSnapshotAndVerifyFailed
        } else {
            WorktreeMergeAction::StepAndCommitClean
        }
    } else {
        WorktreeMergeAction::RecordInlineCommitClean
    }
}

/// Declarative shell action returned by [`evaluate_sync_commit_advance`]
/// (`WorkspacePatchAndSync.tla` `W2_SyncPublishConsistency`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorktreeSyncAction {
    AlreadyUpToDate,
    AdvanceBaseOnly,
    Conflict,
    CommitSync { advance_guest_base: bool },
}

/// Evaluates a `wt sync` commit advance against `current_base` and
/// `target_base`, keeping host `base_commit` and `guest_base_commit` aligned
/// whenever a non-empty delta is applied cleanly (`W2`).
#[must_use]
pub fn evaluate_sync_commit_advance(
    current_base: &str,
    target_base: &str,
    delta_empty: bool,
    apply_exit_code: i32,
    has_new_guest_base: bool,
) -> WorktreeSyncAction {
    if current_base == target_base {
        return WorktreeSyncAction::AlreadyUpToDate;
    }
    if delta_empty {
        return WorktreeSyncAction::AdvanceBaseOnly;
    }
    if apply_exit_code != 0 {
        return WorktreeSyncAction::Conflict;
    }
    WorktreeSyncAction::CommitSync {
        advance_guest_base: has_new_guest_base,
    }
}

/// Declarative target returned by [`resolve_worktree_rollback_target`]
/// (`WorkspacePatchAndSync.tla` `W3_HostDeltaPreserved`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorktreeRollbackTarget<'a> {
    RestoreVmCheckpoint,
    ClearStageKeepHostDelta,
    ResetToRef(&'a str),
}

/// Resolves the exact rollback target for a worktree:
/// - VM checkpoint rollback takes precedence when requested.
/// - `Staged` worktrees clear only `stage_dir`, preserving `host-delta.patch` (`W3`).
/// - Materialized worktrees reset to explicit ref, else previous step (`len >= 2`),
///   else `guest_base_commit`, else `"refs/mabox/base"`.
#[must_use]
pub fn resolve_worktree_rollback_target<'a>(
    state: PureWorktreeState,
    has_vm_checkpoint: bool,
    explicit_step_ref: Option<&'a str>,
    step_commits: &'a [&'a str],
    guest_base_commit: Option<&'a str>,
) -> WorktreeRollbackTarget<'a> {
    if has_vm_checkpoint {
        return WorktreeRollbackTarget::RestoreVmCheckpoint;
    }
    if matches!(state, PureWorktreeState::Staged) {
        return WorktreeRollbackTarget::ClearStageKeepHostDelta;
    }
    if let Some(explicit) = explicit_step_ref {
        return WorktreeRollbackTarget::ResetToRef(explicit);
    }
    if step_commits.len() >= 2 {
        return WorktreeRollbackTarget::ResetToRef(step_commits[step_commits.len() - 2]);
    }
    WorktreeRollbackTarget::ResetToRef(guest_base_commit.unwrap_or("refs/mabox/base"))
}

/// Merge transaction phase inside [`WorkspaceLifecycleState`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorktreeMergeTxPhase {
    #[default]
    Idle,
    SnapshotCaptured,
    AppliedPendingVerify,
}

/// Pure Sans-I/O worktree lifecycle state modeling `WorkspacePatchAndSync.tla`
/// invariants `W2_SyncPublishConsistency`, `W3_HostDeltaPreserved`, and
/// `W4_FailedMergeRolledBack`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct WorkspaceLifecycleState {
    pub phase: PureWorktreeState,
    pub base_commit_rev: u64,
    pub guest_base_rev: u64,
    pub host_delta_preserved: bool,
    pub merge_tx: WorktreeMergeTxPhase,
    pub worktree_dirty: bool,
}

impl WorkspaceLifecycleState {
    /// Creates a newly forked staged worktree anchored at revision `base_rev`.
    #[must_use]
    pub const fn staged(base_rev: u64) -> Self {
        Self {
            phase: PureWorktreeState::Staged,
            base_commit_rev: base_rev,
            guest_base_rev: base_rev,
            host_delta_preserved: true,
            merge_tx: WorktreeMergeTxPhase::Idle,
            worktree_dirty: false,
        }
    }
}

/// Input event driving [`WorkspaceLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WorkspaceLifecycleEvent {
    Materialize,
    SyncCommit { next_rev: u64 },
    Publish,
    RollbackStaged,
    BeginMergeSnapshot,
    ApplyMergePatch { succeeded: bool, verify: bool },
    FinishMergeVerify { passed: bool },
}

/// Declarative shell effect emitted by [`WorkspaceLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceLifecycleEffect {
    MaterializedSandbox,
    SyncedBaseAndGuestBase { rev: u64 },
    PublishedClean,
    ClearedStagePreservingHostDelta,
    CapturedMergeSnapshot,
    RestoredMergeSnapshot,
    RunMergeVerifyCommand,
    CommittedMergeStep,
}

/// Deterministic rejection returned by [`WorkspaceLifecycleFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceLifecycleError {
    InvalidPhase,
    MergeInProgress,
    NoMergeSnapshot,
    NoPendingVerify,
    NonMonotonicSyncRevision,
}

/// Pure Sans-I/O worktree sync/publish/rollback/merge state machine
/// (`WorkspacePatchAndSync.tla` `W2`, `W3`, `W4`).
pub struct WorkspaceLifecycleFsm;

impl PureStateMachine for WorkspaceLifecycleFsm {
    type State = WorkspaceLifecycleState;
    type Event = WorkspaceLifecycleEvent;
    type Effect = WorkspaceLifecycleEffect;
    type Error = WorkspaceLifecycleError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match *event {
            WorkspaceLifecycleEvent::Materialize => {
                if next.merge_tx != WorktreeMergeTxPhase::Idle {
                    return Err(WorkspaceLifecycleError::MergeInProgress);
                }
                if next.phase != PureWorktreeState::Staged {
                    return Err(WorkspaceLifecycleError::InvalidPhase);
                }
                next.phase = PureWorktreeState::Running;
                WorkspaceLifecycleEffect::MaterializedSandbox
            }
            WorkspaceLifecycleEvent::SyncCommit { next_rev } => {
                if next.merge_tx != WorktreeMergeTxPhase::Idle {
                    return Err(WorkspaceLifecycleError::MergeInProgress);
                }
                if next.phase != PureWorktreeState::Running {
                    return Err(WorkspaceLifecycleError::InvalidPhase);
                }
                if next_rev <= next.base_commit_rev {
                    return Err(WorkspaceLifecycleError::NonMonotonicSyncRevision);
                }
                next.base_commit_rev = next_rev;
                next.guest_base_rev = next_rev;
                WorkspaceLifecycleEffect::SyncedBaseAndGuestBase { rev: next_rev }
            }
            WorkspaceLifecycleEvent::Publish => {
                if next.merge_tx != WorktreeMergeTxPhase::Idle {
                    return Err(WorkspaceLifecycleError::MergeInProgress);
                }
                WorkspaceLifecycleEffect::PublishedClean
            }
            WorkspaceLifecycleEvent::RollbackStaged => {
                if next.merge_tx != WorktreeMergeTxPhase::Idle {
                    return Err(WorkspaceLifecycleError::MergeInProgress);
                }
                if next.phase != PureWorktreeState::Staged {
                    return Err(WorkspaceLifecycleError::InvalidPhase);
                }
                next.host_delta_preserved = true;
                WorkspaceLifecycleEffect::ClearedStagePreservingHostDelta
            }
            WorkspaceLifecycleEvent::BeginMergeSnapshot => {
                if next.merge_tx != WorktreeMergeTxPhase::Idle {
                    return Err(WorkspaceLifecycleError::MergeInProgress);
                }
                if next.phase != PureWorktreeState::Running {
                    return Err(WorkspaceLifecycleError::InvalidPhase);
                }
                next.merge_tx = WorktreeMergeTxPhase::SnapshotCaptured;
                WorkspaceLifecycleEffect::CapturedMergeSnapshot
            }
            WorkspaceLifecycleEvent::ApplyMergePatch { succeeded, verify } => {
                if next.merge_tx != WorktreeMergeTxPhase::SnapshotCaptured {
                    return Err(WorkspaceLifecycleError::NoMergeSnapshot);
                }
                if !succeeded {
                    next.merge_tx = WorktreeMergeTxPhase::Idle;
                    next.worktree_dirty = false;
                    WorkspaceLifecycleEffect::RestoredMergeSnapshot
                } else if verify {
                    next.merge_tx = WorktreeMergeTxPhase::AppliedPendingVerify;
                    next.worktree_dirty = true;
                    WorkspaceLifecycleEffect::RunMergeVerifyCommand
                } else {
                    next.merge_tx = WorktreeMergeTxPhase::Idle;
                    next.worktree_dirty = false;
                    WorkspaceLifecycleEffect::CommittedMergeStep
                }
            }
            WorkspaceLifecycleEvent::FinishMergeVerify { passed } => {
                if next.merge_tx != WorktreeMergeTxPhase::AppliedPendingVerify {
                    return Err(WorkspaceLifecycleError::NoPendingVerify);
                }
                next.merge_tx = WorktreeMergeTxPhase::Idle;
                next.worktree_dirty = false;
                if passed {
                    WorkspaceLifecycleEffect::CommittedMergeStep
                } else {
                    WorkspaceLifecycleEffect::RestoredMergeSnapshot
                }
            }
        };
        Ok(StepOutcome {
            state: next,
            effects: vec![effect],
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.base_commit_rev != state.guest_base_rev {
            return Err("W2_SyncPublishConsistency");
        }
        if !state.host_delta_preserved {
            return Err("W3_HostDeltaPreserved");
        }
        if state.merge_tx == WorktreeMergeTxPhase::Idle && state.worktree_dirty {
            return Err("W4_FailedMergeRolledBack");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// OCI Layer Symlink Containment & Digest Pin Verification (`W5`, `INV-SEC6`)
// ---------------------------------------------------------------------------

/// One normalized step in the OCI layer symlink-containment walk queue.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum OciPathStep<S = String> {
    Parent,
    Normal(S),
}

/// Fail-closed containment error returned by [`OciPathContainmentFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum OciContainmentError {
    EscapesRootfs,
    SymlinkDepthExceeded,
    AbsoluteSymlinkEscape,
    PendingProbeRequired,
    UnexpectedProbeResponse,
}

/// Pure Sans-I/O symlink-traversal containment state embedded in
/// `mabox-oci/src/unpack.rs::verify_symlink_containment`
/// (`WorkspacePatchAndSync.tla` `W5_OciUnpackAndPinSafety`, `INV-SEC6`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OciContainmentState<S = String> {
    pub queue: VecDeque<OciPathStep<S>>,
    pub current: Vec<S>,
    pub depth: usize,
    pub max_depth: usize,
    pub pending_probe: bool,
    pub finished: bool,
}

impl<S> OciContainmentState<S> {
    /// Initializes a containment walker for `steps` with symlink expansion cap `max_depth`.
    #[must_use]
    pub fn new(steps: VecDeque<OciPathStep<S>>, max_depth: usize) -> Self {
        let finished = steps.is_empty();
        Self {
            queue: steps,
            current: Vec::new(),
            depth: 0,
            max_depth,
            pending_probe: false,
            finished,
        }
    }

    /// Verifies symlink-depth bound and walk-queue completion invariants.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on state corruption.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.depth > self.max_depth {
            return Err("SymlinkDepthBounded");
        }
        if self.finished && (!self.queue.is_empty() || self.pending_probe) {
            return Err("FinishedQueueEmpty");
        }
        if self.pending_probe && self.current.is_empty() {
            return Err("PendingProbeHasNonEmptyCurrent");
        }
        Ok(())
    }
}

/// Input event driving [`OciPathContainmentFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum OciContainmentEvent<S = String> {
    /// Pop the next path component from the traversal queue.
    Advance,
    /// Host `symlink_metadata` probe confirmed `current` is NOT a symlink.
    ProbeNotSymlink,
    /// Host `read_link` probe observed a symlink at `current`.
    ProbeSymlink {
        is_absolute: bool,
        target_steps: Vec<OciPathStep<S>>,
    },
}

/// Declarative shell effect emitted by [`OciPathContainmentFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OciContainmentEffect {
    ProbeCurrentPath,
    ContainmentVerified,
}

/// Pure Sans-I/O OCI rootfs symlink-containment state machine (`W5`, `INV-SEC6`).
pub struct OciPathContainmentFsm<S = String>(std::marker::PhantomData<S>);

impl<S> PureStateMachine for OciPathContainmentFsm<S>
where
    S: Clone + Eq + Ord + std::hash::Hash + std::fmt::Debug,
{
    type State = OciContainmentState<S>;
    type Event = OciContainmentEvent<S>;
    type Effect = OciContainmentEffect;
    type Error = OciContainmentError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match event {
            OciContainmentEvent::Advance => {
                if next.pending_probe {
                    return Err(OciContainmentError::PendingProbeRequired);
                }
                if next.finished {
                    effects.push(OciContainmentEffect::ContainmentVerified);
                } else {
                    match next.queue.pop_front() {
                        None => {
                            next.finished = true;
                            effects.push(OciContainmentEffect::ContainmentVerified);
                        }
                        Some(OciPathStep::Parent) => {
                            if next.current.pop().is_none() {
                                return Err(OciContainmentError::EscapesRootfs);
                            }
                            if next.queue.is_empty() {
                                next.finished = true;
                                effects.push(OciContainmentEffect::ContainmentVerified);
                            }
                        }
                        Some(OciPathStep::Normal(seg)) => {
                            next.current.push(seg);
                            next.pending_probe = true;
                            effects.push(OciContainmentEffect::ProbeCurrentPath);
                        }
                    }
                }
            }
            OciContainmentEvent::ProbeNotSymlink => {
                if !next.pending_probe {
                    return Err(OciContainmentError::UnexpectedProbeResponse);
                }
                next.pending_probe = false;
                if next.queue.is_empty() {
                    next.finished = true;
                    effects.push(OciContainmentEffect::ContainmentVerified);
                }
            }
            OciContainmentEvent::ProbeSymlink {
                is_absolute,
                target_steps,
            } => {
                if !next.pending_probe {
                    return Err(OciContainmentError::UnexpectedProbeResponse);
                }
                let next_depth = next.depth.saturating_add(1);
                if next_depth > next.max_depth {
                    return Err(OciContainmentError::SymlinkDepthExceeded);
                }
                if *is_absolute {
                    return Err(OciContainmentError::AbsoluteSymlinkEscape);
                }
                next.depth = next_depth;
                next.pending_probe = false;
                let _ = next.current.pop();
                for step in target_steps.iter().rev() {
                    next.queue.push_front(step.clone());
                }
                if next.queue.is_empty() {
                    next.finished = true;
                    effects.push(OciContainmentEffect::ContainmentVerified);
                }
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

/// Fail-closed digest validation error (`W5_OciUnpackAndPinSafety`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum OciDigestError {
    MissingSha256Prefix,
    InvalidSha256Hex,
    DigestMismatch,
}

/// Validates that `digest` has the canonical `"sha256:<64 hex chars>"` format
/// and returns its 64-character hex payload.
///
/// # Errors
///
/// Returns [`OciDigestError::MissingSha256Prefix`] or [`OciDigestError::InvalidSha256Hex`].
pub fn validate_oci_sha256_digest(digest: &str) -> Result<&str, OciDigestError> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or(OciDigestError::MissingSha256Prefix)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OciDigestError::InvalidSha256Hex);
    }
    Ok(hex)
}

/// Verifies that an observed `actual` digest matches an `expected` pinned
/// digest (`W5_OciUnpackAndPinSafety`), rejecting malformed or mismatched digests.
///
/// # Errors
///
/// Returns [`OciDigestError`] on malformed format or digest mismatch.
pub fn verify_oci_digest_match(expected: &str, actual: &str) -> Result<(), OciDigestError> {
    let _ = validate_oci_sha256_digest(expected)?;
    let _ = validate_oci_sha256_digest(actual)?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(OciDigestError::DigestMismatch);
    }
    Ok(())
}

/// Seed packing strategy selected for cold `base.ext4` construction (`INV-S33`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum BaseDiskSeedStrategy {
    /// Offline host `mke2fs -d` population (zero `VirtioFS` file copies).
    HostMke2fsPrepacked,
    /// Single-pass parallel host `seed.tar` unpacked inside the builder VM.
    SeedTar,
}

/// Pure strategy selector choosing between offline host `mke2fs -d` and
/// single-stream `seed.tar`.
#[must_use]
pub const fn select_base_disk_seed_strategy(
    host_mke2fs_available: bool,
    host_mke2fs_disabled: bool,
) -> BaseDiskSeedStrategy {
    if host_mke2fs_available && !host_mke2fs_disabled {
        BaseDiskSeedStrategy::HostMke2fsPrepacked
    } else {
        BaseDiskSeedStrategy::SeedTar
    }
}

/// Pure classifier identifying temporary staging artifacts under `base-disk/`
/// that are strictly owned by an in-flight build and safe to reap once the
/// exclusive OS `flock` on `base.lock` is held (`INV-S33`).
#[must_use]
pub fn is_base_disk_orphan_name(name: &str) -> bool {
    name.starts_with("base.staging-")
        || name.starts_with("clean-src-")
        || name.starts_with(".staging-clean-src-")
        || name.starts_with("seed-src-")
        || name.starts_with(".staging-seed-src-")
        || name.starts_with("delta-")
        || name.contains(".tmp.")
}

/// Pure classifier matching ephemeral `base-init` / `base-sync` builder
/// sandboxes owned by `short_repo` (never matching live user worktree sandboxes
/// or builder sandboxes for other repositories).
#[must_use]
pub fn is_orphan_base_builder_sandbox(sandbox_id: &str, short_repo: &str) -> bool {
    let Some(rest) = sandbox_id.strip_prefix("wt-") else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(short_repo) else {
        return false;
    };
    rest.starts_with("-base-init-") || rest.starts_with("-base-sync-")
}

/// Orphan recovery state observed under `base-disk/` (`INV-S33`, `INV-L20`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum BaseDiskOrphanState {
    Clean,
    StagingOnly,
    VmOnly,
    VmAndStaging,
}

/// Durable publication state of `base.ext4` + `base-meta.json`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum BaseDiskPublishState {
    Unpublished,
    Published,
}

/// Exclusive OS-`flock` lifecycle stage for `base.ext4` construction (`INV-S33`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum BaseDiskBuildStage {
    Unlocked,
    Locked,
    Staged { strategy: BaseDiskSeedStrategy },
    Validated { strategy: BaseDiskSeedStrategy },
}

/// Pure Sans-I/O state mirroring `formal/ilvm/base_disk_lifecycle.ilvm`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct BaseDiskLifecycleState {
    pub stage: BaseDiskBuildStage,
    pub orphans: BaseDiskOrphanState,
    pub published: BaseDiskPublishState,
}

impl Default for BaseDiskLifecycleState {
    fn default() -> Self {
        Self {
            stage: BaseDiskBuildStage::Unlocked,
            orphans: BaseDiskOrphanState::Clean,
            published: BaseDiskPublishState::Unpublished,
        }
    }
}

/// Events driving [`BaseDiskLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum BaseDiskLifecycleEvent {
    AcquireLock,
    DestroyOrphanBuilderVm,
    SweepOrphanStaging,
    StageSeed(BaseDiskSeedStrategy),
    ValidateBuilderOutput,
    AtomicPublish,
    ReleaseLock,
    AbortStagedCleanly,
    SigkillCallerMidBuild,
}

/// Pure effects emitted by [`BaseDiskLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BaseDiskLifecycleEffect {
    FlockAcquired,
    OrphanBuilderVmDestroyed,
    OrphanStagingSwept,
    SeedStaged(BaseDiskSeedStrategy),
    SuperblockValidated,
    BaseDiskPublished,
    FlockReleased,
    OrphansLeftForNextHolder,
}

/// Fail-closed rejections returned by [`BaseDiskLifecycleFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum BaseDiskLifecycleError {
    LockAlreadyHeld,
    LockRequired,
    OrphanVmStillRunning,
    OrphansMustBeSweptFirst,
    NoOrphanVmPresent,
    NoOrphanStagingPresent,
    InvalidStageTransition,
}

/// Pure Sans-I/O state machine enforcing `INV-S33` and `INV-L20`
/// (`formal/ilvm/base_disk_lifecycle.ilvm`).
pub struct BaseDiskLifecycleFsm;

impl PureStateMachine for BaseDiskLifecycleFsm {
    type State = BaseDiskLifecycleState;
    type Event = BaseDiskLifecycleEvent;
    type Effect = BaseDiskLifecycleEffect;
    type Error = BaseDiskLifecycleError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        let effect = match *event {
            BaseDiskLifecycleEvent::AcquireLock => {
                if state.stage != BaseDiskBuildStage::Unlocked {
                    return Err(BaseDiskLifecycleError::LockAlreadyHeld);
                }
                next.stage = BaseDiskBuildStage::Locked;
                BaseDiskLifecycleEffect::FlockAcquired
            }
            BaseDiskLifecycleEvent::DestroyOrphanBuilderVm => {
                if state.stage != BaseDiskBuildStage::Locked {
                    return Err(BaseDiskLifecycleError::LockRequired);
                }
                next.orphans = match state.orphans {
                    BaseDiskOrphanState::VmAndStaging => BaseDiskOrphanState::StagingOnly,
                    BaseDiskOrphanState::VmOnly => BaseDiskOrphanState::Clean,
                    BaseDiskOrphanState::Clean | BaseDiskOrphanState::StagingOnly => {
                        return Err(BaseDiskLifecycleError::NoOrphanVmPresent);
                    }
                };
                BaseDiskLifecycleEffect::OrphanBuilderVmDestroyed
            }
            BaseDiskLifecycleEvent::SweepOrphanStaging => {
                if state.stage != BaseDiskBuildStage::Locked {
                    return Err(BaseDiskLifecycleError::LockRequired);
                }
                match state.orphans {
                    BaseDiskOrphanState::StagingOnly => {
                        next.orphans = BaseDiskOrphanState::Clean;
                        BaseDiskLifecycleEffect::OrphanStagingSwept
                    }
                    BaseDiskOrphanState::VmOnly | BaseDiskOrphanState::VmAndStaging => {
                        return Err(BaseDiskLifecycleError::OrphanVmStillRunning);
                    }
                    BaseDiskOrphanState::Clean => {
                        return Err(BaseDiskLifecycleError::NoOrphanStagingPresent);
                    }
                }
            }
            BaseDiskLifecycleEvent::StageSeed(strategy) => {
                if state.stage != BaseDiskBuildStage::Locked {
                    return Err(BaseDiskLifecycleError::LockRequired);
                }
                if state.orphans != BaseDiskOrphanState::Clean {
                    return Err(BaseDiskLifecycleError::OrphansMustBeSweptFirst);
                }
                next.stage = BaseDiskBuildStage::Staged { strategy };
                BaseDiskLifecycleEffect::SeedStaged(strategy)
            }
            BaseDiskLifecycleEvent::ValidateBuilderOutput => {
                let BaseDiskBuildStage::Staged { strategy } = state.stage else {
                    return Err(BaseDiskLifecycleError::InvalidStageTransition);
                };
                next.stage = BaseDiskBuildStage::Validated { strategy };
                BaseDiskLifecycleEffect::SuperblockValidated
            }
            BaseDiskLifecycleEvent::AtomicPublish => {
                if !matches!(state.stage, BaseDiskBuildStage::Validated { .. }) {
                    return Err(BaseDiskLifecycleError::InvalidStageTransition);
                }
                if state.orphans != BaseDiskOrphanState::Clean {
                    return Err(BaseDiskLifecycleError::OrphansMustBeSweptFirst);
                }
                next.stage = BaseDiskBuildStage::Locked;
                next.published = BaseDiskPublishState::Published;
                BaseDiskLifecycleEffect::BaseDiskPublished
            }
            BaseDiskLifecycleEvent::ReleaseLock => {
                if state.stage != BaseDiskBuildStage::Locked {
                    return Err(BaseDiskLifecycleError::InvalidStageTransition);
                }
                if state.orphans != BaseDiskOrphanState::Clean {
                    return Err(BaseDiskLifecycleError::OrphansMustBeSweptFirst);
                }
                next.stage = BaseDiskBuildStage::Unlocked;
                BaseDiskLifecycleEffect::FlockReleased
            }
            BaseDiskLifecycleEvent::AbortStagedCleanly => {
                if !matches!(
                    state.stage,
                    BaseDiskBuildStage::Staged { .. } | BaseDiskBuildStage::Validated { .. }
                ) {
                    return Err(BaseDiskLifecycleError::InvalidStageTransition);
                }
                next.stage = BaseDiskBuildStage::Unlocked;
                BaseDiskLifecycleEffect::FlockReleased
            }
            BaseDiskLifecycleEvent::SigkillCallerMidBuild => match state.stage {
                BaseDiskBuildStage::Staged { .. } => {
                    next.stage = BaseDiskBuildStage::Unlocked;
                    next.orphans = BaseDiskOrphanState::VmAndStaging;
                    BaseDiskLifecycleEffect::OrphansLeftForNextHolder
                }
                BaseDiskBuildStage::Validated { .. } => {
                    next.stage = BaseDiskBuildStage::Unlocked;
                    next.orphans = BaseDiskOrphanState::StagingOnly;
                    BaseDiskLifecycleEffect::OrphansLeftForNextHolder
                }
                BaseDiskBuildStage::Unlocked | BaseDiskBuildStage::Locked => {
                    return Err(BaseDiskLifecycleError::InvalidStageTransition);
                }
            },
        };
        Ok(StepOutcome {
            state: next,
            effects: vec![effect],
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if matches!(
            state.stage,
            BaseDiskBuildStage::Staged { .. } | BaseDiskBuildStage::Validated { .. }
        ) && state.orphans != BaseDiskOrphanState::Clean
        {
            return Err("INV-S33:NoStagingWhileOrphansPresent");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_patch_hunk_fsm_and_anti_vacuity() {
        let initial = PatchHunkState::outside();
        let report = bfs_verify::<PatchHunkFsm, _>(
            initial,
            |_s| {
                vec![
                    PatchHunkEvent::EnterHunk {
                        old_len: 0,
                        new_len: 0,
                    },
                    PatchHunkEvent::EnterHunk {
                        old_len: 0,
                        new_len: 2,
                    },
                    PatchHunkEvent::EnterHunk {
                        old_len: 2,
                        new_len: 0,
                    },
                    PatchHunkEvent::EnterHunk {
                        old_len: 2,
                        new_len: 2,
                    },
                    PatchHunkEvent::HunkNoNewlineMarker,
                    PatchHunkEvent::HunkAddedLine,
                    PatchHunkEvent::HunkDeletedLine,
                    PatchHunkEvent::HunkContextLine,
                    PatchHunkEvent::HunkMalformedLine,
                    PatchHunkEvent::ResetForBinaryPatch,
                    PatchHunkEvent::EndOfPatch,
                ]
            },
            500,
        )
        .expect("PatchHunkFsm must preserve HunkFlagMatchesRemainingLines across all states");
        assert!(!report.truncated);
        assert!(report.states_explored >= 9);

        // Line classification checks.
        assert_eq!(
            classify_hunk_line("\\ No newline at end of file"),
            PatchHunkEvent::HunkNoNewlineMarker
        );
        assert_eq!(classify_hunk_line("+added"), PatchHunkEvent::HunkAddedLine);
        assert_eq!(
            classify_hunk_line("-deleted"),
            PatchHunkEvent::HunkDeletedLine
        );
        assert_eq!(
            classify_hunk_line(" context"),
            PatchHunkEvent::HunkContextLine
        );
        assert_eq!(classify_hunk_line(""), PatchHunkEvent::HunkContextLine);
        assert_eq!(
            classify_hunk_line("diff --git a/x b/x"),
            PatchHunkEvent::HunkMalformedLine
        );

        // Outside-of-hunk rejections.
        for ev in [
            PatchHunkEvent::HunkNoNewlineMarker,
            PatchHunkEvent::HunkAddedLine,
            PatchHunkEvent::HunkDeletedLine,
            PatchHunkEvent::HunkContextLine,
            PatchHunkEvent::HunkMalformedLine,
        ] {
            assert_eq!(
                PatchHunkFsm::step(&initial, &ev),
                Err(PatchHunkError::NotInHunk)
            );
        }
        assert_eq!(
            PatchHunkFsm::step(&initial, &PatchHunkEvent::ResetForBinaryPatch)
                .unwrap()
                .state,
            initial
        );
        assert_eq!(
            PatchHunkFsm::step(&initial, &PatchHunkEvent::EndOfPatch)
                .unwrap()
                .state,
            initial
        );

        // Zero-length hunk stays outside; (1, 2) hunk exits cleanly only after exact counts.
        let zero = PatchHunkFsm::step(
            &initial,
            &PatchHunkEvent::EnterHunk {
                old_len: 0,
                new_len: 0,
            },
        )
        .unwrap()
        .state;
        assert!(!zero.in_hunk);

        let h1 = PatchHunkFsm::step(
            &initial,
            &PatchHunkEvent::EnterHunk {
                old_len: 1,
                new_len: 2,
            },
        )
        .unwrap()
        .state;
        assert!(h1.in_hunk);
        assert_eq!(
            PatchHunkFsm::step(
                &h1,
                &PatchHunkEvent::EnterHunk {
                    old_len: 1,
                    new_len: 1,
                }
            ),
            Err(PatchHunkError::NestedHunk)
        );
        assert_eq!(
            PatchHunkFsm::step(&h1, &PatchHunkEvent::ResetForBinaryPatch),
            Err(PatchHunkError::NestedHunk)
        );
        assert_eq!(
            PatchHunkFsm::step(&h1, &PatchHunkEvent::EndOfPatch),
            Err(PatchHunkError::TruncatedHunk {
                old_rem: 1,
                new_rem: 2,
            })
        );
        assert_eq!(
            PatchHunkFsm::step(&h1, &PatchHunkEvent::HunkMalformedLine),
            Err(PatchHunkError::MalformedLineInHunk {
                old_rem: 1,
                new_rem: 2,
            })
        );

        // Context line decrements both (1,2) -> (0,1); stays in_hunk.
        let h2 = PatchHunkFsm::step(&h1, &PatchHunkEvent::HunkContextLine)
            .unwrap()
            .state;
        assert!(h2.in_hunk);
        assert_eq!((h2.old_rem, h2.new_rem), (0, 1));
        assert_eq!(
            PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkDeletedLine),
            Err(PatchHunkError::UnexpectedDeletedLine)
        );
        assert_eq!(
            PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkContextLine),
            Err(PatchHunkError::UnexpectedContextLine)
        );
        // No-newline marker leaves state unchanged.
        assert_eq!(
            PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkNoNewlineMarker)
                .unwrap()
                .state,
            h2
        );
        // Final added line decrements (0,1) -> (0,0) and exits hunk immediately!
        let h3 = PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkAddedLine).unwrap();
        assert!(!h3.state.in_hunk);
        assert_eq!(h3.effects, vec![PatchHunkEffect::RecordInsertion]);

        // Delete-only hunk (1, 0) rejects Added and Context, exits on Deleted.
        let del_only = PatchHunkFsm::step(
            &initial,
            &PatchHunkEvent::EnterHunk {
                old_len: 1,
                new_len: 0,
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            PatchHunkFsm::step(&del_only, &PatchHunkEvent::HunkAddedLine),
            Err(PatchHunkError::UnexpectedAddedLine)
        );
        assert_eq!(
            PatchHunkFsm::step(&del_only, &PatchHunkEvent::HunkContextLine),
            Err(PatchHunkError::UnexpectedContextLine)
        );
        let del_done = PatchHunkFsm::step(&del_only, &PatchHunkEvent::HunkDeletedLine).unwrap();
        assert!(!del_done.state.in_hunk);
        assert_eq!(del_done.effects, vec![PatchHunkEffect::RecordDeletion]);

        // Anti-vacuity checks on HunkFlagMatchesRemainingLines.
        assert_eq!(
            PatchHunkFsm::check_invariants(&PatchHunkState {
                in_hunk: true,
                old_rem: 0,
                new_rem: 0,
            }),
            Err("HunkFlagMatchesRemainingLines")
        );
        assert_eq!(
            PatchHunkFsm::check_invariants(&PatchHunkState {
                in_hunk: false,
                old_rem: 1,
                new_rem: 0,
            }),
            Err("HunkFlagMatchesRemainingLines")
        );
        assert_eq!(
            PatchHunkFsm::check_invariants(&PatchHunkState {
                in_hunk: false,
                old_rem: 0,
                new_rem: 1,
            }),
            Err("HunkFlagMatchesRemainingLines")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn workspace_remove_merge_sync_and_rollback_guards_cover_all_cases() {
        // Remove guard: fail closed on dirty or verify failure unless force or Orphaned.
        assert_eq!(
            evaluate_worktree_remove_guard(
                PureWorktreeState::Running,
                true,
                WorktreeDirtyCheck::Dirty
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_worktree_remove_guard(
                PureWorktreeState::Orphaned,
                false,
                WorktreeDirtyCheck::VerifyFailed
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_worktree_remove_guard(
                PureWorktreeState::Staged,
                false,
                WorktreeDirtyCheck::Clean
            ),
            Ok(())
        );
        assert_eq!(
            evaluate_worktree_remove_guard(
                PureWorktreeState::Staged,
                false,
                WorktreeDirtyCheck::Dirty
            ),
            Err(WorktreeRemoveError::UnpublishedChanges)
        );
        assert_eq!(
            evaluate_worktree_remove_guard(
                PureWorktreeState::Paused,
                false,
                WorktreeDirtyCheck::VerifyFailed
            ),
            Err(WorktreeRemoveError::UnableToVerifyClean)
        );

        // Merge apply outcome (W4).
        assert_eq!(
            evaluate_merge_apply_outcome(1, true, Some(0)),
            WorktreeMergeAction::RestoreSnapshotAndConflict
        );
        assert_eq!(
            evaluate_merge_apply_outcome(0, true, Some(2)),
            WorktreeMergeAction::RestoreSnapshotAndVerifyFailed
        );
        assert_eq!(
            evaluate_merge_apply_outcome(0, true, Some(0)),
            WorktreeMergeAction::StepAndCommitClean
        );
        assert_eq!(
            evaluate_merge_apply_outcome(0, true, None),
            WorktreeMergeAction::StepAndCommitClean
        );
        assert_eq!(
            evaluate_merge_apply_outcome(0, false, Some(2)),
            WorktreeMergeAction::RecordInlineCommitClean
        );

        // Sync commit advance (W2).
        assert_eq!(
            evaluate_sync_commit_advance("c1", "c1", false, 0, true),
            WorktreeSyncAction::AlreadyUpToDate
        );
        assert_eq!(
            evaluate_sync_commit_advance("c1", "c2", true, 1, false),
            WorktreeSyncAction::AdvanceBaseOnly
        );
        assert_eq!(
            evaluate_sync_commit_advance("c1", "c2", false, 1, true),
            WorktreeSyncAction::Conflict
        );
        assert_eq!(
            evaluate_sync_commit_advance("c1", "c2", false, 0, true),
            WorktreeSyncAction::CommitSync {
                advance_guest_base: true
            }
        );
        assert_eq!(
            evaluate_sync_commit_advance("c1", "c2", false, 0, false),
            WorktreeSyncAction::CommitSync {
                advance_guest_base: false
            }
        );

        // Rollback target resolution (W3).
        assert_eq!(
            resolve_worktree_rollback_target(
                PureWorktreeState::Staged,
                true,
                Some("abc"),
                &["s1", "s2"],
                Some("gb")
            ),
            WorktreeRollbackTarget::RestoreVmCheckpoint
        );
        assert_eq!(
            resolve_worktree_rollback_target(
                PureWorktreeState::Staged,
                false,
                Some("abc"),
                &["s1", "s2"],
                Some("gb")
            ),
            WorktreeRollbackTarget::ClearStageKeepHostDelta
        );
        assert_eq!(
            resolve_worktree_rollback_target(
                PureWorktreeState::Running,
                false,
                Some("explicit"),
                &["s1", "s2"],
                Some("gb")
            ),
            WorktreeRollbackTarget::ResetToRef("explicit")
        );
        assert_eq!(
            resolve_worktree_rollback_target(
                PureWorktreeState::Running,
                false,
                None,
                &["s1", "s2"],
                Some("gb")
            ),
            WorktreeRollbackTarget::ResetToRef("s1")
        );
        assert_eq!(
            resolve_worktree_rollback_target(
                PureWorktreeState::Running,
                false,
                None,
                &["s1"],
                Some("gb")
            ),
            WorktreeRollbackTarget::ResetToRef("gb")
        );
        assert_eq!(
            resolve_worktree_rollback_target(PureWorktreeState::Running, false, None, &[], None),
            WorktreeRollbackTarget::ResetToRef("refs/mabox/base")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_workspace_lifecycle_fsm_and_anti_vacuity() {
        let initial = WorkspaceLifecycleState::staged(1);
        let report = bfs_verify::<WorkspaceLifecycleFsm, _>(
            initial,
            |s| {
                let mut evs = vec![
                    WorkspaceLifecycleEvent::Materialize,
                    WorkspaceLifecycleEvent::Publish,
                    WorkspaceLifecycleEvent::RollbackStaged,
                    WorkspaceLifecycleEvent::BeginMergeSnapshot,
                    WorkspaceLifecycleEvent::ApplyMergePatch {
                        succeeded: false,
                        verify: true,
                    },
                    WorkspaceLifecycleEvent::ApplyMergePatch {
                        succeeded: true,
                        verify: false,
                    },
                    WorkspaceLifecycleEvent::ApplyMergePatch {
                        succeeded: true,
                        verify: true,
                    },
                    WorkspaceLifecycleEvent::FinishMergeVerify { passed: true },
                    WorkspaceLifecycleEvent::FinishMergeVerify { passed: false },
                    WorkspaceLifecycleEvent::SyncCommit {
                        next_rev: s.base_commit_rev,
                    },
                ];
                if s.base_commit_rev < 3 {
                    evs.push(WorkspaceLifecycleEvent::SyncCommit {
                        next_rev: s.base_commit_rev + 1,
                    });
                }
                evs
            },
            256,
        )
        .expect("WorkspaceLifecycleFsm must preserve W2, W3, W4 across all reachable states");
        assert!(!report.truncated);
        assert!(report.states_explored >= 9);

        // Direct transitions & error paths.
        assert_eq!(
            WorkspaceLifecycleFsm::step(&initial, &WorkspaceLifecycleEvent::RollbackStaged)
                .unwrap()
                .effects,
            vec![WorkspaceLifecycleEffect::ClearedStagePreservingHostDelta]
        );
        assert_eq!(
            WorkspaceLifecycleFsm::step(&initial, &WorkspaceLifecycleEvent::BeginMergeSnapshot),
            Err(WorkspaceLifecycleError::InvalidPhase)
        );
        assert_eq!(
            WorkspaceLifecycleFsm::step(
                &initial,
                &WorkspaceLifecycleEvent::SyncCommit { next_rev: 2 }
            ),
            Err(WorkspaceLifecycleError::InvalidPhase)
        );
        let running = WorkspaceLifecycleFsm::step(&initial, &WorkspaceLifecycleEvent::Materialize)
            .unwrap()
            .state;
        assert_eq!(
            WorkspaceLifecycleFsm::step(&running, &WorkspaceLifecycleEvent::Materialize),
            Err(WorkspaceLifecycleError::InvalidPhase)
        );
        assert_eq!(
            WorkspaceLifecycleFsm::step(&running, &WorkspaceLifecycleEvent::RollbackStaged),
            Err(WorkspaceLifecycleError::InvalidPhase)
        );
        assert_eq!(
            WorkspaceLifecycleFsm::step(
                &running,
                &WorkspaceLifecycleEvent::SyncCommit { next_rev: 1 }
            ),
            Err(WorkspaceLifecycleError::NonMonotonicSyncRevision)
        );
        let synced = WorkspaceLifecycleFsm::step(
            &running,
            &WorkspaceLifecycleEvent::SyncCommit { next_rev: 2 },
        )
        .unwrap();
        assert_eq!(
            synced.effects,
            vec![WorkspaceLifecycleEffect::SyncedBaseAndGuestBase { rev: 2 }]
        );
        assert_eq!(
            WorkspaceLifecycleFsm::step(&synced.state, &WorkspaceLifecycleEvent::Publish)
                .unwrap()
                .effects,
            vec![WorkspaceLifecycleEffect::PublishedClean]
        );

        let snap = WorkspaceLifecycleFsm::step(
            &synced.state,
            &WorkspaceLifecycleEvent::BeginMergeSnapshot,
        )
        .unwrap()
        .state;
        // While merge transaction is open, concurrent lifecycle ops are rejected.
        for ev in [
            WorkspaceLifecycleEvent::Materialize,
            WorkspaceLifecycleEvent::SyncCommit { next_rev: 3 },
            WorkspaceLifecycleEvent::Publish,
            WorkspaceLifecycleEvent::RollbackStaged,
            WorkspaceLifecycleEvent::BeginMergeSnapshot,
        ] {
            assert_eq!(
                WorkspaceLifecycleFsm::step(&snap, &ev),
                Err(WorkspaceLifecycleError::MergeInProgress)
            );
        }
        assert_eq!(
            WorkspaceLifecycleFsm::step(
                &snap,
                &WorkspaceLifecycleEvent::FinishMergeVerify { passed: true }
            ),
            Err(WorkspaceLifecycleError::NoPendingVerify)
        );
        assert_eq!(
            WorkspaceLifecycleFsm::step(
                &synced.state,
                &WorkspaceLifecycleEvent::ApplyMergePatch {
                    succeeded: true,
                    verify: false
                }
            ),
            Err(WorkspaceLifecycleError::NoMergeSnapshot)
        );

        // Failed apply restores snapshot cleanly; verify pass/fail both return Idle & clean.
        let conflict = WorkspaceLifecycleFsm::step(
            &snap,
            &WorkspaceLifecycleEvent::ApplyMergePatch {
                succeeded: false,
                verify: true,
            },
        )
        .unwrap();
        assert_eq!(
            conflict.effects,
            vec![WorkspaceLifecycleEffect::RestoredMergeSnapshot]
        );
        assert!(!conflict.state.worktree_dirty);

        let inline_ok = WorkspaceLifecycleFsm::step(
            &snap,
            &WorkspaceLifecycleEvent::ApplyMergePatch {
                succeeded: true,
                verify: false,
            },
        )
        .unwrap();
        assert_eq!(
            inline_ok.effects,
            vec![WorkspaceLifecycleEffect::CommittedMergeStep]
        );

        let pending = WorkspaceLifecycleFsm::step(
            &snap,
            &WorkspaceLifecycleEvent::ApplyMergePatch {
                succeeded: true,
                verify: true,
            },
        )
        .unwrap();
        assert_eq!(
            pending.effects,
            vec![WorkspaceLifecycleEffect::RunMergeVerifyCommand]
        );
        assert!(pending.state.worktree_dirty);
        let verify_ok = WorkspaceLifecycleFsm::step(
            &pending.state,
            &WorkspaceLifecycleEvent::FinishMergeVerify { passed: true },
        )
        .unwrap();
        assert_eq!(
            verify_ok.effects,
            vec![WorkspaceLifecycleEffect::CommittedMergeStep]
        );
        let verify_fail = WorkspaceLifecycleFsm::step(
            &pending.state,
            &WorkspaceLifecycleEvent::FinishMergeVerify { passed: false },
        )
        .unwrap();
        assert_eq!(
            verify_fail.effects,
            vec![WorkspaceLifecycleEffect::RestoredMergeSnapshot]
        );
        assert!(!verify_fail.state.worktree_dirty);

        // Anti-vacuity checks on W2, W3, W4.
        let mut bad_w2 = synced.state;
        bad_w2.guest_base_rev = 1;
        assert_eq!(
            WorkspaceLifecycleFsm::check_invariants(&bad_w2),
            Err("W2_SyncPublishConsistency")
        );

        let mut bad_w3 = synced.state;
        bad_w3.host_delta_preserved = false;
        assert_eq!(
            WorkspaceLifecycleFsm::check_invariants(&bad_w3),
            Err("W3_HostDeltaPreserved")
        );

        let mut bad_w4 = synced.state;
        bad_w4.worktree_dirty = true;
        assert_eq!(
            WorkspaceLifecycleFsm::check_invariants(&bad_w4),
            Err("W4_FailedMergeRolledBack")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_oci_path_containment_and_digest_pin_safety() {
        let initial = OciContainmentState::new(
            VecDeque::from([OciPathStep::Normal(1_u8), OciPathStep::Normal(2_u8)]),
            2,
        );
        let report = bfs_verify::<OciPathContainmentFsm<u8>, _>(
            initial.clone(),
            |_s| {
                vec![
                    OciContainmentEvent::Advance,
                    OciContainmentEvent::ProbeNotSymlink,
                    OciContainmentEvent::ProbeSymlink {
                        is_absolute: true,
                        target_steps: vec![OciPathStep::Normal(9)],
                    },
                    OciContainmentEvent::ProbeSymlink {
                        is_absolute: false,
                        target_steps: vec![OciPathStep::Parent, OciPathStep::Normal(3)],
                    },
                    OciContainmentEvent::ProbeSymlink {
                        is_absolute: false,
                        target_steps: vec![OciPathStep::Normal(4)],
                    },
                    OciContainmentEvent::ProbeSymlink {
                        is_absolute: false,
                        target_steps: vec![],
                    },
                ]
            },
            256,
        )
        .expect("OciPathContainmentFsm must preserve depth and queue invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 10);

        // Empty initial queue is immediately finished and Advance is idempotent.
        let empty = OciContainmentState::<u8>::new(VecDeque::new(), 2);
        assert!(empty.finished);
        assert_eq!(
            OciPathContainmentFsm::step(&empty, &OciContainmentEvent::Advance)
                .unwrap()
                .effects,
            vec![OciContainmentEffect::ContainmentVerified]
        );
        assert_eq!(
            OciPathContainmentFsm::step(&empty, &OciContainmentEvent::ProbeNotSymlink),
            Err(OciContainmentError::UnexpectedProbeResponse)
        );
        assert_eq!(
            OciPathContainmentFsm::step(
                &empty,
                &OciContainmentEvent::ProbeSymlink {
                    is_absolute: false,
                    target_steps: vec![]
                }
            ),
            Err(OciContainmentError::UnexpectedProbeResponse)
        );

        // Escape via `..` past rootfs is rejected.
        let escape_init = OciContainmentState::new(VecDeque::from([OciPathStep::<u8>::Parent]), 2);
        assert_eq!(
            OciPathContainmentFsm::step(&escape_init, &OciContainmentEvent::Advance),
            Err(OciContainmentError::EscapesRootfs)
        );

        // Normal probe -> Advance blocked while probe pending -> absolute symlink rejected.
        let p1 = OciPathContainmentFsm::step(&initial, &OciContainmentEvent::Advance).unwrap();
        assert_eq!(p1.effects, vec![OciContainmentEffect::ProbeCurrentPath]);
        assert_eq!(
            OciPathContainmentFsm::step(&p1.state, &OciContainmentEvent::Advance),
            Err(OciContainmentError::PendingProbeRequired)
        );
        assert_eq!(
            OciPathContainmentFsm::step(
                &p1.state,
                &OciContainmentEvent::ProbeSymlink {
                    is_absolute: true,
                    target_steps: vec![OciPathStep::Normal(7)]
                }
            ),
            Err(OciContainmentError::AbsoluteSymlinkEscape)
        );

        // Relative symlink expansion preserves order and enforces max_depth.
        let sym1 = OciPathContainmentFsm::step(
            &p1.state,
            &OciContainmentEvent::ProbeSymlink {
                is_absolute: false,
                target_steps: vec![OciPathStep::Normal(5), OciPathStep::Parent],
            },
        )
        .unwrap()
        .state;
        assert_eq!(sym1.depth, 1);
        assert_eq!(sym1.queue.front(), Some(&OciPathStep::Normal(5)));
        let p5 = OciPathContainmentFsm::step(&sym1, &OciContainmentEvent::Advance)
            .unwrap()
            .state;
        let sym2 = OciPathContainmentFsm::step(
            &p5,
            &OciContainmentEvent::ProbeSymlink {
                is_absolute: false,
                target_steps: vec![OciPathStep::Normal(6)],
            },
        )
        .unwrap()
        .state;
        assert_eq!(sym2.depth, 2);
        let p6 = OciPathContainmentFsm::step(&sym2, &OciContainmentEvent::Advance)
            .unwrap()
            .state;
        assert_eq!(
            OciPathContainmentFsm::step(
                &p6,
                &OciContainmentEvent::ProbeSymlink {
                    is_absolute: false,
                    target_steps: vec![OciPathStep::Normal(7)]
                }
            ),
            Err(OciContainmentError::SymlinkDepthExceeded)
        );
        // ProbeNotSymlink -> Parent pops 6 -> Normal(2) -> ProbeNotSymlink -> finished!
        let ok6 = OciPathContainmentFsm::step(&p6, &OciContainmentEvent::ProbeNotSymlink)
            .unwrap()
            .state;
        let pop = OciPathContainmentFsm::step(&ok6, &OciContainmentEvent::Advance)
            .unwrap()
            .state;
        assert_eq!(pop.current, Vec::<u8>::new());
        assert!(!pop.finished);
        let p2 = OciPathContainmentFsm::step(&pop, &OciContainmentEvent::Advance)
            .unwrap()
            .state;
        let done = OciPathContainmentFsm::step(&p2, &OciContainmentEvent::ProbeNotSymlink).unwrap();
        assert!(done.state.finished);
        assert_eq!(
            done.effects,
            vec![OciContainmentEffect::ContainmentVerified]
        );

        // Trailing Parent finishes cleanly when queue empties.
        let one_parent = OciContainmentState::new(
            VecDeque::from([OciPathStep::Normal(1_u8), OciPathStep::Parent]),
            1,
        );
        let op1 = OciPathContainmentFsm::step(&one_parent, &OciContainmentEvent::Advance)
            .unwrap()
            .state;
        let op2 = OciPathContainmentFsm::step(&op1, &OciContainmentEvent::ProbeNotSymlink)
            .unwrap()
            .state;
        let op_done = OciPathContainmentFsm::step(&op2, &OciContainmentEvent::Advance).unwrap();
        assert!(op_done.state.finished);
        assert_eq!(
            op_done.effects,
            vec![OciContainmentEffect::ContainmentVerified]
        );

        // Empty symlink target on last queue element finishes cleanly.
        let single = OciContainmentState::new(VecDeque::from([OciPathStep::Normal(1_u8)]), 1);
        let sp = OciPathContainmentFsm::step(&single, &OciContainmentEvent::Advance)
            .unwrap()
            .state;
        let sp_done = OciPathContainmentFsm::step(
            &sp,
            &OciContainmentEvent::ProbeSymlink {
                is_absolute: false,
                target_steps: vec![],
            },
        )
        .unwrap();
        assert!(sp_done.state.finished);
        assert_eq!(
            sp_done.effects,
            vec![OciContainmentEffect::ContainmentVerified]
        );

        // Anti-vacuity checks on all 3 invariants.
        let mut bad_depth = initial.clone();
        bad_depth.depth = 3;
        assert_eq!(
            OciPathContainmentFsm::check_invariants(&bad_depth),
            Err("SymlinkDepthBounded")
        );

        let mut bad_fin_q = initial.clone();
        bad_fin_q.finished = true;
        assert_eq!(
            OciPathContainmentFsm::check_invariants(&bad_fin_q),
            Err("FinishedQueueEmpty")
        );

        let mut bad_fin_probe = p1.state;
        bad_fin_probe.queue.clear();
        bad_fin_probe.finished = true;
        assert_eq!(
            OciPathContainmentFsm::check_invariants(&bad_fin_probe),
            Err("FinishedQueueEmpty")
        );

        let mut bad_probe = empty;
        bad_probe.finished = false;
        bad_probe.pending_probe = true;
        assert_eq!(
            OciPathContainmentFsm::check_invariants(&bad_probe),
            Err("PendingProbeHasNonEmptyCurrent")
        );

        // OCI SHA-256 digest pin validation (W5).
        let hex_lower = "a".repeat(64);
        let hex_upper = "A".repeat(64);
        let digest_lower = format!("sha256:{hex_lower}");
        let digest_upper = format!("sha256:{hex_upper}");
        let digest_other = format!("sha256:{}", "b".repeat(64));
        assert_eq!(
            validate_oci_sha256_digest(&digest_lower),
            Ok(hex_lower.as_str())
        );
        assert_eq!(
            validate_oci_sha256_digest("sha512:abc"),
            Err(OciDigestError::MissingSha256Prefix)
        );
        assert_eq!(
            validate_oci_sha256_digest("sha256:1234"),
            Err(OciDigestError::InvalidSha256Hex)
        );
        assert_eq!(
            validate_oci_sha256_digest(&format!("sha256:{}g", "a".repeat(63))),
            Err(OciDigestError::InvalidSha256Hex)
        );
        assert_eq!(
            verify_oci_digest_match(&digest_lower, &digest_upper),
            Ok(())
        );
        assert_eq!(
            verify_oci_digest_match(&digest_lower, &digest_other),
            Err(OciDigestError::DigestMismatch)
        );
        assert_eq!(
            verify_oci_digest_match("bad", &digest_lower),
            Err(OciDigestError::MissingSha256Prefix)
        );
        assert_eq!(
            verify_oci_digest_match(&digest_lower, "sha256:short"),
            Err(OciDigestError::InvalidSha256Hex)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_base_disk_lifecycle_fsm_and_anti_vacuity() {
        let report = bfs_verify::<BaseDiskLifecycleFsm, _>(
            BaseDiskLifecycleState::default(),
            |_state| {
                vec![
                    BaseDiskLifecycleEvent::AcquireLock,
                    BaseDiskLifecycleEvent::DestroyOrphanBuilderVm,
                    BaseDiskLifecycleEvent::SweepOrphanStaging,
                    BaseDiskLifecycleEvent::StageSeed(BaseDiskSeedStrategy::HostMke2fsPrepacked),
                    BaseDiskLifecycleEvent::StageSeed(BaseDiskSeedStrategy::SeedTar),
                    BaseDiskLifecycleEvent::ValidateBuilderOutput,
                    BaseDiskLifecycleEvent::AtomicPublish,
                    BaseDiskLifecycleEvent::ReleaseLock,
                    BaseDiskLifecycleEvent::AbortStagedCleanly,
                    BaseDiskLifecycleEvent::SigkillCallerMidBuild,
                ]
            },
            1024,
        )
        .expect("BaseDiskLifecycleFsm must satisfy INV-S33 across all reachable states");
        assert!(report.states_explored >= 16);

        // Enforce orphan-VM-before-unlink safety: sweeping staging while an
        // orphaned builder VM is still running MUST fail closed.
        let s0 = BaseDiskLifecycleState::default();
        let s1 = BaseDiskLifecycleFsm::step(&s0, &BaseDiskLifecycleEvent::AcquireLock)
            .unwrap()
            .state;
        let s2 = BaseDiskLifecycleFsm::step(
            &s1,
            &BaseDiskLifecycleEvent::StageSeed(BaseDiskSeedStrategy::SeedTar),
        )
        .unwrap()
        .state;
        let crashed =
            BaseDiskLifecycleFsm::step(&s2, &BaseDiskLifecycleEvent::SigkillCallerMidBuild)
                .unwrap()
                .state;
        assert_eq!(crashed.stage, BaseDiskBuildStage::Unlocked);
        assert_eq!(crashed.orphans, BaseDiskOrphanState::VmAndStaging);

        let reacquired = BaseDiskLifecycleFsm::step(&crashed, &BaseDiskLifecycleEvent::AcquireLock)
            .unwrap()
            .state;
        assert_eq!(
            BaseDiskLifecycleFsm::step(&reacquired, &BaseDiskLifecycleEvent::SweepOrphanStaging),
            Err(BaseDiskLifecycleError::OrphanVmStillRunning)
        );
        assert_eq!(
            BaseDiskLifecycleFsm::step(
                &reacquired,
                &BaseDiskLifecycleEvent::StageSeed(BaseDiskSeedStrategy::SeedTar)
            ),
            Err(BaseDiskLifecycleError::OrphansMustBeSweptFirst)
        );

        let vm_killed = BaseDiskLifecycleFsm::step(
            &reacquired,
            &BaseDiskLifecycleEvent::DestroyOrphanBuilderVm,
        )
        .unwrap()
        .state;
        let swept =
            BaseDiskLifecycleFsm::step(&vm_killed, &BaseDiskLifecycleEvent::SweepOrphanStaging)
                .unwrap()
                .state;
        assert_eq!(swept.orphans, BaseDiskOrphanState::Clean);

        // Negative anti-vacuity: corrupted staged state with orphans present MUST fail check_invariants.
        let corrupt = BaseDiskLifecycleState {
            stage: BaseDiskBuildStage::Staged {
                strategy: BaseDiskSeedStrategy::SeedTar,
            },
            orphans: BaseDiskOrphanState::VmAndStaging,
            published: BaseDiskPublishState::Unpublished,
        };
        assert_eq!(
            BaseDiskLifecycleFsm::check_invariants(&corrupt),
            Err("INV-S33:NoStagingWhileOrphansPresent")
        );

        // Pure orphan classifiers & strategy selector.
        assert!(is_base_disk_orphan_name("base.staging-74537-2.ext4"));
        assert!(is_base_disk_orphan_name("clean-src-74537-2"));
        assert!(is_base_disk_orphan_name(".staging-clean-src-74537-2-1"));
        assert!(is_base_disk_orphan_name("seed-src-74537-2"));
        assert!(is_base_disk_orphan_name(".staging-seed-src-74537-2-1"));
        assert!(is_base_disk_orphan_name("delta-74537-2.bundle"));
        assert!(is_base_disk_orphan_name("base-meta.json.tmp.74537.1"));
        assert!(!is_base_disk_orphan_name("base.ext4"));
        assert!(!is_base_disk_orphan_name("base-meta.json"));
        assert!(!is_base_disk_orphan_name("base.lock"));

        assert!(is_orphan_base_builder_sandbox(
            "wt-a794cb75-base-init-12345-1",
            "a794cb75"
        ));
        assert!(is_orphan_base_builder_sandbox(
            "wt-a794cb75-base-sync-12345-2",
            "a794cb75"
        ));
        assert!(!is_orphan_base_builder_sandbox(
            "wt-a794cb75-agent-a-12345-3",
            "a794cb75"
        ));
        assert!(!is_orphan_base_builder_sandbox(
            "wt-00000000-base-init-12345-4",
            "a794cb75"
        ));
        assert!(!is_orphan_base_builder_sandbox(
            "other-a794cb75-base-init-12345-5",
            "a794cb75"
        ));

        assert_eq!(
            select_base_disk_seed_strategy(true, false),
            BaseDiskSeedStrategy::HostMke2fsPrepacked
        );
        assert_eq!(
            select_base_disk_seed_strategy(true, true),
            BaseDiskSeedStrategy::SeedTar
        );
        assert_eq!(
            select_base_disk_seed_strategy(false, false),
            BaseDiskSeedStrategy::SeedTar
        );
        assert_eq!(
            select_base_disk_seed_strategy(false, true),
            BaseDiskSeedStrategy::SeedTar
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn base_disk_lifecycle_fsm_covers_all_guards_and_transitions() {
        let unlocked = BaseDiskLifecycleState::default();
        let locked = BaseDiskLifecycleFsm::step(&unlocked, &BaseDiskLifecycleEvent::AcquireLock)
            .unwrap()
            .state;
        let staged = BaseDiskLifecycleFsm::step(
            &locked,
            &BaseDiskLifecycleEvent::StageSeed(BaseDiskSeedStrategy::HostMke2fsPrepacked),
        )
        .unwrap()
        .state;
        let validated =
            BaseDiskLifecycleFsm::step(&staged, &BaseDiskLifecycleEvent::ValidateBuilderOutput)
                .unwrap();
        assert_eq!(
            validated.effects,
            vec![BaseDiskLifecycleEffect::SuperblockValidated]
        );
        assert_eq!(
            validated.state.stage,
            BaseDiskBuildStage::Validated {
                strategy: BaseDiskSeedStrategy::HostMke2fsPrepacked
            }
        );

        // AcquireLock rejects already-locked/staged/validated states.
        for s in [locked, staged, validated.state] {
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::AcquireLock),
                Err(BaseDiskLifecycleError::LockAlreadyHeld)
            );
        }

        // DestroyOrphanBuilderVm & SweepOrphanStaging require Locked and exact orphan state.
        for s in [unlocked, staged, validated.state] {
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::DestroyOrphanBuilderVm),
                Err(BaseDiskLifecycleError::LockRequired)
            );
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::SweepOrphanStaging),
                Err(BaseDiskLifecycleError::LockRequired)
            );
            assert_eq!(
                BaseDiskLifecycleFsm::step(
                    &s,
                    &BaseDiskLifecycleEvent::StageSeed(BaseDiskSeedStrategy::SeedTar)
                ),
                Err(BaseDiskLifecycleError::LockRequired)
            );
        }
        assert_eq!(
            BaseDiskLifecycleFsm::step(&locked, &BaseDiskLifecycleEvent::DestroyOrphanBuilderVm),
            Err(BaseDiskLifecycleError::NoOrphanVmPresent)
        );
        assert_eq!(
            BaseDiskLifecycleFsm::step(&locked, &BaseDiskLifecycleEvent::SweepOrphanStaging),
            Err(BaseDiskLifecycleError::NoOrphanStagingPresent)
        );
        let locked_vm_only = BaseDiskLifecycleState {
            stage: BaseDiskBuildStage::Locked,
            orphans: BaseDiskOrphanState::VmOnly,
            published: BaseDiskPublishState::Unpublished,
        };
        assert_eq!(
            BaseDiskLifecycleFsm::step(
                &locked_vm_only,
                &BaseDiskLifecycleEvent::SweepOrphanStaging
            ),
            Err(BaseDiskLifecycleError::OrphanVmStillRunning)
        );
        let vm_only_cleared = BaseDiskLifecycleFsm::step(
            &locked_vm_only,
            &BaseDiskLifecycleEvent::DestroyOrphanBuilderVm,
        )
        .unwrap();
        assert_eq!(vm_only_cleared.state.orphans, BaseDiskOrphanState::Clean);
        assert_eq!(
            vm_only_cleared.effects,
            vec![BaseDiskLifecycleEffect::OrphanBuilderVmDestroyed]
        );

        // ValidateBuilderOutput only accepts Staged.
        for s in [unlocked, locked, validated.state] {
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::ValidateBuilderOutput),
                Err(BaseDiskLifecycleError::InvalidStageTransition)
            );
        }

        // AtomicPublish requires Validated + Clean, transitions to Locked + Published.
        for s in [unlocked, locked, staged] {
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::AtomicPublish),
                Err(BaseDiskLifecycleError::InvalidStageTransition)
            );
        }
        let corrupt_validated = BaseDiskLifecycleState {
            stage: BaseDiskBuildStage::Validated {
                strategy: BaseDiskSeedStrategy::SeedTar,
            },
            orphans: BaseDiskOrphanState::StagingOnly,
            published: BaseDiskPublishState::Unpublished,
        };
        assert_eq!(
            BaseDiskLifecycleFsm::check_invariants(&corrupt_validated),
            Err("INV-S33:NoStagingWhileOrphansPresent")
        );
        assert_eq!(
            BaseDiskLifecycleFsm::step(&corrupt_validated, &BaseDiskLifecycleEvent::AtomicPublish),
            Err(BaseDiskLifecycleError::OrphansMustBeSweptFirst)
        );
        let published =
            BaseDiskLifecycleFsm::step(&validated.state, &BaseDiskLifecycleEvent::AtomicPublish)
                .unwrap();
        assert_eq!(published.state.stage, BaseDiskBuildStage::Locked);
        assert_eq!(published.state.published, BaseDiskPublishState::Published);
        assert_eq!(
            published.effects,
            vec![BaseDiskLifecycleEffect::BaseDiskPublished]
        );

        // ReleaseLock requires Locked + Clean, rejects Unlocked/Staged/Validated and any orphans.
        for s in [unlocked, staged, validated.state] {
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::ReleaseLock),
                Err(BaseDiskLifecycleError::InvalidStageTransition)
            );
        }
        for orphan_state in [
            BaseDiskOrphanState::StagingOnly,
            BaseDiskOrphanState::VmOnly,
            BaseDiskOrphanState::VmAndStaging,
        ] {
            let dirty_locked = BaseDiskLifecycleState {
                stage: BaseDiskBuildStage::Locked,
                orphans: orphan_state,
                published: BaseDiskPublishState::Unpublished,
            };
            assert_eq!(
                BaseDiskLifecycleFsm::step(&dirty_locked, &BaseDiskLifecycleEvent::ReleaseLock),
                Err(BaseDiskLifecycleError::OrphansMustBeSweptFirst)
            );
        }
        let released =
            BaseDiskLifecycleFsm::step(&published.state, &BaseDiskLifecycleEvent::ReleaseLock)
                .unwrap();
        assert_eq!(released.state.stage, BaseDiskBuildStage::Unlocked);
        assert_eq!(released.state.published, BaseDiskPublishState::Published);
        assert_eq!(
            released.effects,
            vec![BaseDiskLifecycleEffect::FlockReleased]
        );

        // AbortStagedCleanly accepts Staged and Validated, rejects Unlocked and Locked.
        for s in [unlocked, locked] {
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::AbortStagedCleanly),
                Err(BaseDiskLifecycleError::InvalidStageTransition)
            );
        }
        for s in [staged, validated.state] {
            let aborted =
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::AbortStagedCleanly)
                    .unwrap();
            assert_eq!(aborted.state.stage, BaseDiskBuildStage::Unlocked);
            assert_eq!(aborted.state.orphans, BaseDiskOrphanState::Clean);
            assert_eq!(
                aborted.effects,
                vec![BaseDiskLifecycleEffect::FlockReleased]
            );
        }

        // SigkillCallerMidBuild rejects Unlocked/Locked, sets StagingOnly from Validated.
        for s in [unlocked, locked] {
            assert_eq!(
                BaseDiskLifecycleFsm::step(&s, &BaseDiskLifecycleEvent::SigkillCallerMidBuild),
                Err(BaseDiskLifecycleError::InvalidStageTransition)
            );
        }
        let killed_validated = BaseDiskLifecycleFsm::step(
            &validated.state,
            &BaseDiskLifecycleEvent::SigkillCallerMidBuild,
        )
        .unwrap();
        assert_eq!(killed_validated.state.stage, BaseDiskBuildStage::Unlocked);
        assert_eq!(
            killed_validated.state.orphans,
            BaseDiskOrphanState::StagingOnly
        );
        assert_eq!(
            killed_validated.effects,
            vec![BaseDiskLifecycleEffect::OrphansLeftForNextHolder]
        );
    }
}
