//! Pure Sans-I/O Forge Core FSM & Speculative `CoW` Merge Queue
//! (RFC-0003 §4.1 & §6.3, FVDD Sans-I/O discipline).
//!
//! Strictly pure deterministic state machine:
//! - ZERO wall-clock calls, ZERO filesystem/network/env I/O, ZERO async/locks,
//!   ZERO non-deterministic hash maps (`BTreeMap`/`BTreeSet` only).
//! - Immutable JJ-style `Change-ID` across rebase/amend (preserving comments,
//!   bindings, and attestation history).
//! - Stacked MR dependency DAG (`parent_change_id`) with fail-closed cycle
//!   rejection and cascading invalidation when a parent change updates.
//! - First-class [`ConflictState`] (fail-closed: merges & enqueue strictly
//!   rejected whenever `conflict_state != ConflictState::Clean`).
//! - Speculative `CoW` Merge Queue planning parallel forks (`main+MR1`,
//!   `main+MR1+MR2`, ...), surgically bisecting & evicting ONLY the culprit MR
//!   on mid-queue failure while preserving downstream MRs, fast-forwarding
//!   already-verified suffixes on head merge, and retrying cleanly on concurrent
//!   `main` Per-Ref CAS conflict.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::domain::{ChangeStatus, ConflictState};

/// Default number of parallel speculative `CoW` forks planned ahead in the queue.
pub const DEFAULT_MAX_SPECULATIVE_DEPTH: usize = 4;

/// Error returned by the pure Sans-I/O [`ForgeMergeQueueFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MergeQueueError {
    ChangeNotFound(String),
    ParentNotFound(String),
    CycleDetected {
        change_id: String,
        parent_change_id: String,
    },
    ConflictedChange(String),
    InvalidChangeStatus {
        change_id: String,
        status: ChangeStatus,
        detail: String,
    },
    ParentNotQueuedOrMerged {
        change_id: String,
        parent_change_id: String,
    },
    AlreadyQueued(String),
    SpeculationNotFound(u64),
    NotAtQueueHead {
        change_id: String,
    },
}

impl fmt::Display for MergeQueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChangeNotFound(id) => write!(f, "change {id:?} not found in forge FSM"),
            Self::ParentNotFound(id) => write!(f, "parent change {id:?} not found in forge FSM"),
            Self::CycleDetected {
                change_id,
                parent_change_id,
            } => write!(
                f,
                "stacked MR DAG cycle rejected: {change_id:?} -> {parent_change_id:?}"
            ),
            Self::ConflictedChange(id) => write!(
                f,
                "fail-closed merge gate: change {id:?} has conflict_state != clean"
            ),
            Self::InvalidChangeStatus {
                change_id,
                status,
                detail,
            } => write!(
                f,
                "change {change_id:?} in status {:?} cannot proceed: {detail}",
                status.as_str()
            ),
            Self::ParentNotQueuedOrMerged {
                change_id,
                parent_change_id,
            } => write!(
                f,
                "stacked change {change_id:?} requires parent {parent_change_id:?} to be merged or queued ahead of it"
            ),
            Self::AlreadyQueued(id) => write!(f, "change {id:?} is already in the merge queue"),
            Self::SpeculationNotFound(sid) => write!(f, "speculation {sid} not found"),
            Self::NotAtQueueHead { change_id } => {
                write!(f, "change {change_id:?} is not at the head of merge queue")
            }
        }
    }
}

impl std::error::Error for MergeQueueError {}

/// Revalidation posture for a change in the Forge Core FSM.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationFreshness {
    #[default]
    Current,
    NeedsRebaseAndVerify,
}

/// Immutable-ID change node tracked inside [`ForgeMergeQueueFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForgeChangeNode {
    /// Immutable JJ-style Change-ID preserved across all rebases/amends.
    pub change_id: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_change_id: Option<String>,
    pub head_commit_sha: String,
    pub base_commit_sha: String,
    pub conflict_state: ConflictState,
    pub status: ChangeStatus,
    pub freshness: VerificationFreshness,
    /// Monotonic revision counter incremented on every amend/rebase.
    pub revision: u64,
    /// Review comments preserved across rebase/amend.
    #[serde(default)]
    pub review_comments: Vec<String>,
    /// Execution binding reference preserved across rebase/amend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_ref: Option<String>,
    /// Last verified attestation signature preserved across rebase/amend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_sig: Option<String>,
}

/// Lifecycle phase of a speculative `CoW` verification fork.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeculationPhase {
    Running,
    Passed,
    /// Failed while an earlier prefix slot is still running; awaiting bisection.
    SuspectFailed,
    Failed,
    Cancelled,
}

/// One concrete `CoW` fork verification plan emitted by [`ForgeMergeQueueFsm::plan_speculations`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpeculativeForkPlan {
    pub speculation_id: u64,
    pub base_main_oid: String,
    pub base_main_version: u64,
    pub base_template_id: String,
    /// Ordered prefix of `(change_id, head_commit_sha)` applied onto `base_main_oid`
    /// (e.g. `[MR1]`, `[MR1, MR2]`, `[MR1, MR2, MR3]`).
    pub included_changes: Vec<(String, String)>,
}

/// Tracked state of an active or completed speculative verification run.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpeculativeRun {
    pub plan: SpeculativeForkPlan,
    pub phase: SpeculationPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_merged_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

/// Action emitted when slot 0 (`main + MR1`) passes verification and is ready for
/// atomic Per-Ref CAS commit onto `refs/heads/<default_branch>`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CasCommitIntent {
    pub change_id: String,
    pub expected_main_oid: String,
    pub expected_main_version: u64,
    pub new_main_oid: String,
    pub speculation_id: u64,
}

/// Outcome returned when recording a speculative verification result.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SpeculationResolution {
    /// Changes evicted from the merge queue (only proven failing culprits & their stacked children).
    pub evicted_changes: Vec<String>,
    /// Downstream changes preserved in the queue and eligible for immediate re-speculation.
    pub preserved_downstream: Vec<String>,
    /// Set when head-of-queue is verified and ready for atomic Per-Ref CAS commit.
    pub ready_for_cas_commit: Option<CasCommitIntent>,
}

/// Pure Sans-I/O Forge Core FSM & Speculative `CoW` Merge Queue.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForgeMergeQueueFsm {
    pub repo_id: String,
    pub default_branch: String,
    pub main_head_oid: String,
    pub main_ref_version: u64,
    pub golden_template_id: String,
    pub max_speculative_depth: usize,
    pub changes: BTreeMap<String, ForgeChangeNode>,
    /// Ordered queue of `change_id`s awaiting speculative verification & CAS merge.
    pub queue: Vec<String>,
    pub speculations: BTreeMap<u64, SpeculativeRun>,
    next_speculation_id: u64,
}

impl ForgeMergeQueueFsm {
    /// Constructs a new pure Sans-I/O merge queue FSM for a repository.
    #[must_use]
    pub fn new(
        repo_id: impl Into<String>,
        default_branch: impl Into<String>,
        main_head_oid: impl Into<String>,
        main_ref_version: u64,
        golden_template_id: impl Into<String>,
    ) -> Self {
        Self {
            repo_id: repo_id.into(),
            default_branch: default_branch.into(),
            main_head_oid: main_head_oid.into(),
            main_ref_version,
            golden_template_id: golden_template_id.into(),
            max_speculative_depth: DEFAULT_MAX_SPECULATIVE_DEPTH,
            changes: BTreeMap::new(),
            queue: Vec::new(),
            speculations: BTreeMap::new(),
            next_speculation_id: 1,
        }
    }

    /// Registers a new change in the Forge DAG, validating stacked parent existence
    /// and rejecting any cycle fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`MergeQueueError::ParentNotFound`] or [`MergeQueueError::CycleDetected`].
    pub fn register_change(&mut self, node: ForgeChangeNode) -> Result<(), MergeQueueError> {
        if let Some(parent_id) = &node.parent_change_id {
            if parent_id == &node.change_id {
                return Err(MergeQueueError::CycleDetected {
                    change_id: node.change_id,
                    parent_change_id: parent_id.clone(),
                });
            }
            if !self.changes.contains_key(parent_id) {
                return Err(MergeQueueError::ParentNotFound(parent_id.clone()));
            }
            if self.would_create_cycle(&node.change_id, parent_id) {
                return Err(MergeQueueError::CycleDetected {
                    change_id: node.change_id,
                    parent_change_id: parent_id.clone(),
                });
            }
        }
        self.changes.insert(node.change_id.clone(), node);
        Ok(())
    }

    /// Updates a change's `parent_change_id` while rejecting cycles fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`MergeQueueError::ChangeNotFound`], [`MergeQueueError::ParentNotFound`],
    /// or [`MergeQueueError::CycleDetected`].
    pub fn reparent_change(
        &mut self,
        change_id: &str,
        new_parent: Option<String>,
    ) -> Result<(), MergeQueueError> {
        if !self.changes.contains_key(change_id) {
            return Err(MergeQueueError::ChangeNotFound(change_id.to_owned()));
        }
        if let Some(parent_id) = &new_parent {
            if parent_id == change_id {
                return Err(MergeQueueError::CycleDetected {
                    change_id: change_id.to_owned(),
                    parent_change_id: parent_id.clone(),
                });
            }
            if !self.changes.contains_key(parent_id) {
                return Err(MergeQueueError::ParentNotFound(parent_id.clone()));
            }
            if self.would_create_cycle(change_id, parent_id) {
                return Err(MergeQueueError::CycleDetected {
                    change_id: change_id.to_owned(),
                    parent_change_id: parent_id.clone(),
                });
            }
        }
        if let Some(node) = self.changes.get_mut(change_id) {
            node.parent_change_id = new_parent;
        }
        Ok(())
    }

    /// Rebase/amend an existing change while **strictly preserving** its immutable
    /// `change_id`, review comments, execution binding, and attestation history.
    ///
    /// Cascades invalidation to all transitive stacked descendants (marking them
    /// [`VerificationFreshness::NeedsRebaseAndVerify`] and evicting stale queued
    /// speculations). Returns the ordered list of invalidated descendant `change_id`s.
    ///
    /// # Errors
    ///
    /// Returns [`MergeQueueError::ChangeNotFound`] if `change_id` is unknown or
    /// [`MergeQueueError::InvalidChangeStatus`] if the change is already `Merged`.
    pub fn amend_or_rebase_change(
        &mut self,
        change_id: &str,
        new_head_sha: String,
        new_base_sha: String,
        new_conflict_state: ConflictState,
    ) -> Result<Vec<String>, MergeQueueError> {
        let Some(existing) = self.changes.get(change_id) else {
            return Err(MergeQueueError::ChangeNotFound(change_id.to_owned()));
        };
        if existing.status == ChangeStatus::Merged {
            return Err(MergeQueueError::InvalidChangeStatus {
                change_id: change_id.to_owned(),
                status: existing.status,
                detail: "cannot amend an already merged change".to_owned(),
            });
        }

        let head_changed = existing.head_commit_sha != new_head_sha
            || existing.base_commit_sha != new_base_sha
            || existing.conflict_state != new_conflict_state;

        if let Some(node) = self.changes.get_mut(change_id) {
            node.head_commit_sha = new_head_sha;
            node.base_commit_sha = new_base_sha;
            node.conflict_state = new_conflict_state;
            node.revision += 1;
            if new_conflict_state == ConflictState::Conflicted {
                node.status = ChangeStatus::Draft;
                node.freshness = VerificationFreshness::NeedsRebaseAndVerify;
            } else if head_changed {
                node.freshness = VerificationFreshness::Current;
                if node.status == ChangeStatus::Queued {
                    node.status = ChangeStatus::Verifying;
                }
            }
        }

        // Remove the amended change itself from queue if it became conflicted or changed SHA.
        if new_conflict_state == ConflictState::Conflicted || head_changed {
            self.queue.retain(|id| id != change_id);
        }

        // Cascade invalidation to all transitive stacked descendants!
        let descendants = self.collect_descendants(change_id);
        for desc_id in &descendants {
            self.queue.retain(|id| id != desc_id);
            if let Some(desc) = self.changes.get_mut(desc_id)
                && desc.status != ChangeStatus::Merged
                && desc.status != ChangeStatus::Abandoned
            {
                desc.freshness = VerificationFreshness::NeedsRebaseAndVerify;
                desc.status = ChangeStatus::Draft;
            }
        }

        if head_changed {
            let affected: BTreeSet<String> = std::iter::once(change_id.to_owned())
                .chain(descendants.iter().cloned())
                .collect();
            self.cancel_speculations_involving(&affected);
        }

        Ok(descendants)
    }

    /// Updates a change's [`ConflictState`] explicitly (e.g. after rebase conflict detection).
    /// Marking a queued change `Conflicted` immediately evicts it and its stacked descendants.
    ///
    /// # Errors
    ///
    /// Returns [`MergeQueueError::ChangeNotFound`] if unknown.
    pub fn set_conflict_state(
        &mut self,
        change_id: &str,
        conflict_state: ConflictState,
    ) -> Result<Vec<String>, MergeQueueError> {
        let Some(node) = self.changes.get_mut(change_id) else {
            return Err(MergeQueueError::ChangeNotFound(change_id.to_owned()));
        };
        node.conflict_state = conflict_state;
        if conflict_state == ConflictState::Conflicted {
            if node.status != ChangeStatus::Merged {
                node.status = ChangeStatus::Draft;
            }
            let evicted = self.evict_with_descendants(change_id);
            return Ok(evicted);
        }
        Ok(Vec::new())
    }

    /// Enqueues a verified, conflict-free change into the speculative `CoW` merge queue.
    ///
    /// Fail-closed checks:
    /// - Rejects `conflict_state != ConflictState::Clean`;
    /// - Rejects `status != ChangeStatus::Ready`;
    /// - Rejects stale stacked children (`freshness != VerificationFreshness::Current`);
    /// - Rejects stacked children whose parent is neither `Merged` nor already in `queue`.
    ///
    /// # Errors
    ///
    /// Returns [`MergeQueueError`] on any fail-closed invariant violation.
    pub fn enqueue(&mut self, change_id: &str) -> Result<usize, MergeQueueError> {
        let Some(node) = self.changes.get(change_id) else {
            return Err(MergeQueueError::ChangeNotFound(change_id.to_owned()));
        };
        if self.queue.iter().any(|id| id == change_id) {
            return Err(MergeQueueError::AlreadyQueued(change_id.to_owned()));
        }
        if node.conflict_state != ConflictState::Clean {
            return Err(MergeQueueError::ConflictedChange(change_id.to_owned()));
        }
        if node.status != ChangeStatus::Ready {
            return Err(MergeQueueError::InvalidChangeStatus {
                change_id: change_id.to_owned(),
                status: node.status,
                detail: "only `ready` changes can be enqueued".to_owned(),
            });
        }
        if node.freshness != VerificationFreshness::Current {
            return Err(MergeQueueError::InvalidChangeStatus {
                change_id: change_id.to_owned(),
                status: node.status,
                detail: "stacked change requires rebase and re-verification after parent update"
                    .to_owned(),
            });
        }
        if let Some(parent_id) = &node.parent_change_id {
            let Some(parent) = self.changes.get(parent_id) else {
                return Err(MergeQueueError::ParentNotFound(parent_id.clone()));
            };
            let parent_ready = parent.status == ChangeStatus::Merged
                || self.queue.iter().any(|id| id == parent_id);
            if !parent_ready {
                return Err(MergeQueueError::ParentNotQueuedOrMerged {
                    change_id: change_id.to_owned(),
                    parent_change_id: parent_id.clone(),
                });
            }
        }

        if let Some(mutable) = self.changes.get_mut(change_id) {
            mutable.status = ChangeStatus::Queued;
        }
        self.queue.push(change_id.to_owned());
        Ok(self.queue.len() - 1)
    }

    /// Plans parallel speculative `CoW` forks from the current warm `main` Golden Snapshot:
    /// - Slot 0: `main + [MR1]`
    /// - Slot 1: `main + [MR1, MR2]`
    /// - ... up to `max_speculative_depth`
    ///
    /// Skips any prefix that already has an active (`Running` or `Passed`) speculation
    /// matching the exact `(main_head_oid, main_ref_version, included_changes)`.
    pub fn plan_speculations(&mut self) -> Vec<SpeculativeForkPlan> {
        let depth = self.queue.len().min(self.max_speculative_depth.max(1));
        let mut new_plans = Vec::new();
        let mut prefix: Vec<(String, String)> = Vec::with_capacity(depth);

        for change_id in self.queue.iter().take(depth) {
            let Some(node) = self.changes.get(change_id) else {
                break;
            };
            if node.conflict_state != ConflictState::Clean {
                break;
            }
            prefix.push((node.change_id.clone(), node.head_commit_sha.clone()));

            let already_covered = self.speculations.values().any(|run| {
                matches!(
                    run.phase,
                    SpeculationPhase::Running
                        | SpeculationPhase::Passed
                        | SpeculationPhase::SuspectFailed
                ) && run.plan.base_main_oid == self.main_head_oid
                    && run.plan.base_main_version == self.main_ref_version
                    && run.plan.included_changes == prefix
            });

            if !already_covered {
                let sid = self.next_speculation_id;
                self.next_speculation_id += 1;
                let plan = SpeculativeForkPlan {
                    speculation_id: sid,
                    base_main_oid: self.main_head_oid.clone(),
                    base_main_version: self.main_ref_version,
                    base_template_id: self.golden_template_id.clone(),
                    included_changes: prefix.clone(),
                };
                self.speculations.insert(
                    sid,
                    SpeculativeRun {
                        plan: plan.clone(),
                        phase: SpeculationPhase::Running,
                        candidate_merged_oid: None,
                        failure_reason: None,
                    },
                );
                new_plans.push(plan);
            }
        }

        new_plans
    }

    /// Records the verification outcome of a speculative `CoW` fork (`speculation_id`).
    ///
    /// Implements exact mid-queue bisection:
    /// - If slot `k` fails and every prefix slot `< k` already `Passed` (or `k == 0`),
    ///   `MR_k` is isolated as the culprit and surgically evicted (along with any stacked
    ///   children depending on `MR_k`), while healthy downstream MRs remain in `queue`
    ///   for immediate re-speculation!
    /// - If slot `k` fails while an earlier prefix slot `< k` is still `Running`,
    ///   slot `k` is marked `SuspectFailed` until the earlier prefix finishes (so a
    ///   failing upstream MR never causes false eviction of a healthy downstream MR!).
    ///
    /// # Errors
    ///
    /// Returns [`MergeQueueError::SpeculationNotFound`] if `speculation_id` is unknown.
    pub fn record_speculation_result(
        &mut self,
        speculation_id: u64,
        passed: bool,
        candidate_merged_oid: Option<String>,
        failure_reason: Option<String>,
    ) -> Result<SpeculationResolution, MergeQueueError> {
        let Some(run) = self.speculations.get_mut(&speculation_id) else {
            return Err(MergeQueueError::SpeculationNotFound(speculation_id));
        };
        // Ignore results for cancelled or superseded runs targeting an old `main`.
        if run.phase == SpeculationPhase::Cancelled
            || run.plan.base_main_oid != self.main_head_oid
            || run.plan.base_main_version != self.main_ref_version
        {
            return Ok(SpeculationResolution::default());
        }

        if passed {
            run.phase = SpeculationPhase::Passed;
            run.candidate_merged_oid = candidate_merged_oid;
            run.failure_reason = None;
        } else {
            run.phase = SpeculationPhase::SuspectFailed;
            run.failure_reason = failure_reason;
        }

        Ok(self.resolve_bisection_and_head())
    }

    /// Returns the next atomic Per-Ref CAS commit intent if queue head (`slot 0`)
    /// has a `Passed` speculation on the current `main`.
    #[must_use]
    pub fn next_cas_commit(&self) -> Option<CasCommitIntent> {
        let head_id = self.queue.first()?;
        let head_node = self.changes.get(head_id)?;
        if head_node.conflict_state != ConflictState::Clean {
            return None;
        }
        let target_prefix = vec![(
            head_node.change_id.clone(),
            head_node.head_commit_sha.clone(),
        )];
        self.speculations.values().find_map(|run| {
            if run.phase == SpeculationPhase::Passed
                && run.plan.base_main_oid == self.main_head_oid
                && run.plan.base_main_version == self.main_ref_version
                && run.plan.included_changes == target_prefix
            {
                let new_oid = run
                    .candidate_merged_oid
                    .clone()
                    .unwrap_or_else(|| head_node.head_commit_sha.clone());
                Some(CasCommitIntent {
                    change_id: head_node.change_id.clone(),
                    expected_main_oid: self.main_head_oid.clone(),
                    expected_main_version: self.main_ref_version,
                    new_main_oid: new_oid,
                    speculation_id: run.plan.speculation_id,
                })
            } else {
                None
            }
        })
    }

    /// Commits a successful Per-Ref CAS merge of the head-of-queue MR onto `main`,
    /// advancing `main_head_oid` & `main_ref_version` and **fast-forwarding** any
    /// downstream speculative runs (`main+MR1+MR2...`) onto the newly merged `main`!
    ///
    /// # Errors
    ///
    /// Returns [`MergeQueueError::NotAtQueueHead`] or [`MergeQueueError::ConflictedChange`].
    pub fn on_cas_commit_succeeded(
        &mut self,
        change_id: &str,
        new_main_oid: &str,
        new_main_version: u64,
        new_golden_template_id: Option<String>,
    ) -> Result<Option<CasCommitIntent>, MergeQueueError> {
        if self.queue.first().map(String::as_str) != Some(change_id) {
            return Err(MergeQueueError::NotAtQueueHead {
                change_id: change_id.to_owned(),
            });
        }
        let old_main_oid = self.main_head_oid.clone();
        let old_main_version = self.main_ref_version;
        let head_sha = match self.changes.get(change_id) {
            Some(node) if node.conflict_state == ConflictState::Clean => {
                node.head_commit_sha.clone()
            }
            Some(_) => return Err(MergeQueueError::ConflictedChange(change_id.to_owned())),
            None => return Err(MergeQueueError::ChangeNotFound(change_id.to_owned())),
        };

        self.queue.remove(0);
        if let Some(node) = self.changes.get_mut(change_id) {
            node.status = ChangeStatus::Merged;
            node.freshness = VerificationFreshness::Current;
        }

        new_main_oid.clone_into(&mut self.main_head_oid);
        self.main_ref_version = new_main_version;
        if let Some(tmpl) = new_golden_template_id {
            self.golden_template_id = tmpl;
        }

        // Fast-forward downstream speculations whose slot-0 was `(change_id, head_sha)`.
        for run in self.speculations.values_mut() {
            if run.plan.base_main_oid != old_main_oid
                || run.plan.base_main_version != old_main_version
                || run.phase == SpeculationPhase::Cancelled
            {
                continue;
            }
            let starts_with_merged = run
                .plan
                .included_changes
                .first()
                .is_some_and(|(cid, sha)| cid == change_id && sha == &head_sha);
            if starts_with_merged && run.plan.included_changes.len() > 1 {
                run.plan.included_changes.remove(0);
                new_main_oid.clone_into(&mut run.plan.base_main_oid);
                run.plan.base_main_version = new_main_version;
            } else {
                run.phase = SpeculationPhase::Cancelled;
            }
        }

        Ok(self.next_cas_commit())
    }

    /// Handles a concurrent `main` Per-Ref CAS conflict (external push raced the merge
    /// queue): advances `main` to `(actual_main_oid, actual_version)`, cancels stale
    /// speculations targeting the old `main`, preserves every queued MR, and returns
    /// freshly planned speculative `CoW` forks against the new `main`!
    pub fn on_cas_conflict(
        &mut self,
        actual_main_oid: String,
        actual_main_version: u64,
        fresh_golden_template_id: Option<String>,
    ) -> Vec<SpeculativeForkPlan> {
        self.main_head_oid = actual_main_oid;
        self.main_ref_version = actual_main_version;
        if let Some(tmpl) = fresh_golden_template_id {
            self.golden_template_id = tmpl;
        }
        for run in self.speculations.values_mut() {
            if matches!(
                run.phase,
                SpeculationPhase::Running
                    | SpeculationPhase::Passed
                    | SpeculationPhase::SuspectFailed
            ) {
                run.phase = SpeculationPhase::Cancelled;
            }
        }
        self.plan_speculations()
    }

    /// Exhaustively checks all Forge Core & Speculative Merge Queue invariants.
    ///
    /// # Errors
    ///
    /// Returns a descriptive violation message if any safety or DAG invariant fails.
    pub fn check_invariants(&self) -> Result<(), String> {
        // 1. Acyclic stacked MR DAG + all parent references exist.
        for (cid, node) in &self.changes {
            let mut visited = BTreeSet::new();
            visited.insert(cid.as_str());
            let mut cursor = node.parent_change_id.as_deref();
            while let Some(pid) = cursor {
                if !visited.insert(pid) {
                    return Err(format!("INV-DAG-ACYCLIC violated: cycle at {cid}"));
                }
                let Some(parent) = self.changes.get(pid) else {
                    return Err(format!(
                        "INV-DAG-PARENT violated: {cid} references missing parent {pid}"
                    ));
                };
                cursor = parent.parent_change_id.as_deref();
            }
        }

        // 2. Queue has no duplicates, every queued entry is Clean & Queued,
        //    never Merged, and obeys stacked parent-before-child ordering.
        let mut seen_in_queue: BTreeMap<&str, usize> = BTreeMap::new();
        for (idx, cid) in self.queue.iter().enumerate() {
            if seen_in_queue.insert(cid.as_str(), idx).is_some() {
                return Err(format!("INV-QUEUE-UNIQUE violated: duplicate {cid}"));
            }
            let Some(node) = self.changes.get(cid) else {
                return Err(format!("INV-QUEUE-KNOWN violated: unknown change {cid}"));
            };
            if node.conflict_state != ConflictState::Clean {
                return Err(format!(
                    "INV-FAIL-CLOSED-CONFLICT violated: conflicted change {cid} in queue"
                ));
            }
            if node.status != ChangeStatus::Queued {
                return Err(format!(
                    "INV-QUEUE-STATUS violated: queued change {cid} has status {:?}",
                    node.status
                ));
            }
            if let Some(pid) = &node.parent_change_id {
                let parent = &self.changes[pid];
                let parent_ok = parent.status == ChangeStatus::Merged
                    || seen_in_queue.get(pid.as_str()).is_some_and(|&p| p < idx);
                if !parent_ok {
                    return Err(format!(
                        "INV-STACK-ORDER violated: child {cid} queued before parent {pid}"
                    ));
                }
            }
        }

        // 3. No active speculation targets a future `main_ref_version`.
        for run in self.speculations.values() {
            if matches!(
                run.phase,
                SpeculationPhase::Running | SpeculationPhase::Passed
            ) && run.plan.base_main_version > self.main_ref_version
            {
                return Err(format!(
                    "INV-SPEC-VERSION violated: speculation {} version {} > main {}",
                    run.plan.speculation_id, run.plan.base_main_version, self.main_ref_version
                ));
            }
        }

        Ok(())
    }

    fn resolve_bisection_and_head(&mut self) -> SpeculationResolution {
        let mut resolution = SpeculationResolution::default();

        // Inspect queue prefixes in order 0..queue.len().
        // Find the earliest slot `k` whose speculation is `SuspectFailed` while
        // every earlier slot `0..k` has already `Passed`. That proves `queue[k]` is
        // the exact failing culprit!
        let mut culprit_idx: Option<usize> = None;
        let mut prefix: Vec<(String, String)> = Vec::new();
        for (idx, cid) in self.queue.iter().enumerate() {
            let Some(node) = self.changes.get(cid) else {
                break;
            };
            prefix.push((node.change_id.clone(), node.head_commit_sha.clone()));
            let slot_phase = self.find_active_spec_phase(&prefix);
            match slot_phase {
                Some(SpeculationPhase::Passed) => {}
                Some(SpeculationPhase::SuspectFailed | SpeculationPhase::Failed) => {
                    culprit_idx = Some(idx);
                    break;
                }
                _ => {
                    // Earlier slot still running or unplanned: wait before blaming downstream.
                    break;
                }
            }
        }

        if let Some(idx) = culprit_idx {
            let culprit_id = self.queue[idx].clone();
            // Mark culprit's speculation as Failed.
            for run in self.speculations.values_mut() {
                if run.plan.base_main_oid == self.main_head_oid
                    && run.plan.base_main_version == self.main_ref_version
                    && run.plan.included_changes.len() == idx + 1
                    && run.plan.included_changes[idx].0 == culprit_id
                {
                    run.phase = SpeculationPhase::Failed;
                }
            }
            let evicted = self.evict_with_descendants(&culprit_id);
            resolution.evicted_changes = evicted;
            resolution.preserved_downstream = self.queue.iter().skip(idx).cloned().collect();
        }

        resolution.ready_for_cas_commit = self.next_cas_commit();
        resolution
    }

    fn find_active_spec_phase(&self, prefix: &[(String, String)]) -> Option<SpeculationPhase> {
        self.speculations.values().rev().find_map(|run| {
            if run.phase != SpeculationPhase::Cancelled
                && run.plan.base_main_oid == self.main_head_oid
                && run.plan.base_main_version == self.main_ref_version
                && run.plan.included_changes == prefix
            {
                Some(run.phase)
            } else {
                None
            }
        })
    }

    fn evict_with_descendants(&mut self, root_change_id: &str) -> Vec<String> {
        let mut to_evict = vec![root_change_id.to_owned()];
        to_evict.extend(self.collect_descendants(root_change_id));

        let mut actually_evicted = Vec::new();
        let mut evicted_set = BTreeSet::new();
        for cid in to_evict {
            let was_queued = self.queue.iter().any(|q| q == &cid);
            self.queue.retain(|q| q != &cid);
            if was_queued {
                actually_evicted.push(cid.clone());
            }
            evicted_set.insert(cid.clone());
            if let Some(node) = self.changes.get_mut(&cid)
                && node.status != ChangeStatus::Merged
                && node.status != ChangeStatus::Abandoned
            {
                node.status = ChangeStatus::Draft;
                if cid != root_change_id {
                    node.freshness = VerificationFreshness::NeedsRebaseAndVerify;
                }
            }
        }
        self.cancel_speculations_involving(&evicted_set);
        actually_evicted
    }

    fn cancel_speculations_involving(&mut self, change_ids: &BTreeSet<String>) {
        for run in self.speculations.values_mut() {
            if matches!(
                run.phase,
                SpeculationPhase::Running
                    | SpeculationPhase::Passed
                    | SpeculationPhase::SuspectFailed
            ) && run
                .plan
                .included_changes
                .iter()
                .any(|(cid, _)| change_ids.contains(cid))
            {
                run.phase = SpeculationPhase::Cancelled;
            }
        }
    }

    fn would_create_cycle(&self, change_id: &str, proposed_parent_id: &str) -> bool {
        let mut cursor = Some(proposed_parent_id);
        let mut visited = BTreeSet::new();
        while let Some(pid) = cursor {
            if pid == change_id {
                return true;
            }
            if !visited.insert(pid) {
                return true;
            }
            cursor = self
                .changes
                .get(pid)
                .and_then(|n| n.parent_change_id.as_deref());
        }
        false
    }

    fn collect_descendants(&self, root_id: &str) -> Vec<String> {
        let mut descendants = Vec::new();
        let mut frontier = vec![root_id.to_owned()];
        let mut seen = BTreeSet::new();
        seen.insert(root_id.to_owned());

        while let Some(current) = frontier.pop() {
            for (cid, node) in &self.changes {
                if node.parent_change_id.as_deref() == Some(current.as_str())
                    && seen.insert(cid.clone())
                {
                    descendants.push(cid.clone());
                    frontier.push(cid.clone());
                }
            }
        }
        descendants.sort();
        descendants
    }
}
