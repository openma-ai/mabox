//! Serverless `LanceDB` over `mabox-vfs` & AZ Peer CAS — Pure Sans-I/O
//! Optimistic Commit / Branching FSM & Shared Lakehouse Mount Planner
//! (Issue #116, `ADR-028`, `INV-S48`, `INV-L36`, `INV-SEC14`).
//!
//! Formally isomorphic to `formal/ilvm/lance_branch_commit.ilvm` (verified by
//! `ILVM` with 100% mutant kill score and zero vacuity).
//!
//! Keeps `mabox-core`, `mabox-control`, `mabox-node`, `mabox-proxy`, and
//! `mabox-vfs` 100% LanceDB-agnostic: `LanceDB` runs embedded inside on-demand
//! Scale-to-Zero sandboxes over WORM `mabox-vfs` `ObjectStore` mounts sharing
//! the `#85` AZ Peer CAS unified host `NVMe` cache pool with `DuckDB` / `DuckLake`.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{
    DEFAULT_BRANCH, DEFAULT_LAKE_MOUNT_PATH, DEFAULT_TEMP_DIR, MaboxDuckConfig,
    ObjectStoreAddressingStyle, validate_identifier,
};
use crate::fsm::{WormMountCheck, validate_worm_mount_spec};
use crate::mount_plan::{
    SandboxMountPlan, build_sandbox_mount_plan, canonical_lake_prefix,
    canonical_lance_sibling_prefix,
};

/// Default in-sandbox mount path for a standalone Serverless `LanceDB` dataset.
pub const DEFAULT_LANCE_MOUNT_PATH: &str = "/mnt/lance";

/// Per-writer phase in [`LanceCommitBranchFsm`].
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum LanceWriterPhase {
    #[default]
    Idle,
    StagingFragment,
    FragmentReady,
    Committing,
    ConflictRetry,
}

/// Pure discrete state for [`LanceCommitBranchFsm`] (`INV-S48`, `INV-L36`, `INV-SEC14`).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct LanceBranchCommitState {
    pub main_version: u64,
    pub writer_a_phase: LanceWriterPhase,
    pub writer_a_base_ver: u64,
    pub writer_a_frag_durable: bool,
    pub writer_b_phase: LanceWriterPhase,
    pub writer_b_on_branch: bool,
    pub writer_b_base_ver: u64,
    pub writer_b_frag_durable: bool,
    pub branch_exists: bool,
    pub branch_base_main_ver: u64,
    pub branch_version: u64,
    pub reader_pins: u32,
    pub cas_fragment_resident: bool,
    pub tenant_authorized: bool,
    pub worm_mount_valid: bool,
    pub needs_reconcile: bool,
}

impl Default for LanceBranchCommitState {
    fn default() -> Self {
        Self {
            main_version: 1,
            writer_a_phase: LanceWriterPhase::Idle,
            writer_a_base_ver: 1,
            writer_a_frag_durable: false,
            writer_b_phase: LanceWriterPhase::Idle,
            writer_b_on_branch: false,
            writer_b_base_ver: 1,
            writer_b_frag_durable: false,
            branch_exists: false,
            branch_base_main_ver: 0,
            branch_version: 0,
            reader_pins: 0,
            cas_fragment_resident: true,
            tenant_authorized: true,
            worm_mount_valid: true,
            needs_reconcile: false,
        }
    }
}

/// Pure events processed by [`LanceCommitBranchFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LanceBranchCommitEvent {
    BeginStageFragment {
        writer_is_b: bool,
        on_branch: bool,
    },
    CompleteFragmentUpload {
        writer_is_b: bool,
    },
    AbortFragmentUpload {
        writer_is_b: bool,
    },
    BeginConditionalManifestCommit {
        writer_is_b: bool,
    },
    CompleteConditionalManifestCommit {
        writer_is_b: bool,
    },
    AbortConditionalManifestCommit {
        writer_is_b: bool,
    },
    ResolveConflictOrAbort {
        writer_is_b: bool,
    },
    CreateIsolatedBranch,
    AcquireSharedCasPin,
    ReleaseSharedCasPin,
    EvictUnpinnedCasFragment,
    HydrateCasFragment,
    SetSecurityPosture {
        tenant_authorized: bool,
        worm_mount_valid: bool,
    },
    ReconcileAmbiguousRpc,
}

/// Declarative effects emitted by [`LanceCommitBranchFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum LanceBranchCommitEffect {
    UploadImmutableFragment {
        writer_is_b: bool,
        on_branch: bool,
        base_version: u64,
    },
    PutConditionalManifest {
        writer_is_b: bool,
        on_branch: bool,
        expected_base: u64,
        target_version: u64,
    },
    CommittedVersion {
        on_branch: bool,
        new_version: u64,
    },
    OptimisticVersionConflict {
        writer_is_b: bool,
        expected_base: u64,
        actual_main_version: u64,
    },
}

/// Fail-closed validation errors returned by [`LanceCommitBranchFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LanceCommitBranchError {
    UnauthorizedOrNonWorm,
    ReconcilePending,
    PinnedCasProtected { reader_pins: u32 },
    InvalidTransition(&'static str),
}

impl fmt::Display for LanceCommitBranchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnauthorizedOrNonWorm => {
                f.write_str("tenant authorization or WORM mount posture invalid (INV-SEC14)")
            }
            Self::ReconcilePending => {
                f.write_str("ambiguous fragment/manifest RPC reconciliation pending")
            }
            Self::PinnedCasProtected { reader_pins } => write!(
                f,
                "shared Peer CAS fragment holds {reader_pins} active reader pin(s) (INV-S48)"
            ),
            Self::InvalidTransition(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for LanceCommitBranchError {}

/// Pure Sans-I/O state machine mirroring `formal/ilvm/lance_branch_commit.ilvm`.
pub struct LanceCommitBranchFsm;

impl LanceCommitBranchFsm {
    /// Applies one deterministic transition without I/O.
    ///
    /// # Errors
    ///
    /// Returns [`LanceCommitBranchError`] when preconditions or safety guards fail.
    #[allow(clippy::too_many_lines)]
    pub fn step(
        state: &LanceBranchCommitState,
        event: &LanceBranchCommitEvent,
    ) -> Result<(LanceBranchCommitState, Vec<LanceBranchCommitEffect>), LanceCommitBranchError>
    {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b,
                on_branch,
            } => {
                if !state.tenant_authorized || !state.worm_mount_valid {
                    return Err(LanceCommitBranchError::UnauthorizedOrNonWorm);
                }
                if state.needs_reconcile {
                    return Err(LanceCommitBranchError::ReconcilePending);
                }
                if *writer_is_b {
                    if state.writer_b_phase != LanceWriterPhase::Idle {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer B requires Idle",
                        ));
                    }
                    if *on_branch && !state.branch_exists {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "branch does not exist",
                        ));
                    }
                    let base = if *on_branch {
                        state.branch_base_main_ver
                    } else {
                        state.main_version
                    };
                    next.writer_b_on_branch = *on_branch;
                    next.writer_b_base_ver = base;
                    next.writer_b_frag_durable = false;
                    next.writer_b_phase = LanceWriterPhase::StagingFragment;
                    next.needs_reconcile = true;
                    effects.push(LanceBranchCommitEffect::UploadImmutableFragment {
                        writer_is_b: true,
                        on_branch: *on_branch,
                        base_version: base,
                    });
                } else {
                    if *on_branch || state.writer_a_phase != LanceWriterPhase::Idle {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer A requires Idle on main",
                        ));
                    }
                    next.writer_a_base_ver = state.main_version;
                    next.writer_a_frag_durable = false;
                    next.writer_a_phase = LanceWriterPhase::StagingFragment;
                    next.needs_reconcile = true;
                    effects.push(LanceBranchCommitEffect::UploadImmutableFragment {
                        writer_is_b: false,
                        on_branch: false,
                        base_version: state.main_version,
                    });
                }
            }
            LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b } => {
                if *writer_is_b {
                    if state.writer_b_phase != LanceWriterPhase::StagingFragment {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer B is not StagingFragment",
                        ));
                    }
                    next.writer_b_frag_durable = true;
                    next.writer_b_phase = LanceWriterPhase::FragmentReady;
                    next.needs_reconcile = false;
                } else {
                    if state.writer_a_phase != LanceWriterPhase::StagingFragment {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer A is not StagingFragment",
                        ));
                    }
                    next.writer_a_frag_durable = true;
                    next.writer_a_phase = LanceWriterPhase::FragmentReady;
                    next.needs_reconcile = false;
                }
            }
            LanceBranchCommitEvent::AbortFragmentUpload { writer_is_b } => {
                if *writer_is_b {
                    if state.writer_b_phase != LanceWriterPhase::StagingFragment {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer B is not StagingFragment",
                        ));
                    }
                    next.writer_b_phase = LanceWriterPhase::Idle;
                    next.writer_b_on_branch = false;
                    next.needs_reconcile = false;
                } else {
                    if state.writer_a_phase != LanceWriterPhase::StagingFragment {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer A is not StagingFragment",
                        ));
                    }
                    next.writer_a_phase = LanceWriterPhase::Idle;
                    next.needs_reconcile = false;
                }
            }
            LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b } => {
                if !state.tenant_authorized || !state.worm_mount_valid {
                    return Err(LanceCommitBranchError::UnauthorizedOrNonWorm);
                }
                if state.needs_reconcile {
                    return Err(LanceCommitBranchError::ReconcilePending);
                }
                if *writer_is_b {
                    if state.writer_b_phase != LanceWriterPhase::FragmentReady
                        || !state.writer_b_frag_durable
                    {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer B requires durable FragmentReady before manifest commit",
                        ));
                    }
                    next.writer_b_phase = LanceWriterPhase::Committing;
                    next.needs_reconcile = true;
                    let target = if state.writer_b_on_branch {
                        state.branch_version.saturating_add(1)
                    } else {
                        state.writer_b_base_ver.saturating_add(1)
                    };
                    effects.push(LanceBranchCommitEffect::PutConditionalManifest {
                        writer_is_b: true,
                        on_branch: state.writer_b_on_branch,
                        expected_base: state.writer_b_base_ver,
                        target_version: target,
                    });
                } else {
                    if state.writer_a_phase != LanceWriterPhase::FragmentReady
                        || !state.writer_a_frag_durable
                    {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer A requires durable FragmentReady before manifest commit",
                        ));
                    }
                    next.writer_a_phase = LanceWriterPhase::Committing;
                    next.needs_reconcile = true;
                    effects.push(LanceBranchCommitEffect::PutConditionalManifest {
                        writer_is_b: false,
                        on_branch: false,
                        expected_base: state.writer_a_base_ver,
                        target_version: state.writer_a_base_ver.saturating_add(1),
                    });
                }
            }
            LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b } => {
                if *writer_is_b {
                    if state.writer_b_phase != LanceWriterPhase::Committing {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer B is not Committing",
                        ));
                    }
                    if state.writer_b_on_branch {
                        next.branch_version = state.branch_version.saturating_add(1);
                        next.writer_b_frag_durable = false;
                        next.writer_b_on_branch = false;
                        next.writer_b_phase = LanceWriterPhase::Idle;
                        effects.push(LanceBranchCommitEffect::CommittedVersion {
                            on_branch: true,
                            new_version: next.branch_version,
                        });
                    } else if state.writer_b_base_ver == state.main_version {
                        next.main_version = state.main_version.saturating_add(1);
                        next.writer_b_frag_durable = false;
                        next.writer_b_phase = LanceWriterPhase::Idle;
                        effects.push(LanceBranchCommitEffect::CommittedVersion {
                            on_branch: false,
                            new_version: next.main_version,
                        });
                    } else {
                        next.writer_b_phase = LanceWriterPhase::ConflictRetry;
                        effects.push(LanceBranchCommitEffect::OptimisticVersionConflict {
                            writer_is_b: true,
                            expected_base: state.writer_b_base_ver,
                            actual_main_version: state.main_version,
                        });
                    }
                    next.needs_reconcile = false;
                } else {
                    if state.writer_a_phase != LanceWriterPhase::Committing {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer A is not Committing",
                        ));
                    }
                    if state.writer_a_base_ver == state.main_version {
                        next.main_version = state.main_version.saturating_add(1);
                        next.writer_a_frag_durable = false;
                        next.writer_a_phase = LanceWriterPhase::Idle;
                        effects.push(LanceBranchCommitEffect::CommittedVersion {
                            on_branch: false,
                            new_version: next.main_version,
                        });
                    } else {
                        next.writer_a_phase = LanceWriterPhase::ConflictRetry;
                        effects.push(LanceBranchCommitEffect::OptimisticVersionConflict {
                            writer_is_b: false,
                            expected_base: state.writer_a_base_ver,
                            actual_main_version: state.main_version,
                        });
                    }
                    next.needs_reconcile = false;
                }
            }
            LanceBranchCommitEvent::AbortConditionalManifestCommit { writer_is_b } => {
                if *writer_is_b {
                    if state.writer_b_phase != LanceWriterPhase::Committing {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer B is not Committing",
                        ));
                    }
                    next.writer_b_phase = LanceWriterPhase::ConflictRetry;
                    next.needs_reconcile = false;
                } else {
                    if state.writer_a_phase != LanceWriterPhase::Committing {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer A is not Committing",
                        ));
                    }
                    next.writer_a_phase = LanceWriterPhase::ConflictRetry;
                    next.needs_reconcile = false;
                }
            }
            LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b } => {
                if state.needs_reconcile {
                    return Err(LanceCommitBranchError::ReconcilePending);
                }
                if *writer_is_b {
                    if !matches!(
                        state.writer_b_phase,
                        LanceWriterPhase::ConflictRetry | LanceWriterPhase::FragmentReady
                    ) {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer B requires ConflictRetry or FragmentReady",
                        ));
                    }
                    next.writer_b_frag_durable = false;
                    next.writer_b_on_branch = false;
                    next.writer_b_phase = LanceWriterPhase::Idle;
                } else {
                    if !matches!(
                        state.writer_a_phase,
                        LanceWriterPhase::ConflictRetry | LanceWriterPhase::FragmentReady
                    ) {
                        return Err(LanceCommitBranchError::InvalidTransition(
                            "writer A requires ConflictRetry or FragmentReady",
                        ));
                    }
                    next.writer_a_frag_durable = false;
                    next.writer_a_phase = LanceWriterPhase::Idle;
                }
            }
            LanceBranchCommitEvent::CreateIsolatedBranch => {
                if !state.tenant_authorized || !state.worm_mount_valid {
                    return Err(LanceCommitBranchError::UnauthorizedOrNonWorm);
                }
                if state.needs_reconcile {
                    return Err(LanceCommitBranchError::ReconcilePending);
                }
                if state.branch_exists {
                    return Err(LanceCommitBranchError::InvalidTransition(
                        "isolated branch already exists",
                    ));
                }
                next.branch_exists = true;
                next.branch_base_main_ver = state.main_version;
                next.branch_version = 0;
            }
            LanceBranchCommitEvent::AcquireSharedCasPin => {
                if !state.tenant_authorized {
                    return Err(LanceCommitBranchError::UnauthorizedOrNonWorm);
                }
                if !state.cas_fragment_resident {
                    return Err(LanceCommitBranchError::InvalidTransition(
                        "cannot pin non-resident Peer CAS fragment",
                    ));
                }
                next.reader_pins = state.reader_pins.saturating_add(1);
            }
            LanceBranchCommitEvent::ReleaseSharedCasPin => {
                if state.reader_pins == 0 {
                    return Err(LanceCommitBranchError::InvalidTransition(
                        "cannot release zero reader pins",
                    ));
                }
                next.reader_pins = state.reader_pins - 1;
            }
            LanceBranchCommitEvent::EvictUnpinnedCasFragment => {
                if !state.cas_fragment_resident {
                    return Err(LanceCommitBranchError::InvalidTransition(
                        "Peer CAS fragment already evicted",
                    ));
                }
                if state.reader_pins > 0 {
                    return Err(LanceCommitBranchError::PinnedCasProtected {
                        reader_pins: state.reader_pins,
                    });
                }
                next.cas_fragment_resident = false;
            }
            LanceBranchCommitEvent::HydrateCasFragment => {
                if !state.tenant_authorized {
                    return Err(LanceCommitBranchError::UnauthorizedOrNonWorm);
                }
                if state.cas_fragment_resident {
                    return Err(LanceCommitBranchError::InvalidTransition(
                        "Peer CAS fragment already resident",
                    ));
                }
                next.cas_fragment_resident = true;
            }
            LanceBranchCommitEvent::SetSecurityPosture {
                tenant_authorized,
                worm_mount_valid,
            } => {
                let revoking = !*tenant_authorized || !*worm_mount_valid;
                if revoking
                    && (state.needs_reconcile
                        || matches!(
                            state.writer_a_phase,
                            LanceWriterPhase::StagingFragment | LanceWriterPhase::Committing
                        )
                        || matches!(
                            state.writer_b_phase,
                            LanceWriterPhase::StagingFragment | LanceWriterPhase::Committing
                        ))
                {
                    return Err(LanceCommitBranchError::InvalidTransition(
                        "cannot revoke auth/WORM posture mid-flight",
                    ));
                }
                next.tenant_authorized = *tenant_authorized;
                next.worm_mount_valid = *worm_mount_valid;
            }
            LanceBranchCommitEvent::ReconcileAmbiguousRpc => {
                if !state.needs_reconcile {
                    return Err(LanceCommitBranchError::InvalidTransition(
                        "no ambiguous RPC pending reconciliation",
                    ));
                }
                if state.writer_a_phase == LanceWriterPhase::StagingFragment {
                    next.writer_a_phase = LanceWriterPhase::Idle;
                } else if state.writer_a_phase == LanceWriterPhase::Committing {
                    next.writer_a_phase = LanceWriterPhase::ConflictRetry;
                }
                if state.writer_b_phase == LanceWriterPhase::StagingFragment {
                    next.writer_b_phase = LanceWriterPhase::Idle;
                    next.writer_b_on_branch = false;
                } else if state.writer_b_phase == LanceWriterPhase::Committing {
                    next.writer_b_phase = LanceWriterPhase::ConflictRetry;
                }
                next.needs_reconcile = false;
            }
        }

        Ok((next, effects))
    }

    /// Verifies all safety & security invariants (`INV-S48`, `INV-SEC14`).
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name when any safety property fails.
    pub fn check_invariants(state: &LanceBranchCommitState) -> Result<(), &'static str> {
        if state.main_version == 0
            || state.writer_a_base_ver == 0
            || state.writer_b_base_ver == 0
            || state.writer_a_base_ver > state.main_version
            || state.writer_b_base_ver > state.main_version
        {
            return Err("INV-S48: invalid main/base version ordering");
        }
        if matches!(
            state.writer_a_phase,
            LanceWriterPhase::FragmentReady | LanceWriterPhase::Committing
        ) && !state.writer_a_frag_durable
        {
            return Err("INV-S48: writer A manifest path lacks durable fragment");
        }
        if matches!(
            state.writer_b_phase,
            LanceWriterPhase::FragmentReady | LanceWriterPhase::Committing
        ) && !state.writer_b_frag_durable
        {
            return Err("INV-S48: writer B manifest path lacks durable fragment");
        }
        if state.branch_base_main_ver > state.main_version
            || (!state.branch_exists
                && (state.branch_version != 0
                    || state.branch_base_main_ver != 0
                    || state.writer_b_on_branch))
        {
            return Err("INV-S48: isolated branch metadata invariant violated");
        }
        if state.reader_pins > 0 && !state.cas_fragment_resident {
            return Err("INV-S48: pinned Peer CAS fragment evicted while readers active");
        }
        if (!state.tenant_authorized || !state.worm_mount_valid)
            && (matches!(
                state.writer_a_phase,
                LanceWriterPhase::StagingFragment | LanceWriterPhase::Committing
            ) || matches!(
                state.writer_b_phase,
                LanceWriterPhase::StagingFragment | LanceWriterPhase::Committing
            ))
        {
            return Err("INV-SEC14: active Lance mutation without valid auth and WORM posture");
        }
        Ok(())
    }
}

/// Exhaustively verifies [`LanceCommitBranchFsm`] via bounded BFS.
///
/// # Errors
///
/// Returns the violated invariant label if any reachable state fails invariants
/// or if state space truncates before full exploration.
pub fn bfs_verify_lance_branch_commit_fsm(max_states: usize) -> Result<usize, &'static str> {
    let init = LanceBranchCommitState::default();
    LanceCommitBranchFsm::check_invariants(&init)?;

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    while let Some(state) = queue.pop_front() {
        let mut actions = vec![
            LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: false },
            LanceBranchCommitEvent::AbortFragmentUpload { writer_is_b: false },
            LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: true },
            LanceBranchCommitEvent::AbortFragmentUpload { writer_is_b: true },
            LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: false },
            LanceBranchCommitEvent::AbortConditionalManifestCommit { writer_is_b: false },
            LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: true },
            LanceBranchCommitEvent::AbortConditionalManifestCommit { writer_is_b: true },
            LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b: false },
            LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b: true },
            LanceBranchCommitEvent::CreateIsolatedBranch,
            LanceBranchCommitEvent::ReleaseSharedCasPin,
            LanceBranchCommitEvent::EvictUnpinnedCasFragment,
            LanceBranchCommitEvent::HydrateCasFragment,
            LanceBranchCommitEvent::SetSecurityPosture {
                tenant_authorized: false,
                worm_mount_valid: false,
            },
            LanceBranchCommitEvent::SetSecurityPosture {
                tenant_authorized: true,
                worm_mount_valid: true,
            },
            LanceBranchCommitEvent::ReconcileAmbiguousRpc,
        ];
        if state.main_version < 3 {
            actions.push(LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: false,
                on_branch: false,
            });
            actions.push(LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: true,
                on_branch: false,
            });
            actions.push(LanceBranchCommitEvent::BeginConditionalManifestCommit {
                writer_is_b: false,
            });
            if !state.writer_b_on_branch {
                actions.push(LanceBranchCommitEvent::BeginConditionalManifestCommit {
                    writer_is_b: true,
                });
            }
        }
        if state.branch_version < 2 {
            actions.push(LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: true,
                on_branch: true,
            });
            if state.writer_b_on_branch {
                actions.push(LanceBranchCommitEvent::BeginConditionalManifestCommit {
                    writer_is_b: true,
                });
            }
        }
        if state.reader_pins < 2 {
            actions.push(LanceBranchCommitEvent::AcquireSharedCasPin);
        }

        for ev in actions {
            if let Ok((next, _)) = LanceCommitBranchFsm::step(&state, &ev) {
                LanceCommitBranchFsm::check_invariants(&next)?;
                if visited.insert(next.clone()) {
                    if visited.len() > max_states {
                        return Err("BFS state limit exceeded");
                    }
                    queue.push_back(next);
                }
            }
        }
    }

    Ok(visited.len())
}

// ============================================================================
// Serverless LanceDB & Dual-Engine (DuckDB + LanceDB) Sandbox Mount Plans
// ============================================================================

/// Canonical OSS prefix for a Serverless `LanceDB` dataset branch (`#116`, `#174`).
///
/// - `main`: `lake/{tenant}/{lake_name}/lance/`
/// - branch `<bname>`: `lake/{tenant}/{lake_name}/lance_branches/{bname}/`
///
/// # Errors
///
/// Fails closed if `tenant` or `branch` fails identifier validation (`INV-SEC14`).
pub fn canonical_lance_branch_prefix(
    tenant: &str,
    cfg: &MaboxDuckConfig,
    branch: &str,
) -> Result<String, String> {
    validate_identifier("tenant", tenant).map_err(|e| e.to_string())?;
    validate_identifier("branch", branch).map_err(|e| e.to_string())?;
    if branch == DEFAULT_BRANCH {
        Ok(canonical_lance_sibling_prefix(tenant, cfg))
    } else {
        Ok(format!(
            "{}lance_branches/{branch}/",
            canonical_lake_prefix(tenant, cfg)
        ))
    }
}

fn addressing_style_wire(style: ObjectStoreAddressingStyle) -> &'static str {
    match style {
        ObjectStoreAddressingStyle::Auto => "auto",
        ObjectStoreAddressingStyle::Path => "path",
        ObjectStoreAddressingStyle::VirtualHosted => "virtual_hosted",
    }
}

/// Wire-compatible Serverless `LanceDB` sandbox mount & runtime plan (`#116`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LanceSandboxPlan {
    pub tenant: String,
    pub lake_name: String,
    pub branch: String,
    pub read_only: bool,
    pub lance_mount_path: String,
    pub main_lance_prefix: String,
    pub active_branch_prefix: String,
    /// Shared `#85` AZ Peer CAS unified `NVMe` cache pool identifier.
    pub shared_nvme_cache_pool: String,
    /// Exact `mabox-control` `MountSpec` entries (WORM, zero guest creds, `FUSE_PASSTHROUGH` auto).
    pub mounts: Vec<Value>,
    /// Fail-closed sandbox policy (`allow_hosts = []`, `#92` prefetch, `#94` zram).
    pub sandbox_policy: Value,
}

/// Builds a fail-closed Serverless `LanceDB` sandbox plan over `mabox-vfs`
/// (`MountKind::ObjectStore` + `FUSE_PASSTHROUGH` + `#85` AZ Peer CAS, `#116`).
///
/// # Errors
///
/// Fails closed if `tenant`, `branch`, or the WORM `MountSpec` violates `INV-SEC14`.
pub fn build_lance_sandbox_plan(
    tenant: &str,
    cfg: &MaboxDuckConfig,
    branch: &str,
    read_only: bool,
) -> Result<LanceSandboxPlan, String> {
    let main_lance_prefix = canonical_lance_sibling_prefix(tenant, cfg);
    let active_branch_prefix = canonical_lance_branch_prefix(tenant, cfg, branch)?;
    let allow_create = !read_only;
    let sync_mode = "write_through";

    validate_worm_mount_spec(&WormMountCheck {
        sync_mode,
        allow_create,
        allow_overwrite: false,
        allow_delete: false,
        max_append_bytes: 0,
        endpoint: &cfg.lake.endpoint,
    })
    .map_err(ToOwned::to_owned)?;

    let make_obj_mount = |mount_path: &str, prefix: &str, can_create: bool| {
        let mut obj = json!({
            "endpoint": cfg.lake.endpoint,
            "bucket": cfg.lake.bucket,
            "prefix": prefix,
            "addressing_style": addressing_style_wire(cfg.lake.addressing_style),
            "sync_mode": sync_mode,
            "permissions": {
                "allow_create": can_create,
                "allow_overwrite": false,
                "allow_delete": false,
                "max_append_bytes": 0,
            },
            "use_if_match": true,
            "fuse_passthrough": "auto",
            "shared_nvme_cache_pool": "az_peer_cas",
        });
        if let Some(region) = &cfg.lake.region {
            obj["region"] = json!(region);
        }
        json!({
            "mount_path": mount_path,
            "kind": "object_store",
            "read_only": !can_create,
            "object_store": obj,
        })
    };

    let mut mounts = Vec::new();
    if branch == DEFAULT_BRANCH {
        mounts.push(make_obj_mount(
            DEFAULT_LANCE_MOUNT_PATH,
            &main_lance_prefix,
            allow_create,
        ));
    } else {
        // Isolated branch: parent `main` mounted strictly read-only for zero-copy
        // fragment reads; branch writes strictly confined to `lance_branches/<branch>/`!
        mounts.push(make_obj_mount(
            DEFAULT_LANCE_MOUNT_PATH,
            &main_lance_prefix,
            false,
        ));
        mounts.push(make_obj_mount(
            "/mnt/lance-branch",
            &active_branch_prefix,
            allow_create,
        ));
    }

    let sandbox_policy = json!({
        "network": {
            "allow_hosts": [],
        },
        "resources": {
            "vcpu": cfg.compute.vcpu,
            "memory_mib": cfg.compute.memory_mib,
            "zram_swap": true,
            "working_set_prefetch": true,
        },
        "zero_credential_guest": true,
        "temp_directory": DEFAULT_TEMP_DIR,
    });

    Ok(LanceSandboxPlan {
        tenant: tenant.to_owned(),
        lake_name: cfg.lake.name.clone(),
        branch: branch.to_owned(),
        read_only,
        lance_mount_path: DEFAULT_LANCE_MOUNT_PATH.to_owned(),
        main_lance_prefix,
        active_branch_prefix,
        shared_nvme_cache_pool: "az_peer_cas".to_owned(),
        mounts,
        sandbox_policy,
    })
}

/// Dual-engine (`DuckDB` OLAP + `LanceDB` Multimodal Vector/Hybrid Search)
/// sandbox plan sharing one OSS/R2 lakehouse and one `#85` AZ Peer CAS `NVMe` pool
/// for zero-copy in-process Arrow C Data Interface interoperability (`#116`, `#174`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DualEngineSandboxPlan {
    pub tenant: String,
    pub lake_name: String,
    pub branch: String,
    pub duck_mount_path: String,
    pub lance_mount_path: String,
    pub duck_plan: SandboxMountPlan,
    pub lance_plan: LanceSandboxPlan,
    pub shared_nvme_cache_pool: String,
    pub arrow_zero_copy_in_process: bool,
}

/// Builds a unified dual-engine `DuckDB` + `LanceDB` sandbox plan (`#116`, `#174`).
///
/// # Errors
///
/// Fails closed if either the `DuckLake` or `LanceDB` WORM mount plan fails validation.
pub fn build_dual_engine_sandbox_plan(
    tenant: &str,
    cfg: &MaboxDuckConfig,
    branch: &str,
    read_only: bool,
) -> Result<DualEngineSandboxPlan, String> {
    let duck_plan = build_sandbox_mount_plan(tenant, cfg, branch, read_only)?;
    let lance_plan = build_lance_sandbox_plan(tenant, cfg, branch, read_only)?;
    Ok(DualEngineSandboxPlan {
        tenant: tenant.to_owned(),
        lake_name: cfg.lake.name.clone(),
        branch: branch.to_owned(),
        duck_mount_path: DEFAULT_LAKE_MOUNT_PATH.to_owned(),
        lance_mount_path: DEFAULT_LANCE_MOUNT_PATH.to_owned(),
        duck_plan,
        lance_plan,
        shared_nvme_cache_pool: "az_peer_cas".to_owned(),
        arrow_zero_copy_in_process: true,
    })
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::similar_names)]
mod tests {
    use super::*;
    use crate::config::parse_duck_toml;

    #[test]
    fn exhaustive_bfs_lance_branch_commit_fsm_and_anti_vacuity() {
        const EXPECTED_STATES: usize = 5_488;
        let states = bfs_verify_lance_branch_commit_fsm(20_000)
            .expect("exhaustive BFS must pass all INV-S48 / INV-SEC14 invariants");
        assert_eq!(states, EXPECTED_STATES);
        // Exact limit boundary kills `>`, `>=`, `==`, and `<` mutations on `visited.len() > max_states`.
        assert_eq!(
            bfs_verify_lance_branch_commit_fsm(EXPECTED_STATES),
            Ok(EXPECTED_STATES)
        );
        assert_eq!(
            bfs_verify_lance_branch_commit_fsm(EXPECTED_STATES - 1),
            Err("BFS state limit exceeded")
        );
        assert_eq!(
            bfs_verify_lance_branch_commit_fsm(1),
            Err("BFS state limit exceeded")
        );

        // Exhaustive isolated negative anti-vacuity counterexamples for EVERY invariant clause:
        let bad_states = [
            LanceBranchCommitState {
                main_version: 0,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_a_base_ver: 0,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_b_base_ver: 0,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_a_base_ver: 2,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_b_base_ver: 2,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_a_phase: LanceWriterPhase::FragmentReady,
                writer_a_frag_durable: false,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_a_phase: LanceWriterPhase::Committing,
                writer_a_frag_durable: false,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_b_phase: LanceWriterPhase::FragmentReady,
                writer_b_frag_durable: false,
                ..Default::default()
            },
            LanceBranchCommitState {
                writer_b_phase: LanceWriterPhase::Committing,
                writer_b_frag_durable: false,
                ..Default::default()
            },
            LanceBranchCommitState {
                branch_exists: true,
                branch_base_main_ver: 2,
                ..Default::default()
            },
            LanceBranchCommitState {
                branch_exists: false,
                branch_version: 1,
                ..Default::default()
            },
            LanceBranchCommitState {
                branch_exists: false,
                branch_base_main_ver: 1,
                ..Default::default()
            },
            LanceBranchCommitState {
                branch_exists: false,
                writer_b_on_branch: true,
                ..Default::default()
            },
            LanceBranchCommitState {
                reader_pins: 1,
                cas_fragment_resident: false,
                ..Default::default()
            },
            LanceBranchCommitState {
                tenant_authorized: false,
                writer_a_phase: LanceWriterPhase::StagingFragment,
                ..Default::default()
            },
            LanceBranchCommitState {
                worm_mount_valid: false,
                writer_a_phase: LanceWriterPhase::Committing,
                writer_a_frag_durable: true,
                ..Default::default()
            },
            LanceBranchCommitState {
                tenant_authorized: false,
                writer_b_phase: LanceWriterPhase::StagingFragment,
                ..Default::default()
            },
            LanceBranchCommitState {
                worm_mount_valid: false,
                writer_b_phase: LanceWriterPhase::Committing,
                writer_b_frag_durable: true,
                ..Default::default()
            },
        ];
        for (idx, bad) in bad_states.iter().enumerate() {
            assert!(
                LanceCommitBranchFsm::check_invariants(bad).is_err(),
                "expected check_invariants failure for bad_states[{idx}]"
            );
        }
        // Valid boundary cases: reader_pins==0 & !cas_fragment_resident is OK; unauth while Idle is OK.
        assert!(
            LanceCommitBranchFsm::check_invariants(&LanceBranchCommitState {
                reader_pins: 0,
                cas_fragment_resident: false,
                tenant_authorized: false,
                worm_mount_valid: false,
                ..Default::default()
            })
            .is_ok()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn optimistic_cas_conflict_isolated_branch_and_cas_pin_lifecycle() {
        let s0 = LanceBranchCommitState::default();
        let (s1, _) =
            LanceCommitBranchFsm::step(&s0, &LanceBranchCommitEvent::CreateIsolatedBranch).unwrap();
        assert!(s1.branch_exists);
        assert_eq!(s1.branch_base_main_ver, 1);
        assert_eq!(s1.branch_version, 0);
        assert!(
            LanceCommitBranchFsm::step(&s1, &LanceBranchCommitEvent::CreateIsolatedBranch).is_err()
        );

        let (s2, stage_a_eff) = LanceCommitBranchFsm::step(
            &s1,
            &LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: false,
                on_branch: false,
            },
        )
        .unwrap();
        assert_eq!(
            stage_a_eff,
            vec![LanceBranchCommitEffect::UploadImmutableFragment {
                writer_is_b: false,
                on_branch: false,
                base_version: 1,
            }]
        );
        // Reconcile pending blocks all mutating operations!
        assert_eq!(
            LanceCommitBranchFsm::step(
                &s2,
                &LanceBranchCommitEvent::BeginStageFragment {
                    writer_is_b: true,
                    on_branch: false,
                },
            ),
            Err(LanceCommitBranchError::ReconcilePending)
        );
        assert_eq!(
            LanceCommitBranchFsm::step(
                &s2,
                &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: false },
            ),
            Err(LanceCommitBranchError::ReconcilePending)
        );
        assert_eq!(
            LanceCommitBranchFsm::step(
                &s2,
                &LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b: false },
            ),
            Err(LanceCommitBranchError::ReconcilePending)
        );
        assert_eq!(
            LanceCommitBranchFsm::step(&s2, &LanceBranchCommitEvent::CreateIsolatedBranch),
            Err(LanceCommitBranchError::ReconcilePending)
        );

        let (s3, _) = LanceCommitBranchFsm::step(
            &s2,
            &LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: false },
        )
        .unwrap();
        let (s4, _) = LanceCommitBranchFsm::step(
            &s3,
            &LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: true,
                on_branch: false,
            },
        )
        .unwrap();
        let (s5, _) = LanceCommitBranchFsm::step(
            &s4,
            &LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: true },
        )
        .unwrap();

        // Writer A commits main v1 -> v2!
        let (s6, commit_a_eff) = LanceCommitBranchFsm::step(
            &s5,
            &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: false },
        )
        .unwrap();
        assert_eq!(
            commit_a_eff,
            vec![LanceBranchCommitEffect::PutConditionalManifest {
                writer_is_b: false,
                on_branch: false,
                expected_base: 1,
                target_version: 2,
            }]
        );
        let (s7, done_a_eff) = LanceCommitBranchFsm::step(
            &s6,
            &LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: false },
        )
        .unwrap();
        assert_eq!(s7.main_version, 2);
        assert_eq!(
            done_a_eff,
            vec![LanceBranchCommitEffect::CommittedVersion {
                on_branch: false,
                new_version: 2,
            }]
        );

        // Stale Writer B (base v1) hits deterministic OptimisticVersionConflict!
        let (s8, commit_b_eff) = LanceCommitBranchFsm::step(
            &s7,
            &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: true },
        )
        .unwrap();
        assert_eq!(
            commit_b_eff,
            vec![LanceBranchCommitEffect::PutConditionalManifest {
                writer_is_b: true,
                on_branch: false,
                expected_base: 1,
                target_version: 2,
            }]
        );
        let (s9, conflict_b_eff) = LanceCommitBranchFsm::step(
            &s8,
            &LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: true },
        )
        .unwrap();
        assert_eq!(s9.main_version, 2);
        assert_eq!(s9.writer_b_phase, LanceWriterPhase::ConflictRetry);
        assert_eq!(
            conflict_b_eff,
            vec![LanceBranchCommitEffect::OptimisticVersionConflict {
                writer_is_b: true,
                expected_base: 1,
                actual_main_version: 2,
            }]
        );

        // Writer B resolves conflict and commits on isolated branch -> main stays v2, branch advances 0 -> 1!
        let (s10, _) = LanceCommitBranchFsm::step(
            &s9,
            &LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b: true },
        )
        .unwrap();
        let (s11, stage_br_eff) = LanceCommitBranchFsm::step(
            &s10,
            &LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: true,
                on_branch: true,
            },
        )
        .unwrap();
        assert_eq!(
            stage_br_eff,
            vec![LanceBranchCommitEffect::UploadImmutableFragment {
                writer_is_b: true,
                on_branch: true,
                base_version: 1,
            }]
        );
        let (s12, _) = LanceCommitBranchFsm::step(
            &s11,
            &LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: true },
        )
        .unwrap();
        let (s13, commit_br_eff) = LanceCommitBranchFsm::step(
            &s12,
            &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: true },
        )
        .unwrap();
        assert_eq!(
            commit_br_eff,
            vec![LanceBranchCommitEffect::PutConditionalManifest {
                writer_is_b: true,
                on_branch: true,
                expected_base: 1,
                target_version: 1,
            }]
        );
        let (s14, done_br_eff) = LanceCommitBranchFsm::step(
            &s13,
            &LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: true },
        )
        .unwrap();
        assert_eq!(s14.main_version, 2);
        assert_eq!(s14.branch_version, 1);
        assert!(!s14.writer_b_on_branch);
        assert_eq!(
            done_br_eff,
            vec![LanceBranchCommitEffect::CommittedVersion {
                on_branch: true,
                new_version: 1,
            }]
        );

        // Shared Peer CAS reader pins protect against LRU eviction until unpinned!
        let (p1, _) =
            LanceCommitBranchFsm::step(&s14, &LanceBranchCommitEvent::AcquireSharedCasPin).unwrap();
        assert_eq!(p1.reader_pins, 1);
        assert_eq!(
            LanceCommitBranchFsm::step(&p1, &LanceBranchCommitEvent::EvictUnpinnedCasFragment),
            Err(LanceCommitBranchError::PinnedCasProtected { reader_pins: 1 })
        );
        let (p2, _) =
            LanceCommitBranchFsm::step(&p1, &LanceBranchCommitEvent::ReleaseSharedCasPin).unwrap();
        assert_eq!(p2.reader_pins, 0);
        assert!(
            LanceCommitBranchFsm::step(&p2, &LanceBranchCommitEvent::ReleaseSharedCasPin).is_err()
        );
        let (p3, _) =
            LanceCommitBranchFsm::step(&p2, &LanceBranchCommitEvent::EvictUnpinnedCasFragment)
                .unwrap();
        assert!(!p3.cas_fragment_resident);
        assert!(
            LanceCommitBranchFsm::step(&p3, &LanceBranchCommitEvent::EvictUnpinnedCasFragment)
                .is_err()
        );
        assert!(
            LanceCommitBranchFsm::step(&p3, &LanceBranchCommitEvent::AcquireSharedCasPin).is_err()
        );
        let (p4, _) =
            LanceCommitBranchFsm::step(&p3, &LanceBranchCommitEvent::HydrateCasFragment).unwrap();
        assert!(p4.cas_fragment_resident);
        assert!(
            LanceCommitBranchFsm::step(&p4, &LanceBranchCommitEvent::HydrateCasFragment).is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn error_and_reconcile_paths_cover_all_guards() {
        let s0 = LanceBranchCommitState::default();
        assert!(
            LanceCommitBranchError::UnauthorizedOrNonWorm
                .to_string()
                .contains("INV-SEC14")
        );
        assert!(
            LanceCommitBranchError::ReconcilePending
                .to_string()
                .contains("reconciliation")
        );
        assert!(
            LanceCommitBranchError::PinnedCasProtected { reader_pins: 2 }
                .to_string()
                .contains("2 active reader pin")
        );
        assert!(
            LanceCommitBranchError::InvalidTransition("bad")
                .to_string()
                .contains("bad")
        );

        // Unauthorized & non-WORM postures fail closed independently on every write/commit/pin/hydrate.
        for (auth, worm) in [(false, true), (true, false)] {
            let (bad_posture, _) = LanceCommitBranchFsm::step(
                &s0,
                &LanceBranchCommitEvent::SetSecurityPosture {
                    tenant_authorized: auth,
                    worm_mount_valid: worm,
                },
            )
            .unwrap();
            assert_eq!(
                LanceCommitBranchFsm::step(
                    &bad_posture,
                    &LanceBranchCommitEvent::BeginStageFragment {
                        writer_is_b: false,
                        on_branch: false,
                    },
                ),
                Err(LanceCommitBranchError::UnauthorizedOrNonWorm)
            );
            assert_eq!(
                LanceCommitBranchFsm::step(
                    &bad_posture,
                    &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: false },
                ),
                Err(LanceCommitBranchError::UnauthorizedOrNonWorm)
            );
            assert_eq!(
                LanceCommitBranchFsm::step(
                    &bad_posture,
                    &LanceBranchCommitEvent::CreateIsolatedBranch,
                ),
                Err(LanceCommitBranchError::UnauthorizedOrNonWorm)
            );
            if !auth {
                assert_eq!(
                    LanceCommitBranchFsm::step(
                        &bad_posture,
                        &LanceBranchCommitEvent::AcquireSharedCasPin,
                    ),
                    Err(LanceCommitBranchError::UnauthorizedOrNonWorm)
                );
                let mut evicted = bad_posture.clone();
                evicted.cas_fragment_resident = false;
                assert_eq!(
                    LanceCommitBranchFsm::step(
                        &evicted,
                        &LanceBranchCommitEvent::HydrateCasFragment,
                    ),
                    Err(LanceCommitBranchError::UnauthorizedOrNonWorm)
                );
            }
        }

        // Invalid branch & wrong-phase rejections on Writer A and Writer B.
        assert!(
            LanceCommitBranchFsm::step(
                &s0,
                &LanceBranchCommitEvent::BeginStageFragment {
                    writer_is_b: false,
                    on_branch: true,
                },
            )
            .is_err()
        );
        assert!(
            LanceCommitBranchFsm::step(
                &s0,
                &LanceBranchCommitEvent::BeginStageFragment {
                    writer_is_b: true,
                    on_branch: true,
                },
            )
            .is_err()
        );
        for ev in [
            LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: false },
            LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: true },
            LanceBranchCommitEvent::AbortFragmentUpload { writer_is_b: false },
            LanceBranchCommitEvent::AbortFragmentUpload { writer_is_b: true },
            LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: false },
            LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: true },
            LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: false },
            LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: true },
            LanceBranchCommitEvent::AbortConditionalManifestCommit { writer_is_b: false },
            LanceBranchCommitEvent::AbortConditionalManifestCommit { writer_is_b: true },
            LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b: false },
            LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b: true },
            LanceBranchCommitEvent::ReconcileAmbiguousRpc,
        ] {
            assert!(LanceCommitBranchFsm::step(&s0, &ev).is_err());
        }

        // Writer A & B: AbortFragmentUpload, AbortConditionalManifestCommit, and ReconcileAmbiguousRpc!
        let (sa_stage, _) = LanceCommitBranchFsm::step(
            &s0,
            &LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: false,
                on_branch: false,
            },
        )
        .unwrap();
        let (sa_aborted, _) = LanceCommitBranchFsm::step(
            &sa_stage,
            &LanceBranchCommitEvent::AbortFragmentUpload { writer_is_b: false },
        )
        .unwrap();
        assert_eq!(sa_aborted.writer_a_phase, LanceWriterPhase::Idle);

        // Writer A reconcile from StagingFragment & Committing; non-Idle double-stage rejection.
        assert!(
            LanceCommitBranchFsm::step(
                &sa_stage,
                &LanceBranchCommitEvent::SetSecurityPosture {
                    tenant_authorized: false,
                    worm_mount_valid: true,
                },
            )
            .is_err()
        );
        let (sa_rec, _) =
            LanceCommitBranchFsm::step(&sa_stage, &LanceBranchCommitEvent::ReconcileAmbiguousRpc)
                .unwrap();
        assert_eq!(sa_rec.writer_a_phase, LanceWriterPhase::Idle);

        let (sa_ready, _) = LanceCommitBranchFsm::step(
            &sa_stage,
            &LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: false },
        )
        .unwrap();
        assert!(
            LanceCommitBranchFsm::step(
                &sa_ready,
                &LanceBranchCommitEvent::BeginStageFragment {
                    writer_is_b: false,
                    on_branch: false,
                },
            )
            .is_err()
        );
        let (sa_comm, _) = LanceCommitBranchFsm::step(
            &sa_ready,
            &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: false },
        )
        .unwrap();
        let (sa_comm_abort, _) = LanceCommitBranchFsm::step(
            &sa_comm,
            &LanceBranchCommitEvent::AbortConditionalManifestCommit { writer_is_b: false },
        )
        .unwrap();
        assert_eq!(
            sa_comm_abort.writer_a_phase,
            LanceWriterPhase::ConflictRetry
        );
        let (sa_comm_rec, _) =
            LanceCommitBranchFsm::step(&sa_comm, &LanceBranchCommitEvent::ReconcileAmbiguousRpc)
                .unwrap();
        assert_eq!(sa_comm_rec.writer_a_phase, LanceWriterPhase::ConflictRetry);

        // Writer B abort & reconcile from StagingFragment & Committing, plus Writer A conflict when B wins first!
        let (sb_stage, _) = LanceCommitBranchFsm::step(
            &sa_ready,
            &LanceBranchCommitEvent::BeginStageFragment {
                writer_is_b: true,
                on_branch: false,
            },
        )
        .unwrap();
        assert!(
            LanceCommitBranchFsm::step(
                &sb_stage,
                &LanceBranchCommitEvent::SetSecurityPosture {
                    tenant_authorized: true,
                    worm_mount_valid: false,
                },
            )
            .is_err()
        );
        let (sb_abort_stage, _) = LanceCommitBranchFsm::step(
            &sb_stage,
            &LanceBranchCommitEvent::AbortFragmentUpload { writer_is_b: true },
        )
        .unwrap();
        assert_eq!(sb_abort_stage.writer_b_phase, LanceWriterPhase::Idle);
        let (sb_rec_stage, _) =
            LanceCommitBranchFsm::step(&sb_stage, &LanceBranchCommitEvent::ReconcileAmbiguousRpc)
                .unwrap();
        assert_eq!(sb_rec_stage.writer_b_phase, LanceWriterPhase::Idle);

        let (sb_ready, _) = LanceCommitBranchFsm::step(
            &sb_stage,
            &LanceBranchCommitEvent::CompleteFragmentUpload { writer_is_b: true },
        )
        .unwrap();
        assert!(
            LanceCommitBranchFsm::step(
                &sb_ready,
                &LanceBranchCommitEvent::BeginStageFragment {
                    writer_is_b: true,
                    on_branch: false,
                },
            )
            .is_err()
        );
        let (sb_comm, _) = LanceCommitBranchFsm::step(
            &sb_ready,
            &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: true },
        )
        .unwrap();
        let (sb_comm_abort, _) = LanceCommitBranchFsm::step(
            &sb_comm,
            &LanceBranchCommitEvent::AbortConditionalManifestCommit { writer_is_b: true },
        )
        .unwrap();
        assert_eq!(
            sb_comm_abort.writer_b_phase,
            LanceWriterPhase::ConflictRetry
        );
        let (sb_comm_rec, _) =
            LanceCommitBranchFsm::step(&sb_comm, &LanceBranchCommitEvent::ReconcileAmbiguousRpc)
                .unwrap();
        assert_eq!(sb_comm_rec.writer_b_phase, LanceWriterPhase::ConflictRetry);

        // Writer B commits v1 -> v2, forcing Writer A into OptimisticVersionConflict!
        let (after_b, _) = LanceCommitBranchFsm::step(
            &sb_comm,
            &LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: true },
        )
        .unwrap();
        assert_eq!(after_b.main_version, 2);
        let (a_comm, _) = LanceCommitBranchFsm::step(
            &after_b,
            &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: false },
        )
        .unwrap();
        let (a_conf, eff_a_conf) = LanceCommitBranchFsm::step(
            &a_comm,
            &LanceBranchCommitEvent::CompleteConditionalManifestCommit { writer_is_b: false },
        )
        .unwrap();
        assert_eq!(a_conf.writer_a_phase, LanceWriterPhase::ConflictRetry);
        assert_eq!(
            eff_a_conf,
            vec![LanceBranchCommitEffect::OptimisticVersionConflict {
                writer_is_b: false,
                expected_base: 1,
                actual_main_version: 2,
            }]
        );
        let (a_idle, _) = LanceCommitBranchFsm::step(
            &a_conf,
            &LanceBranchCommitEvent::ResolveConflictOrAbort { writer_is_b: false },
        )
        .unwrap();
        assert_eq!(a_idle.writer_a_phase, LanceWriterPhase::Idle);

        // FragmentReady without durable flag fails closed on BeginConditionalManifestCommit.
        let bad_a_unready = LanceBranchCommitState {
            writer_a_phase: LanceWriterPhase::FragmentReady,
            writer_a_frag_durable: false,
            ..Default::default()
        };
        assert!(
            LanceCommitBranchFsm::step(
                &bad_a_unready,
                &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: false },
            )
            .is_err()
        );
        let bad_b_unready = LanceBranchCommitState {
            writer_b_phase: LanceWriterPhase::FragmentReady,
            writer_b_frag_durable: false,
            ..Default::default()
        };
        assert!(
            LanceCommitBranchFsm::step(
                &bad_b_unready,
                &LanceBranchCommitEvent::BeginConditionalManifestCommit { writer_is_b: true },
            )
            .is_err()
        );
        // SetSecurityPosture rejects revoking while writer_a/writer_b is Committing even without needs_reconcile.
        let comm_a_only = LanceBranchCommitState {
            writer_a_phase: LanceWriterPhase::Committing,
            writer_a_frag_durable: true,
            needs_reconcile: false,
            ..Default::default()
        };
        assert!(
            LanceCommitBranchFsm::step(
                &comm_a_only,
                &LanceBranchCommitEvent::SetSecurityPosture {
                    tenant_authorized: false,
                    worm_mount_valid: true,
                },
            )
            .is_err()
        );
        let comm_b_only = LanceBranchCommitState {
            writer_b_phase: LanceWriterPhase::Committing,
            writer_b_frag_durable: true,
            needs_reconcile: false,
            ..Default::default()
        };
        assert!(
            LanceCommitBranchFsm::step(
                &comm_b_only,
                &LanceBranchCommitEvent::SetSecurityPosture {
                    tenant_authorized: true,
                    worm_mount_valid: false,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn lance_and_dual_engine_sandbox_plans_enforce_worm_peer_cas_and_branch_isolation() {
        assert_eq!(
            addressing_style_wire(ObjectStoreAddressingStyle::Auto),
            "auto"
        );
        assert_eq!(
            addressing_style_wire(ObjectStoreAddressingStyle::Path),
            "path"
        );
        assert_eq!(
            addressing_style_wire(ObjectStoreAddressingStyle::VirtualHosted),
            "virtual_hosted"
        );

        let cfg = parse_duck_toml(
            r#"
[lake]
name = "multimodal"
bucket = "corp-lake"
region = "us-central1"
"#,
        )
        .unwrap();

        let main_plan = build_lance_sandbox_plan("acme", &cfg, "main", false).unwrap();
        assert_eq!(main_plan.main_lance_prefix, "lake/acme/multimodal/lance/");
        assert_eq!(
            main_plan.active_branch_prefix,
            "lake/acme/multimodal/lance/"
        );
        assert_eq!(main_plan.mounts.len(), 1);
        assert_eq!(main_plan.mounts[0]["mount_path"], "/mnt/lance");
        assert_eq!(main_plan.mounts[0]["read_only"], false);
        assert_eq!(
            main_plan.mounts[0]["object_store"]["permissions"]["allow_create"],
            true
        );
        assert_eq!(
            main_plan.mounts[0]["object_store"]["permissions"]["allow_overwrite"],
            false
        );
        assert_eq!(
            main_plan.mounts[0]["object_store"]["permissions"]["allow_delete"],
            false
        );
        assert_eq!(
            main_plan.mounts[0]["object_store"]["permissions"]["max_append_bytes"],
            0
        );
        assert_eq!(
            main_plan.mounts[0]["object_store"]["fuse_passthrough"],
            "auto"
        );
        assert_eq!(
            main_plan.mounts[0]["object_store"]["shared_nvme_cache_pool"],
            "az_peer_cas"
        );
        assert_eq!(main_plan.mounts[0]["object_store"]["region"], "us-central1");
        assert_eq!(
            main_plan.sandbox_policy["network"]["allow_hosts"],
            json!([])
        );
        assert_eq!(main_plan.sandbox_policy["zero_credential_guest"], true);

        // Read-only main plan & no-region config check:
        let cfg_no_region = parse_duck_toml(
            r#"
[lake]
name = "multimodal"
bucket = "corp-lake"
addressing_style = "path"
"#,
        )
        .unwrap();
        let ro_plan = build_lance_sandbox_plan("acme", &cfg_no_region, "main", true).unwrap();
        assert!(ro_plan.read_only);
        assert_eq!(ro_plan.mounts[0]["read_only"], true);
        assert_eq!(
            ro_plan.mounts[0]["object_store"]["permissions"]["allow_create"],
            false
        );
        assert_eq!(
            ro_plan.mounts[0]["object_store"]["addressing_style"],
            "path"
        );
        assert!(ro_plan.mounts[0]["object_store"].get("region").is_none());

        // Isolated branch mounts main read-only and confines writes to lance_branches/<branch>/.
        let branch_plan = build_lance_sandbox_plan("acme", &cfg, "pr-eval-42", false).unwrap();
        assert_eq!(
            branch_plan.active_branch_prefix,
            "lake/acme/multimodal/lance_branches/pr-eval-42/"
        );
        assert_eq!(branch_plan.mounts.len(), 2);
        assert_eq!(branch_plan.mounts[0]["mount_path"], "/mnt/lance");
        assert_eq!(branch_plan.mounts[0]["read_only"], true);
        assert_eq!(
            branch_plan.mounts[0]["object_store"]["permissions"]["allow_create"],
            false
        );
        assert_eq!(branch_plan.mounts[1]["mount_path"], "/mnt/lance-branch");
        assert_eq!(branch_plan.mounts[1]["read_only"], false);
        assert_eq!(
            branch_plan.mounts[1]["object_store"]["prefix"],
            "lake/acme/multimodal/lance_branches/pr-eval-42/"
        );

        // Invalid tenant/branch fails closed.
        assert!(canonical_lance_branch_prefix("../escape", &cfg, "main").is_err());
        assert!(canonical_lance_branch_prefix("acme", &cfg, "../escape").is_err());

        // Dual-engine DuckDB + LanceDB sandbox plan shares the exact same lake & Peer CAS pool!
        let dual = build_dual_engine_sandbox_plan("acme", &cfg, "main", false).unwrap();
        assert_eq!(dual.duck_mount_path, "/mnt/lake");
        assert_eq!(dual.lance_mount_path, "/mnt/lance");
        assert_eq!(dual.shared_nvme_cache_pool, "az_peer_cas");
        assert!(dual.arrow_zero_copy_in_process);
        assert_eq!(dual.duck_plan.data_prefix, "lake/acme/multimodal/ducklake/");
        assert_eq!(
            dual.lance_plan.main_lance_prefix,
            "lake/acme/multimodal/lance/"
        );
    }
}
