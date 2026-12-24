//! Pure Sans-I/O Post-PITR Reverse Orphan-VM Reconciliation FSM (Issue #196,
//! `INV-S39`, `INV-L26`).
//!
//! Protects worker nodes from retaining zombie microVMs after a PostgreSQL
//! point-in-time recovery (PITR) rolls the database back by seconds/minutes,
//! while strictly guaranteeing that in-flight creating sandboxes or transient
//! lookup glitches are NEVER reaped:
//!
//! 1. Authoritative DB sandboxes (`DbSandboxPresence::AuthoritativeLive`) and
//!    worker-reported in-flight operations (`in_flight == true`) immediately
//!    clear any suspect state and are NEVER issued `DestroyOrphan`.
//! 2. Absent/mismatched/terminal sandboxes must be observed missing across BOTH
//!    `>= min_missing_polls` consecutive inventory snapshots AND `>= grace_window_ms`
//!    elapsed monotonic time before transitioning `Suspect -> ReapIssued`.
//! 3. `DestroyOrphan` directives carry exact `(generation, fence_token)` stamps
//!    checked again on the worker via [`should_execute_worker_orphan_reap`].
//!
//! Verified in `formal/ilvm/orphan_vm_reconcile.ilvm` (13/13 ILVM mutants killed,
//! `u64_bound_clipped: false`) and exhaustively checked below via `bfs_verify`.

use std::collections::{BTreeMap, BTreeSet};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default safety grace window (30 s) before a missing worker VM is reaped.
pub const DEFAULT_ORPHAN_RECONCILE_GRACE_MS: u64 = 30_000;

/// Minimum enforced safety grace window (1 s) preventing immediate single-tick reaping.
pub const MIN_ORPHAN_RECONCILE_GRACE_MS: u64 = 1_000;

/// Default consecutive missing inventory polls required before issuing `DestroyOrphan`.
pub const DEFAULT_ORPHAN_MIN_MISSING_POLLS: u32 = 2;

/// Minimum enforced consecutive missing inventory polls required before reaping.
pub const MIN_ORPHAN_MISSING_POLLS: u32 = 2;

/// Upper bound on live sandbox inventory entries sent in one worker poll.
pub const MAX_LIVE_SANDBOX_INVENTORY_PER_POLL: usize = 1024;

/// Configuration for [`OrphanVmReconcileFsm`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OrphanReconcileConfig {
    pub grace_window_ms: u64,
    pub min_missing_polls: u32,
}

impl Default for OrphanReconcileConfig {
    fn default() -> Self {
        Self {
            grace_window_ms: DEFAULT_ORPHAN_RECONCILE_GRACE_MS,
            min_missing_polls: DEFAULT_ORPHAN_MIN_MISSING_POLLS,
        }
    }
}

impl OrphanReconcileConfig {
    /// Clamps configuration into fail-closed safety bounds (`>= 1s`, `>= 2` polls).
    #[must_use]
    pub const fn normalized(self) -> Self {
        let grace_window_ms = if self.grace_window_ms < MIN_ORPHAN_RECONCILE_GRACE_MS {
            MIN_ORPHAN_RECONCILE_GRACE_MS
        } else {
            self.grace_window_ms
        };
        let min_missing_polls = if self.min_missing_polls < MIN_ORPHAN_MISSING_POLLS {
            MIN_ORPHAN_MISSING_POLLS
        } else {
            self.min_missing_polls
        };
        Self {
            grace_window_ms,
            min_missing_polls,
        }
    }
}

/// Authoritative control-plane database classification for a live worker VM.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DbSandboxPresence {
    /// DB row exists, is assigned to this node with matching generation, and is not terminal `Stopped`.
    AuthoritativeLive,
    /// DB row does not exist (e.g., lost during PostgreSQL PITR rollback).
    MissingFromDb,
    /// DB row exists but belongs to another node or a different runtime generation.
    ReassignedOrStaleGeneration,
    /// DB row is already in terminal `Stopped` state while the VM still runs on the worker.
    TerminalInDb,
}

impl DbSandboxPresence {
    /// Stable diagnostic reason tag emitted in `DestroyOrphan` directives and audit logs.
    #[must_use]
    pub const fn reason_tag(self) -> &'static str {
        match self {
            Self::AuthoritativeLive => "authoritative_live",
            Self::MissingFromDb => "missing_from_db_pitr_rollback",
            Self::ReassignedOrStaleGeneration => "reassigned_or_stale_generation",
            Self::TerminalInDb => "terminal_stopped_in_db",
        }
    }
}

/// Pure classifier mapping an authoritative DB lookup onto [`DbSandboxPresence`].
#[must_use]
pub fn classify_db_sandbox_presence(
    node_id: &str,
    reported_generation: u64,
    db_row: Option<(Option<&str>, u64, bool)>,
) -> DbSandboxPresence {
    let Some((assigned_node, db_generation, is_terminal_stopped)) = db_row else {
        return DbSandboxPresence::MissingFromDb;
    };
    if is_terminal_stopped {
        return DbSandboxPresence::TerminalInDb;
    }
    if assigned_node != Some(node_id) || db_generation != reported_generation {
        return DbSandboxPresence::ReassignedOrStaleGeneration;
    }
    DbSandboxPresence::AuthoritativeLive
}

/// Pure worker-side double-fence gate deciding whether a `DestroyOrphan` directive
/// may destroy the local sandbox instance (`INV-S39`).
///
/// Always refuses if the sandbox has an in-flight lifecycle operation on this worker
/// or if the local active `(generation, fence_token)` no longer matches the directive.
#[must_use]
pub fn should_execute_worker_orphan_reap(
    in_flight: bool,
    active_fence: Option<(u64, u64)>,
    directive_generation: u64,
    directive_fence_token: u64,
) -> bool {
    !in_flight && active_fence == Some((directive_generation, directive_fence_token))
}

/// Unique key identifying one live sandbox generation reported by a worker node.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OrphanReconcileKey {
    pub node_id: String,
    pub sandbox_id: String,
    pub generation: u64,
}

/// One live VM reported in a worker's periodic inventory snapshot, paired with
/// the control plane's authoritative DB lookup classification.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReportedLiveSandbox {
    pub sandbox_id: String,
    pub generation: u64,
    pub fence_token: u64,
    pub in_flight: bool,
    pub db_presence: DbSandboxPresence,
}

/// Control-plane directive telling a worker to cleanly destroy an orphaned VM
/// iff its local `(generation, fence_token)` still matches and no op is in flight.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OrphanReapDecision {
    pub sandbox_id: String,
    pub generation: u64,
    pub fence_token: u64,
    pub reason: DbSandboxPresence,
}

/// Per-poll outcome returned by [`OrphanVmReconcileFsm::reconcile_node_inventory`].
#[derive(Clone, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OrphanPollOutcome {
    pub reaps_to_issue: Vec<OrphanReapDecision>,
    pub newly_reaped_count: u64,
}

/// Counters for observability & zero-leak assertions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OrphanReconcileStats {
    pub tracked_suspects: usize,
    pub tracked_reap_issued: usize,
    pub reaps_issued_total: u64,
    pub reaped_confirmed_total: u64,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum OrphanTrackPhase {
    Suspect {
        first_seen_missing_ms: u64,
        consecutive_missing_polls: u32,
        fence_token: u64,
        reason: DbSandboxPresence,
    },
    ReapIssued {
        first_seen_missing_ms: u64,
        consecutive_missing_polls: u32,
        fence_token: u64,
        reason: DbSandboxPresence,
    },
}

/// Pure Sans-I/O state machine tracking post-PITR orphan candidates across worker
/// inventory snapshots (`INV-S39`, `INV-L26`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OrphanVmReconcileFsm {
    config: OrphanReconcileConfig,
    tracked: BTreeMap<OrphanReconcileKey, OrphanTrackPhase>,
    reaps_issued_total: u64,
    reaped_confirmed_total: u64,
}

impl OrphanVmReconcileFsm {
    /// Creates a new orphan-VM reconciliation state machine with normalized safety bounds.
    #[must_use]
    pub fn new(config: OrphanReconcileConfig) -> Self {
        Self {
            config: config.normalized(),
            tracked: BTreeMap::new(),
            reaps_issued_total: 0,
            reaped_confirmed_total: 0,
        }
    }

    /// Returns the active normalized safety configuration.
    #[must_use]
    pub const fn config(&self) -> OrphanReconcileConfig {
        self.config
    }

    /// Returns snapshot metrics for observability and testing.
    #[must_use]
    pub fn stats(&self) -> OrphanReconcileStats {
        let mut tracked_suspects = 0_usize;
        let mut tracked_reap_issued = 0_usize;
        for phase in self.tracked.values() {
            match phase {
                OrphanTrackPhase::Suspect { .. } => tracked_suspects += 1,
                OrphanTrackPhase::ReapIssued { .. } => tracked_reap_issued += 1,
            }
        }
        OrphanReconcileStats {
            tracked_suspects,
            tracked_reap_issued,
            reaps_issued_total: self.reaps_issued_total,
            reaped_confirmed_total: self.reaped_confirmed_total,
        }
    }

    /// Clears tracked orphan state for a restarted worker node.
    pub fn clear_node(&mut self, node_id: &str) {
        self.tracked.retain(|key, _| key.node_id != node_id);
    }

    /// Reconciles one authoritative live-sandbox inventory snapshot reported by `node_id`.
    #[allow(clippy::too_many_lines)]
    pub fn reconcile_node_inventory(
        &mut self,
        node_id: &str,
        reported: &[ReportedLiveSandbox],
        now_unix_ms: u64,
    ) -> OrphanPollOutcome {
        let mut present_keys = BTreeSet::new();
        for entry in reported {
            present_keys.insert(OrphanReconcileKey {
                node_id: node_id.to_owned(),
                sandbox_id: entry.sandbox_id.clone(),
                generation: entry.generation,
            });
        }

        // Remove any previously tracked entries for `node_id` that vanished from the
        // worker's live inventory; count confirmed reaps for entries in `ReapIssued`.
        let vanished_keys: Vec<OrphanReconcileKey> = self
            .tracked
            .keys()
            .filter(|key| key.node_id == node_id && !present_keys.contains(*key))
            .cloned()
            .collect();
        let mut newly_reaped_count = 0_u64;
        for key in vanished_keys {
            if let Some(OrphanTrackPhase::ReapIssued { .. }) = self.tracked.remove(&key) {
                self.reaped_confirmed_total = self.reaped_confirmed_total.saturating_add(1);
                newly_reaped_count = newly_reaped_count.saturating_add(1);
            }
        }

        let mut reaps_to_issue = Vec::new();
        for entry in reported {
            let key = OrphanReconcileKey {
                node_id: node_id.to_owned(),
                sandbox_id: entry.sandbox_id.clone(),
                generation: entry.generation,
            };
            if entry.in_flight || entry.db_presence == DbSandboxPresence::AuthoritativeLive {
                self.tracked.remove(&key);
                continue;
            }
            match self.tracked.get(&key).copied() {
                None => {
                    self.tracked.insert(
                        key,
                        OrphanTrackPhase::Suspect {
                            first_seen_missing_ms: now_unix_ms,
                            consecutive_missing_polls: 1,
                            fence_token: entry.fence_token,
                            reason: entry.db_presence,
                        },
                    );
                }
                Some(OrphanTrackPhase::Suspect {
                    first_seen_missing_ms,
                    consecutive_missing_polls,
                    ..
                }) => {
                    let next_polls = consecutive_missing_polls
                        .saturating_add(1)
                        .min(self.config.min_missing_polls);
                    let elapsed_ms = now_unix_ms.saturating_sub(first_seen_missing_ms);
                    if next_polls >= self.config.min_missing_polls
                        && elapsed_ms >= self.config.grace_window_ms
                    {
                        self.tracked.insert(
                            key,
                            OrphanTrackPhase::ReapIssued {
                                first_seen_missing_ms,
                                consecutive_missing_polls: next_polls,
                                fence_token: entry.fence_token,
                                reason: entry.db_presence,
                            },
                        );
                        self.reaps_issued_total = self.reaps_issued_total.saturating_add(1);
                        reaps_to_issue.push(OrphanReapDecision {
                            sandbox_id: entry.sandbox_id.clone(),
                            generation: entry.generation,
                            fence_token: entry.fence_token,
                            reason: entry.db_presence,
                        });
                    } else {
                        self.tracked.insert(
                            key,
                            OrphanTrackPhase::Suspect {
                                first_seen_missing_ms,
                                consecutive_missing_polls: next_polls,
                                fence_token: entry.fence_token,
                                reason: entry.db_presence,
                            },
                        );
                    }
                }
                Some(OrphanTrackPhase::ReapIssued {
                    first_seen_missing_ms,
                    consecutive_missing_polls,
                    ..
                }) => {
                    // Idempotent re-delivery while the orphan still reports alive.
                    self.tracked.insert(
                        key,
                        OrphanTrackPhase::ReapIssued {
                            first_seen_missing_ms,
                            consecutive_missing_polls,
                            fence_token: entry.fence_token,
                            reason: entry.db_presence,
                        },
                    );
                    reaps_to_issue.push(OrphanReapDecision {
                        sandbox_id: entry.sandbox_id.clone(),
                        generation: entry.generation,
                        fence_token: entry.fence_token,
                        reason: entry.db_presence,
                    });
                }
            }
        }

        OrphanPollOutcome {
            reaps_to_issue,
            newly_reaped_count,
        }
    }

    /// Checks all `INV-S39` structural safety invariants on the current state.
    ///
    /// # Errors
    ///
    /// Returns a static error message describing the violated invariant.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.config.grace_window_ms < MIN_ORPHAN_RECONCILE_GRACE_MS {
            return Err("INV-S39: grace_window_ms fell below MIN_ORPHAN_RECONCILE_GRACE_MS");
        }
        if self.config.min_missing_polls < MIN_ORPHAN_MISSING_POLLS {
            return Err("INV-S39: min_missing_polls fell below MIN_ORPHAN_MISSING_POLLS");
        }
        if self.reaped_confirmed_total > self.reaps_issued_total {
            return Err("INV-S39: reaped_confirmed_total exceeded reaps_issued_total");
        }
        for phase in self.tracked.values() {
            match *phase {
                OrphanTrackPhase::Suspect {
                    consecutive_missing_polls,
                    reason,
                    ..
                } => {
                    if reason == DbSandboxPresence::AuthoritativeLive {
                        return Err("INV-S39: authoritative live sandbox tracked as Suspect");
                    }
                    if consecutive_missing_polls == 0 {
                        return Err("INV-S39: Suspect entry has zero missing polls");
                    }
                }
                OrphanTrackPhase::ReapIssued {
                    consecutive_missing_polls,
                    reason,
                    ..
                } => {
                    if reason == DbSandboxPresence::AuthoritativeLive {
                        return Err("INV-S39: authoritative live sandbox tracked as ReapIssued");
                    }
                    if consecutive_missing_polls < self.config.min_missing_polls {
                        return Err(
                            "INV-S39: ReapIssued before reaching min_missing_polls threshold",
                        );
                    }
                }
            }
        }
        Ok(())
    }
}

/// Events accepted by [`OrphanVmReconcileMachine`].
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OrphanVmReconcileEvent {
    ReconcileNode {
        node_id: String,
        reported: Vec<ReportedLiveSandbox>,
        now_unix_ms: u64,
    },
    ClearNode {
        node_id: String,
    },
}

/// Deterministic effects emitted by [`OrphanVmReconcileMachine`].
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OrphanVmReconcileEffect {
    Reconciled(OrphanPollOutcome),
    NodeCleared,
}

/// [`PureStateMachine`] adapter enabling exhaustive `bfs_verify` over [`OrphanVmReconcileFsm`].
pub struct OrphanVmReconcileMachine;

impl PureStateMachine for OrphanVmReconcileMachine {
    type State = OrphanVmReconcileFsm;
    type Event = OrphanVmReconcileEvent;
    type Effect = OrphanVmReconcileEffect;
    type Error = &'static str;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match event {
            OrphanVmReconcileEvent::ReconcileNode {
                node_id,
                reported,
                now_unix_ms,
            } => {
                let outcome = next.reconcile_node_inventory(node_id, reported, *now_unix_ms);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![OrphanVmReconcileEffect::Reconciled(outcome)],
                })
            }
            OrphanVmReconcileEvent::ClearNode { node_id } => {
                next.clear_node(node_id);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![OrphanVmReconcileEffect::NodeCleared],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use crate::fsm::bfs_verify;

    use super::*;

    fn reported(
        sandbox_id: &str,
        generation: u64,
        fence_token: u64,
        in_flight: bool,
        db_presence: DbSandboxPresence,
    ) -> ReportedLiveSandbox {
        ReportedLiveSandbox {
            sandbox_id: sandbox_id.to_owned(),
            generation,
            fence_token,
            in_flight,
            db_presence,
        }
    }

    #[test]
    fn config_normalization_classifiers_and_worker_double_fence() {
        let def = OrphanReconcileConfig::default();
        assert_eq!(def.grace_window_ms, DEFAULT_ORPHAN_RECONCILE_GRACE_MS);
        assert_eq!(def.min_missing_polls, DEFAULT_ORPHAN_MIN_MISSING_POLLS);

        let clamped = OrphanReconcileConfig {
            grace_window_ms: 0,
            min_missing_polls: 1,
        }
        .normalized();
        assert_eq!(clamped.grace_window_ms, MIN_ORPHAN_RECONCILE_GRACE_MS);
        assert_eq!(clamped.min_missing_polls, MIN_ORPHAN_MISSING_POLLS);

        let exact = OrphanReconcileConfig {
            grace_window_ms: MIN_ORPHAN_RECONCILE_GRACE_MS,
            min_missing_polls: MIN_ORPHAN_MISSING_POLLS,
        }
        .normalized();
        assert_eq!(exact.grace_window_ms, MIN_ORPHAN_RECONCILE_GRACE_MS);
        assert_eq!(exact.min_missing_polls, MIN_ORPHAN_MISSING_POLLS);

        assert_eq!(
            DbSandboxPresence::AuthoritativeLive.reason_tag(),
            "authoritative_live"
        );
        assert_eq!(
            DbSandboxPresence::MissingFromDb.reason_tag(),
            "missing_from_db_pitr_rollback"
        );
        assert_eq!(
            DbSandboxPresence::ReassignedOrStaleGeneration.reason_tag(),
            "reassigned_or_stale_generation"
        );
        assert_eq!(
            DbSandboxPresence::TerminalInDb.reason_tag(),
            "terminal_stopped_in_db"
        );

        assert_eq!(
            classify_db_sandbox_presence("node-a", 3, None),
            DbSandboxPresence::MissingFromDb
        );
        assert_eq!(
            classify_db_sandbox_presence("node-a", 3, Some((Some("node-a"), 3, true))),
            DbSandboxPresence::TerminalInDb
        );
        assert_eq!(
            classify_db_sandbox_presence("node-a", 3, Some((Some("node-b"), 3, false))),
            DbSandboxPresence::ReassignedOrStaleGeneration
        );
        assert_eq!(
            classify_db_sandbox_presence("node-a", 3, Some((None, 3, false))),
            DbSandboxPresence::ReassignedOrStaleGeneration
        );
        assert_eq!(
            classify_db_sandbox_presence("node-a", 3, Some((Some("node-a"), 4, false))),
            DbSandboxPresence::ReassignedOrStaleGeneration
        );
        assert_eq!(
            classify_db_sandbox_presence("node-a", 3, Some((Some("node-a"), 3, false))),
            DbSandboxPresence::AuthoritativeLive
        );

        assert!(!should_execute_worker_orphan_reap(true, Some((2, 9)), 2, 9));
        assert!(!should_execute_worker_orphan_reap(false, None, 2, 9));
        assert!(!should_execute_worker_orphan_reap(
            false,
            Some((3, 9)),
            2,
            9
        ));
        assert!(!should_execute_worker_orphan_reap(
            false,
            Some((2, 10)),
            2,
            9
        ));
        assert!(should_execute_worker_orphan_reap(false, Some((2, 9)), 2, 9));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn post_pitr_orphan_lifecycle_protects_in_flight_and_transient_glitches() {
        let mut fsm = OrphanVmReconcileFsm::new(OrphanReconcileConfig {
            grace_window_ms: 5_000,
            min_missing_polls: 2,
        });
        assert_eq!(fsm.config().grace_window_ms, 5_000);
        assert_eq!(fsm.config().min_missing_polls, 2);

        // Poll 1 at t=10_000: `sb-orphan` missing, `sb-creating` missing but in-flight, `sb-live` authoritative.
        let out1 = fsm.reconcile_node_inventory(
            "node-1",
            &[
                reported("sb-orphan", 1, 11, false, DbSandboxPresence::MissingFromDb),
                reported("sb-creating", 1, 12, true, DbSandboxPresence::MissingFromDb),
                reported(
                    "sb-live",
                    2,
                    13,
                    false,
                    DbSandboxPresence::AuthoritativeLive,
                ),
            ],
            10_000,
        );
        assert_eq!(out1.reaps_to_issue, Vec::new());
        assert_eq!(out1.newly_reaped_count, 0);
        assert_eq!(fsm.stats().tracked_suspects, 1);
        assert_eq!(fsm.stats().tracked_reap_issued, 0);

        // Poll 2 at t=14_999 (1 ms short of 5s grace window): STILL must NOT reap!
        let out2 = fsm.reconcile_node_inventory(
            "node-1",
            &[
                reported("sb-orphan", 1, 11, false, DbSandboxPresence::MissingFromDb),
                reported("sb-creating", 1, 12, true, DbSandboxPresence::MissingFromDb),
            ],
            14_999,
        );
        assert_eq!(out2.reaps_to_issue, Vec::new());
        assert_eq!(fsm.stats().tracked_suspects, 1);
        assert_eq!(fsm.stats().reaps_issued_total, 0);

        // Poll 3 at t=15_000 (exact grace window boundary): `sb-orphan` transitions to ReapIssued,
        // while `sb-creating` (in-flight) is STILL untouched!
        let out3 = fsm.reconcile_node_inventory(
            "node-1",
            &[
                reported("sb-orphan", 1, 11, false, DbSandboxPresence::MissingFromDb),
                reported("sb-creating", 1, 12, true, DbSandboxPresence::MissingFromDb),
            ],
            15_000,
        );
        assert_eq!(
            out3.reaps_to_issue,
            vec![OrphanReapDecision {
                sandbox_id: "sb-orphan".to_owned(),
                generation: 1,
                fence_token: 11,
                reason: DbSandboxPresence::MissingFromDb,
            }]
        );
        assert_eq!(fsm.stats().tracked_suspects, 0);
        assert_eq!(fsm.stats().tracked_reap_issued, 1);
        assert_eq!(fsm.stats().reaps_issued_total, 1);

        // Poll 4 at t=16_000: if `sb-orphan` still reports alive (dropped directive), it re-emits idempotently.
        let out4 = fsm.reconcile_node_inventory(
            "node-1",
            &[reported(
                "sb-orphan",
                1,
                11,
                false,
                DbSandboxPresence::MissingFromDb,
            )],
            16_000,
        );
        assert_eq!(out4.reaps_to_issue.len(), 1);
        assert_eq!(fsm.stats().reaps_issued_total, 1);

        // Poll 5 at t=17_000: worker destroyed `sb-orphan` and reports empty inventory -> confirmed reaped!
        let out5 = fsm.reconcile_node_inventory("node-1", &[], 17_000);
        assert_eq!(out5.reaps_to_issue, Vec::new());
        assert_eq!(out5.newly_reaped_count, 1);
        assert_eq!(fsm.stats().tracked_reap_issued, 0);
        assert_eq!(fsm.stats().reaped_confirmed_total, 1);

        // Multi-node isolation + `clear_node` only clears the restarted node.
        let _ = fsm.reconcile_node_inventory(
            "node-1",
            &[reported(
                "sb-a",
                1,
                1,
                false,
                DbSandboxPresence::TerminalInDb,
            )],
            20_000,
        );
        let _ = fsm.reconcile_node_inventory(
            "node-2",
            &[reported(
                "sb-b",
                1,
                2,
                false,
                DbSandboxPresence::TerminalInDb,
            )],
            20_000,
        );
        assert_eq!(fsm.stats().tracked_suspects, 2);
        fsm.clear_node("node-1");
        assert_eq!(fsm.stats().tracked_suspects, 1);
        // If `sb-b` heals back to AuthoritativeLive before grace expires, suspect is cleared cleanly.
        let healed = fsm.reconcile_node_inventory(
            "node-2",
            &[reported(
                "sb-b",
                1,
                2,
                false,
                DbSandboxPresence::AuthoritativeLive,
            )],
            26_000,
        );
        assert_eq!(healed.reaps_to_issue, Vec::new());
        assert_eq!(fsm.stats().tracked_suspects, 0);
        assert_eq!(fsm.check_invariants(), Ok(()));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_orphan_reconcile_fsm_and_anti_vacuity() {
        let init = OrphanVmReconcileFsm::new(OrphanReconcileConfig {
            grace_window_ms: 1_000,
            min_missing_polls: 2,
        });
        let ev_missing_t0 = OrphanVmReconcileEvent::ReconcileNode {
            node_id: "n1".to_owned(),
            reported: vec![reported(
                "sb-1",
                1,
                1,
                false,
                DbSandboxPresence::MissingFromDb,
            )],
            now_unix_ms: 1_000,
        };
        let ev_missing_t1 = OrphanVmReconcileEvent::ReconcileNode {
            node_id: "n1".to_owned(),
            reported: vec![reported(
                "sb-1",
                1,
                1,
                false,
                DbSandboxPresence::MissingFromDb,
            )],
            now_unix_ms: 2_000,
        };
        let ev_in_flight = OrphanVmReconcileEvent::ReconcileNode {
            node_id: "n1".to_owned(),
            reported: vec![reported(
                "sb-1",
                1,
                1,
                true,
                DbSandboxPresence::MissingFromDb,
            )],
            now_unix_ms: 2_000,
        };
        let ev_live = OrphanVmReconcileEvent::ReconcileNode {
            node_id: "n1".to_owned(),
            reported: vec![reported(
                "sb-1",
                1,
                1,
                false,
                DbSandboxPresence::AuthoritativeLive,
            )],
            now_unix_ms: 2_000,
        };
        let ev_empty = OrphanVmReconcileEvent::ReconcileNode {
            node_id: "n1".to_owned(),
            reported: vec![],
            now_unix_ms: 3_000,
        };
        let ev_clear = OrphanVmReconcileEvent::ClearNode {
            node_id: "n1".to_owned(),
        };

        let all_events = vec![
            ev_missing_t0.clone(),
            ev_missing_t1.clone(),
            ev_in_flight,
            ev_live,
            ev_empty.clone(),
            ev_clear.clone(),
        ];

        let report = bfs_verify::<OrphanVmReconcileMachine, _>(
            init.clone(),
            |state| {
                let mut list = all_events.clone();
                if state.stats().reaps_issued_total >= 2 {
                    list.retain(|ev| {
                        !matches!(ev, OrphanVmReconcileEvent::ReconcileNode { reported, .. } if !reported.is_empty())
                    });
                }
                list
            },
            2_000,
        )
        .expect("all INV-S39 invariants must hold across BFS state space");
        assert!(report.states_explored >= 6);
        assert!(report.transitions_checked >= 20);
        assert!(!report.truncated);

        // Verify PureStateMachine::step exact effects and check_invariants anti-vacuity.
        let s1 = OrphanVmReconcileMachine::step(&init, &ev_missing_t0).expect("step 1");
        assert_eq!(
            s1.effects,
            vec![OrphanVmReconcileEffect::Reconciled(
                OrphanPollOutcome::default()
            )]
        );
        let s2 = OrphanVmReconcileMachine::step(&s1.state, &ev_missing_t1).expect("step 2");
        assert_eq!(
            s2.effects,
            vec![OrphanVmReconcileEffect::Reconciled(OrphanPollOutcome {
                reaps_to_issue: vec![OrphanReapDecision {
                    sandbox_id: "sb-1".to_owned(),
                    generation: 1,
                    fence_token: 1,
                    reason: DbSandboxPresence::MissingFromDb,
                }],
                newly_reaped_count: 0,
            })]
        );
        let s3 = OrphanVmReconcileMachine::step(&s2.state, &ev_clear).expect("clear");
        assert_eq!(s3.effects, vec![OrphanVmReconcileEffect::NodeCleared]);
        assert_eq!(
            OrphanVmReconcileMachine::check_invariants(&s2.state),
            Ok(())
        );

        // Negative anti-vacuity: every corrupted invariant branch MUST fail BOTH inherent and trait checks.
        let mut bad_grace = s1.state.clone();
        bad_grace.config.grace_window_ms = 500;
        assert!(bad_grace.check_invariants().is_err());
        assert!(OrphanVmReconcileMachine::check_invariants(&bad_grace).is_err());

        let mut bad_polls = s1.state.clone();
        bad_polls.config.min_missing_polls = 1;
        assert!(bad_polls.check_invariants().is_err());

        let mut bad_counts = s1.state.clone();
        bad_counts.reaped_confirmed_total = 1;
        assert!(bad_counts.check_invariants().is_err());

        let mut bad_suspect_auth = s1.state.clone();
        for phase in bad_suspect_auth.tracked.values_mut() {
            if let OrphanTrackPhase::Suspect { reason, .. } = phase {
                *reason = DbSandboxPresence::AuthoritativeLive;
            }
        }
        assert!(bad_suspect_auth.check_invariants().is_err());

        let mut bad_suspect_zero = s1.state.clone();
        for phase in bad_suspect_zero.tracked.values_mut() {
            if let OrphanTrackPhase::Suspect {
                consecutive_missing_polls,
                ..
            } = phase
            {
                *consecutive_missing_polls = 0;
            }
        }
        assert!(bad_suspect_zero.check_invariants().is_err());

        let mut bad_reap_auth = s2.state.clone();
        for phase in bad_reap_auth.tracked.values_mut() {
            if let OrphanTrackPhase::ReapIssued { reason, .. } = phase {
                *reason = DbSandboxPresence::AuthoritativeLive;
            }
        }
        assert!(bad_reap_auth.check_invariants().is_err());

        let mut bad_reap_early = s2.state.clone();
        for phase in bad_reap_early.tracked.values_mut() {
            if let OrphanTrackPhase::ReapIssued {
                consecutive_missing_polls,
                ..
            } = phase
            {
                *consecutive_missing_polls = 1;
            }
        }
        assert!(bad_reap_early.check_invariants().is_err());
    }
}
