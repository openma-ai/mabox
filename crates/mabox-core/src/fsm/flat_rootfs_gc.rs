//! Pure Sans-I/O state machine & decision helpers for ADR-024 Phase 3
//! multi-blob flat runtime views, depth-bounded immutable auto-flattening, and
//! crash-safe object-level Mark-Sweep GC (`INV-S28`, `INV-L15`,
//! `formal/ilvm/flat_rootfs_gc.ilvm`).

use std::collections::VecDeque;

use crate::fsm::{BfsReport, BfsViolation, PureStateMachine, StepOutcome, bfs_verify};

/// Maximum immutable delta-blob chain depth permitted in a multi-blob flat
/// `RootfsChunkIndex` before auto-flattening to a fresh single-blob view
/// (ADR-024 §3 Phase 3).
pub const MAX_FLAT_VIEW_CHAIN_DEPTH: u16 = 16;
/// Default dead-byte ratio threshold in basis points (`2000` = `20.0%`) for
/// triggering an object-level Mark-Sweep GC cycle under Rent-or-Buy control.
pub const DEFAULT_GC_DEAD_RATIO_THRESHOLD_BPS: u32 = 2_000;
/// Fixed-point scaling factor used by integer GreedyDual-Size-Frequency
/// (`GDSF`) cache priority computation (100% deterministic across platforms).
pub const GDSF_PRIORITY_SCALE: u64 = 1_024;

/// Pure decision returned when deriving a new flat runtime view from an
/// existing parent `RootfsChunkIndex` and a child `DiskDeltaRef`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum FlatViewDerivationDecision {
    /// Append one immutable delta chunked blob onto `extra_blobs`, updating
    /// only dirty chunk entries in the new flat index (`O(1)` runtime lookup).
    DeriveMultiBlob { next_chain_depth: u16 },
    /// Chain depth reached `max_chain_depth`; materialize a fresh single-blob
    /// flattened `RootfsChunkIndex` (`chain_depth = 0`) without mutating any
    /// historical manifest.
    AutoFlattenFresh,
}

/// Pure decision function governing multi-blob flat-view derivation vs
/// immutable auto-flattening (`INV-S28`).
#[must_use]
pub const fn evaluate_flat_view_derivation(
    parent_chain_depth: u16,
    max_chain_depth: u16,
) -> FlatViewDerivationDecision {
    if parent_chain_depth >= max_chain_depth {
        FlatViewDerivationDecision::AutoFlattenFresh
    } else {
        FlatViewDerivationDecision::DeriveMultiBlob {
            next_chain_depth: parent_chain_depth.saturating_add(1),
        }
    }
}

/// 2-competitive **Ski-Rental** online decision function governing adaptive
/// flat-view auto-flattening (`INV-S28`).
///
/// Triggers [`FlatViewDerivationDecision::AutoFlattenFresh`] as soon as EITHER:
/// 1. the hard safety chain-depth ceiling (`parent_chain_depth >= max_chain_depth`)
///    is reached, OR
/// 2. the cumulative penalty of keeping the multi-blob chain unflattened
///    (`accumulated_penalty_bytes`, e.g. retained dead ancestor bytes plus extra
///    cross-blob read amplification) reaches the one-time flattening cost
///    (`flatten_cost_bytes`), guaranteeing a worst-case competitive ratio of `2`
///    against an omniscient offline oracle regardless of future build distribution.
#[must_use]
pub const fn evaluate_ski_rental_flatten(
    parent_chain_depth: u16,
    max_chain_depth: u16,
    accumulated_penalty_bytes: u64,
    flatten_cost_bytes: u64,
) -> FlatViewDerivationDecision {
    if parent_chain_depth >= max_chain_depth {
        return FlatViewDerivationDecision::AutoFlattenFresh;
    }
    if parent_chain_depth > 0
        && flatten_cost_bytes > 0
        && accumulated_penalty_bytes >= flatten_cost_bytes
    {
        return FlatViewDerivationDecision::AutoFlattenFresh;
    }
    FlatViewDerivationDecision::DeriveMultiBlob {
        next_chain_depth: parent_chain_depth.saturating_add(1),
    }
}

/// Pure **Rent-or-Buy** trigger decision for scheduling object-level remote
/// Mark-Sweep GC sweeps without blind fixed-interval polling.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum GcScanTriggerDecision {
    /// Cluster has zero or negligible dead bytes; skip scanning (`0` API cost).
    SkipIdle,
    /// Cumulative storage rent of known-dead bytes reached the fixed bucket
    /// scan API cost (2-competitive Ski-Rental breakeven).
    TriggerRentBreakeven,
    /// Dead-byte fraction exceeded the configured basis-point ceiling.
    TriggerDeadRatio,
}

/// Evaluates whether to trigger an object-level remote Mark-Sweep GC cycle
/// using the 2-competitive Rent-or-Buy rule plus dead-byte ratio guardrail.
#[must_use]
pub const fn evaluate_gc_scan_trigger(
    estimated_dead_bytes: u64,
    total_live_bytes: u64,
    accumulated_rent_units: u64,
    scan_cost_units: u64,
    dead_ratio_threshold_bps: u32,
) -> GcScanTriggerDecision {
    if estimated_dead_bytes == 0 {
        return GcScanTriggerDecision::SkipIdle;
    }
    if scan_cost_units > 0 && accumulated_rent_units >= scan_cost_units {
        return GcScanTriggerDecision::TriggerRentBreakeven;
    }
    let total_bytes = estimated_dead_bytes.saturating_add(total_live_bytes);
    if dead_ratio_threshold_bps > 0 && total_bytes > 0 {
        let lhs = (estimated_dead_bytes as u128).saturating_mul(10_000);
        let rhs = (total_bytes as u128).saturating_mul(dead_ratio_threshold_bps as u128);
        if lhs >= rhs {
            return GcScanTriggerDecision::TriggerDeadRatio;
        }
    }
    GcScanTriggerDecision::SkipIdle
}

/// Computes the deterministic integer **GreedyDual-Size-Frequency (`GDSF`)**
/// retention priority for a build cache entry:
///
/// `priority = inflation_l + max(1, (rebuild_cost_ms * hit_count * 1024) / size_pages)`
///
/// High-rebuild-cost, compact, frequently reused entries (e.g. a 20 MiB
/// `pip install` step delta that took 90 s to build) strictly outrank cheap,
/// bulky entries (e.g. a 256 MiB empty base image that packs in 20 ms).
#[allow(clippy::cast_possible_truncation)]
#[must_use]
pub const fn compute_gdsf_priority(
    inflation_l: u64,
    rebuild_cost_ms: u64,
    hit_count: u64,
    size_bytes: u64,
) -> u64 {
    let eff_cost = if rebuild_cost_ms == 0 {
        1
    } else {
        rebuild_cost_ms
    };
    let eff_freq = if hit_count == 0 { 1 } else { hit_count };
    let size_pages = {
        let pages = size_bytes / 4_096;
        if pages == 0 { 1 } else { pages }
    };
    let num = (eff_cost as u128)
        .saturating_mul(eff_freq as u128)
        .saturating_mul(GDSF_PRIORITY_SCALE as u128);
    let score_u128 = num / (size_pages as u128);
    let score = if score_u128 == 0 {
        1_u64
    } else if score_u128 > (u64::MAX as u128) {
        u64::MAX
    } else {
        score_u128 as u64
    };
    inflation_l.saturating_add(score)
}

/// Bounded FIFO ghost-eviction ring (`S3-FIFO` / `ARC` concept) storing only
/// recently evicted cache keys to detect premature-eviction thrashing
/// (`ghost_hits`) at near-zero memory overhead.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GdsfGhostRing {
    capacity: usize,
    entries: VecDeque<String>,
}

impl GdsfGhostRing {
    /// Creates a bounded ghost ring holding at most `capacity` recently evicted
    /// cache keys.
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: VecDeque::new(),
        }
    }

    /// Records a newly evicted key, dropping the oldest ghost entry when full.
    pub fn record_eviction(&mut self, key: String) {
        if self.capacity == 0 {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|k| k == &key) {
            self.entries.remove(pos);
        }
        while self.entries.len() >= self.capacity {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(key);
    }

    /// Checks whether `key` was recently evicted (premature-eviction ghost hit),
    /// removing it from the ghost ring if matched so each thrash is counted once.
    pub fn take_ghost_hit(&mut self, key: &str) -> bool {
        if let Some(pos) = self.entries.iter().position(|k| k == key) {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }

    /// Returns the number of tracked ghost keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no ghost keys are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Consumes this ring into a FIFO-ordered `Vec<String>`.
    #[must_use]
    pub fn into_vec(self) -> Vec<String> {
        self.entries.into_iter().collect()
    }
}

/// Pure object-level Mark-Sweep GC eligibility decision for an immutable
/// ancestor/delta blob (`INV-S28`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ObjectGcSweepDecision {
    KeepLiveOrPinned,
    KeepWithinGrace,
    DeleteSafe,
}

/// Determines whether an immutable remote blob may be deleted by object-level
/// Mark-Sweep GC without ever racing running VMs, active flat views, or
/// in-flight derivations (`INV-S28`).
#[allow(clippy::fn_params_excessive_bools)]
#[must_use]
pub const fn evaluate_object_gc_sweep(
    template_refs_blob: bool,
    vm_reader_active: bool,
    deriving_pin_held: bool,
    grace_elapsed: bool,
) -> ObjectGcSweepDecision {
    if template_refs_blob || vm_reader_active || deriving_pin_held {
        ObjectGcSweepDecision::KeepLiveOrPinned
    } else if !grace_elapsed {
        ObjectGcSweepDecision::KeepWithinGrace
    } else {
        ObjectGcSweepDecision::DeleteSafe
    }
}

/// Pure Sans-I/O model mirroring `formal/ilvm/flat_rootfs_gc.ilvm`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct FlatRootfsGcState {
    pub chain_depth: u16,
    pub max_chain_depth: u16,
    pub ancestor_present: bool,
    pub template_refs_ancestor: bool,
    pub vm_readers: u16,
    pub deriving_pins: u16,
    pub grace_elapsed: bool,
    pub flattened_published: bool,
}

impl FlatRootfsGcState {
    #[must_use]
    pub const fn new(max_chain_depth: u16) -> Self {
        Self {
            chain_depth: 0,
            max_chain_depth,
            ancestor_present: true,
            template_refs_ancestor: true,
            vm_readers: 0,
            deriving_pins: 0,
            grace_elapsed: false,
            flattened_published: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum FlatRootfsGcEvent {
    StartVmReader,
    StopVmReader,
    AcquireDerivingPin,
    ReleaseDerivingPin,
    DeriveOrFlatten { expected_depth: u16 },
    ExpireGraceWindow,
    GcSweepAncestor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum FlatRootfsGcEffect {
    DerivedMultiBlob { new_depth: u16 },
    PublishedFreshFlattenedView,
    SweptDeadAncestorBlob,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum FlatRootfsGcError {
    AncestorMissing,
    TemplateNotReferencingAncestor,
    PinBlocksMutation,
    StaleExpectedDepth,
    RefcountUnderflow,
    GraceNotAllowedWhileReferenced,
    DeleteRejectedLiveOrGrace,
}

pub struct FlatRootfsGcFsm;

impl PureStateMachine for FlatRootfsGcFsm {
    type State = FlatRootfsGcState;
    type Event = FlatRootfsGcEvent;
    type Effect = FlatRootfsGcEffect;
    type Error = FlatRootfsGcError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            FlatRootfsGcEvent::StartVmReader => {
                if !state.ancestor_present {
                    return Err(FlatRootfsGcError::AncestorMissing);
                }
                if !state.template_refs_ancestor {
                    return Err(FlatRootfsGcError::TemplateNotReferencingAncestor);
                }
                next.vm_readers = next.vm_readers.saturating_add(1);
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            FlatRootfsGcEvent::StopVmReader => {
                if state.vm_readers == 0 {
                    return Err(FlatRootfsGcError::RefcountUnderflow);
                }
                next.vm_readers -= 1;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            FlatRootfsGcEvent::AcquireDerivingPin => {
                if !state.ancestor_present {
                    return Err(FlatRootfsGcError::AncestorMissing);
                }
                if !state.template_refs_ancestor {
                    return Err(FlatRootfsGcError::TemplateNotReferencingAncestor);
                }
                next.deriving_pins = next.deriving_pins.saturating_add(1);
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            FlatRootfsGcEvent::ReleaseDerivingPin => {
                if state.deriving_pins == 0 {
                    return Err(FlatRootfsGcError::RefcountUnderflow);
                }
                next.deriving_pins -= 1;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            FlatRootfsGcEvent::DeriveOrFlatten { expected_depth } => {
                if !state.ancestor_present {
                    return Err(FlatRootfsGcError::AncestorMissing);
                }
                if !state.template_refs_ancestor {
                    return Err(FlatRootfsGcError::TemplateNotReferencingAncestor);
                }
                if state.deriving_pins > 0 {
                    return Err(FlatRootfsGcError::PinBlocksMutation);
                }
                if state.chain_depth != expected_depth {
                    return Err(FlatRootfsGcError::StaleExpectedDepth);
                }
                match evaluate_flat_view_derivation(state.chain_depth, state.max_chain_depth) {
                    FlatViewDerivationDecision::DeriveMultiBlob { next_chain_depth } => {
                        next.chain_depth = next_chain_depth;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![FlatRootfsGcEffect::DerivedMultiBlob {
                                new_depth: next_chain_depth,
                            }],
                        })
                    }
                    FlatViewDerivationDecision::AutoFlattenFresh => {
                        next.chain_depth = 0;
                        next.template_refs_ancestor = false;
                        next.flattened_published = true;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![FlatRootfsGcEffect::PublishedFreshFlattenedView],
                        })
                    }
                }
            }
            FlatRootfsGcEvent::ExpireGraceWindow => {
                if !state.ancestor_present {
                    return Err(FlatRootfsGcError::AncestorMissing);
                }
                if state.template_refs_ancestor {
                    return Err(FlatRootfsGcError::GraceNotAllowedWhileReferenced);
                }
                next.grace_elapsed = true;
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            FlatRootfsGcEvent::GcSweepAncestor => {
                if !state.ancestor_present {
                    return Err(FlatRootfsGcError::AncestorMissing);
                }
                match evaluate_object_gc_sweep(
                    state.template_refs_ancestor,
                    state.vm_readers > 0,
                    state.deriving_pins > 0,
                    state.grace_elapsed,
                ) {
                    ObjectGcSweepDecision::DeleteSafe => {
                        next.ancestor_present = false;
                        Ok(StepOutcome {
                            state: next,
                            effects: vec![FlatRootfsGcEffect::SweptDeadAncestorBlob],
                        })
                    }
                    ObjectGcSweepDecision::KeepLiveOrPinned
                    | ObjectGcSweepDecision::KeepWithinGrace => {
                        Err(FlatRootfsGcError::DeleteRejectedLiveOrGrace)
                    }
                }
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.chain_depth > state.max_chain_depth {
            return Err("INV-S28 violated: chain_depth exceeds max_chain_depth");
        }
        if state.grace_elapsed && state.template_refs_ancestor {
            return Err("INV-S28 violated: grace elapsed while template still references blob");
        }
        if state.flattened_published && (state.template_refs_ancestor || state.chain_depth != 0) {
            return Err("INV-S28 violated: flattened view must reset depth and drop ancestor ref");
        }
        if !state.ancestor_present
            && (state.template_refs_ancestor
                || state.vm_readers > 0
                || state.deriving_pins > 0
                || !state.grace_elapsed)
        {
            return Err("INV-S28 violated: ancestor blob deleted while live/pinned/in-grace");
        }
        Ok(())
    }
}

/// Exhaustively verifies [`FlatRootfsGcFsm`] up to bounded VM/pin counts.
///
/// # Errors
///
/// Returns [`BfsViolation`] if any reachable state violates `INV-S28`.
pub fn verify_flat_rootfs_gc_bfs() -> Result<BfsReport, BfsViolation<FlatRootfsGcEvent>> {
    let init = FlatRootfsGcState::new(2);
    bfs_verify::<FlatRootfsGcFsm, _>(
        init,
        |s| {
            let mut events = vec![
                FlatRootfsGcEvent::StopVmReader,
                FlatRootfsGcEvent::ReleaseDerivingPin,
                FlatRootfsGcEvent::DeriveOrFlatten {
                    expected_depth: s.chain_depth,
                },
                FlatRootfsGcEvent::DeriveOrFlatten {
                    expected_depth: s.chain_depth.saturating_add(1),
                },
                FlatRootfsGcEvent::ExpireGraceWindow,
                FlatRootfsGcEvent::GcSweepAncestor,
            ];
            if s.vm_readers < 2 {
                events.push(FlatRootfsGcEvent::StartVmReader);
            }
            if s.deriving_pins < 1 {
                events.push(FlatRootfsGcEvent::AcquireDerivingPin);
            }
            events
        },
        1024,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_bfs_flat_rootfs_gc_invariants_and_anti_vacuity() {
        let report = verify_flat_rootfs_gc_bfs().expect("BFS invariants hold");
        assert!(
            report.states_explored >= 20,
            "expected non-trivial state space, got {}",
            report.states_explored
        );

        assert_eq!(
            evaluate_flat_view_derivation(15, MAX_FLAT_VIEW_CHAIN_DEPTH),
            FlatViewDerivationDecision::DeriveMultiBlob {
                next_chain_depth: 16
            }
        );
        assert_eq!(
            evaluate_flat_view_derivation(16, MAX_FLAT_VIEW_CHAIN_DEPTH),
            FlatViewDerivationDecision::AutoFlattenFresh
        );

        // Negative anti-vacuity checks: corrupted states must fail check_invariants.
        let mut bad_deleted = FlatRootfsGcState::new(2);
        bad_deleted.ancestor_present = false;
        bad_deleted.vm_readers = 1;
        assert!(FlatRootfsGcFsm::check_invariants(&bad_deleted).is_err());

        let mut bad_depth = FlatRootfsGcState::new(2);
        bad_depth.chain_depth = 3;
        assert!(FlatRootfsGcFsm::check_invariants(&bad_depth).is_err());
    }

    #[test]
    fn ski_rental_flatten_rent_or_buy_gc_and_gdsf_priority_invariants() {
        // Ski-Rental breakeven: stays multi-blob below flatten cost, auto-flattens at breakeven.
        assert_eq!(
            evaluate_ski_rental_flatten(3, 16, 4_000_000, 10_000_000),
            FlatViewDerivationDecision::DeriveMultiBlob {
                next_chain_depth: 4
            }
        );
        assert_eq!(
            evaluate_ski_rental_flatten(3, 16, 10_000_000, 10_000_000),
            FlatViewDerivationDecision::AutoFlattenFresh
        );
        // Depth 0 (fresh base) never flattens before its first derivation.
        assert_eq!(
            evaluate_ski_rental_flatten(0, 16, 99_999_999, 10_000_000),
            FlatViewDerivationDecision::DeriveMultiBlob {
                next_chain_depth: 1
            }
        );

        // Rent-or-Buy Mark-Sweep trigger: idle skips, breakeven or >=20% dead triggers.
        assert_eq!(
            evaluate_gc_scan_trigger(0, 1_000_000, 100, 50, DEFAULT_GC_DEAD_RATIO_THRESHOLD_BPS),
            GcScanTriggerDecision::SkipIdle
        );
        assert_eq!(
            evaluate_gc_scan_trigger(
                100_000,
                900_000,
                10,
                50,
                DEFAULT_GC_DEAD_RATIO_THRESHOLD_BPS
            ),
            GcScanTriggerDecision::SkipIdle
        );
        assert_eq!(
            evaluate_gc_scan_trigger(
                100_000,
                900_000,
                50,
                50,
                DEFAULT_GC_DEAD_RATIO_THRESHOLD_BPS
            ),
            GcScanTriggerDecision::TriggerRentBreakeven
        );
        assert_eq!(
            evaluate_gc_scan_trigger(
                250_000,
                750_000,
                1,
                50,
                DEFAULT_GC_DEAD_RATIO_THRESHOLD_BPS
            ),
            GcScanTriggerDecision::TriggerDeadRatio
        );

        // GDSF: expensive compact pip step (90s, 20 MiB) strictly beats cheap bulky base (20ms, 256 MiB).
        let pip_step_prio = compute_gdsf_priority(0, 90_000, 2, 20 * 1024 * 1024);
        let cheap_base_prio = compute_gdsf_priority(0, 20, 2, 256 * 1024 * 1024);
        assert!(pip_step_prio > cheap_base_prio * 1000);

        // Ghost ring detects premature eviction once and bounds capacity.
        let mut ghost = GdsfGhostRing::new(2);
        ghost.record_eviction("k1".to_owned());
        ghost.record_eviction("k2".to_owned());
        ghost.record_eviction("k3".to_owned());
        assert_eq!(ghost.len(), 2);
        assert!(!ghost.take_ghost_hit("k1"));
        assert!(ghost.take_ghost_hit("k2"));
        assert!(!ghost.take_ghost_hit("k2"));
    }
}
