//! Pure Sans-I/O state machine & decision helpers for ADR-024 Phase 3
//! multi-blob flat runtime views, depth-bounded immutable auto-flattening, and
//! crash-safe object-level Mark-Sweep GC (`INV-S28`, `INV-L15`,
//! `formal/ilvm/flat_rootfs_gc.ilvm`).

use crate::fsm::{BfsReport, BfsViolation, PureStateMachine, StepOutcome, bfs_verify};

/// Maximum immutable delta-blob chain depth permitted in a multi-blob flat
/// `RootfsChunkIndex` before auto-flattening to a fresh single-blob view
/// (ADR-024 §3 Phase 3).
pub const MAX_FLAT_VIEW_CHAIN_DEPTH: u16 = 16;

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
}
