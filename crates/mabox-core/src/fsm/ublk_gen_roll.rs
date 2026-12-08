//! Pure Sans-I/O `mabox-ublk` generation overlay roll, background export,
//! reference pinning, and bounded sealed-chain compaction FSM (`INV-S14`,
//! Issue #88).
//!
//! Zero I/O, zero wall clock, zero locks, zero `HashMap`/`HashSet`.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default upper bound on sealed immutable generations kept in the read chain
/// before `RollGeneration` fails closed (`max_sealed_generations <= 3`).
pub const DEFAULT_MAX_SEALED_GENERATIONS: u8 = 3;

/// Pre-allocated standby overlay slot for zero-allocation, zero-`fsync`
/// sub-millisecond generation cutover.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum StandbyOverlaySlot {
    /// No standby generation has been requested yet.
    #[default]
    Empty,
    /// Background pre-allocator is preparing sparse empty `gen_id` off the hot path.
    Allocating { gen_id: u64 },
    /// Sparse empty `gen_id` + zeroed dirty bitmap are ready for atomic pointer swap.
    Ready { gen_id: u64 },
}

/// Export lifecycle phase of one immutable sealed overlay generation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SealedGenExportPhase {
    /// Newly sealed during `RollGeneration`, queued for throttled background export.
    #[default]
    PendingExport,
    /// Background exporter is actively streaming dirty extents to CAS/OSS.
    Exporting,
    /// Dirty extents were durably exported to CAS (safe to compact once unpinned).
    Exported,
    /// Background export failed (still preserved for live reads until retried or abandoned).
    ExportFailed,
}

/// Metadata tracked for one immutable sealed generation in the read chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct SealedGenMeta {
    pub gen_id: u64,
    pub export_phase: SealedGenExportPhase,
    /// Reference pins held by active background exporters or concurrent snapshot readers.
    pub pinned_readers: u16,
    /// Whether this generation contains at least one dirty 4 KiB block.
    pub has_dirty_blocks: bool,
}

/// Pure canonical state of a `LazyCowRootfsDevice`'s generation overlay chain.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct UblkGenRollState {
    /// Generation ID of the single currently writable overlay (`gen_N`).
    pub active_gen_id: u64,
    /// Standby overlay slot for `gen_{N+1}`.
    pub standby: StandbyOverlaySlot,
    /// Ordered oldest-to-newest immutable sealed generations `[gen_0 .. gen_{N-1}]`.
    pub sealed_chain: Vec<SealedGenMeta>,
    /// Maximum allowed length of `sealed_chain` (`>= 1`).
    pub max_sealed_generations: u8,
}

impl UblkGenRollState {
    /// Creates an initial generation roll state starting at `active_gen_id = 0`
    /// with standby `gen_1` either already pre-allocated (`standby_ready = true`)
    /// or currently allocating asynchronously.
    #[must_use]
    pub fn new(max_sealed_generations: u8, standby_ready: bool) -> Self {
        let bound = max_sealed_generations.max(1);
        let standby = if standby_ready {
            StandbyOverlaySlot::Ready { gen_id: 1 }
        } else {
            StandbyOverlaySlot::Allocating { gen_id: 1 }
        };
        Self {
            active_gen_id: 0,
            standby,
            sealed_chain: Vec::new(),
            max_sealed_generations: bound,
        }
    }

    /// Returns the number of immutable sealed generations currently in the read chain.
    #[must_use]
    pub fn sealed_depth(&self) -> usize {
        self.sealed_chain.len()
    }

    /// Returns `true` when standby `gen_{N+1}` is pre-allocated and ready for
    /// immediate atomic pointer cutover.
    #[must_use]
    pub const fn is_standby_ready(&self) -> bool {
        matches!(
            self.standby,
            StandbyOverlaySlot::Ready { gen_id } if self.active_gen_id.checked_add(1).is_some() && gen_id == self.active_gen_id + 1
        )
    }

    /// Returns the oldest sealed generation that is empty (`!has_dirty_blocks`),
    /// exported, and unpinned (`pinned_readers == 0`), making it eligible for
    /// zero-copy pruning.
    #[must_use]
    pub fn prunable_empty_gen(&self) -> Option<u64> {
        self.sealed_chain
            .iter()
            .find(|meta| {
                !meta.has_dirty_blocks
                    && meta.export_phase == SealedGenExportPhase::Exported
                    && meta.pinned_readers == 0
            })
            .map(|meta| meta.gen_id)
    }

    /// Returns `(older_gen_id, newer_gen_id)` for the oldest adjacent pair of
    /// sealed generations when BOTH are `Exported` and unpinned (`pinned_readers == 0`).
    #[must_use]
    pub fn compactable_oldest_pair(&self) -> Option<(u64, u64)> {
        if self.sealed_chain.len() < 2 {
            return None;
        }
        let first = self.sealed_chain[0];
        let second = self.sealed_chain[1];
        if first.export_phase == SealedGenExportPhase::Exported
            && second.export_phase == SealedGenExportPhase::Exported
            && first.pinned_readers == 0
            && second.pinned_readers == 0
        {
            Some((first.gen_id, second.gen_id))
        } else {
            None
        }
    }
}

/// Input events for [`UblkGenRollFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum UblkGenRollEvent {
    /// Background pre-allocator finished preparing sparse empty `gen_id`.
    PrepareStandbyComplete { gen_id: u64 },
    /// Atomic live-snapshot cutover swapping active `gen_N` to standby `gen_{N+1}`.
    RollGeneration { active_has_dirty_blocks: bool },
    /// Background exporter began streaming dirty extents for sealed `gen_id`.
    BeginExport { gen_id: u64 },
    /// Background exporter finished exporting sealed `gen_id` (releases exporter pin).
    CompleteExport { gen_id: u64, succeeded: bool },
    /// Marks a failed export as abandoned so live blocks can still be compacted
    /// while preserving all live data in the merged sealed generation.
    AbandonFailedExport { gen_id: u64 },
    /// Acquires a reader/exporter reference pin on sealed `gen_id`.
    PinSealed { gen_id: u64 },
    /// Releases one reference pin on sealed `gen_id`.
    UnpinSealed { gen_id: u64 },
    /// Compacts the oldest two unpinned exported sealed generations into one.
    CompactOldestPair,
    /// Prunes one unpinned exported sealed generation that has zero dirty blocks.
    PruneEmptySealed { gen_id: u64 },
}

/// Declarative shell side-effects emitted by [`UblkGenRollFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UblkGenRollEffect {
    /// Atomically swap the active write target to pre-allocated `new_active_gen_id`,
    /// freezing `sealed_gen_id` as immutable (zero `FICLONE`, zero `fsync`).
    SwapActiveToStandby {
        sealed_gen_id: u64,
        new_active_gen_id: u64,
    },
    /// Launch or enqueue throttled background export for `gen_id`.
    StartBackgroundExport { gen_id: u64 },
    /// Asynchronously pre-allocate sparse empty `gen_id` + zeroed dirty bitmap.
    PreallocateStandby { gen_id: u64 },
    /// Merge `older_gen_id` into `newer_gen_id` (`newer_gen_id` wins on overlap)
    /// off the hot path and unlink replaced overlay files once dropped.
    MergeAndUnlinkPair {
        older_gen_id: u64,
        newer_gen_id: u64,
    },
    /// Unlink empty sealed generation `gen_id` directly.
    UnlinkEmptySealed { gen_id: u64 },
}

/// Deterministic rejection reasons returned by [`UblkGenRollFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UblkGenRollError {
    MaxSealedDepthExceeded,
    StandbyNotReady,
    StaleStandbyGenId,
    GenIdOverflow,
    GenerationNotFound,
    InvalidExportTransition,
    GenerationPinned,
    PinCountOverflow,
    PinCountUnderflow,
    NothingToCompact,
    NonEmptyGenerationCannotPrune,
}

/// Pure Sans-I/O state machine governing `mabox-ublk` generation overlay
/// rolling, reference-pinned export lifecycle, and bounded sealed-chain compaction.
pub struct UblkGenRollFsm;

impl PureStateMachine for UblkGenRollFsm {
    type State = UblkGenRollState;
    type Event = UblkGenRollEvent;
    type Effect = UblkGenRollEffect;
    type Error = UblkGenRollError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match *event {
            UblkGenRollEvent::PrepareStandbyComplete { gen_id } => {
                let expected = state
                    .active_gen_id
                    .checked_add(1)
                    .ok_or(UblkGenRollError::GenIdOverflow)?;
                if gen_id != expected {
                    return Err(UblkGenRollError::StaleStandbyGenId);
                }
                next.standby = StandbyOverlaySlot::Ready { gen_id };
            }
            UblkGenRollEvent::RollGeneration {
                active_has_dirty_blocks,
            } => {
                if state.sealed_chain.len() >= usize::from(state.max_sealed_generations) {
                    return Err(UblkGenRollError::MaxSealedDepthExceeded);
                }
                let expected_next = state
                    .active_gen_id
                    .checked_add(1)
                    .ok_or(UblkGenRollError::GenIdOverflow)?;
                let StandbyOverlaySlot::Ready { gen_id } = state.standby else {
                    return Err(UblkGenRollError::StandbyNotReady);
                };
                if gen_id != expected_next {
                    return Err(UblkGenRollError::StandbyNotReady);
                }
                let old_active = state.active_gen_id;
                let prealloc_gen = expected_next
                    .checked_add(1)
                    .ok_or(UblkGenRollError::GenIdOverflow)?;

                next.sealed_chain.push(SealedGenMeta {
                    gen_id: old_active,
                    export_phase: SealedGenExportPhase::PendingExport,
                    pinned_readers: 1,
                    has_dirty_blocks: active_has_dirty_blocks,
                });
                next.active_gen_id = expected_next;
                next.standby = StandbyOverlaySlot::Allocating {
                    gen_id: prealloc_gen,
                };

                effects.push(UblkGenRollEffect::SwapActiveToStandby {
                    sealed_gen_id: old_active,
                    new_active_gen_id: expected_next,
                });
                effects.push(UblkGenRollEffect::StartBackgroundExport { gen_id: old_active });
                effects.push(UblkGenRollEffect::PreallocateStandby {
                    gen_id: prealloc_gen,
                });
            }
            UblkGenRollEvent::BeginExport { gen_id } => {
                let meta = next
                    .sealed_chain
                    .iter_mut()
                    .find(|m| m.gen_id == gen_id)
                    .ok_or(UblkGenRollError::GenerationNotFound)?;
                if !matches!(
                    meta.export_phase,
                    SealedGenExportPhase::PendingExport | SealedGenExportPhase::ExportFailed
                ) {
                    return Err(UblkGenRollError::InvalidExportTransition);
                }
                if meta.export_phase == SealedGenExportPhase::ExportFailed {
                    meta.pinned_readers = meta
                        .pinned_readers
                        .checked_add(1)
                        .ok_or(UblkGenRollError::PinCountOverflow)?;
                }
                meta.export_phase = SealedGenExportPhase::Exporting;
            }
            UblkGenRollEvent::CompleteExport { gen_id, succeeded } => {
                let meta = next
                    .sealed_chain
                    .iter_mut()
                    .find(|m| m.gen_id == gen_id)
                    .ok_or(UblkGenRollError::GenerationNotFound)?;
                if !matches!(
                    meta.export_phase,
                    SealedGenExportPhase::PendingExport | SealedGenExportPhase::Exporting
                ) {
                    return Err(UblkGenRollError::InvalidExportTransition);
                }
                meta.export_phase = if succeeded {
                    SealedGenExportPhase::Exported
                } else {
                    SealedGenExportPhase::ExportFailed
                };
                meta.pinned_readers = meta
                    .pinned_readers
                    .checked_sub(1)
                    .ok_or(UblkGenRollError::PinCountUnderflow)?;
            }
            UblkGenRollEvent::AbandonFailedExport { gen_id } => {
                let meta = next
                    .sealed_chain
                    .iter_mut()
                    .find(|m| m.gen_id == gen_id)
                    .ok_or(UblkGenRollError::GenerationNotFound)?;
                if meta.export_phase != SealedGenExportPhase::ExportFailed {
                    return Err(UblkGenRollError::InvalidExportTransition);
                }
                meta.export_phase = SealedGenExportPhase::Exported;
            }
            UblkGenRollEvent::PinSealed { gen_id } => {
                let meta = next
                    .sealed_chain
                    .iter_mut()
                    .find(|m| m.gen_id == gen_id)
                    .ok_or(UblkGenRollError::GenerationNotFound)?;
                meta.pinned_readers = meta
                    .pinned_readers
                    .checked_add(1)
                    .ok_or(UblkGenRollError::PinCountOverflow)?;
            }
            UblkGenRollEvent::UnpinSealed { gen_id } => {
                let meta = next
                    .sealed_chain
                    .iter_mut()
                    .find(|m| m.gen_id == gen_id)
                    .ok_or(UblkGenRollError::GenerationNotFound)?;
                let min_pins = u16::from(matches!(
                    meta.export_phase,
                    SealedGenExportPhase::PendingExport | SealedGenExportPhase::Exporting
                ));
                if meta.pinned_readers <= min_pins {
                    return Err(UblkGenRollError::PinCountUnderflow);
                }
                meta.pinned_readers -= 1;
            }
            UblkGenRollEvent::CompactOldestPair => {
                if next.sealed_chain.len() < 2 {
                    return Err(UblkGenRollError::NothingToCompact);
                }
                let first = next.sealed_chain[0];
                let second = next.sealed_chain[1];
                if first.export_phase != SealedGenExportPhase::Exported
                    || second.export_phase != SealedGenExportPhase::Exported
                {
                    return Err(UblkGenRollError::InvalidExportTransition);
                }
                if first.pinned_readers > 0 || second.pinned_readers > 0 {
                    return Err(UblkGenRollError::GenerationPinned);
                }
                let merged = SealedGenMeta {
                    gen_id: second.gen_id,
                    export_phase: SealedGenExportPhase::Exported,
                    pinned_readers: 0,
                    has_dirty_blocks: first.has_dirty_blocks || second.has_dirty_blocks,
                };
                next.sealed_chain.splice(0..2, [merged]);
                effects.push(UblkGenRollEffect::MergeAndUnlinkPair {
                    older_gen_id: first.gen_id,
                    newer_gen_id: second.gen_id,
                });
            }
            UblkGenRollEvent::PruneEmptySealed { gen_id } => {
                let idx = next
                    .sealed_chain
                    .iter()
                    .position(|m| m.gen_id == gen_id)
                    .ok_or(UblkGenRollError::GenerationNotFound)?;
                let meta = next.sealed_chain[idx];
                if meta.has_dirty_blocks {
                    return Err(UblkGenRollError::NonEmptyGenerationCannotPrune);
                }
                if meta.export_phase != SealedGenExportPhase::Exported {
                    return Err(UblkGenRollError::InvalidExportTransition);
                }
                if meta.pinned_readers > 0 {
                    return Err(UblkGenRollError::GenerationPinned);
                }
                next.sealed_chain.remove(idx);
                effects.push(UblkGenRollEffect::UnlinkEmptySealed { gen_id });
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.max_sealed_generations == 0 {
            return Err("MaxSealedGenerationsPositive");
        }
        if state.sealed_chain.len() > usize::from(state.max_sealed_generations) {
            return Err("SealedDepthWithinBound");
        }
        let mut prev_id: Option<u64> = None;
        for meta in &state.sealed_chain {
            if let Some(prev) = prev_id
                && meta.gen_id <= prev
            {
                return Err("StrictlyIncreasingSealedGenIds");
            }
            if meta.gen_id >= state.active_gen_id {
                return Err("SealedGenStrictlyOlderThanActive");
            }
            if matches!(
                meta.export_phase,
                SealedGenExportPhase::PendingExport | SealedGenExportPhase::Exporting
            ) && meta.pinned_readers == 0
            {
                return Err("ActiveExportMustBePinned");
            }
            prev_id = Some(meta.gen_id);
        }
        match state.standby {
            StandbyOverlaySlot::Empty => {}
            StandbyOverlaySlot::Allocating { gen_id } | StandbyOverlaySlot::Ready { gen_id } => {
                if state.active_gen_id.checked_add(1) != Some(gen_id) {
                    return Err("StandbyGenIdMonotonic");
                }
            }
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
    fn exhaustive_bfs_ublk_gen_roll_fsm_and_anti_vacuity() {
        let initial = UblkGenRollState::new(2, true);
        let report = bfs_verify::<UblkGenRollFsm, _>(
            initial.clone(),
            |s| {
                let mut evs = vec![UblkGenRollEvent::CompactOldestPair];
                if s.active_gen_id < 3 {
                    evs.push(UblkGenRollEvent::RollGeneration {
                        active_has_dirty_blocks: true,
                    });
                    evs.push(UblkGenRollEvent::RollGeneration {
                        active_has_dirty_blocks: false,
                    });
                    if let Some(next_id) = s.active_gen_id.checked_add(1) {
                        evs.push(UblkGenRollEvent::PrepareStandbyComplete { gen_id: next_id });
                    }
                }
                for meta in &s.sealed_chain {
                    evs.push(UblkGenRollEvent::BeginExport {
                        gen_id: meta.gen_id,
                    });
                    evs.push(UblkGenRollEvent::CompleteExport {
                        gen_id: meta.gen_id,
                        succeeded: true,
                    });
                    evs.push(UblkGenRollEvent::CompleteExport {
                        gen_id: meta.gen_id,
                        succeeded: false,
                    });
                    evs.push(UblkGenRollEvent::AbandonFailedExport {
                        gen_id: meta.gen_id,
                    });
                    if meta.pinned_readers < 2 {
                        evs.push(UblkGenRollEvent::PinSealed {
                            gen_id: meta.gen_id,
                        });
                    }
                    evs.push(UblkGenRollEvent::UnpinSealed {
                        gen_id: meta.gen_id,
                    });
                    evs.push(UblkGenRollEvent::PruneEmptySealed {
                        gen_id: meta.gen_id,
                    });
                }
                evs
            },
            2_500,
        )
        .expect("UblkGenRollFsm must preserve all safety invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 30);

        // 1. Roll 0 -> 1 succeeds cleanly and emits exact 3 effects.
        assert!(initial.is_standby_ready());
        assert_eq!(initial.sealed_depth(), 0);
        let r1 = UblkGenRollFsm::step(
            &initial,
            &UblkGenRollEvent::RollGeneration {
                active_has_dirty_blocks: true,
            },
        )
        .unwrap();
        assert_eq!(r1.state.active_gen_id, 1);
        assert_eq!(r1.state.sealed_depth(), 1);
        assert!(!r1.state.is_standby_ready());
        assert_eq!(
            r1.effects,
            vec![
                UblkGenRollEffect::SwapActiveToStandby {
                    sealed_gen_id: 0,
                    new_active_gen_id: 1,
                },
                UblkGenRollEffect::StartBackgroundExport { gen_id: 0 },
                UblkGenRollEffect::PreallocateStandby { gen_id: 2 },
            ]
        );

        // 2. Rolling before standby is ready fails closed; stale standby gen rejected.
        assert_eq!(
            UblkGenRollFsm::step(
                &r1.state,
                &UblkGenRollEvent::RollGeneration {
                    active_has_dirty_blocks: true,
                }
            ),
            Err(UblkGenRollError::StandbyNotReady)
        );
        assert_eq!(
            UblkGenRollFsm::step(
                &r1.state,
                &UblkGenRollEvent::PrepareStandbyComplete { gen_id: 1 }
            ),
            Err(UblkGenRollError::StaleStandbyGenId)
        );

        // 3. Cannot unpin exporter's active pin while PendingExport / Exporting.
        assert_eq!(
            UblkGenRollFsm::step(&r1.state, &UblkGenRollEvent::UnpinSealed { gen_id: 0 }),
            Err(UblkGenRollError::PinCountUnderflow)
        );

        // 4. Prepare standby gen 2, roll 1 -> 2, hit max_sealed_generations = 2 -> fail closed!
        let s2 = UblkGenRollFsm::step(
            &r1.state,
            &UblkGenRollEvent::PrepareStandbyComplete { gen_id: 2 },
        )
        .unwrap();
        assert!(s2.state.is_standby_ready());
        let r2 = UblkGenRollFsm::step(
            &s2.state,
            &UblkGenRollEvent::RollGeneration {
                active_has_dirty_blocks: false,
            },
        )
        .unwrap();
        let s3 = UblkGenRollFsm::step(
            &r2.state,
            &UblkGenRollEvent::PrepareStandbyComplete { gen_id: 3 },
        )
        .unwrap();
        assert_eq!(
            UblkGenRollFsm::step(
                &s3.state,
                &UblkGenRollEvent::RollGeneration {
                    active_has_dirty_blocks: true,
                }
            ),
            Err(UblkGenRollError::MaxSealedDepthExceeded)
        );

        // 5. Compaction fails while exports are pending or generations are pinned.
        assert_eq!(
            UblkGenRollFsm::step(&s3.state, &UblkGenRollEvent::CompactOldestPair),
            Err(UblkGenRollError::InvalidExportTransition)
        );

        // Export gen 0 (fail -> retry -> succeed) and gen 1 (succeed), keeping pin on gen 0.
        let b0 =
            UblkGenRollFsm::step(&s3.state, &UblkGenRollEvent::BeginExport { gen_id: 0 }).unwrap();
        let f0 = UblkGenRollFsm::step(
            &b0.state,
            &UblkGenRollEvent::CompleteExport {
                gen_id: 0,
                succeeded: false,
            },
        )
        .unwrap();
        assert_eq!(
            f0.state.sealed_chain[0].export_phase,
            SealedGenExportPhase::ExportFailed
        );
        assert_eq!(f0.state.sealed_chain[0].pinned_readers, 0);
        // Retry failed export re-acquires pin cleanly!
        let b0_retry =
            UblkGenRollFsm::step(&f0.state, &UblkGenRollEvent::BeginExport { gen_id: 0 }).unwrap();
        assert_eq!(b0_retry.state.sealed_chain[0].pinned_readers, 1);
        let e0 = UblkGenRollFsm::step(
            &b0_retry.state,
            &UblkGenRollEvent::CompleteExport {
                gen_id: 0,
                succeeded: true,
            },
        )
        .unwrap();
        let b1 =
            UblkGenRollFsm::step(&e0.state, &UblkGenRollEvent::BeginExport { gen_id: 1 }).unwrap();
        let e1 = UblkGenRollFsm::step(
            &b1.state,
            &UblkGenRollEvent::CompleteExport {
                gen_id: 1,
                succeeded: true,
            },
        )
        .unwrap();

        // Non-empty gen 0 cannot be pruned directly; empty gen 1 CAN be pruned or compacted!
        assert_eq!(
            UblkGenRollFsm::step(&e1.state, &UblkGenRollEvent::PruneEmptySealed { gen_id: 0 }),
            Err(UblkGenRollError::NonEmptyGenerationCannotPrune)
        );
        assert_eq!(e1.state.prunable_empty_gen(), Some(1));
        assert_eq!(e1.state.compactable_oldest_pair(), Some((0, 1)));

        // Pin gen 0 -> compaction rejects with GenerationPinned.
        let pinned =
            UblkGenRollFsm::step(&e1.state, &UblkGenRollEvent::PinSealed { gen_id: 0 }).unwrap();
        assert_eq!(pinned.state.compactable_oldest_pair(), None);
        assert_eq!(
            UblkGenRollFsm::step(&pinned.state, &UblkGenRollEvent::CompactOldestPair),
            Err(UblkGenRollError::GenerationPinned)
        );

        // Unpin gen 0 -> CompactOldestPair merges [0, 1] -> [1] (preserving has_dirty_blocks=true!).
        let unpinned =
            UblkGenRollFsm::step(&pinned.state, &UblkGenRollEvent::UnpinSealed { gen_id: 0 })
                .unwrap();
        let compacted =
            UblkGenRollFsm::step(&unpinned.state, &UblkGenRollEvent::CompactOldestPair).unwrap();
        assert_eq!(compacted.state.sealed_depth(), 1);
        assert_eq!(compacted.state.sealed_chain[0].gen_id, 1);
        assert!(compacted.state.sealed_chain[0].has_dirty_blocks);
        assert_eq!(
            compacted.effects,
            vec![UblkGenRollEffect::MergeAndUnlinkPair {
                older_gen_id: 0,
                newer_gen_id: 1,
            }]
        );

        // Prune empty gen test (starting from e1 where gen 1 has has_dirty_blocks=false).
        let pruned =
            UblkGenRollFsm::step(&e1.state, &UblkGenRollEvent::PruneEmptySealed { gen_id: 1 })
                .unwrap();
        assert_eq!(pruned.state.sealed_depth(), 1);
        assert_eq!(pruned.state.sealed_chain[0].gen_id, 0);
        assert_eq!(
            pruned.effects,
            vec![UblkGenRollEffect::UnlinkEmptySealed { gen_id: 1 }]
        );

        // AbandonFailedExport allows compaction after permanent export failure.
        let abandoned = UblkGenRollFsm::step(
            &f0.state,
            &UblkGenRollEvent::AbandonFailedExport { gen_id: 0 },
        )
        .unwrap();
        assert_eq!(
            abandoned.state.sealed_chain[0].export_phase,
            SealedGenExportPhase::Exported
        );

        // Negative anti-vacuity checks covering every invariant!
        let bad_bound = UblkGenRollState {
            max_sealed_generations: 0,
            ..initial.clone()
        };
        assert_eq!(
            UblkGenRollFsm::check_invariants(&bad_bound),
            Err("MaxSealedGenerationsPositive")
        );

        let bad_depth = UblkGenRollState {
            active_gen_id: 3,
            standby: StandbyOverlaySlot::Ready { gen_id: 4 },
            sealed_chain: vec![
                SealedGenMeta {
                    gen_id: 0,
                    export_phase: SealedGenExportPhase::Exported,
                    pinned_readers: 0,
                    has_dirty_blocks: true,
                },
                SealedGenMeta {
                    gen_id: 1,
                    export_phase: SealedGenExportPhase::Exported,
                    pinned_readers: 0,
                    has_dirty_blocks: true,
                },
            ],
            max_sealed_generations: 1,
        };
        assert_eq!(
            UblkGenRollFsm::check_invariants(&bad_depth),
            Err("SealedDepthWithinBound")
        );

        let bad_order = UblkGenRollState {
            active_gen_id: 3,
            standby: StandbyOverlaySlot::Ready { gen_id: 4 },
            sealed_chain: vec![
                SealedGenMeta {
                    gen_id: 2,
                    export_phase: SealedGenExportPhase::Exported,
                    pinned_readers: 0,
                    has_dirty_blocks: true,
                },
                SealedGenMeta {
                    gen_id: 1,
                    export_phase: SealedGenExportPhase::Exported,
                    pinned_readers: 0,
                    has_dirty_blocks: true,
                },
            ],
            max_sealed_generations: 3,
        };
        assert_eq!(
            UblkGenRollFsm::check_invariants(&bad_order),
            Err("StrictlyIncreasingSealedGenIds")
        );

        let bad_age = UblkGenRollState {
            active_gen_id: 1,
            standby: StandbyOverlaySlot::Ready { gen_id: 2 },
            sealed_chain: vec![SealedGenMeta {
                gen_id: 1,
                export_phase: SealedGenExportPhase::Exported,
                pinned_readers: 0,
                has_dirty_blocks: true,
            }],
            max_sealed_generations: 3,
        };
        assert_eq!(
            UblkGenRollFsm::check_invariants(&bad_age),
            Err("SealedGenStrictlyOlderThanActive")
        );

        let bad_unpinned_export = UblkGenRollState {
            active_gen_id: 1,
            standby: StandbyOverlaySlot::Ready { gen_id: 2 },
            sealed_chain: vec![SealedGenMeta {
                gen_id: 0,
                export_phase: SealedGenExportPhase::Exporting,
                pinned_readers: 0,
                has_dirty_blocks: true,
            }],
            max_sealed_generations: 3,
        };
        assert_eq!(
            UblkGenRollFsm::check_invariants(&bad_unpinned_export),
            Err("ActiveExportMustBePinned")
        );

        let bad_standby = UblkGenRollState {
            active_gen_id: 1,
            standby: StandbyOverlaySlot::Ready { gen_id: 5 },
            sealed_chain: Vec::new(),
            max_sealed_generations: 3,
        };
        assert_eq!(
            UblkGenRollFsm::check_invariants(&bad_standby),
            Err("StandbyGenIdMonotonic")
        );
    }
}
