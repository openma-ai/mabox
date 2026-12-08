//! Pure Sans-I/O Coalesced Pack Sink & Exchange Fence Lifecycle FSM
//! (`INV-S3`, `INV-SEC1`).
//!
//! Directly delegated by:
//! - `crates/mabox-storage/src/pack.rs` (`CoalescedPackSink` quota & fence enforcement)
//! - `crates/mabox-control/src/exchanges.rs` (control-plane exchange writer fencing & lifecycle)

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Lifecycle phase of a tenant-scoped artifact exchange.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum ExchangeLifecyclePhase {
    #[default]
    Active,
    Dropped,
}

/// Pure rejection errors for exchange writer fencing and pack staging transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ExchangePackError {
    /// Exchange has already been dropped or expired.
    ExchangeDropped,
    /// Caller tenant does not match the exchange owner (`INV-SEC1`).
    CrossTenantForbidden,
    /// Writer presented a fence strictly lower than the monotonic high-water fence.
    StaleWriterFence { expected: u64, actual: u64 },
    /// Single item exceeds `max_pack_bytes` or `max_pack_items == 0`.
    ItemExceedsPackQuota,
    /// Opening another exchange would exceed `max_open_exchanges`.
    MaxOpenExchangesExceeded,
    /// Staging the item would exceed host-wide `max_total_staged_bytes`.
    TotalStagedQuotaExceeded,
}

/// Pure admission decision when staging one item into a host-local coalesced pack.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PackStageDecision {
    /// Stage directly into the currently open pack buffer.
    StageNow,
    /// Seal the currently buffered pack first, then stage this item into a fresh pack.
    AutoSealThenStage,
}

/// Authoritative pure monotonic writer-fence evaluator shared by both host-local
/// `CoalescedPackSink` and all control-plane `ControlRepository` backends.
///
/// # Errors
///
/// Returns [`ExchangePackError::StaleWriterFence`] when `incoming_fence < current_fence`.
pub const fn evaluate_exchange_writer_fence(
    current_fence: u64,
    incoming_fence: u64,
) -> Result<u64, ExchangePackError> {
    if incoming_fence < current_fence {
        return Err(ExchangePackError::StaleWriterFence {
            expected: current_fence,
            actual: incoming_fence,
        });
    }
    Ok(incoming_fence)
}

/// Authoritative pure host-local pack staging quota evaluator.
///
/// Enforces:
/// 1. `max_open_exchanges` when opening a new exchange.
/// 2. `item_bytes <= max_pack_bytes` and `max_pack_items >= 1`.
/// 3. Auto-seal trigger when adding the item to a non-empty open pack would
///    cross `max_pack_bytes` or `max_pack_items`.
/// 4. Host-wide `max_total_staged_bytes` ceiling (when `> 0`), accounting for
///    bytes freed by an auto-seal of the current exchange.
///
/// # Errors
///
/// Returns an [`ExchangePackError`] if any hard quota is violated.
#[allow(clippy::too_many_arguments)]
pub const fn evaluate_pack_stage_admission(
    open_exchanges: usize,
    max_open_exchanges: usize,
    exchange_already_open: bool,
    current_pack_bytes: u64,
    current_pack_items: usize,
    item_bytes: u64,
    max_pack_bytes: u64,
    max_pack_items: usize,
    total_staged_bytes: u64,
    max_total_staged_bytes: u64,
) -> Result<PackStageDecision, ExchangePackError> {
    if !exchange_already_open && open_exchanges >= max_open_exchanges {
        return Err(ExchangePackError::MaxOpenExchangesExceeded);
    }
    if max_pack_items == 0 || item_bytes > max_pack_bytes {
        return Err(ExchangePackError::ItemExceedsPackQuota);
    }

    let fits_current = current_pack_items < max_pack_items
        && current_pack_bytes.saturating_add(item_bytes) <= max_pack_bytes;

    let decision = if fits_current {
        PackStageDecision::StageNow
    } else if current_pack_items > 0 {
        PackStageDecision::AutoSealThenStage
    } else {
        return Err(ExchangePackError::ItemExceedsPackQuota);
    };

    if max_total_staged_bytes > 0 {
        let base_total = match decision {
            PackStageDecision::StageNow => total_staged_bytes,
            PackStageDecision::AutoSealThenStage => {
                total_staged_bytes.saturating_sub(current_pack_bytes)
            }
        };
        if base_total.saturating_add(item_bytes) > max_total_staged_bytes {
            return Err(ExchangePackError::TotalStagedQuotaExceeded);
        }
    }

    Ok(decision)
}

/// Pure Sans-I/O state of one tenant-owned coalesced artifact exchange.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ExchangePackState {
    pub phase: ExchangeLifecyclePhase,
    pub owner_tenant: u8,
    pub writer_fence: u64,
    pub staged_bytes: u64,
    pub staged_items: usize,
    pub sealed_packs: u64,
    pub max_pack_bytes: u64,
    pub max_pack_items: usize,
}

impl ExchangePackState {
    /// Creates an active exchange owned by `owner_tenant` with hard per-pack quotas.
    #[must_use]
    pub const fn new(
        owner_tenant: u8,
        initial_fence: u64,
        max_pack_bytes: u64,
        max_pack_items: usize,
    ) -> Self {
        Self {
            phase: ExchangeLifecyclePhase::Active,
            owner_tenant,
            writer_fence: initial_fence,
            staged_bytes: 0,
            staged_items: 0,
            sealed_packs: 0,
            max_pack_bytes,
            max_pack_items,
        }
    }

    /// Validates all structural safety invariants on this exchange state.
    ///
    /// # Errors
    ///
    /// Returns a static diagnostic string on any invariant breach.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.staged_bytes > self.max_pack_bytes {
            return Err("staged_bytes exceeded max_pack_bytes");
        }
        if self.staged_items > self.max_pack_items {
            return Err("staged_items exceeded max_pack_items");
        }
        if self.staged_items == 0 && self.staged_bytes != 0 {
            return Err("zero staged items must have zero staged bytes");
        }
        if self.phase == ExchangeLifecyclePhase::Dropped
            && (self.staged_items != 0 || self.staged_bytes != 0)
        {
            return Err("dropped exchange must retain zero staged bytes/items");
        }
        Ok(())
    }
}

/// Input events driving [`ExchangePackFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ExchangePackEvent {
    StageItem {
        tenant: u8,
        writer_fence: u64,
        bytes: u64,
    },
    SealBarrier {
        tenant: u8,
        writer_fence: u64,
    },
    DropExchange {
        tenant: u8,
    },
}

/// Side-effects emitted by [`ExchangePackFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ExchangePackEffect {
    /// Flush currently staged partition streams into an immutable CAS pack blob.
    SealCurrentPack,
    /// Discard any uncommitted staging buffers and release exchange pins.
    ReclaimStagingAndPins,
}

/// Pure Sans-I/O state machine for cross-sandbox coalesced artifact exchanges.
pub struct ExchangePackFsm;

impl PureStateMachine for ExchangePackFsm {
    type State = ExchangePackState;
    type Event = ExchangePackEvent;
    type Effect = ExchangePackEffect;
    type Error = ExchangePackError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        match *event {
            ExchangePackEvent::StageItem {
                tenant,
                writer_fence,
                bytes,
            } => {
                if state.phase == ExchangeLifecyclePhase::Dropped {
                    return Err(ExchangePackError::ExchangeDropped);
                }
                if tenant != state.owner_tenant {
                    return Err(ExchangePackError::CrossTenantForbidden);
                }
                let next_fence = evaluate_exchange_writer_fence(state.writer_fence, writer_fence)?;
                let decision = evaluate_pack_stage_admission(
                    1,
                    1,
                    true,
                    state.staged_bytes,
                    state.staged_items,
                    bytes,
                    state.max_pack_bytes,
                    state.max_pack_items,
                    state.staged_bytes,
                    0,
                )?;
                let mut next = state.clone();
                next.writer_fence = next_fence;
                let mut effects = Vec::new();
                match decision {
                    PackStageDecision::StageNow => {
                        next.staged_bytes = next.staged_bytes.saturating_add(bytes);
                        next.staged_items = next.staged_items.saturating_add(1);
                    }
                    PackStageDecision::AutoSealThenStage => {
                        effects.push(ExchangePackEffect::SealCurrentPack);
                        next.sealed_packs = next.sealed_packs.saturating_add(1);
                        next.staged_bytes = bytes;
                        next.staged_items = 1;
                    }
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            ExchangePackEvent::SealBarrier {
                tenant,
                writer_fence,
            } => {
                if state.phase == ExchangeLifecyclePhase::Dropped {
                    return Err(ExchangePackError::ExchangeDropped);
                }
                if tenant != state.owner_tenant {
                    return Err(ExchangePackError::CrossTenantForbidden);
                }
                let next_fence = evaluate_exchange_writer_fence(state.writer_fence, writer_fence)?;
                let mut next = state.clone();
                next.writer_fence = next_fence;
                let mut effects = Vec::new();
                if next.staged_items > 0 {
                    effects.push(ExchangePackEffect::SealCurrentPack);
                    next.sealed_packs = next.sealed_packs.saturating_add(1);
                    next.staged_bytes = 0;
                    next.staged_items = 0;
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            ExchangePackEvent::DropExchange { tenant } => {
                if tenant != state.owner_tenant {
                    return Err(ExchangePackError::CrossTenantForbidden);
                }
                if state.phase == ExchangeLifecyclePhase::Dropped {
                    return Ok(StepOutcome {
                        state: state.clone(),
                        effects: Vec::new(),
                    });
                }
                let mut next = state.clone();
                next.phase = ExchangeLifecyclePhase::Dropped;
                next.staged_bytes = 0;
                next.staged_items = 0;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![ExchangePackEffect::ReclaimStagingAndPins],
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
    use super::*;
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_exchange_pack_fsm_preserves_quotas_fencing_and_tenant_isolation() {
        let initial = ExchangePackState::new(1, 1, 4, 2);
        let report = bfs_verify::<ExchangePackFsm, _>(
            initial,
            |s| {
                if s.sealed_packs >= 2 {
                    return vec![ExchangePackEvent::DropExchange { tenant: 1 }];
                }
                vec![
                    ExchangePackEvent::StageItem {
                        tenant: 1,
                        writer_fence: 0,
                        bytes: 1,
                    },
                    ExchangePackEvent::StageItem {
                        tenant: 2,
                        writer_fence: 1,
                        bytes: 1,
                    },
                    ExchangePackEvent::StageItem {
                        tenant: 1,
                        writer_fence: 1,
                        bytes: 2,
                    },
                    ExchangePackEvent::StageItem {
                        tenant: 1,
                        writer_fence: 2,
                        bytes: 3,
                    },
                    ExchangePackEvent::StageItem {
                        tenant: 1,
                        writer_fence: 2,
                        bytes: 5,
                    },
                    ExchangePackEvent::SealBarrier {
                        tenant: 1,
                        writer_fence: 2,
                    },
                    ExchangePackEvent::DropExchange { tenant: 2 },
                    ExchangePackEvent::DropExchange { tenant: 1 },
                ]
            },
            512,
        )
        .expect("ExchangePackFsm must satisfy all safety invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 10);
    }

    #[test]
    fn exchange_pack_fsm_enforces_fences_quotas_and_drop() {
        let s0 = ExchangePackState::new(7, 2, 100, 2);

        // Cross-tenant rejected.
        assert_eq!(
            ExchangePackFsm::step(
                &s0,
                &ExchangePackEvent::StageItem {
                    tenant: 8,
                    writer_fence: 2,
                    bytes: 10,
                }
            ),
            Err(ExchangePackError::CrossTenantForbidden)
        );

        // Stale fence rejected.
        assert_eq!(
            ExchangePackFsm::step(
                &s0,
                &ExchangePackEvent::StageItem {
                    tenant: 7,
                    writer_fence: 1,
                    bytes: 10,
                }
            ),
            Err(ExchangePackError::StaleWriterFence {
                expected: 2,
                actual: 1,
            })
        );

        // Oversized single item rejected.
        assert_eq!(
            ExchangePackFsm::step(
                &s0,
                &ExchangePackEvent::StageItem {
                    tenant: 7,
                    writer_fence: 2,
                    bytes: 101,
                }
            ),
            Err(ExchangePackError::ItemExceedsPackQuota)
        );

        // Stage two items, third triggers AutoSealThenStage.
        let s1 = ExchangePackFsm::step(
            &s0,
            &ExchangePackEvent::StageItem {
                tenant: 7,
                writer_fence: 2,
                bytes: 40,
            },
        )
        .unwrap();
        assert_eq!(s1.effects.len(), 0);
        assert_eq!(s1.state.staged_bytes, 40);
        assert_eq!(s1.state.staged_items, 1);

        let s2 = ExchangePackFsm::step(
            &s1.state,
            &ExchangePackEvent::StageItem {
                tenant: 7,
                writer_fence: 3,
                bytes: 70,
            },
        )
        .unwrap();
        assert_eq!(s2.effects, vec![ExchangePackEffect::SealCurrentPack]);
        assert_eq!(s2.state.sealed_packs, 1);
        assert_eq!(s2.state.writer_fence, 3);
        assert_eq!(s2.state.staged_bytes, 70);
        assert_eq!(s2.state.staged_items, 1);

        // Drop clears staging and blocks further writes.
        let dropped =
            ExchangePackFsm::step(&s2.state, &ExchangePackEvent::DropExchange { tenant: 7 })
                .unwrap();
        assert_eq!(
            dropped.effects,
            vec![ExchangePackEffect::ReclaimStagingAndPins]
        );
        assert_eq!(dropped.state.phase, ExchangeLifecyclePhase::Dropped);
        assert_eq!(dropped.state.staged_bytes, 0);
        assert_eq!(dropped.state.staged_items, 0);
        assert_eq!(
            ExchangePackFsm::step(
                &dropped.state,
                &ExchangePackEvent::SealBarrier {
                    tenant: 7,
                    writer_fence: 3,
                }
            ),
            Err(ExchangePackError::ExchangeDropped)
        );
    }

    #[test]
    fn admission_checks_open_exchanges_and_total_staged_quota() {
        assert_eq!(
            evaluate_pack_stage_admission(4, 4, false, 0, 0, 10, 100, 10, 0, 1000),
            Err(ExchangePackError::MaxOpenExchangesExceeded)
        );
        assert_eq!(
            evaluate_pack_stage_admission(2, 4, true, 50, 1, 60, 100, 10, 500, 520),
            Ok(PackStageDecision::AutoSealThenStage)
        );
        // After auto-sealing 50 bytes, 450 + 80 = 530 > 520 -> rejected.
        assert_eq!(
            evaluate_pack_stage_admission(2, 4, true, 50, 1, 80, 100, 10, 500, 520),
            Err(ExchangePackError::TotalStagedQuotaExceeded)
        );
    }
}
