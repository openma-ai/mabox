//! Pure Sans-I/O `virtio-pmem` Read-Only Chunk Slab Lease FSM
//! (mirrors `formal/ilvm/vfs_pmem_slab_lease.ilvm`, `INV-S26`, `INV-SEC9`, `INV-L13`).
//!
//! Governs Route B's per-TrustDomain zero-copy read data plane over
//! `FUSE-over-vsock`:
//! - Strict Trust-Domain confinement: a slab owned by `owner_trust_domain`
//!   NEVER admits a write belonging to any other `caller_trust_domain`.
//! - No overwrite while leased: once a slot is leased to the guest (including
//!   after an ambiguous/cancelled vsock send), the host NEVER reuses or
//!   overwrites that slot until a matching `(slot_id, slot_gen, slab_epoch)`
//!   release arrives, `PostRestore` advances `slab_epoch`, or the disconnect
//!   watchdog aborts the bridge.
//! - Monotonic generation anti-ABA: every slot lease strictly advances its
//!   per-slot generation so stale guest releases can never free a newer lease.
//! - Quiesce / Post-Restore fencing: `Quiesced` requires all active leases
//!   drained to zero, and `PostRestore` advances `slab_epoch` strictly
//!   monotonically before re-enabling zero-copy reads.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default per-slot size (256 KiB, matching `mabox-vfs` chunk size & max FUSE read).
pub const DEFAULT_PMEM_SLAB_SLOT_BYTES: u32 = 256 * 1024;
/// Default number of slots per per-TrustDomain slab (64 slots = 16 MiB, 2 MiB aligned).
pub const DEFAULT_PMEM_SLAB_SLOT_COUNT: u32 = 64;
/// Minimum read payload size (4 KiB) to route via `pmem` slab instead of inline vsock.
pub const DEFAULT_PMEM_SLAB_MIN_PAYLOAD_BYTES: usize = 4 * 1024;
/// Required Firecracker `virtio-pmem` backing-file alignment (2 MiB).
pub const PMEM_ALIGNMENT_BYTES: u64 = 2 * 1024 * 1024;

/// Lifecycle phase of a per-TrustDomain read-only `virtio-pmem` Chunk Slab.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum PmemSlabPhase {
    /// Not yet negotiated with the guest bridge.
    #[default]
    Disabled,
    /// Negotiated and actively serving zero-copy read leases.
    Enabled,
    /// Draining active guest leases prior to Firecracker Pause/Snapshot.
    Quiescing,
    /// All active leases drained; safe for Firecracker Pause/Snapshot.
    Quiesced,
    /// Permanently aborted after unplanned vsock disconnect (absorbing).
    Aborted,
}

/// Lifecycle state of a single fixed-size slot in the `virtio-pmem` Chunk Slab.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct PmemSlotEntry {
    /// Whether this slot is currently leased/fenced for a guest DAX read.
    pub leased: bool,
    /// Monotonic per-slot generation counter (incremented on every lease).
    pub generation: u64,
    /// `slab_epoch` under which the active lease was granted (`0` when free).
    pub leased_epoch: u64,
    /// Byte length of the currently leased payload (`0` when free).
    pub leased_len: u32,
}

/// Pure state of the per-TrustDomain `virtio-pmem` Chunk Slab coordinator (`INV-S26`, `INV-SEC9`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PmemSlabState {
    pub phase: PmemSlabPhase,
    /// Immutable Trust Domain bound to this slab (`INV-SEC9`).
    pub owner_trust_domain: String,
    pub slot_size_bytes: u32,
    pub slab_epoch: u64,
    pub slots: Vec<PmemSlotEntry>,
    pub next_alloc_cursor: usize,
    pub was_aborted: bool,
}

impl PmemSlabState {
    /// Creates a new `Disabled` slab state owned exclusively by `owner_trust_domain`.
    #[must_use]
    pub fn new(
        owner_trust_domain: impl Into<String>,
        slot_count: usize,
        slot_size_bytes: u32,
    ) -> Self {
        Self {
            phase: PmemSlabPhase::Disabled,
            owner_trust_domain: owner_trust_domain.into(),
            slot_size_bytes,
            slab_epoch: 0,
            slots: vec![PmemSlotEntry::default(); slot_count],
            next_alloc_cursor: 0,
            was_aborted: false,
        }
    }

    /// Number of currently leased/fenced slots.
    #[must_use]
    pub fn active_lease_count(&self) -> usize {
        self.slots.iter().filter(|s| s.leased).count()
    }

    /// Total backing file size in bytes (always rounded up to 2 MiB alignment by the I/O shell).
    #[must_use]
    pub fn total_slab_bytes(&self) -> u64 {
        (self.slots.len() as u64).saturating_mul(u64::from(self.slot_size_bytes))
    }

    /// Returns `true` iff `self` is accepting new zero-copy read leases.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        matches!(self.phase, PmemSlabPhase::Enabled)
    }
}

/// Input events accepted by [`PmemSlabFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PmemSlabEvent {
    /// Host+Guest completed `PmemSlabEnable` <-> `PmemSlabEnableAck` negotiation.
    Enable,
    /// Host requests a free slot to serve a read payload for `caller_trust_domain`.
    AcquireLease {
        caller_trust_domain: String,
        payload_len: u32,
    },
    /// Guest returned `PmemSlabRelease { slot_id, slot_gen, slab_epoch }` after reading.
    ReleaseLease {
        slot_id: u32,
        slot_gen: u64,
        slab_epoch: u64,
    },
    /// Host initiated Firecracker Pause/Snapshot quiesce.
    BeginQuiesce,
    /// Host completed `PostRestoreHandshake` after Resume/Fork/Cross-Node Restore.
    PostRestoreRebind,
    /// Unplanned vsock disconnect watchdog permanently aborts the slab bridge.
    WatchdogAbort,
}

/// Pure effects emitted by [`PmemSlabFsm`] for the host I/O shell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PmemSlabEffect {
    /// Slab became active at `slab_epoch`.
    SlabEnabled { slab_epoch: u64 },
    /// Slot `slot_id` is now atomically leased/fenced at `(slot_gen, slab_epoch)`.
    /// The host shell MUST write the payload at `byte_offset` before transmitting
    /// `FuseReadSlabResponse`. If the vsock send is ambiguous or cancelled, the
    /// slot remains leased/fenced (never rolled back) until guest release or abort.
    LeaseGranted {
        slot_id: u32,
        slot_gen: u64,
        slab_epoch: u64,
        byte_offset: u64,
    },
    /// Active lease was cleanly released (safe to recycle or `MADV_DONTNEED`).
    LeaseReleased { slot_id: u32, slot_gen: u64 },
    /// Stale or mismatched release ignored safely without freeing any active lease (anti-ABA).
    StaleReleaseIgnored { slot_id: u32, slot_gen: u64 },
    /// All active leases have drained and the slab is now `Quiesced`.
    QuiesceComplete { slab_epoch: u64 },
    /// Slab rebound cleanly after restore with strictly advanced `slab_epoch`.
    PostRestoreReady { slab_epoch: u64 },
    /// All active/fenced leases were reclaimed on unplanned disconnect abort.
    AbortedAndReclaimed { reclaimed_slots: usize },
}

/// Errors returned by [`PmemSlabFsm::step`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PmemSlabError {
    /// Operation invalid in the current [`PmemSlabPhase`].
    InvalidPhase { phase: PmemSlabPhase },
    /// Cross-Trust-Domain access attempt rejected fail-closed (`INV-SEC9`).
    CrossTrustDomainViolation { owner: String, caller: String },
    /// Requested read payload exceeds `slot_size_bytes` (caller should fall back inline).
    PayloadTooLarge {
        payload_len: u32,
        slot_size_bytes: u32,
    },
    /// All slots are currently leased (caller should fall back to inline `FuseResponse`).
    SlabExhausted,
    /// Slab was permanently aborted and cannot be resurrected.
    SlabAborted,
    /// Slab has zero configured capacity.
    EmptySlab,
}

/// Pure Sans-I/O FSM for per-TrustDomain `virtio-pmem` Chunk Slab leases (`INV-S26`, `INV-SEC9`, `INV-L13`).
pub struct PmemSlabFsm;

impl PureStateMachine for PmemSlabFsm {
    type State = PmemSlabState;
    type Event = PmemSlabEvent;
    type Effect = PmemSlabEffect;
    type Error = PmemSlabError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match event {
            PmemSlabEvent::Enable => {
                if next.was_aborted || next.phase == PmemSlabPhase::Aborted {
                    return Err(PmemSlabError::SlabAborted);
                }
                if next.phase != PmemSlabPhase::Disabled || next.slab_epoch != 0 {
                    return Err(PmemSlabError::InvalidPhase { phase: next.phase });
                }
                if next.slots.is_empty() || next.slot_size_bytes == 0 {
                    return Err(PmemSlabError::EmptySlab);
                }
                next.phase = PmemSlabPhase::Enabled;
                next.slab_epoch = 1;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PmemSlabEffect::SlabEnabled { slab_epoch: 1 }],
                })
            }
            PmemSlabEvent::AcquireLease {
                caller_trust_domain,
                payload_len,
            } => {
                if next.was_aborted || next.phase == PmemSlabPhase::Aborted {
                    return Err(PmemSlabError::SlabAborted);
                }
                if next.phase != PmemSlabPhase::Enabled {
                    return Err(PmemSlabError::InvalidPhase { phase: next.phase });
                }
                // INV-SEC9: strict fail-closed Trust Domain confinement.
                if caller_trust_domain != &next.owner_trust_domain {
                    return Err(PmemSlabError::CrossTrustDomainViolation {
                        owner: next.owner_trust_domain,
                        caller: caller_trust_domain.clone(),
                    });
                }
                if *payload_len > next.slot_size_bytes {
                    return Err(PmemSlabError::PayloadTooLarge {
                        payload_len: *payload_len,
                        slot_size_bytes: next.slot_size_bytes,
                    });
                }
                let n = next.slots.len();
                if n == 0 {
                    return Err(PmemSlabError::EmptySlab);
                }
                let start = next.next_alloc_cursor % n;
                let mut chosen: Option<usize> = None;
                for offset in 0..n {
                    let idx = (start + offset) % n;
                    if !next.slots[idx].leased {
                        chosen = Some(idx);
                        break;
                    }
                }
                let Some(idx) = chosen else {
                    return Err(PmemSlabError::SlabExhausted);
                };
                let slot = &mut next.slots[idx];
                slot.leased = true;
                slot.generation = slot.generation.saturating_add(1);
                slot.leased_epoch = next.slab_epoch;
                slot.leased_len = *payload_len;
                let granted_gen = slot.generation;
                next.next_alloc_cursor = (idx + 1) % n;

                let slot_id = u32::try_from(idx).unwrap_or(u32::MAX);
                let byte_offset = (idx as u64).saturating_mul(u64::from(next.slot_size_bytes));
                let slab_epoch = next.slab_epoch;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PmemSlabEffect::LeaseGranted {
                        slot_id,
                        slot_gen: granted_gen,
                        slab_epoch,
                        byte_offset,
                    }],
                })
            }
            PmemSlabEvent::ReleaseLease {
                slot_id,
                slot_gen,
                slab_epoch,
            } => {
                if !matches!(
                    next.phase,
                    PmemSlabPhase::Enabled | PmemSlabPhase::Quiescing
                ) {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![PmemSlabEffect::StaleReleaseIgnored {
                            slot_id: *slot_id,
                            slot_gen: *slot_gen,
                        }],
                    });
                }
                let idx = *slot_id as usize;
                let Some(slot) = next.slots.get_mut(idx) else {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![PmemSlabEffect::StaleReleaseIgnored {
                            slot_id: *slot_id,
                            slot_gen: *slot_gen,
                        }],
                    });
                };
                // Anti-ABA guard: require exact match on leased + generation + epoch.
                if !slot.leased
                    || slot.generation != *slot_gen
                    || slot.leased_epoch != *slab_epoch
                    || *slab_epoch != next.slab_epoch
                {
                    return Ok(StepOutcome {
                        state: next,
                        effects: vec![PmemSlabEffect::StaleReleaseIgnored {
                            slot_id: *slot_id,
                            slot_gen: *slot_gen,
                        }],
                    });
                }
                slot.leased = false;
                slot.leased_epoch = 0;
                slot.leased_len = 0;
                let mut effects = vec![PmemSlabEffect::LeaseReleased {
                    slot_id: *slot_id,
                    slot_gen: *slot_gen,
                }];
                if next.phase == PmemSlabPhase::Quiescing && next.active_lease_count() == 0 {
                    next.phase = PmemSlabPhase::Quiesced;
                    effects.push(PmemSlabEffect::QuiesceComplete {
                        slab_epoch: next.slab_epoch,
                    });
                }
                Ok(StepOutcome {
                    state: next,
                    effects,
                })
            }
            PmemSlabEvent::BeginQuiesce => {
                if next.was_aborted || next.phase == PmemSlabPhase::Aborted {
                    return Err(PmemSlabError::SlabAborted);
                }
                if !matches!(
                    next.phase,
                    PmemSlabPhase::Enabled | PmemSlabPhase::Quiescing
                ) {
                    return Err(PmemSlabError::InvalidPhase { phase: next.phase });
                }
                if next.active_lease_count() == 0 {
                    next.phase = PmemSlabPhase::Quiesced;
                    Ok(StepOutcome {
                        state: next,
                        effects: vec![PmemSlabEffect::QuiesceComplete {
                            slab_epoch: state.slab_epoch,
                        }],
                    })
                } else {
                    next.phase = PmemSlabPhase::Quiescing;
                    Ok(StepOutcome {
                        state: next,
                        effects: Vec::new(),
                    })
                }
            }
            PmemSlabEvent::PostRestoreRebind => {
                if next.was_aborted || next.phase == PmemSlabPhase::Aborted {
                    return Err(PmemSlabError::SlabAborted);
                }
                if next.phase != PmemSlabPhase::Quiesced {
                    return Err(PmemSlabError::InvalidPhase { phase: next.phase });
                }
                next.slab_epoch = next.slab_epoch.saturating_add(1);
                next.phase = PmemSlabPhase::Enabled;
                for slot in &mut next.slots {
                    slot.leased = false;
                    slot.leased_epoch = 0;
                    slot.leased_len = 0;
                }
                let ep = next.slab_epoch;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PmemSlabEffect::PostRestoreReady { slab_epoch: ep }],
                })
            }
            PmemSlabEvent::WatchdogAbort => {
                let reclaimed_slots = next.active_lease_count();
                next.phase = PmemSlabPhase::Aborted;
                next.was_aborted = true;
                for slot in &mut next.slots {
                    slot.leased = false;
                    slot.leased_epoch = 0;
                    slot.leased_len = 0;
                }
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PmemSlabEffect::AbortedAndReclaimed { reclaimed_slots }],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.owner_trust_domain.trim().is_empty() {
            return Err("INV-SEC9 violated: owner_trust_domain must be non-empty");
        }
        if state.was_aborted && state.phase != PmemSlabPhase::Aborted {
            return Err("INV-S26 violated: Aborted phase must be absorbing");
        }
        if state.phase == PmemSlabPhase::Aborted && !state.was_aborted {
            return Err("INV-S26 violated: Aborted phase without was_aborted latch");
        }
        if state.phase == PmemSlabPhase::Disabled && state.slab_epoch != 0 {
            return Err("INV-S26 violated: Disabled slab must have slab_epoch == 0");
        }
        if matches!(
            state.phase,
            PmemSlabPhase::Enabled | PmemSlabPhase::Quiescing | PmemSlabPhase::Quiesced
        ) && state.slab_epoch == 0
        {
            return Err("INV-S26 violated: active/quiesced slab must have slab_epoch > 0");
        }
        for slot in &state.slots {
            if slot.leased {
                if !matches!(
                    state.phase,
                    PmemSlabPhase::Enabled | PmemSlabPhase::Quiescing
                ) {
                    return Err("INV-S26 violated: slot leased outside Enabled/Quiescing");
                }
                if slot.generation == 0 {
                    return Err("INV-S26 violated: slot leased with generation == 0");
                }
                if slot.leased_epoch != state.slab_epoch {
                    return Err("INV-S26 violated: slot leased_epoch != slab_epoch");
                }
                if slot.leased_len > state.slot_size_bytes {
                    return Err("INV-S26 violated: slot leased_len > slot_size_bytes");
                }
            } else if slot.leased_epoch != 0 || slot.leased_len != 0 {
                return Err("INV-S26 violated: free slot retained stale leased metadata");
            }
        }
        Ok(())
    }
}

/// Rounds `size_bytes` up to the next multiple of [`PMEM_ALIGNMENT_BYTES`] (2 MiB).
#[must_use]
pub const fn align_up_pmem_2mib(size_bytes: u64) -> u64 {
    if size_bytes == 0 {
        return PMEM_ALIGNMENT_BYTES;
    }
    let rem = size_bytes % PMEM_ALIGNMENT_BYTES;
    if rem == 0 {
        size_bytes
    } else {
        size_bytes.saturating_add(PMEM_ALIGNMENT_BYTES - rem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pmem_slab_fsm_enforces_trust_domain_and_anti_aba_and_quiesce() {
        let s0 = PmemSlabState::new("td://acme", 2, DEFAULT_PMEM_SLAB_SLOT_BYTES);
        assert!(PmemSlabFsm::check_invariants(&s0).is_ok());

        let s1 = PmemSlabFsm::step(&s0, &PmemSlabEvent::Enable)
            .expect("enable")
            .state;
        assert_eq!(s1.slab_epoch, 1);

        // Cross-Trust-Domain access MUST fail closed (INV-SEC9).
        let cross = PmemSlabFsm::step(
            &s1,
            &PmemSlabEvent::AcquireLease {
                caller_trust_domain: "td://evil".into(),
                payload_len: 8192,
            },
        );
        assert!(matches!(
            cross,
            Err(PmemSlabError::CrossTrustDomainViolation { .. })
        ));

        // Lease slot 0 & slot 1; 3rd lease returns SlabExhausted (caller falls back inline).
        let out_a = PmemSlabFsm::step(
            &s1,
            &PmemSlabEvent::AcquireLease {
                caller_trust_domain: "td://acme".into(),
                payload_len: 65_536,
            },
        )
        .expect("lease slot 0");
        assert_eq!(
            out_a.effects,
            vec![PmemSlabEffect::LeaseGranted {
                slot_id: 0,
                slot_gen: 1,
                slab_epoch: 1,
                byte_offset: 0,
            }]
        );
        let out_b = PmemSlabFsm::step(
            &out_a.state,
            &PmemSlabEvent::AcquireLease {
                caller_trust_domain: "td://acme".into(),
                payload_len: 65_536,
            },
        )
        .expect("lease slot 1");
        assert_eq!(
            PmemSlabFsm::step(
                &out_b.state,
                &PmemSlabEvent::AcquireLease {
                    caller_trust_domain: "td://acme".into(),
                    payload_len: 65_536,
                },
            ),
            Err(PmemSlabError::SlabExhausted)
        );

        // Release slot 0 -> re-acquire slot 0 (generation advances to 2).
        let s_rel0 = PmemSlabFsm::step(
            &out_b.state,
            &PmemSlabEvent::ReleaseLease {
                slot_id: 0,
                slot_gen: 1,
                slab_epoch: 1,
            },
        )
        .expect("release slot 0")
        .state;
        let out_a2 = PmemSlabFsm::step(
            &s_rel0,
            &PmemSlabEvent::AcquireLease {
                caller_trust_domain: "td://acme".into(),
                payload_len: 16_384,
            },
        )
        .expect("re-acquire slot 0");
        assert_eq!(
            out_a2.effects,
            vec![PmemSlabEffect::LeaseGranted {
                slot_id: 0,
                slot_gen: 2,
                slab_epoch: 1,
                byte_offset: 0,
            }]
        );

        // Stale release for old generation 1 MUST be ignored (anti-ABA!).
        let stale = PmemSlabFsm::step(
            &out_a2.state,
            &PmemSlabEvent::ReleaseLease {
                slot_id: 0,
                slot_gen: 1,
                slab_epoch: 1,
            },
        )
        .expect("stale release ignored");
        assert_eq!(
            stale.effects,
            vec![PmemSlabEffect::StaleReleaseIgnored {
                slot_id: 0,
                slot_gen: 1,
            }]
        );
        assert!(stale.state.slots[0].leased);

        // BeginQuiesce while 2 slots leased enters Quiescing; draining both completes Quiesce.
        let s_q = PmemSlabFsm::step(&stale.state, &PmemSlabEvent::BeginQuiesce)
            .expect("begin quiesce")
            .state;
        assert_eq!(s_q.phase, PmemSlabPhase::Quiescing);
        let s_q1 = PmemSlabFsm::step(
            &s_q,
            &PmemSlabEvent::ReleaseLease {
                slot_id: 0,
                slot_gen: 2,
                slab_epoch: 1,
            },
        )
        .expect("drain slot 0")
        .state;
        assert_eq!(s_q1.phase, PmemSlabPhase::Quiescing);
        let q_done = PmemSlabFsm::step(
            &s_q1,
            &PmemSlabEvent::ReleaseLease {
                slot_id: 1,
                slot_gen: 1,
                slab_epoch: 1,
            },
        )
        .expect("drain slot 1");
        assert_eq!(q_done.state.phase, PmemSlabPhase::Quiesced);
        assert!(
            q_done
                .effects
                .contains(&PmemSlabEffect::QuiesceComplete { slab_epoch: 1 })
        );

        // PostRestoreRebind advances slab_epoch to 2.
        let restored = PmemSlabFsm::step(&q_done.state, &PmemSlabEvent::PostRestoreRebind)
            .expect("post restore");
        assert_eq!(restored.state.phase, PmemSlabPhase::Enabled);
        assert_eq!(restored.state.slab_epoch, 2);

        // WatchdogAbort is permanently absorbing.
        let aborted = PmemSlabFsm::step(&restored.state, &PmemSlabEvent::WatchdogAbort)
            .expect("abort")
            .state;
        assert_eq!(aborted.phase, PmemSlabPhase::Aborted);
        assert_eq!(
            PmemSlabFsm::step(&aborted, &PmemSlabEvent::Enable),
            Err(PmemSlabError::SlabAborted)
        );
    }

    #[test]
    fn exhaustive_bfs_pmem_slab_fsm_and_anti_vacuity() {
        let init = PmemSlabState::new("td://acme", 2, 4096);
        let events = vec![
            PmemSlabEvent::Enable,
            PmemSlabEvent::AcquireLease {
                caller_trust_domain: "td://acme".into(),
                payload_len: 4096,
            },
            PmemSlabEvent::AcquireLease {
                caller_trust_domain: "td://other".into(),
                payload_len: 4096,
            },
            PmemSlabEvent::ReleaseLease {
                slot_id: 0,
                slot_gen: 1,
                slab_epoch: 1,
            },
            PmemSlabEvent::ReleaseLease {
                slot_id: 1,
                slot_gen: 1,
                slab_epoch: 1,
            },
            PmemSlabEvent::ReleaseLease {
                slot_id: 0,
                slot_gen: 2,
                slab_epoch: 2,
            },
            PmemSlabEvent::BeginQuiesce,
            PmemSlabEvent::PostRestoreRebind,
            PmemSlabEvent::WatchdogAbort,
        ];
        let stats = bfs_verify::<PmemSlabFsm, _>(init.clone(), |_| events.clone(), 4_000)
            .expect("exhaustive BFS must uphold all INV-S26/INV-SEC9 invariants");
        assert!(stats.states_explored >= 15);

        // Negative anti-vacuity checks: corrupted states MUST fail check_invariants.
        let mut bad_quiesced = init;
        bad_quiesced.phase = PmemSlabPhase::Quiesced;
        bad_quiesced.slab_epoch = 1;
        bad_quiesced.slots[0].leased = true;
        bad_quiesced.slots[0].generation = 1;
        bad_quiesced.slots[0].leased_epoch = 1;
        assert!(PmemSlabFsm::check_invariants(&bad_quiesced).is_err());

        let mut bad_aborted = PmemSlabState::new("td://acme", 1, 4096);
        bad_aborted.was_aborted = true;
        bad_aborted.phase = PmemSlabPhase::Enabled;
        bad_aborted.slab_epoch = 1;
        assert!(PmemSlabFsm::check_invariants(&bad_aborted).is_err());
    }

    #[test]
    fn align_up_pmem_2mib_rounds_cleanly() {
        assert_eq!(align_up_pmem_2mib(0), 2 * 1024 * 1024);
        assert_eq!(align_up_pmem_2mib(1), 2 * 1024 * 1024);
        assert_eq!(align_up_pmem_2mib(2 * 1024 * 1024), 2 * 1024 * 1024);
        assert_eq!(align_up_pmem_2mib(2 * 1024 * 1024 + 1), 4 * 1024 * 1024);
    }
}
