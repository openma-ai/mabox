//! Pure Sans-I/O state machine governing the bounded per-node Speculative
//! Pre-Restored Frozen `MicroVM` Warm Pool for hot Golden Snapshots (Issue #104).
//!
//! Formally verified in `formal/ilvm/pre_restored_vm_pool.ilvm` (2,527 states,
//! 13/13 mutants killed [100%], zero `u64_bound_clipped`):
//! - `INV_SLOT_AND_RAM_BOUND`: parked slots and host RAM never exceed configured caps.
//! - `INV_ZERO_LEAK_CONSERVATION`: every spawned frozen microVM is parked, claimed,
//!   or deterministically reaped (`parked + claimed + reaped == spawned`).
//! - `INV_CLAIM_REQUIRES_RESEED`: claiming a pre-restored slot always routes through
//!   [`super::PostRestoreAdmissionFsm`] before admitting any user exec or traffic.
//! - Deterministic drain under host memory pressure, Golden Snapshot invalidation,
//!   TTL expiry, or node shutdown.

use std::collections::VecDeque;

use crate::fsm::{PureStateMachine, StepOutcome};

/// Hard upper bound on parked frozen microVM slots per node.
pub const MAX_PRE_RESTORED_POOL_SLOTS: usize = 32;

/// Default per-slot frozen host RAM estimate (8 MiB) for a pre-loaded paused
/// Firecracker microVM sharing its read-only Golden Snapshot memory baseline.
pub const DEFAULT_PRE_RESTORED_SLOT_RAM_BYTES: u64 = 8_388_608;

/// Default per-node host RAM ceiling (128 MiB) for parked frozen microVMs.
pub const DEFAULT_PRE_RESTORED_MAX_RAM_BYTES: u64 = 134_217_728;

/// Default TTL (5 minutes) after which an unclaimed frozen slot is reaped.
pub const DEFAULT_PRE_RESTORED_SLOT_TTL_MS: u64 = 300_000;

/// Exact compatibility key required to claim a pre-restored frozen microVM.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PreRestoredPoolKey {
    pub source_sandbox: String,
    pub checkpoint_id: String,
    pub vcpu_count: u8,
    pub memory_mib: u32,
    pub huge_pages_2m: bool,
    pub network_tag: String,
}

/// Bounded configuration for [`PreRestoredVmPoolFsm`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PreRestoredPoolConfig {
    /// Maximum parked frozen microVMs (`0` disables the pool; clamped to `<= 32`).
    pub max_slots: usize,
    /// Maximum host RAM budget in bytes across all parked frozen microVMs.
    pub max_ram_bytes: u64,
    /// Maximum age in milliseconds before a parked frozen slot expires.
    pub slot_ttl_ms: u64,
}

impl Default for PreRestoredPoolConfig {
    fn default() -> Self {
        Self {
            max_slots: 0,
            max_ram_bytes: DEFAULT_PRE_RESTORED_MAX_RAM_BYTES,
            slot_ttl_ms: DEFAULT_PRE_RESTORED_SLOT_TTL_MS,
        }
    }
}

impl PreRestoredPoolConfig {
    /// Returns a clamped, safe configuration bounded by [`MAX_PRE_RESTORED_POOL_SLOTS`].
    #[must_use]
    pub fn normalized(self) -> Self {
        Self {
            max_slots: self.max_slots.min(MAX_PRE_RESTORED_POOL_SLOTS),
            max_ram_bytes: self.max_ram_bytes,
            slot_ttl_ms: self.slot_ttl_ms,
        }
    }
}

/// Metadata tracked by [`PreRestoredVmPoolFsm`] for one parked frozen microVM slot.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ParkedVmSlotMeta {
    pub slot_id: u64,
    pub key: PreRestoredPoolKey,
    pub ram_bytes: u64,
    pub parked_at_unix_ms: u64,
}

/// Reason a speculative park request was rejected fail-closed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreRestoredParkReject {
    PoolDisabled,
    ShuttingDown,
    HostUnderPressure,
    SlotLimitReached,
    RamBudgetExceeded,
    InvalidRamBytes,
}

/// Snapshot of pool counters for observability and zero-leak audits.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PreRestoredPoolStats {
    pub parked_slots: usize,
    pub used_ram_bytes: u64,
    pub max_slots: usize,
    pub max_ram_bytes: u64,
    pub spawned_total: u64,
    pub claimed_total: u64,
    pub reaped_total: u64,
    pub pending_reseed_claims: u64,
    pub host_under_pressure: bool,
    pub shutting_down: bool,
}

/// Pure Sans-I/O state machine managing bounded parked frozen microVM slots.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PreRestoredVmPoolFsm {
    config: PreRestoredPoolConfig,
    next_slot_id: u64,
    slots: VecDeque<ParkedVmSlotMeta>,
    used_ram_bytes: u64,
    spawned_total: u64,
    claimed_total: u64,
    reaped_total: u64,
    pending_reseed_claims: u64,
    host_under_pressure: bool,
    shutting_down: bool,
}

impl PreRestoredVmPoolFsm {
    /// Creates a new bounded pre-restored warm-pool state machine.
    #[must_use]
    pub fn new(config: PreRestoredPoolConfig) -> Self {
        Self {
            config: config.normalized(),
            next_slot_id: 1,
            slots: VecDeque::new(),
            used_ram_bytes: 0,
            spawned_total: 0,
            claimed_total: 0,
            reaped_total: 0,
            pending_reseed_claims: 0,
            host_under_pressure: false,
            shutting_down: false,
        }
    }

    /// Returns whether parking a new frozen slot with `ram_bytes` is currently admissible.
    ///
    /// # Errors
    ///
    /// Returns [`PreRestoredParkReject`] fail-closed if the pool is disabled, shutting down,
    /// under host memory pressure, at slot capacity, or out of host RAM budget.
    pub fn can_admit_park(&self, ram_bytes: u64) -> Result<(), PreRestoredParkReject> {
        if self.config.max_slots == 0 {
            return Err(PreRestoredParkReject::PoolDisabled);
        }
        if self.shutting_down {
            return Err(PreRestoredParkReject::ShuttingDown);
        }
        if self.host_under_pressure {
            return Err(PreRestoredParkReject::HostUnderPressure);
        }
        if ram_bytes == 0 {
            return Err(PreRestoredParkReject::InvalidRamBytes);
        }
        if self.slots.len() >= self.config.max_slots {
            return Err(PreRestoredParkReject::SlotLimitReached);
        }
        if self.used_ram_bytes.saturating_add(ram_bytes) > self.config.max_ram_bytes {
            return Err(PreRestoredParkReject::RamBudgetExceeded);
        }
        Ok(())
    }

    /// Commits a freshly pre-restored frozen microVM into the pool and returns its unique `slot_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PreRestoredParkReject`] if admission preconditions are violated.
    pub fn record_parked(
        &mut self,
        key: PreRestoredPoolKey,
        ram_bytes: u64,
        now_unix_ms: u64,
    ) -> Result<u64, PreRestoredParkReject> {
        self.can_admit_park(ram_bytes)?;
        let slot_id = self.next_slot_id;
        self.next_slot_id = self.next_slot_id.saturating_add(1);
        self.used_ram_bytes = self.used_ram_bytes.saturating_add(ram_bytes);
        self.spawned_total = self.spawned_total.saturating_add(1);
        self.slots.push_back(ParkedVmSlotMeta {
            slot_id,
            key,
            ram_bytes,
            parked_at_unix_ms: now_unix_ms,
        });
        Ok(slot_id)
    }

    /// Claims the oldest non-expired matching parked slot for `key`, also returning
    /// any expired slot IDs discovered so the caller deterministically reaps them.
    ///
    /// Every claimed slot increments `pending_reseed_claims`; callers MUST invoke
    /// [`Self::complete_claim_reseed`] once [`super::PostRestoreAdmissionFsm`] settles.
    #[must_use]
    pub fn claim_matching(
        &mut self,
        key: &PreRestoredPoolKey,
        now_unix_ms: u64,
    ) -> (Option<u64>, Vec<u64>) {
        let expired = self.evict_expired(now_unix_ms);
        if self.shutting_down {
            return (None, expired);
        }
        let Some(pos) = self.slots.iter().position(|slot| &slot.key == key) else {
            return (None, expired);
        };
        let Some(slot) = self.slots.remove(pos) else {
            return (None, expired);
        };
        self.used_ram_bytes = self.used_ram_bytes.saturating_sub(slot.ram_bytes);
        self.claimed_total = self.claimed_total.saturating_add(1);
        self.pending_reseed_claims = self.pending_reseed_claims.saturating_add(1);
        (Some(slot.slot_id), expired)
    }

    /// Marks one claimed pre-restored VM's post-restore entropy/clock barrier as settled.
    pub const fn complete_claim_reseed(&mut self) {
        self.pending_reseed_claims = self.pending_reseed_claims.saturating_sub(1);
    }

    /// Evicts all parked slots whose age exceeds `slot_ttl_ms` and returns their IDs to reap.
    #[must_use]
    pub fn evict_expired(&mut self, now_unix_ms: u64) -> Vec<u64> {
        let ttl = self.config.slot_ttl_ms;
        let mut reaped = Vec::new();
        let prev = std::mem::take(&mut self.slots);
        for slot in prev {
            let age = now_unix_ms.saturating_sub(slot.parked_at_unix_ms);
            if ttl > 0 && age >= ttl {
                self.used_ram_bytes = self.used_ram_bytes.saturating_sub(slot.ram_bytes);
                self.reaped_total = self.reaped_total.saturating_add(1);
                reaped.push(slot.slot_id);
            } else {
                self.slots.push_back(slot);
            }
        }
        reaped
    }

    /// Invalidates and evicts all parked slots matching `(source_sandbox, checkpoint_id)`.
    #[must_use]
    pub fn invalidate_checkpoint(&mut self, source_sandbox: &str, checkpoint_id: &str) -> Vec<u64> {
        let mut reaped = Vec::new();
        let prev = std::mem::take(&mut self.slots);
        for slot in prev {
            let matches = slot.key.source_sandbox == source_sandbox
                && slot.key.checkpoint_id == checkpoint_id;
            if matches {
                self.used_ram_bytes = self.used_ram_bytes.saturating_sub(slot.ram_bytes);
                self.reaped_total = self.reaped_total.saturating_add(1);
                reaped.push(slot.slot_id);
            } else {
                self.slots.push_back(slot);
            }
        }
        reaped
    }

    /// Latches or clears host memory pressure. Entering pressure drains all parked slots
    /// immediately and returns their IDs so the caller frees host RAM deterministically.
    #[must_use]
    pub fn set_host_pressure(&mut self, under_pressure: bool) -> Vec<u64> {
        self.host_under_pressure = under_pressure;
        if under_pressure {
            self.drain_all()
        } else {
            Vec::new()
        }
    }

    /// Marks the pool as shutting down and drains every remaining parked slot ID for reaping.
    #[must_use]
    pub fn begin_shutdown(&mut self) -> Vec<u64> {
        self.shutting_down = true;
        self.drain_all()
    }

    /// Removes and accounts for every parked slot in FIFO order.
    #[must_use]
    pub fn drain_all(&mut self) -> Vec<u64> {
        let mut reaped = Vec::with_capacity(self.slots.len());
        while let Some(slot) = self.slots.pop_front() {
            self.used_ram_bytes = self.used_ram_bytes.saturating_sub(slot.ram_bytes);
            self.reaped_total = self.reaped_total.saturating_add(1);
            reaped.push(slot.slot_id);
        }
        reaped
    }

    /// Returns current bounded pool counters and conservation telemetry.
    #[must_use]
    pub fn stats(&self) -> PreRestoredPoolStats {
        PreRestoredPoolStats {
            parked_slots: self.slots.len(),
            used_ram_bytes: self.used_ram_bytes,
            max_slots: self.config.max_slots,
            max_ram_bytes: self.config.max_ram_bytes,
            spawned_total: self.spawned_total,
            claimed_total: self.claimed_total,
            reaped_total: self.reaped_total,
            pending_reseed_claims: self.pending_reseed_claims,
            host_under_pressure: self.host_under_pressure,
            shutting_down: self.shutting_down,
        }
    }

    /// Verifies all universal safety invariants on this pool state (`INV-S38`).
    ///
    /// # Errors
    ///
    /// Returns the violated invariant label when any invariant does not hold.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.slots.len() > self.config.max_slots {
            return Err("INV-S38: parked slots exceeded max_slots");
        }
        if self.used_ram_bytes > self.config.max_ram_bytes {
            return Err("INV-S38: accounted host RAM exceeded max_ram_bytes");
        }
        let summed_ram = self
            .slots
            .iter()
            .fold(0_u64, |acc, s| acc.saturating_add(s.ram_bytes));
        if summed_ram != self.used_ram_bytes {
            return Err("INV-S38: used_ram_bytes diverged from parked slots");
        }
        let accounted = u64::try_from(self.slots.len())
            .unwrap_or(u64::MAX)
            .saturating_add(self.claimed_total)
            .saturating_add(self.reaped_total);
        if accounted != self.spawned_total {
            return Err(
                "INV-S38: slot conservation violated (parked + claimed + reaped != spawned)",
            );
        }
        if self.pending_reseed_claims > self.claimed_total {
            return Err("INV-S38: pending_reseed_claims exceeded claimed_total");
        }
        Ok(())
    }
}

/// Command event for [`PureStateMachine`] exhaustive BFS verification of [`PreRestoredVmPoolFsm`].
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PreRestoredVmPoolEvent {
    Park {
        key: PreRestoredPoolKey,
        ram_bytes: u64,
        now_unix_ms: u64,
    },
    Claim {
        key: PreRestoredPoolKey,
        now_unix_ms: u64,
    },
    CompleteReseed,
    InvalidateCheckpoint {
        source_sandbox: String,
        checkpoint_id: String,
    },
    SetHostPressure(bool),
    BeginShutdown,
}

/// Pure side-effect intent emitted by [`PreRestoredVmPoolMachine::step`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreRestoredVmPoolEffect {
    Parked {
        slot_id: u64,
    },
    Claimed {
        slot_id: Option<u64>,
        expired: Vec<u64>,
    },
    ReseedCompleted,
    Reaped {
        slot_ids: Vec<u64>,
    },
}

/// Zero-sized [`PureStateMachine`] adapter for [`PreRestoredVmPoolFsm`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PreRestoredVmPoolMachine;

impl PureStateMachine for PreRestoredVmPoolMachine {
    type State = PreRestoredVmPoolFsm;
    type Event = PreRestoredVmPoolEvent;
    type Effect = PreRestoredVmPoolEffect;
    type Error = PreRestoredParkReject;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match event {
            PreRestoredVmPoolEvent::Park {
                key,
                ram_bytes,
                now_unix_ms,
            } => {
                let slot_id = next.record_parked(key.clone(), *ram_bytes, *now_unix_ms)?;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PreRestoredVmPoolEffect::Parked { slot_id }],
                })
            }
            PreRestoredVmPoolEvent::Claim { key, now_unix_ms } => {
                let (slot_id, expired) = next.claim_matching(key, *now_unix_ms);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PreRestoredVmPoolEffect::Claimed { slot_id, expired }],
                })
            }
            PreRestoredVmPoolEvent::CompleteReseed => {
                next.complete_claim_reseed();
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PreRestoredVmPoolEffect::ReseedCompleted],
                })
            }
            PreRestoredVmPoolEvent::InvalidateCheckpoint {
                source_sandbox,
                checkpoint_id,
            } => {
                let slot_ids = next.invalidate_checkpoint(source_sandbox, checkpoint_id);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PreRestoredVmPoolEffect::Reaped { slot_ids }],
                })
            }
            PreRestoredVmPoolEvent::SetHostPressure(under_pressure) => {
                let slot_ids = next.set_host_pressure(*under_pressure);
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PreRestoredVmPoolEffect::Reaped { slot_ids }],
                })
            }
            PreRestoredVmPoolEvent::BeginShutdown => {
                let slot_ids = next.begin_shutdown();
                Ok(StepOutcome {
                    state: next,
                    effects: vec![PreRestoredVmPoolEffect::Reaped { slot_ids }],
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

    fn sample_key(cp: &str) -> PreRestoredPoolKey {
        PreRestoredPoolKey {
            source_sandbox: "golden-base".to_owned(),
            checkpoint_id: cp.to_owned(),
            vcpu_count: 2,
            memory_mib: 512,
            huge_pages_2m: false,
            network_tag: "default".to_owned(),
        }
    }

    fn assert_conservation(fsm: &PreRestoredVmPoolFsm) {
        let s = fsm.stats();
        assert!(s.parked_slots <= s.max_slots);
        assert!(s.used_ram_bytes <= s.max_ram_bytes);
        assert_eq!(
            (s.parked_slots as u64) + s.claimed_total + s.reaped_total,
            s.spawned_total
        );
        assert!(s.pending_reseed_claims <= s.claimed_total);
    }

    #[test]
    fn config_default_and_normalization_clamp_max_slots() {
        let def = PreRestoredPoolConfig::default();
        assert_eq!(def.max_slots, 0);
        assert_eq!(def.max_ram_bytes, DEFAULT_PRE_RESTORED_MAX_RAM_BYTES);
        assert_eq!(def.slot_ttl_ms, DEFAULT_PRE_RESTORED_SLOT_TTL_MS);

        let exact = PreRestoredPoolConfig {
            max_slots: MAX_PRE_RESTORED_POOL_SLOTS,
            ..def
        }
        .normalized();
        assert_eq!(exact.max_slots, MAX_PRE_RESTORED_POOL_SLOTS);

        let over = PreRestoredPoolConfig {
            max_slots: MAX_PRE_RESTORED_POOL_SLOTS + 5,
            ..def
        }
        .normalized();
        assert_eq!(over.max_slots, MAX_PRE_RESTORED_POOL_SLOTS);
    }

    #[test]
    fn admission_bounds_claim_reseed_expiry_invalidation_pressure_and_shutdown() {
        let disabled = PreRestoredVmPoolFsm::new(PreRestoredPoolConfig::default());
        assert_eq!(
            disabled.can_admit_park(8 * 1024 * 1024),
            Err(PreRestoredParkReject::PoolDisabled)
        );

        let mut fsm = PreRestoredVmPoolFsm::new(PreRestoredPoolConfig {
            max_slots: 2,
            max_ram_bytes: 16 * 1024 * 1024,
            slot_ttl_ms: 1_000,
        });
        assert_eq!(
            fsm.can_admit_park(0),
            Err(PreRestoredParkReject::InvalidRamBytes)
        );
        assert_eq!(
            fsm.can_admit_park(17 * 1024 * 1024),
            Err(PreRestoredParkReject::RamBudgetExceeded)
        );

        let id1 = fsm
            .record_parked(sample_key("cp-1"), 8 * 1024 * 1024, 100)
            .expect("park 1");
        assert_eq!(id1, 1);
        let id2 = fsm
            .record_parked(sample_key("cp-1"), 8 * 1024 * 1024, 200)
            .expect("park 2");
        assert_eq!(id2, 2);
        assert_eq!(
            fsm.can_admit_park(1),
            Err(PreRestoredParkReject::SlotLimitReached)
        );
        assert_conservation(&fsm);

        // Miss on different key returns None and keeps parked slots intact.
        let (miss, expired) = fsm.claim_matching(&sample_key("cp-other"), 500);
        assert_eq!(miss, None);
        assert_eq!(expired, Vec::<u64>::new());

        // Claim matching key pops FIFO oldest slot and increments pending_reseed_claims.
        let (hit, expired) = fsm.claim_matching(&sample_key("cp-1"), 500);
        assert_eq!(hit, Some(id1));
        assert_eq!(expired, Vec::<u64>::new());
        assert_eq!(fsm.stats().pending_reseed_claims, 1);
        fsm.complete_claim_reseed();
        assert_eq!(fsm.stats().pending_reseed_claims, 0);
        assert_conservation(&fsm);

        // Exact RAM budget boundary check: 8 MiB used + 9 MiB > 16 MiB fails; 8 MiB fits.
        assert_eq!(
            fsm.can_admit_park(9 * 1024 * 1024),
            Err(PreRestoredParkReject::RamBudgetExceeded)
        );
        let id3 = fsm
            .record_parked(sample_key("cp-2"), 8 * 1024 * 1024, 900)
            .expect("park 3");
        assert_eq!(id3, 3);

        // At t=1200, id2 (parked_at=200, age=1000 == ttl) expires while id3 (age=300) stays!
        let (hit2, expired2) = fsm.claim_matching(&sample_key("cp-2"), 1_200);
        assert_eq!(expired2, vec![id2]);
        assert_eq!(hit2, Some(id3));
        fsm.complete_claim_reseed();
        assert_conservation(&fsm);

        // Invalidation evicts ONLY matching (source_sandbox, checkpoint_id).
        let id4 = fsm
            .record_parked(sample_key("cp-a"), 4 * 1024 * 1024, 2_000)
            .expect("park 4");
        let id5 = fsm
            .record_parked(sample_key("cp-b"), 4 * 1024 * 1024, 2_000)
            .expect("park 5");
        assert_eq!(
            fsm.invalidate_checkpoint("other-sb", "cp-a"),
            Vec::<u64>::new()
        );
        assert_eq!(fsm.invalidate_checkpoint("golden-base", "cp-a"), vec![id4]);
        assert_eq!(fsm.stats().parked_slots, 1);
        assert_conservation(&fsm);

        // Host pressure drains remaining slots and blocks parking until cleared.
        assert_eq!(fsm.set_host_pressure(true), vec![id5]);
        assert_eq!(fsm.stats().parked_slots, 0);
        assert_eq!(
            fsm.can_admit_park(4 * 1024 * 1024),
            Err(PreRestoredParkReject::HostUnderPressure)
        );
        assert_eq!(fsm.set_host_pressure(false), Vec::<u64>::new());
        let id6 = fsm
            .record_parked(sample_key("cp-c"), 4 * 1024 * 1024, 3_000)
            .expect("park 6");
        assert_conservation(&fsm);

        // Shutdown drains all slots and blocks both parking and claiming.
        assert_eq!(fsm.begin_shutdown(), vec![id6]);
        assert_eq!(fsm.stats().parked_slots, 0);
        assert_eq!(
            fsm.can_admit_park(4 * 1024 * 1024),
            Err(PreRestoredParkReject::ShuttingDown)
        );
        assert_eq!(
            fsm.claim_matching(&sample_key("cp-c"), 3_100),
            (None, vec![])
        );
        assert_conservation(&fsm);

        // Zero TTL never expires slots.
        let mut no_ttl = PreRestoredVmPoolFsm::new(PreRestoredPoolConfig {
            max_slots: 1,
            max_ram_bytes: 16 * 1024 * 1024,
            slot_ttl_ms: 0,
        });
        let _ = no_ttl
            .record_parked(sample_key("cp-z"), 4 * 1024 * 1024, 1)
            .expect("park z");
        assert_eq!(no_ttl.evict_expired(u64::MAX), Vec::<u64>::new());
        assert_conservation(&no_ttl);
    }

    #[test]
    fn exhaustive_bfs_pre_restored_vm_pool_fsm_and_anti_vacuity() {
        let init = PreRestoredVmPoolFsm::new(PreRestoredPoolConfig {
            max_slots: 2,
            max_ram_bytes: 16,
            slot_ttl_ms: 100,
        });
        let key_a = sample_key("cp-a");
        let events = vec![
            PreRestoredVmPoolEvent::Park {
                key: key_a.clone(),
                ram_bytes: 8,
                now_unix_ms: 10,
            },
            PreRestoredVmPoolEvent::Claim {
                key: key_a.clone(),
                now_unix_ms: 50,
            },
            PreRestoredVmPoolEvent::Claim {
                key: key_a,
                now_unix_ms: 200,
            },
            PreRestoredVmPoolEvent::CompleteReseed,
            PreRestoredVmPoolEvent::InvalidateCheckpoint {
                source_sandbox: "golden-base".to_owned(),
                checkpoint_id: "cp-a".to_owned(),
            },
            PreRestoredVmPoolEvent::SetHostPressure(true),
            PreRestoredVmPoolEvent::SetHostPressure(false),
            PreRestoredVmPoolEvent::BeginShutdown,
        ];
        let report = bfs_verify::<PreRestoredVmPoolMachine, _>(
            init.clone(),
            |state| {
                let mut list = events.clone();
                if state.stats().spawned_total >= 2 {
                    list.retain(|ev| !matches!(ev, PreRestoredVmPoolEvent::Park { .. }));
                }
                list
            },
            4_000,
        )
        .expect("all INV-S38 pool invariants must hold across BFS state space");
        assert!(report.states_explored >= 20);
        assert!(report.transitions_checked >= 100);
        assert!(!report.truncated);

        // Verify PureStateMachine::step returns exact effects for every event variant.
        let s1 = PreRestoredVmPoolMachine::step(&init, &events[0]).expect("park");
        assert_eq!(
            s1.effects,
            vec![PreRestoredVmPoolEffect::Parked { slot_id: 1 }]
        );
        let s2 = PreRestoredVmPoolMachine::step(&s1.state, &events[1]).expect("claim");
        assert_eq!(
            s2.effects,
            vec![PreRestoredVmPoolEffect::Claimed {
                slot_id: Some(1),
                expired: vec![],
            }]
        );
        let s3 = PreRestoredVmPoolMachine::step(&s2.state, &events[3]).expect("reseed");
        assert_eq!(s3.effects, vec![PreRestoredVmPoolEffect::ReseedCompleted]);
        let s4 = PreRestoredVmPoolMachine::step(&s1.state, &events[4]).expect("invalidate");
        assert_eq!(
            s4.effects,
            vec![PreRestoredVmPoolEffect::Reaped { slot_ids: vec![1] }]
        );
        let s5 = PreRestoredVmPoolMachine::step(&s1.state, &events[5]).expect("pressure");
        assert_eq!(
            s5.effects,
            vec![PreRestoredVmPoolEffect::Reaped { slot_ids: vec![1] }]
        );
        let s6 = PreRestoredVmPoolMachine::step(&s1.state, &events[7]).expect("shutdown");
        assert_eq!(
            s6.effects,
            vec![PreRestoredVmPoolEffect::Reaped { slot_ids: vec![1] }]
        );

        // Negative anti-vacuity: every corrupted invariant branch MUST fail check_invariants().
        assert_eq!(s1.state.check_invariants(), Ok(()));
        assert_eq!(
            PreRestoredVmPoolMachine::check_invariants(&s1.state),
            Ok(())
        );

        let mut over_slots = s1.state.clone();
        over_slots.config.max_slots = 0;
        assert!(over_slots.check_invariants().is_err());
        assert!(PreRestoredVmPoolMachine::check_invariants(&over_slots).is_err());

        let mut over_ram = s1.state.clone();
        over_ram.config.max_ram_bytes = 4;
        assert!(over_ram.check_invariants().is_err());

        let mut bad_ram_sum = s1.state.clone();
        bad_ram_sum.used_ram_bytes = 9;
        assert!(bad_ram_sum.check_invariants().is_err());

        let mut bad_conservation = s1.state.clone();
        bad_conservation.spawned_total = 99;
        assert!(bad_conservation.check_invariants().is_err());

        let mut bad_reseed = s2.state.clone();
        bad_reseed.pending_reseed_claims = 2;
        assert!(bad_reseed.check_invariants().is_err());
    }
}
