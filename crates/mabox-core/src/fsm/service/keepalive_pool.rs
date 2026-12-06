//! Pure Sans-I/O Tenant-Scoped Upstream Keep-Alive Pool & Replica Drain FSM
//! (`crates/mabox-proxy/src/service_router.rs` `TenantKeepAlivePool`, `INV-SEC1`, `INV-L3`).
//!
//! Guarantees by construction:
//! 1. Strict multi-tenant isolation: buckets are keyed by `(tenant, revision_id, sandbox_id)`
//!    so cross-tenant or cross-revision upstream connection reuse is unrepresentable.
//! 2. Disjoint draining boundary: once `sandbox_id` enters `draining`, all parked idle
//!    connections for `sandbox_id` are immediately evicted and every subsequent `checkin`
//!    or `checkout` for `sandbox_id` fails closed until `clear_draining`.
//! 3. Bounded per-key idle pool (`1 <= bucket.len() <= max_idle_per_key`) with zero
//!    empty zombie buckets and deterministic FIFO eviction on overflow / LIFO reuse on checkout.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Strictly scoped upstream Keep-Alive pool key (`(tenant, revision_id, sandbox_id)`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct KeepAlivePoolKey<T> {
    pub tenant: T,
    pub revision_id: T,
    pub sandbox_id: T,
}

impl<T> KeepAlivePoolKey<T> {
    /// Creates a strictly scoped key.
    #[must_use]
    pub const fn new(tenant: T, revision_id: T, sandbox_id: T) -> Self {
        Self {
            tenant,
            revision_id,
            sandbox_id,
        }
    }
}

/// One parked idle connection entry tracked by monotonic `parked_at_ms`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ParkedConnEntry<C> {
    pub conn_id: C,
    pub parked_at_ms: u64,
}

/// Pure Sans-I/O state of a tenant-scoped upstream Keep-Alive pool.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TenantKeepAlivePoolState<T: Ord, C> {
    pub max_idle_per_key: usize,
    pub idle_timeout_ms: u64,
    pub buckets: BTreeMap<KeepAlivePoolKey<T>, VecDeque<ParkedConnEntry<C>>>,
    pub draining: BTreeSet<T>,
}

impl<T: Ord + Clone, C: Copy> TenantKeepAlivePoolState<T, C> {
    /// Creates an empty pool with per-key idle ceiling `max_idle_per_key.max(1)` and TTL `idle_timeout_ms`.
    #[must_use]
    pub fn new(max_idle_per_key: usize, idle_timeout_ms: u64) -> Self {
        Self {
            max_idle_per_key: max_idle_per_key.max(1),
            idle_timeout_ms,
            buckets: BTreeMap::new(),
            draining: BTreeSet::new(),
        }
    }

    /// Total parked idle connections across all tenant buckets.
    #[must_use]
    pub fn idle_count(&self) -> usize {
        self.buckets.values().map(VecDeque::len).sum()
    }

    /// Checks out the newest non-expired connection for `key`, returning
    /// `(selected_conn, expired_conns_to_drop)`.
    pub fn checkout(&mut self, key: &KeepAlivePoolKey<T>, now_ms: u64) -> (Option<C>, Vec<C>) {
        if self.draining.contains(&key.sandbox_id) {
            return (None, Vec::new());
        }
        let mut expired = Vec::new();
        let mut selected = None;
        let remove_bucket = if let Some(queue) = self.buckets.get_mut(key) {
            while let Some(entry) = queue.pop_back() {
                if now_ms.saturating_sub(entry.parked_at_ms) <= self.idle_timeout_ms {
                    selected = Some(entry.conn_id);
                    break;
                }
                expired.push(entry.conn_id);
            }
            queue.is_empty()
        } else {
            false
        };
        if remove_bucket {
            self.buckets.remove(key);
        }
        (selected, expired)
    }

    /// Returns a healthy connection to `key`, returning `(accepted, evicted_conns_to_drop)`.
    pub fn checkin(&mut self, key: KeepAlivePoolKey<T>, conn_id: C, now_ms: u64) -> (bool, Vec<C>) {
        if self.draining.contains(&key.sandbox_id) {
            return (false, vec![conn_id]);
        }
        let queue = self.buckets.entry(key).or_default();
        let mut evicted = Vec::new();
        if queue.len() >= self.max_idle_per_key
            && let Some(oldest) = queue.pop_front()
        {
            evicted.push(oldest.conn_id);
        }
        queue.push_back(ParkedConnEntry {
            conn_id,
            parked_at_ms: now_ms,
        });
        (true, evicted)
    }

    /// Evicts all parked idle connections belonging to `sandbox_id` without altering `draining`.
    pub fn evict_sandbox(&mut self, sandbox_id: &T) -> Vec<C> {
        let mut evicted = Vec::new();
        self.buckets.retain(|key, queue| {
            if &key.sandbox_id == sandbox_id {
                evicted.extend(queue.iter().map(|entry| entry.conn_id));
                false
            } else {
                true
            }
        });
        evicted
    }

    /// Marks `sandbox_id` draining and immediately evicts all its parked connections.
    pub fn mark_draining(&mut self, sandbox_id: T) -> Vec<C> {
        let evicted = self.evict_sandbox(&sandbox_id);
        self.draining.insert(sandbox_id);
        evicted
    }

    /// Clears the draining mark for `sandbox_id`.
    pub fn clear_draining(&mut self, sandbox_id: &T) {
        self.draining.remove(sandbox_id);
    }

    /// Verifies structural isolation, cap, and draining-disjointness invariants.
    ///
    /// # Errors
    ///
    /// Returns a static invariant label if any structural property is violated.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.max_idle_per_key == 0 {
            return Err("MaxIdlePerKeyPositive");
        }
        for (key, queue) in &self.buckets {
            if self.draining.contains(&key.sandbox_id) {
                return Err("DrainingSandboxHasNoIdleConnections");
            }
            if queue.is_empty() {
                return Err("NoEmptyZombieBuckets");
            }
            if queue.len() > self.max_idle_per_key {
                return Err("PerKeyIdleCapRespected");
            }
        }
        Ok(())
    }
}

/// Input events driving [`TenantKeepAlivePoolFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TenantKeepAlivePoolEvent<T, C> {
    Checkout {
        key: KeepAlivePoolKey<T>,
        now_ms: u64,
    },
    Checkin {
        key: KeepAlivePoolKey<T>,
        conn_id: C,
        now_ms: u64,
    },
    MarkDraining {
        sandbox_id: T,
    },
    ClearDraining {
        sandbox_id: T,
    },
    EvictSandbox {
        sandbox_id: T,
    },
}

/// Side-effects emitted by [`TenantKeepAlivePoolFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TenantKeepAlivePoolEffect<C> {
    CheckedOut(C),
    DropConn(C),
}

/// Pure Sans-I/O tenant-scoped Keep-Alive connection pool FSM (`INV-SEC1`, `INV-L3`).
pub struct TenantKeepAlivePoolFsm<T, C>(std::marker::PhantomData<(T, C)>);

impl<T, C> PureStateMachine for TenantKeepAlivePoolFsm<T, C>
where
    T: Ord + Clone + std::hash::Hash + std::fmt::Debug,
    C: Copy + Ord + std::hash::Hash + std::fmt::Debug,
{
    type State = TenantKeepAlivePoolState<T, C>;
    type Event = TenantKeepAlivePoolEvent<T, C>;
    type Effect = TenantKeepAlivePoolEffect<C>;
    type Error = &'static str;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();
        match event {
            TenantKeepAlivePoolEvent::Checkout { key, now_ms } => {
                let (selected, expired) = next.checkout(key, *now_ms);
                for id in expired {
                    effects.push(TenantKeepAlivePoolEffect::DropConn(id));
                }
                if let Some(id) = selected {
                    effects.push(TenantKeepAlivePoolEffect::CheckedOut(id));
                }
            }
            TenantKeepAlivePoolEvent::Checkin {
                key,
                conn_id,
                now_ms,
            } => {
                let (_, dropped) = next.checkin(key.clone(), *conn_id, *now_ms);
                for id in dropped {
                    effects.push(TenantKeepAlivePoolEffect::DropConn(id));
                }
            }
            TenantKeepAlivePoolEvent::MarkDraining { sandbox_id } => {
                for id in next.mark_draining(sandbox_id.clone()) {
                    effects.push(TenantKeepAlivePoolEffect::DropConn(id));
                }
            }
            TenantKeepAlivePoolEvent::ClearDraining { sandbox_id } => {
                next.clear_draining(sandbox_id);
            }
            TenantKeepAlivePoolEvent::EvictSandbox { sandbox_id } => {
                for id in next.evict_sandbox(sandbox_id) {
                    effects.push(TenantKeepAlivePoolEffect::DropConn(id));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn keepalive_pool_fsm_exhaustive_bfs_isolation_cap_and_drain_contracts() {
        let k_a = KeepAlivePoolKey::new(1_u8, 1_u8, 10_u8);
        let k_b = KeepAlivePoolKey::new(2_u8, 1_u8, 10_u8);
        let k_c = KeepAlivePoolKey::new(1_u8, 1_u8, 20_u8);

        // Exhaustive BFS over 2 keys and max_idle=2 with TTL=10.
        let report = bfs_verify::<TenantKeepAlivePoolFsm<u8, u8>, _>(
            TenantKeepAlivePoolState::new(2, 10),
            |_| {
                vec![
                    TenantKeepAlivePoolEvent::Checkin {
                        key: k_a.clone(),
                        conn_id: 1,
                        now_ms: 0,
                    },
                    TenantKeepAlivePoolEvent::Checkin {
                        key: k_b.clone(),
                        conn_id: 2,
                        now_ms: 5,
                    },
                    TenantKeepAlivePoolEvent::Checkout {
                        key: k_a.clone(),
                        now_ms: 10,
                    },
                    TenantKeepAlivePoolEvent::Checkout {
                        key: k_a.clone(),
                        now_ms: 20,
                    },
                    TenantKeepAlivePoolEvent::MarkDraining { sandbox_id: 10 },
                    TenantKeepAlivePoolEvent::ClearDraining { sandbox_id: 10 },
                    TenantKeepAlivePoolEvent::EvictSandbox { sandbox_id: 10 },
                ]
            },
            256,
        )
        .expect("TenantKeepAlivePoolFsm BFS must succeed");
        assert!(!report.truncated);
        assert!(report.states_explored >= 8);

        // max_idle=0 clamps to 1; cap overflow evicts oldest FIFO and keeps newest.
        let p0 = TenantKeepAlivePoolState::<u8, u8>::new(0, 10);
        assert_eq!(p0.max_idle_per_key, 1);
        assert_eq!(p0.idle_count(), 0);

        let mut p = TenantKeepAlivePoolState::<u8, u8>::new(2, 10);
        let o1 = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkin {
                key: k_a.clone(),
                conn_id: 1,
                now_ms: 0,
            },
        )
        .unwrap();
        assert_eq!(o1.effects, Vec::new());
        p = o1.state;
        p = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkin {
                key: k_a.clone(),
                conn_id: 2,
                now_ms: 5,
            },
        )
        .unwrap()
        .state;
        assert_eq!(p.idle_count(), 2);

        // Third checkin exceeds max_idle=2 -> evicts oldest (1) and parks 3.
        let o3 = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkin {
                key: k_a.clone(),
                conn_id: 3,
                now_ms: 6,
            },
        )
        .unwrap();
        assert_eq!(o3.effects, vec![TenantKeepAlivePoolEffect::DropConn(1)]);
        p = o3.state;
        assert_eq!(p.idle_count(), 2);

        // Tenant isolation: k_b (different tenant, same sandbox) gets None.
        let miss_b = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkout {
                key: k_b.clone(),
                now_ms: 6,
            },
        )
        .unwrap();
        assert_eq!(miss_b.effects, Vec::new());

        // Exact TTL boundary (now - parked == idle_timeout_ms) is still fresh (LIFO returns 3).
        let exact_ttl = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkout {
                key: k_a.clone(),
                now_ms: 16,
            },
        )
        .unwrap();
        assert_eq!(
            exact_ttl.effects,
            vec![TenantKeepAlivePoolEffect::CheckedOut(3)]
        );
        p = exact_ttl.state;
        assert_eq!(p.idle_count(), 1);

        // Past TTL boundary (now=16, parked=5 -> elapsed=11 > 10) expires conn 2 and removes empty bucket.
        let expired = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkout {
                key: k_a.clone(),
                now_ms: 16,
            },
        )
        .unwrap();
        assert_eq!(
            expired.effects,
            vec![TenantKeepAlivePoolEffect::DropConn(2)]
        );
        p = expired.state;
        assert_eq!(p.idle_count(), 0);
        assert_eq!(p.buckets.len(), 0);

        // EvictSandbox drops only matching sandbox connections while keeping others intact.
        p = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkin {
                key: k_a.clone(),
                conn_id: 4,
                now_ms: 20,
            },
        )
        .unwrap()
        .state;
        p = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkin {
                key: k_c.clone(),
                conn_id: 5,
                now_ms: 20,
            },
        )
        .unwrap()
        .state;
        let evict10 = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::EvictSandbox { sandbox_id: 10 },
        )
        .unwrap();
        assert_eq!(
            evict10.effects,
            vec![TenantKeepAlivePoolEffect::DropConn(4)]
        );
        p = evict10.state;
        assert_eq!(p.idle_count(), 1);

        // MarkDraining evicts sandbox 20 and rejects new checkins & checkouts until ClearDraining.
        let drain20 = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::MarkDraining { sandbox_id: 20 },
        )
        .unwrap();
        assert_eq!(
            drain20.effects,
            vec![TenantKeepAlivePoolEffect::DropConn(5)]
        );
        p = drain20.state;
        let rej_in = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkin {
                key: k_c.clone(),
                conn_id: 6,
                now_ms: 21,
            },
        )
        .unwrap();
        assert_eq!(rej_in.effects, vec![TenantKeepAlivePoolEffect::DropConn(6)]);
        assert_eq!(rej_in.state.idle_count(), 0);
        let rej_out = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkout {
                key: k_c.clone(),
                now_ms: 21,
            },
        )
        .unwrap();
        assert_eq!(rej_out.effects, Vec::new());

        // ClearDraining allows sandbox 20 checkins again.
        p = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::ClearDraining { sandbox_id: 20 },
        )
        .unwrap()
        .state;
        let ok_in = TenantKeepAlivePoolFsm::step(
            &p,
            &TenantKeepAlivePoolEvent::Checkin {
                key: k_c.clone(),
                conn_id: 7,
                now_ms: 22,
            },
        )
        .unwrap();
        assert_eq!(ok_in.effects, Vec::new());
        assert_eq!(ok_in.state.idle_count(), 1);

        // Anti-vacuity invariant checks on corrupted states.
        let mut bad_cap = TenantKeepAlivePoolState::<u8, u8>::new(1, 10);
        bad_cap.max_idle_per_key = 0;
        assert_eq!(
            TenantKeepAlivePoolFsm::check_invariants(&bad_cap),
            Err("MaxIdlePerKeyPositive")
        );

        let mut bad_drain = TenantKeepAlivePoolState::<u8, u8>::new(1, 10);
        bad_drain.draining.insert(10);
        bad_drain
            .buckets
            .entry(k_a.clone())
            .or_default()
            .push_back(ParkedConnEntry {
                conn_id: 1,
                parked_at_ms: 0,
            });
        assert_eq!(
            TenantKeepAlivePoolFsm::check_invariants(&bad_drain),
            Err("DrainingSandboxHasNoIdleConnections")
        );

        let mut bad_empty = TenantKeepAlivePoolState::<u8, u8>::new(1, 10);
        bad_empty.buckets.insert(k_a.clone(), VecDeque::new());
        assert_eq!(
            TenantKeepAlivePoolFsm::check_invariants(&bad_empty),
            Err("NoEmptyZombieBuckets")
        );

        let mut bad_over = TenantKeepAlivePoolState::<u8, u8>::new(1, 10);
        let q = bad_over.buckets.entry(k_a).or_default();
        q.push_back(ParkedConnEntry {
            conn_id: 1,
            parked_at_ms: 0,
        });
        q.push_back(ParkedConnEntry {
            conn_id: 2,
            parked_at_ms: 0,
        });
        assert_eq!(
            TenantKeepAlivePoolFsm::check_invariants(&bad_over),
            Err("PerKeyIdleCapRespected")
        );
    }
}
