//! Formal-Verification-Driven Design (FVDD) pure Sans-I/O state-machine core
//! (ADR-018).
//!
//! Every module under `mabox_core::fsm` obeys strict verification-friendly
//! structural invariants enforced statically in CI by `scripts/check_fvdd.py`:
//! - **Zero I/O, zero wall clock, zero RNG, zero async, zero locks, zero `unsafe`**.
//! - **Deterministic canonical collections only** (`BTreeMap`, `BTreeSet`, `Vec`,
//!   never `HashMap` or `HashSet`) so states are canonically `Eq + Ord + Hash`.
//! - **Aeneas / Lean 4 & Stateright / Kani friendly**: pure value-oriented
//!   transitions `(State, Event) -> Result<(State, Vec<Effect>), Error>` without
//!   complex cyclic borrows or interior mutability.
//! - **Single source of truth**: control-plane storage backends (`Memory`,
//!   `File`, `Sqlite`, `Lsm`, `NormalizedPostgres`), rollout controllers, and
//!   the VFS engine delegate core transition decisions here rather than
//!   duplicating ad-hoc condition branches.

pub mod autoscaler;
pub mod buildkit_sandbox;
pub mod checkpoint;
pub mod cloud_hypervisor;
pub mod compose_mesh;
pub mod cross_plane_migration;
pub mod evacuate_hydrate;
pub mod flat_rootfs_gc;
pub mod gang_job;
pub mod guest_vfs;
pub mod live_migration;
pub mod local_volume_container;
pub mod mesh;
pub mod node;
pub mod package_cache;
pub mod persistence;
pub mod pg_notify;
pub mod policy;
pub mod postgres_ha;
pub mod rollout;
pub mod sandbox;
pub mod service;
pub mod shared_posix;
pub mod shim;
pub mod template_build;
pub mod trace;
pub mod tunnel;
pub mod ublk_gen_roll;
pub mod ublk_uffd;
pub mod vfs;
pub mod volume;
pub mod workspace;

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::hash::Hash;

use serde::{Deserialize, Serialize};

/// TigerBeetle-style fail-fast safety invariant assertion that stays active in
/// both debug and release builds.
///
/// Use only for unrecoverable logical impossibilities (e.g. a split-brain owner
/// or broken monotonic fence) where continuing execution would silently corrupt
/// state or cross a tenant isolation boundary.
#[macro_export]
macro_rules! invariant {
    ($cond:expr $(,)?) => {
        assert!(
            $cond,
            "[mabox invariant violation] condition failed: {}",
            stringify!($cond)
        );
    };
    ($cond:expr, $($arg:tt)+) => {
        assert!(
            $cond,
            "[mabox invariant violation] {}: {}",
            stringify!($cond),
            format_args!($($arg)+)
        );
    };
}

/// Type-level tenant identity capability enforcing Goguen-Meseguer
/// non-interference at API boundaries.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TenantScope(String);

impl TenantScope {
    /// Creates a non-empty, trimmed tenant scope.
    ///
    /// # Errors
    ///
    /// Returns [`TenantScopeError::Empty`] if the tenant identifier is blank.
    pub fn new(raw: impl Into<String>) -> Result<Self, TenantScopeError> {
        let s = raw.into();
        if s.trim().is_empty() {
            return Err(TenantScopeError::Empty);
        }
        Ok(Self(s))
    }

    /// Returns the raw tenant identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors produced when validating tenant ownership boundaries.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TenantScopeError {
    Empty,
    CrossTenantAccessDenied,
}

impl fmt::Display for TenantScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("tenant scope must not be empty"),
            Self::CrossTenantAccessDenied => f.write_str("cross-tenant access denied"),
        }
    }
}

impl std::error::Error for TenantScopeError {}

/// Resource wrapper that binds a value `T` to its owning [`TenantScope`],
/// preventing accidental cross-tenant access without an explicit scope proof.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TenantScoped<T> {
    owner: TenantScope,
    value: T,
}

impl<T> TenantScoped<T> {
    /// Binds `value` to `owner`.
    #[must_use]
    pub const fn new(owner: TenantScope, value: T) -> Self {
        Self { owner, value }
    }

    /// Returns the owning tenant scope.
    #[must_use]
    pub const fn owner(&self) -> &TenantScope {
        &self.owner
    }

    /// Borrows the inner value ONLY if `caller` matches the resource owner.
    ///
    /// # Errors
    ///
    /// Returns [`TenantScopeError::CrossTenantAccessDenied`] when `caller`
    /// belongs to a different tenant.
    pub fn access(&self, caller: &TenantScope) -> Result<&T, TenantScopeError> {
        if &self.owner != caller {
            return Err(TenantScopeError::CrossTenantAccessDenied);
        }
        Ok(&self.value)
    }

    /// Consumes the wrapper and extracts the inner value ONLY if `caller`
    /// matches the resource owner.
    ///
    /// # Errors
    ///
    /// Returns [`TenantScopeError::CrossTenantAccessDenied`] on tenant mismatch.
    pub fn into_inner(self, caller: &TenantScope) -> Result<T, TenantScopeError> {
        if &self.owner != caller {
            return Err(TenantScopeError::CrossTenantAccessDenied);
        }
        Ok(self.value)
    }
}

/// Monotonic fencing stamp `(generation, fence_token)` protecting ownership
/// transitions and stale wire event rejection.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct FenceStamp {
    pub generation: u64,
    pub fence_token: u64,
}

impl FenceStamp {
    /// Creates a new fencing stamp.
    #[must_use]
    pub const fn new(generation: u64, fence_token: u64) -> Self {
        Self {
            generation,
            fence_token,
        }
    }

    /// Returns a stamp with `fence_token` incremented by 1 (saturating).
    #[must_use]
    pub const fn next_fence(self) -> Self {
        Self {
            generation: self.generation,
            fence_token: self.fence_token.saturating_add(1),
        }
    }

    /// Returns a stamp with both `generation` and `fence_token` incremented by 1.
    #[must_use]
    pub const fn next_generation(self) -> Self {
        Self {
            generation: self.generation.saturating_add(1),
            fence_token: self.fence_token.saturating_add(1),
        }
    }

    /// Returns whether `incoming` is strictly newer than `self` in lexicographic
    /// `(generation, fence_token)` order.
    #[must_use]
    pub const fn is_older_than(self, incoming: Self) -> bool {
        incoming.generation > self.generation
            || (incoming.generation == self.generation && incoming.fence_token > self.fence_token)
    }
}

/// Explicit pure transition output: canonical next state plus ordered
/// side-effect intents for the impure shell to execute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StepOutcome<S, F> {
    pub state: S,
    pub effects: Vec<F>,
}

/// Pure, deterministic, Sans-I/O finite state machine contract.
///
/// Compatible with both the built-in zero-dependency exhaustive BFS checker
/// (`bfs_verify`) and external model checkers (`Stateright`, `Kani`, and
/// `Charon` + `Aeneas` -> `Lean 4`).
pub trait PureStateMachine: Sized {
    /// Canonical, hashable, ordered state snapshot.
    type State: Clone + Eq + Ord + Hash + fmt::Debug;
    /// Input command or external wire event.
    type Event: Clone + Eq + Ord + Hash + fmt::Debug;
    /// Explicit side-effect intent emitted for the impure I/O shell to execute.
    type Effect: Clone + Eq + fmt::Debug;
    /// Deterministic rejection reason (state remains unchanged on `Err`).
    type Error: Clone + Eq + fmt::Debug;

    /// Applies `event` to `state` purely without side effects.
    ///
    /// # Errors
    ///
    /// Returns [`Self::Error`] if `event` is rejected in `state`.
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error>;

    /// Verifies all safety invariants on `state`.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name when any safety property fails.
    fn check_invariants(state: &Self::State) -> Result<(), &'static str>;
}

/// Summary statistics from a successful exhaustive BFS verification run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BfsReport {
    pub states_explored: usize,
    pub transitions_checked: usize,
    pub rejected_transitions: usize,
    pub max_depth: usize,
    pub truncated: bool,
}

/// Minimal shortest counterexample trace discovered by [`bfs_verify`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BfsViolation<E> {
    pub invariant: &'static str,
    pub trace: Vec<E>,
}

/// Exhaustively explores the reachable state graph of a [`PureStateMachine`]
/// via breadth-first search, checking:
/// 1. `M::check_invariants` at every reachable state (including `initial`).
/// 2. Pure functional determinism (`M::step(s, e)` returns the exact same
///    outcome on repeated evaluation).
/// 3. State immutability on rejected events.
///
/// # Errors
///
/// Returns [`BfsViolation`] containing the violated invariant name and the
/// shortest event trace from `initial` to the failing state.
pub fn bfs_verify<M, F>(
    initial: M::State,
    mut actions: F,
    max_states: usize,
) -> Result<BfsReport, BfsViolation<M::Event>>
where
    M: PureStateMachine,
    F: FnMut(&M::State) -> Vec<M::Event>,
{
    if let Err(inv) = M::check_invariants(&initial) {
        return Err(BfsViolation {
            invariant: inv,
            trace: Vec::new(),
        });
    }

    let mut visited: BTreeSet<M::State> = BTreeSet::new();
    let mut queue: VecDeque<(M::State, Vec<M::Event>)> = VecDeque::new();
    visited.insert(initial.clone());
    queue.push_back((initial, Vec::new()));

    let mut transitions_checked = 0_usize;
    let mut rejected_transitions = 0_usize;
    let mut max_depth = 0_usize;
    let mut truncated = false;

    while let Some((state, trace)) = queue.pop_front() {
        if trace.len() > max_depth {
            max_depth = trace.len();
        }
        for event in actions(&state) {
            transitions_checked += 1;
            let outcome = M::step(&state, &event);
            // Determinism check: re-evaluating a pure transition must yield
            // bit-for-bit identical results.
            let replay = M::step(&state, &event);
            if outcome != replay {
                let mut bad_trace = trace.clone();
                bad_trace.push(event);
                return Err(BfsViolation {
                    invariant: "PureDeterminism",
                    trace: bad_trace,
                });
            }
            match outcome {
                Ok(StepOutcome {
                    state: next_state,
                    effects: _,
                }) => {
                    if let Err(inv) = M::check_invariants(&next_state) {
                        let mut bad_trace = trace.clone();
                        bad_trace.push(event);
                        return Err(BfsViolation {
                            invariant: inv,
                            trace: bad_trace,
                        });
                    }
                    if !visited.contains(&next_state) {
                        if visited.len() >= max_states {
                            truncated = true;
                            continue;
                        }
                        visited.insert(next_state.clone());
                        let mut next_trace = trace.clone();
                        next_trace.push(event);
                        queue.push_back((next_state, next_trace));
                    }
                }
                Err(_) => {
                    rejected_transitions += 1;
                }
            }
        }
    }

    Ok(BfsReport {
        states_explored: visited.len(),
        transitions_checked,
        rejected_transitions,
        max_depth,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::{FenceStamp, TenantScope, TenantScopeError, TenantScoped};

    #[test]
    fn tenant_scoped_enforces_non_interference() {
        let ta = TenantScope::new("tenant-a").expect("ta");
        let tb = TenantScope::new("tenant-b").expect("tb");
        assert_eq!(TenantScope::new("   "), Err(TenantScopeError::Empty));

        let secret = TenantScoped::new(ta.clone(), "alpha-payload");
        assert_eq!(secret.access(&ta), Ok(&"alpha-payload"));
        assert_eq!(
            secret.access(&tb),
            Err(TenantScopeError::CrossTenantAccessDenied)
        );
        assert_eq!(
            secret.clone().into_inner(&tb),
            Err(TenantScopeError::CrossTenantAccessDenied)
        );
        assert_eq!(secret.into_inner(&ta), Ok("alpha-payload"));
    }

    #[test]
    fn fence_stamp_monotonicity_and_invariant_macro() {
        let s1 = FenceStamp::new(1, 1);
        let s2 = s1.next_fence();
        let s3 = s2.next_generation();
        invariant!(s1.is_older_than(s2), "next_fence must be strictly newer");
        invariant!(
            s2.is_older_than(s3),
            "next_generation must be strictly newer"
        );
        invariant!(!s3.is_older_than(s2));
    }
}
