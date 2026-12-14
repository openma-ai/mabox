//! Bounded `50–150 ms` Edge Proxy cutover hold-buffer for zero-error live
//! migration route flip (Issue #246, ADR-025, `INV-S35`, `INV-L22`).
//!
//! When a sandbox enters its sub-100ms freeze & monotonic `owner_epoch` cutover
//! window, in-flight `/_mabox/*` ingress requests briefly park here (admission
//! governed purely by `mabox_core::fsm::live_migration::evaluate_cutover_hold`).
//! The moment the control plane commits `(new_epoch, target_addr)`, every parked
//! waiter wakes immediately with zero 5xx / RST errors; if cutover aborts or the
//! bounded hold budget expires, waiters release cleanly with zero waiter leaks.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mabox_core::fsm::live_migration::{
    CutoverHoldDecision, MAX_CUTOVER_HOLD_MS, MIN_CUTOVER_HOLD_MS, evaluate_cutover_hold,
};
use tokio::sync::watch;

/// Default per-sandbox cap on concurrently parked ingress waiters during cutover.
pub const DEFAULT_MAX_PARKED_WAITERS_PER_SANDBOX: usize = 128;

/// Default bounded hold budget (`100 ms`, inside `[50 ms, 150 ms]`).
pub const DEFAULT_CUTOVER_HOLD_MS: u64 = 100;

/// Terminal resolution broadcast to parked waiters for an active cutover.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CutoverResolution {
    /// Cutover committed at `new_owner_epoch`; replay request to `target_addr`.
    Committed {
        new_owner_epoch: u64,
        target_addr: SocketAddr,
    },
    /// Cutover aborted before commit; replay request to original source node.
    AbortedToSource,
}

/// Outcome returned by [`CutoverHoldRegistry::wait_for_route`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HoldOutcome {
    /// No cutover active for this sandbox — forward immediately to current route.
    ForwardImmediately,
    /// Cutover resolved cleanly within the hold window.
    Resolved(CutoverResolution),
    /// Bounded hold budget (`50–150 ms`) elapsed before cutover settled.
    TimedOut { waited_ms: u64 },
    /// Per-sandbox parked waiter cap reached — reject fast to protect proxy memory.
    BufferFull,
}

#[derive(Debug)]
struct ActiveHold {
    tx: watch::Sender<Option<CutoverResolution>>,
    parked_waiters: Arc<AtomicUsize>,
    hold_budget_ms: u64,
    max_waiters: usize,
}

struct WaiterDropGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for WaiterDropGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Concurrent registry of active per-sandbox cutover hold windows.
#[derive(Clone, Debug)]
pub struct CutoverHoldRegistry {
    active: Arc<Mutex<HashMap<String, ActiveHold>>>,
    default_hold_ms: u64,
    default_max_waiters: usize,
}

impl Default for CutoverHoldRegistry {
    fn default() -> Self {
        Self::new(
            DEFAULT_CUTOVER_HOLD_MS,
            DEFAULT_MAX_PARKED_WAITERS_PER_SANDBOX,
        )
    }
}

impl CutoverHoldRegistry {
    /// Creates a new registry with clamped hold budget (`50–150 ms`) and waiter cap.
    #[must_use]
    pub fn new(default_hold_ms: u64, default_max_waiters: usize) -> Self {
        Self {
            active: Arc::new(Mutex::new(HashMap::new())),
            default_hold_ms: default_hold_ms.clamp(MIN_CUTOVER_HOLD_MS, MAX_CUTOVER_HOLD_MS),
            default_max_waiters: default_max_waiters.max(1),
        }
    }

    /// Marks `sandbox_id` as entering its sub-100ms cutover window.
    pub fn begin_cutover(&self, sandbox_id: impl Into<String>, requested_hold_ms: Option<u64>) {
        let hold_budget_ms = requested_hold_ms
            .unwrap_or(self.default_hold_ms)
            .clamp(MIN_CUTOVER_HOLD_MS, MAX_CUTOVER_HOLD_MS);
        let (tx, _rx) = watch::channel(None);
        let mut map = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(
            sandbox_id.into(),
            ActiveHold {
                tx,
                parked_waiters: Arc::new(AtomicUsize::new(0)),
                hold_budget_ms,
                max_waiters: self.default_max_waiters,
            },
        );
    }

    /// Commits the monotonic `new_owner_epoch` route and wakes all parked waiters
    /// immediately to replay to `target_addr`.
    pub fn commit_cutover(&self, sandbox_id: &str, new_owner_epoch: u64, target_addr: SocketAddr) {
        let entry = {
            let mut map = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(sandbox_id)
        };
        if let Some(hold) = entry {
            let _ = hold.tx.send(Some(CutoverResolution::Committed {
                new_owner_epoch,
                target_addr,
            }));
        }
    }

    /// Aborts an active cutover before commit and wakes all parked waiters so
    /// they resume against the source node immediately.
    pub fn abort_cutover(&self, sandbox_id: &str) {
        let entry = {
            let mut map = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            map.remove(sandbox_id)
        };
        if let Some(hold) = entry {
            let _ = hold.tx.send(Some(CutoverResolution::AbortedToSource));
        }
    }

    /// Returns the number of currently parked waiters for `sandbox_id` (0 if none).
    #[must_use]
    pub fn parked_waiters(&self, sandbox_id: &str) -> usize {
        let map = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(sandbox_id)
            .map_or(0, |h| h.parked_waiters.load(Ordering::Acquire))
    }

    /// Evaluates admission via [`evaluate_cutover_hold`] and parks until cutover
    /// commits, aborts, or the bounded `50–150 ms` hold budget expires.
    pub async fn wait_for_route(&self, sandbox_id: &str) -> HoldOutcome {
        let (mut rx, guard, budget_ms) = {
            let map = self
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(hold) = map.get(sandbox_id) else {
                return HoldOutcome::ForwardImmediately;
            };
            let current = hold.parked_waiters.load(Ordering::Acquire);
            match evaluate_cutover_hold(true, hold.hold_budget_ms, current, hold.max_waiters) {
                CutoverHoldDecision::ForwardImmediately => return HoldOutcome::ForwardImmediately,
                CutoverHoldDecision::RejectBufferFull => return HoldOutcome::BufferFull,
                CutoverHoldDecision::ParkUntilCutover { hold_budget_ms } => {
                    hold.parked_waiters.fetch_add(1, Ordering::AcqRel);
                    let guard = WaiterDropGuard {
                        counter: Arc::clone(&hold.parked_waiters),
                    };
                    (hold.tx.subscribe(), guard, hold_budget_ms)
                }
            }
        };

        // Hold guard alive across await so waiter count decrements even if caller cancels future.
        let _waiter_guard = guard;

        if let Some(resolution) = rx.borrow().clone() {
            return HoldOutcome::Resolved(resolution);
        }

        let wait_fut = async {
            loop {
                if rx.changed().await.is_err() {
                    return rx.borrow().clone();
                }
                if let Some(res) = rx.borrow().clone() {
                    return Some(res);
                }
            }
        };

        match tokio::time::timeout(Duration::from_millis(budget_ms), wait_fut).await {
            Ok(Some(res)) => HoldOutcome::Resolved(res),
            Ok(None) => HoldOutcome::ForwardImmediately,
            Err(_) => HoldOutcome::TimedOut {
                waited_ms: budget_ms,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[tokio::test]
    async fn forward_immediately_when_no_cutover_active() {
        let reg = CutoverHoldRegistry::default();
        assert_eq!(
            reg.wait_for_route("sb-idle").await,
            HoldOutcome::ForwardImmediately
        );
    }

    #[tokio::test]
    async fn parked_waiters_wake_on_commit_with_zero_errors() {
        let reg = CutoverHoldRegistry::new(120, 4);
        reg.begin_cutover("sb-1", Some(120));
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42)), 8080);

        let r1 = reg.clone();
        let h1 = tokio::spawn(async move { r1.wait_for_route("sb-1").await });
        let r2 = reg.clone();
        let h2 = tokio::spawn(async move { r2.wait_for_route("sb-1").await });

        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(reg.parked_waiters("sb-1"), 2);

        reg.commit_cutover("sb-1", 7, target);
        let expected = HoldOutcome::Resolved(CutoverResolution::Committed {
            new_owner_epoch: 7,
            target_addr: target,
        });
        assert_eq!(h1.await.expect("join h1"), expected);
        assert_eq!(h2.await.expect("join h2"), expected);
        assert_eq!(reg.parked_waiters("sb-1"), 0);
    }

    #[tokio::test]
    async fn abort_timeout_and_buffer_full_release_cleanly() {
        let reg = CutoverHoldRegistry::new(50, 1);

        // 1. Buffer full when waiter cap = 1.
        reg.begin_cutover("sb-cap", Some(150));
        let r_park = reg.clone();
        let h_park = tokio::spawn(async move { r_park.wait_for_route("sb-cap").await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(reg.wait_for_route("sb-cap").await, HoldOutcome::BufferFull);

        // Abort wakes parked waiter cleanly.
        reg.abort_cutover("sb-cap");
        assert_eq!(
            h_park.await.expect("join park"),
            HoldOutcome::Resolved(CutoverResolution::AbortedToSource)
        );
        assert_eq!(reg.parked_waiters("sb-cap"), 0);

        // 2. Bounded timeout releases waiter with zero leak.
        reg.begin_cutover("sb-timeout", Some(10)); // clamped to MIN_CUTOVER_HOLD_MS = 50
        let outcome = reg.wait_for_route("sb-timeout").await;
        assert_eq!(outcome, HoldOutcome::TimedOut { waited_ms: 50 });
        assert_eq!(reg.parked_waiters("sb-timeout"), 0);
    }
}
