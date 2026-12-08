//! Monotonic and wall-clock abstraction for `mabox-dcs`.
//!
//! Production nodes use [`SystemDcsClock`], anchoring monotonic millisecond ticks
//! to process start (`>= 1`, reserving `0` strictly for "unset / expired").
//! Chaos and unit tests can inject [`ManualDcsClock`] to simulate process
//! freezes (`SIGSTOP`), NTP wall-clock jumps, and exact lease-boundary races
//! deterministically without sleeping.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Clock source supplying both monotonic milliseconds (immune to NTP jumps)
/// and wall-clock Unix milliseconds (for cross-node OSS lease timestamps).
pub trait DcsClock: Send + Sync + fmt::Debug + 'static {
    /// Monotonically non-decreasing milliseconds since process boot (always `>= 1`).
    fn now_mono_ms(&self) -> u64;

    /// Current wall-clock time as milliseconds since `UNIX_EPOCH`.
    fn now_unix_ms(&self) -> u64;
}

/// Production clock backed by `std::time::Instant` and `std::time::SystemTime`.
#[derive(Debug)]
pub struct SystemDcsClock {
    boot: Instant,
}

impl SystemDcsClock {
    /// Creates a new system clock anchored at the current monotonic instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            boot: Instant::now(),
        }
    }
}

impl Default for SystemDcsClock {
    fn default() -> Self {
        Self::new()
    }
}

impl DcsClock for SystemDcsClock {
    fn now_mono_ms(&self) -> u64 {
        let elapsed = u64::try_from(self.boot.elapsed().as_millis()).unwrap_or(u64::MAX);
        // Reserve `0` exclusively for "unset / stepped down" in AtomicU64 deadlines.
        elapsed.saturating_add(1)
    }

    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

/// Deterministic controllable clock for chaos testing (process freezes /
/// `SIGSTOP`, NTP wall-clock jumps, and exact lease-deadline boundary races).
#[derive(Debug)]
pub struct ManualDcsClock {
    mono_ms: AtomicU64,
    unix_ms: AtomicU64,
}

impl ManualDcsClock {
    /// Creates a manual clock initialized at `(mono_ms.max(1), unix_ms)`.
    #[must_use]
    pub fn new(mono_ms: u64, unix_ms: u64) -> Self {
        Self {
            mono_ms: AtomicU64::new(mono_ms.max(1)),
            unix_ms: AtomicU64::new(unix_ms),
        }
    }

    /// Advances both monotonic and wall-clock timestamps by `delta_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst);
        self.unix_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Advances only monotonic time (simulating a stalled wall clock).
    pub fn advance_mono_ms(&self, delta_ms: u64) {
        self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    /// Sets wall-clock Unix milliseconds directly (simulating forward or backward NTP jumps).
    pub fn set_unix_ms(&self, unix_ms: u64) {
        self.unix_ms.store(unix_ms, Ordering::SeqCst);
    }
}

impl DcsClock for ManualDcsClock {
    fn now_mono_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }

    fn now_unix_ms(&self) -> u64 {
        self.unix_ms.load(Ordering::SeqCst)
    }
}
