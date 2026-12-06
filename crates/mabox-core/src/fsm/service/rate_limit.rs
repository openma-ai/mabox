//! Pure Sans-I/O Lock-Free Fixed-Point Token-Bucket Rate Limiter FSM
//! (`crates/mabox-control/src/quotas.rs` `TenantRateLimiter`, `INV-S9`, `INV-SEC1`).
//!
//! Models the 64-bit packed atomic token bucket (`[24-bit scaled tokens | 40-bit elapsed ms]`):
//! 1. Fixed-point tokens stay strictly within `0..=max_scaled_tokens(burst)`
//!    (capped at `TOKEN_BUCKET_MAX_SCALED`).
//! 2. Timestamp advancement is strictly monotonic (`last_ms.max(now_clamped)`),
//!    closing Bug #30 where a concurrent thread with a slightly earlier timestamp
//!    hitting a full bucket (`tokens_scaled >= max_scaled`) regressed `last_ms`
//!    backwards and minted phantom refill credit.
//! 3. `rps == 0` disables rate limiting cleanly; rejected requests always return
//!    a strictly positive `retry_after_ms >= 1`.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Fixed-point token scaling factor (0.01-token resolution).
pub const TOKEN_BUCKET_SCALE: u64 = 100;
/// Maximum representable scaled token count in the 24-bit packed field.
pub const TOKEN_BUCKET_MAX_SCALED: u64 = (1_u64 << 24) - 1;
/// Mask for the 40-bit monotonic millisecond timestamp field (~34.8 years).
pub const TOKEN_BUCKET_TIME_MASK: u64 = (1_u64 << 40) - 1;

/// Computes the effective burst capacity for a token bucket configured with `rps` and optional `burst`.
#[must_use]
pub const fn effective_token_bucket_burst(rps: u32, burst: Option<u32>) -> u32 {
    if rps == 0 {
        return 0;
    }
    match burst {
        Some(0) => 1,
        Some(b) => b,
        None => rps.saturating_mul(2),
    }
}

/// Computes the maximum scaled fixed-point tokens for `burst`, clamped to 24 bits.
#[must_use]
pub fn max_scaled_tokens(burst: u32) -> u64 {
    u64::from(burst)
        .saturating_mul(TOKEN_BUCKET_SCALE)
        .min(TOKEN_BUCKET_MAX_SCALED)
}

/// Packs `(tokens_scaled, elapsed_ms)` into the canonical lock-free `AtomicU64` layout.
#[must_use]
pub const fn pack_token_bucket(tokens_scaled: u64, elapsed_ms: u64) -> u64 {
    ((tokens_scaled & TOKEN_BUCKET_MAX_SCALED) << 40) + (elapsed_ms & TOKEN_BUCKET_TIME_MASK)
}

/// Unpacks `(tokens_scaled, elapsed_ms)` from the canonical lock-free `AtomicU64` layout.
#[must_use]
pub const fn unpack_token_bucket(packed: u64) -> (u64, u64) {
    (
        (packed >> 40) & TOKEN_BUCKET_MAX_SCALED,
        packed & TOKEN_BUCKET_TIME_MASK,
    )
}

/// Rejection error returned when a bucket has fewer than `1.0` token available.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TokenBucketRejected {
    pub retry_after_ms: u64,
}

/// Pure Sans-I/O state of one tenant's fixed-point token bucket.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct TokenBucketState {
    pub rps: u32,
    pub burst: u32,
    pub tokens_scaled: u64,
    pub last_ms: u64,
}

impl TokenBucketState {
    /// Creates a freshly full token bucket anchored at `initial_ms`.
    #[must_use]
    pub fn new(rps: u32, burst: Option<u32>, initial_ms: u64) -> Self {
        let eff_burst = effective_token_bucket_burst(rps, burst);
        Self {
            rps,
            burst: eff_burst,
            tokens_scaled: max_scaled_tokens(eff_burst),
            last_ms: initial_ms & TOKEN_BUCKET_TIME_MASK,
        }
    }

    /// Reconstructs state from a packed `AtomicU64` bucket word.
    #[must_use]
    pub const fn from_packed(rps: u32, burst: u32, packed: u64) -> Self {
        let (tokens_scaled, last_ms) = unpack_token_bucket(packed);
        Self {
            rps,
            burst,
            tokens_scaled,
            last_ms,
        }
    }

    /// Encodes `(tokens_scaled, last_ms)` into the packed `AtomicU64` word.
    #[must_use]
    pub const fn to_packed(self) -> u64 {
        pack_token_bucket(self.tokens_scaled, self.last_ms)
    }

    /// Returns `true` iff rate limiting is active (`rps > 0 && burst > 0`).
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        self.rps > 0 && self.burst > 0
    }

    /// Evaluates one lock-free token consumption step at elapsed timestamp `now_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`TokenBucketRejected`] with `retry_after_ms >= 1` when fewer
    /// than `1.0` token is available.
    pub fn try_consume(self, now_ms: u64) -> Result<Self, TokenBucketRejected> {
        if !self.is_enabled() {
            return Ok(self);
        }
        let max_scaled = max_scaled_tokens(self.burst);
        let now_clamped = now_ms & TOKEN_BUCKET_TIME_MASK;
        let elapsed_ms = now_clamped.saturating_sub(self.last_ms);
        let refill = elapsed_ms
            .saturating_mul(u64::from(self.rps))
            .saturating_mul(TOKEN_BUCKET_SCALE)
            / 1_000;
        let available = self.tokens_scaled.saturating_add(refill).min(max_scaled);
        if available < TOKEN_BUCKET_SCALE {
            let deficit = TOKEN_BUCKET_SCALE - available;
            let denom = u64::from(self.rps).saturating_mul(TOKEN_BUCKET_SCALE);
            let retry_after_ms = deficit.saturating_mul(1_000).div_ceil(denom);
            return Err(TokenBucketRejected { retry_after_ms });
        }
        let next_tokens = available - TOKEN_BUCKET_SCALE;
        // Advance timestamp monotonically only on refill or full-bucket boundary
        // so concurrent callers with slightly earlier timestamps never regress
        // `last_ms` backwards (Bug #30 fix).
        let next_ms = if refill > 0 || self.tokens_scaled >= max_scaled {
            self.last_ms.max(now_clamped)
        } else {
            self.last_ms
        };
        Ok(Self {
            rps: self.rps,
            burst: self.burst,
            tokens_scaled: next_tokens,
            last_ms: next_ms,
        })
    }

    /// Checks token-bucket representation invariants.
    ///
    /// # Errors
    ///
    /// Returns a static invariant label if tokens or timestamp exceed packed bounds.
    pub fn check_invariants(self) -> Result<(), &'static str> {
        if self.tokens_scaled > max_scaled_tokens(self.burst) {
            return Err("TokensWithinBurstCeiling");
        }
        if self.last_ms > TOKEN_BUCKET_TIME_MASK {
            return Err("TimestampWithin40BitMask");
        }
        Ok(())
    }
}

/// Input event driving [`TokenBucketFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TokenBucketEvent {
    Consume { now_ms: u64 },
}

/// Side-effect emitted by [`TokenBucketFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TokenBucketEffect {
    Allowed,
}

/// Pure Sans-I/O fixed-point token-bucket FSM (`INV-S9`, `INV-SEC1`).
pub struct TokenBucketFsm;

impl PureStateMachine for TokenBucketFsm {
    type State = TokenBucketState;
    type Event = TokenBucketEvent;
    type Effect = TokenBucketEffect;
    type Error = TokenBucketRejected;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        match *event {
            TokenBucketEvent::Consume { now_ms } => {
                let next = state.try_consume(now_ms)?;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![TokenBucketEffect::Allowed],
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
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn token_bucket_fsm_exhaustive_bfs_packing_and_bug_30_monotonic_clock() {
        // Burst normalization & clamping contracts.
        assert_eq!(effective_token_bucket_burst(0, Some(10)), 0);
        assert_eq!(effective_token_bucket_burst(10, Some(0)), 1);
        assert_eq!(effective_token_bucket_burst(10, Some(3)), 3);
        assert_eq!(effective_token_bucket_burst(10, None), 20);
        assert_eq!(max_scaled_tokens(3), 300);
        assert_eq!(max_scaled_tokens(u32::MAX), TOKEN_BUCKET_MAX_SCALED);

        // Bit-exact pack / unpack round-trip across high bits.
        let packed = pack_token_bucket(123_456, 0x0012_3456_789A);
        assert_eq!(unpack_token_bucket(packed), (123_456, 0x0012_3456_789A));
        let reconstructed = TokenBucketState::from_packed(10, 5, packed);
        assert_eq!(reconstructed.to_packed(), packed);

        // Disabled buckets (rps=0 or burst=0, including nonzero burst with rps=0) allow unconditionally.
        let disabled_rps = TokenBucketState::new(0, Some(5), 42);
        assert!(!disabled_rps.is_enabled());
        assert_eq!(disabled_rps.try_consume(100), Ok(disabled_rps));
        let disabled_rps_nonzero_burst = TokenBucketState {
            rps: 0,
            burst: 5,
            tokens_scaled: 0,
            last_ms: 0,
        };
        assert!(!disabled_rps_nonzero_burst.is_enabled());
        let disabled_burst = TokenBucketState {
            rps: 10,
            burst: 0,
            tokens_scaled: 0,
            last_ms: 0,
        };
        assert!(!disabled_burst.is_enabled());
        assert_eq!(disabled_burst.try_consume(100), Ok(disabled_burst));

        // Exhaustive BFS over bounded timestamps {0, 50, 100} with 10 rps / burst 2.
        let report = bfs_verify::<TokenBucketFsm, _>(
            TokenBucketState::new(10, Some(2), 0),
            |_| {
                vec![
                    TokenBucketEvent::Consume { now_ms: 0 },
                    TokenBucketEvent::Consume { now_ms: 50 },
                    TokenBucketEvent::Consume { now_ms: 100 },
                ]
            },
            64,
        )
        .expect("TokenBucketFsm BFS must succeed");
        assert!(!report.truncated);
        assert!(report.states_explored >= 6);

        // Bug #30 regression: concurrent caller with an older timestamp hitting
        // a freshly initialized full bucket must NEVER regress `last_ms` backwards.
        let fresh = TokenBucketState::new(10, Some(2), 105);
        assert!(fresh.is_enabled());
        let after_old_ts = TokenBucketFsm::step(&fresh, &TokenBucketEvent::Consume { now_ms: 100 })
            .expect("consume succeeds on full bucket");
        assert_eq!(after_old_ts.effects, vec![TokenBucketEffect::Allowed]);
        assert_eq!(after_old_ts.state.tokens_scaled, 100);
        assert_eq!(
            after_old_ts.state.last_ms, 105,
            "Bug #30: full-bucket consume with earlier timestamp must not regress last_ms"
        );

        // Sub-refill consumption keeps last_ms unchanged (preserving fractional accumulation).
        let after_second = after_old_ts
            .state
            .try_consume(105)
            .expect("second burst token");
        assert_eq!(after_second.tokens_scaled, 0);
        assert_eq!(after_second.last_ms, 105);

        // Exhausted bucket rejects with exact retry_after_ms (100ms for 10 rps).
        assert_eq!(
            after_second.try_consume(105),
            Err(TokenBucketRejected {
                retry_after_ms: 100
            })
        );
        // Partial refill at +50ms (50 scaled tokens) still rejects with retry_after_ms=50.
        assert_eq!(
            after_second.try_consume(155),
            Err(TokenBucketRejected { retry_after_ms: 50 })
        );
        // Full 1-token refill at +100ms succeeds and advances last_ms to 205.
        let refilled = after_second
            .try_consume(205)
            .expect("refilled token at +100ms");
        assert_eq!(refilled.tokens_scaled, 0);
        assert_eq!(refilled.last_ms, 205);

        // Huge elapsed time clamps to max_scaled (200) -> consuming leaves 100.
        let clamped = refilled
            .try_consume(10_000)
            .expect("huge elapsed clamps to burst ceiling");
        assert_eq!(clamped.tokens_scaled, 100);
        assert_eq!(clamped.last_ms, 10_000);

        // Full bucket with forward timestamp advances last_ms forward even with refill=0.
        let full_advance = TokenBucketState::new(1, Some(2), 10)
            .try_consume(15)
            .expect("full advance");
        assert_eq!(full_advance.last_ms, 15);
        assert_eq!(full_advance.tokens_scaled, 100);
        // Partially-full bucket with elapsed > 0 but refill == 0 preserves last_ms (no fractional loss).
        let sub_refill = full_advance
            .try_consume(20)
            .expect("partial bucket sub-refill consume");
        assert_eq!(sub_refill.tokens_scaled, 0);
        assert_eq!(sub_refill.last_ms, 15);

        // Exact 40-bit timestamp ceiling is valid; ceiling + 1 trips invariant.
        let at_max_ts = TokenBucketState {
            rps: 10,
            burst: 2,
            tokens_scaled: 200,
            last_ms: TOKEN_BUCKET_TIME_MASK,
        };
        assert_eq!(TokenBucketFsm::check_invariants(&at_max_ts), Ok(()));

        // Anti-vacuity invariant checks on corrupted states.
        let bad_tokens = TokenBucketState {
            rps: 10,
            burst: 2,
            tokens_scaled: 201,
            last_ms: 0,
        };
        assert_eq!(
            TokenBucketFsm::check_invariants(&bad_tokens),
            Err("TokensWithinBurstCeiling")
        );
        let bad_ts = TokenBucketState {
            rps: 10,
            burst: 2,
            tokens_scaled: 100,
            last_ms: TOKEN_BUCKET_TIME_MASK + 1,
        };
        assert_eq!(
            TokenBucketFsm::check_invariants(&bad_ts),
            Err("TimestampWithin40BitMask")
        );
    }
}
