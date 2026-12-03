//! Lock-free per-tenant token-bucket API rate limiting and multi-resource
//! tenant quotas (sandboxes, disk MiB, concurrent template builds, aggregate
//! storage bytes, and egress bandwidth).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use papaya::HashMap as LockFreeMap;
use serde::{Deserialize, Serialize};

use crate::{
    ControlState, SandboxStateWire, TemplateStatus, VolumeStatus, tenant_allocated_disk_mib,
};

/// Default rolling window for tenant egress bandwidth quotas (24 hours).
pub const DEFAULT_EGRESS_QUOTA_WINDOW_MS: u64 = 86_400_000;

const MIB_BYTES: u64 = 1024 * 1024;
const SCALE: u64 = 100; // 0.01-token fixed-point resolution
const MAX_SCALED_TOKENS: u64 = (1_u64 << 24) - 1;
const TIME_MASK: u64 = (1_u64 << 40) - 1;

/// Configured per-tenant rate limit and resource quota ceilings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TenantQuotaLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sandboxes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_builds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_egress_bytes: Option<u64>,
    pub egress_window_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_rps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_burst: Option<u32>,
}

/// Live resource consumption computed for a single tenant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TenantQuotaUsage {
    pub active_sandboxes: u64,
    pub allocated_disk_mib: u64,
    pub concurrent_builds: u64,
    pub storage_bytes: u64,
    pub egress_bytes: u64,
}

/// Combined limits + live usage returned by `GET /v1/quotas`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TenantQuotaView {
    pub tenant: String,
    pub limits: TenantQuotaLimits,
    pub usage: TenantQuotaUsage,
}

/// Error returned when a tenant exhausts its API token bucket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RateLimitExceeded {
    pub tenant: String,
    pub limit_rps: u32,
    pub burst: u32,
    pub retry_after_ms: u64,
}

impl std::fmt::Display for RateLimitExceeded {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "tenant {} API rate limit exceeded ({} req/s, burst {}); retry after {}ms",
            self.tenant, self.limit_rps, self.burst, self.retry_after_ms
        )
    }
}

/// Lock-free per-tenant token-bucket rate limiter backed by `papaya::HashMap`
/// and a single packed `AtomicU64` (`[24-bit scaled tokens | 40-bit elapsed ms]`).
pub struct TenantRateLimiter {
    rps: u32,
    burst: u32,
    epoch: Instant,
    buckets: LockFreeMap<String, Arc<AtomicU64>>,
}

impl TenantRateLimiter {
    /// Creates a new lock-free rate limiter. `rps == 0` disables enforcement.
    #[must_use]
    pub fn new(rps: u32, burst: Option<u32>) -> Self {
        let effective_burst = if rps == 0 {
            0
        } else {
            burst.unwrap_or_else(|| rps.saturating_mul(2)).max(1)
        };
        Self {
            rps,
            burst: effective_burst,
            epoch: Instant::now(),
            buckets: LockFreeMap::new(),
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.rps > 0 && self.burst > 0
    }

    /// Consumes one token from `tenant`'s bucket using a lock-free CAS loop.
    ///
    /// # Errors
    ///
    /// Returns [`RateLimitExceeded`] when fewer than 1.0 tokens remain.
    pub fn check_and_consume(&self, tenant: &str) -> Result<(), RateLimitExceeded> {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.check_and_consume_at(tenant, now_ms)
    }

    /// Deterministic version of [`Self::check_and_consume`] with explicit `now_ms`
    /// elapsed since limiter start (used by unit tests).
    ///
    /// # Errors
    ///
    /// Returns [`RateLimitExceeded`] when fewer than 1.0 tokens remain.
    pub fn check_and_consume_at(&self, tenant: &str, now_ms: u64) -> Result<(), RateLimitExceeded> {
        if !self.is_enabled() {
            return Ok(());
        }
        let max_scaled = (u64::from(self.burst).saturating_mul(SCALE)).min(MAX_SCALED_TOKENS);
        let now_clamped = now_ms & TIME_MASK;
        let bucket = {
            let guard = self.buckets.pin();
            if let Some(existing) = guard.get(tenant) {
                Arc::clone(existing)
            } else {
                let initial = pack_bucket(max_scaled, now_clamped);
                let fresh = Arc::new(AtomicU64::new(initial));
                match guard.try_insert(tenant.to_owned(), Arc::clone(&fresh)) {
                    Ok(_) => fresh,
                    Err(occupied) => Arc::clone(occupied.current),
                }
            }
        };

        loop {
            let prev = bucket.load(Ordering::Acquire);
            let (prev_tokens, prev_ms) = unpack_bucket(prev);
            let elapsed_ms = now_clamped.saturating_sub(prev_ms);
            let refill = elapsed_ms
                .saturating_mul(u64::from(self.rps))
                .saturating_mul(SCALE)
                / 1_000;
            let available = prev_tokens.saturating_add(refill).min(max_scaled);
            if available < SCALE {
                let deficit = SCALE - available;
                let denom = u64::from(self.rps).saturating_mul(SCALE).max(1);
                let retry_after_ms = deficit.saturating_mul(1_000).div_ceil(denom).max(1);
                return Err(RateLimitExceeded {
                    tenant: tenant.to_owned(),
                    limit_rps: self.rps,
                    burst: self.burst,
                    retry_after_ms,
                });
            }
            let next_tokens = available - SCALE;
            // Advance timestamp only if we actually refilled or stayed aligned,
            // avoiding sub-millisecond fractional loss on steady high RPS.
            let next_ms = if refill > 0 || prev_tokens >= max_scaled {
                now_clamped
            } else {
                prev_ms
            };
            let next = pack_bucket(next_tokens, next_ms);
            if bucket
                .compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
    }
}

const fn pack_bucket(tokens_scaled: u64, elapsed_ms: u64) -> u64 {
    ((tokens_scaled & MAX_SCALED_TOKENS) << 40) | (elapsed_ms & TIME_MASK)
}

const fn unpack_bucket(packed: u64) -> (u64, u64) {
    ((packed >> 40) & MAX_SCALED_TOKENS, packed & TIME_MASK)
}

/// Computes live multi-resource quota usage for `tenant` from `state`.
#[must_use]
pub fn compute_tenant_quota_usage(
    state: &ControlState,
    tenant: &str,
    now_unix_ms: u64,
    egress_window_ms: u64,
) -> TenantQuotaUsage {
    let active_sandboxes = state
        .sandboxes
        .iter()
        .filter(|sb| sb.tenant == tenant && sb.observed != SandboxStateWire::Stopped)
        .count() as u64;

    let allocated_disk_mib = tenant_allocated_disk_mib(state, tenant);

    let concurrent_builds = state
        .templates
        .iter()
        .filter(|t| {
            t.tenant == tenant
                && matches!(t.status, TemplateStatus::Pending | TemplateStatus::Building)
        })
        .count() as u64;

    let checkpoint_bytes: u64 = state
        .checkpoints
        .iter()
        .filter(|cp| cp.tenant == tenant)
        .filter_map(|cp| cp.storage_bytes)
        .fold(0_u64, u64::saturating_add);

    let volume_bytes: u64 = state
        .volumes
        .iter()
        .filter(|v| v.tenant == tenant && v.status != VolumeStatus::Deleting)
        .map(|v| u64::from(v.size_mib).saturating_mul(MIB_BYTES))
        .fold(0_u64, u64::saturating_add);

    let storage_bytes = checkpoint_bytes.saturating_add(volume_bytes);

    let window = if egress_window_ms == 0 {
        DEFAULT_EGRESS_QUOTA_WINDOW_MS
    } else {
        egress_window_ms
    };
    let from_unix_ms = now_unix_ms.saturating_sub(window);
    let report = state.compute_metering(Some(tenant), from_unix_ms, now_unix_ms);
    let egress_bytes = report.total_proxy_egress_bytes;

    TenantQuotaUsage {
        active_sandboxes,
        allocated_disk_mib,
        concurrent_builds,
        storage_bytes,
        egress_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_enforces_burst_and_refills_over_time() {
        let limiter = TenantRateLimiter::new(10, Some(3));
        // Burst of 3 succeeds immediately at t=0.
        assert!(limiter.check_and_consume_at("acme", 0).is_ok());
        assert!(limiter.check_and_consume_at("acme", 0).is_ok());
        assert!(limiter.check_and_consume_at("acme", 0).is_ok());
        // 4th request at t=0 is rate limited.
        let err = limiter
            .check_and_consume_at("acme", 0)
            .expect_err("4th request must be rate limited");
        assert_eq!(err.tenant, "acme");
        assert!(err.retry_after_ms > 0);
        // Separate tenant has an independent bucket!
        assert!(limiter.check_and_consume_at("beta", 0).is_ok());
        // After 100ms at 10 rps, 1 token has refilled.
        assert!(limiter.check_and_consume_at("acme", 100).is_ok());
        assert!(limiter.check_and_consume_at("acme", 100).is_err());
    }
}
