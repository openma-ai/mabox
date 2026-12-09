//! OSS Bandwidth-Delay Product (BDP) adaptive coalescing & optional read-only
//! Edge CDN acceleration layer (ADR-021).
//!
//! Zero-config telemetry tracks observed object-store request latency (`EWMA`
//! TTFB) and effective streaming throughput (`EWMA` bytes/sec) to anchor:
//! - Demand fault look-ahead coalescing (`compute_adaptive_lookahead_chunks`),
//! - Coalesced pack byte targets (`compute_adaptive_pack_target_bytes`), and
//! - Optional read-only CDN edge caching (`CdnReadThroughObjectStore`) for
//!   immutable CAS blobs (e.g., Cloudflare R2 Custom Domain with `$0` egress
//!   and `$0` Class B fees on edge cache HITs).

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};

use crate::{ObjectMetaEntry, ObjectStore, Sha256, StorageError, hex_encode, temp_sibling};

const DEFAULT_CDN_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_CDN_READ_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CDN_HEADER_BYTES: usize = 16 * 1024;
const CDN_COPY_BUF_BYTES: usize = 64 * 1024;
const MAX_CDN_POOL_CONNS: usize = 16;
const CDN_POOL_IDLE_TTL: Duration = Duration::from_secs(30);

/// Default compressed wire size assumption (~100 KiB per 256 KiB logical chunk)
/// when deriving BDP chunk counts.
pub const DEFAULT_WIRE_CHUNK_BYTES: u64 = 100 * 1024;

/// Default lower bound for adaptive demand coalescing chunks (`2` chunks = 512 KiB).
pub const DEFAULT_MIN_ADAPTIVE_LOOKAHEAD_CHUNKS: usize = 2;

/// Default upper bound for adaptive demand coalescing chunks (`32` chunks = 8 MiB).
pub const DEFAULT_MAX_ADAPTIVE_LOOKAHEAD_CHUNKS: usize = 32;

/// Hard safety ceiling on configurable adaptive demand coalescing chunks.
pub const MAX_ADAPTIVE_LOOKAHEAD_CHUNKS_CEILING: usize = 64;

/// Hard lower bound on configurable adaptive pack target size (`256 KiB`).
pub const MIN_ADAPTIVE_PACK_BYTES_FLOOR: u64 = 256 * 1024;

/// Default minimum adaptive pack target size (`1 MiB`).
pub const DEFAULT_MIN_ADAPTIVE_PACK_BYTES: u64 = 1024 * 1024;

/// Default maximum adaptive pack target size (`16 MiB`).
pub const DEFAULT_MAX_ADAPTIVE_PACK_BYTES: u64 = 16 * 1024 * 1024;

/// Hard upper bound on configurable adaptive pack target size (`64 MiB`).
pub const MAX_ADAPTIVE_PACK_BYTES_CEILING: u64 = 64 * 1024 * 1024;

/// Default maximum wire size (`256 KiB`) eligible to update fixed TTFB EWMA.
///
/// Decoupling small-payload TTFB probes from large-payload streaming bandwidth
/// measurements eliminates the positive-feedback loop where larger batches
/// inflate total transfer latency and falsely push estimated TTFB upward.
pub const DEFAULT_BDP_TTFB_MAX_SAMPLE_BYTES: u64 = 256 * 1024;

/// Default minimum wire size (`512 KiB`) eligible to update streaming BW EWMA.
pub const DEFAULT_BDP_BW_MIN_SAMPLE_BYTES: u64 = 512 * 1024;

/// Default minimum TTFB samples required before adaptive BDP activates.
pub const DEFAULT_BDP_MIN_TTFB_SAMPLES: u64 = 2;

const MIN_TTFB_SAMPLE_BYTES_BOUND: u64 = 16 * 1024;
const MAX_TTFB_SAMPLE_BYTES_BOUND: u64 = 1024 * 1024;
const MAX_BW_MIN_SAMPLE_BYTES_BOUND: u64 = 16 * 1024 * 1024;
const MAX_MIN_TTFB_SAMPLES_BOUND: u64 = 64;

/// Hard clamp on any single observed TTFB sample (`10 s`) so one transient
/// stall cannot destabilize the EWMA.
const MAX_OBSERVED_TTFB_US: u64 = 10_000_000;
const MIN_OBSERVED_BPS: u64 = 1_000_000;
const MAX_OBSERVED_BPS: u64 = 4_000_000_000;
/// Conservative streaming throughput assumed before large-transfer samples arrive (`100 MB/s`).
const DEFAULT_ASSUMED_STREAM_BPS: u64 = 100_000_000;
/// Effective bandwidth floor (`20 MB/s`) used in smooth BDP sizing so slow
/// links still coalesce meaningfully without collapsing to zero.
const MIN_BDP_EFF_BPS: u64 = 20_000_000;
/// Effective single-stream speculation bandwidth cap (`120 MB/s`) so ultra-fast
/// 10 Gbps+ Express/LAN stores keep demand lookahead tight instead of
/// over-speculating on high NIC speed.
const MAX_BDP_SPECULATION_BPS: u64 = 120_000_000;

/// Omitted-by-default, strictly bounded configuration governing OSS BDP
/// telemetry calibration and smooth adaptive coalescing (Issue #145 Phase 1, `ADR-021`).
///
/// Operators and `mabox-lab` cluster load sweeps can tune these orthogonal
/// bounds directly—or set `auto_bdp = false` ([`Self::disabled`]) for controlled
/// OFF vs ON ablations—while 95% of deployments use [`Self::default`] with zero
/// configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct OssBdpPolicy {
    /// Enable smooth BDP-adaptive lookahead and pack sizing (`false` locks to
    /// the caller's static upper cap for deterministic OFF-vs-ON ablations).
    pub auto_bdp: bool,
    /// Minimum adaptive demand lookahead ceiling in chunks (`1..=max_lookahead_chunks`).
    pub min_lookahead_chunks: usize,
    /// Maximum adaptive demand lookahead ceiling in chunks (`1..=64`).
    pub max_lookahead_chunks: usize,
    /// Minimum adaptive coalesced pack target in bytes (`256 KiB..=max_pack_bytes`).
    pub min_pack_bytes: u64,
    /// Maximum adaptive coalesced pack target in bytes (`256 KiB..=64 MiB`).
    pub max_pack_bytes: u64,
    /// Maximum transfer size (bytes) eligible to update fixed TTFB EWMA (`16 KiB..=1 MiB`).
    pub ttfb_max_sample_bytes: u64,
    /// Minimum transfer size (bytes) eligible to update streaming BW EWMA
    /// (`ttfb_max_sample_bytes..=16 MiB`).
    pub bw_min_sample_bytes: u64,
    /// Minimum small-transfer / probe TTFB samples required before adapting (`1..=64`).
    pub min_ttfb_samples: u64,
}

impl Default for OssBdpPolicy {
    fn default() -> Self {
        Self {
            auto_bdp: true,
            min_lookahead_chunks: DEFAULT_MIN_ADAPTIVE_LOOKAHEAD_CHUNKS,
            max_lookahead_chunks: DEFAULT_MAX_ADAPTIVE_LOOKAHEAD_CHUNKS,
            min_pack_bytes: DEFAULT_MIN_ADAPTIVE_PACK_BYTES,
            max_pack_bytes: DEFAULT_MAX_ADAPTIVE_PACK_BYTES,
            ttfb_max_sample_bytes: DEFAULT_BDP_TTFB_MAX_SAMPLE_BYTES,
            bw_min_sample_bytes: DEFAULT_BDP_BW_MIN_SAMPLE_BYTES,
            min_ttfb_samples: DEFAULT_BDP_MIN_TTFB_SAMPLES,
        }
    }
}

impl OssBdpPolicy {
    /// Returns a policy with adaptive BDP disabled (`auto_bdp = false`) so
    /// demand coalescing and pack sealing stay pinned to their static ceilings.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            auto_bdp: false,
            min_lookahead_chunks: DEFAULT_MIN_ADAPTIVE_LOOKAHEAD_CHUNKS,
            max_lookahead_chunks: DEFAULT_MAX_ADAPTIVE_LOOKAHEAD_CHUNKS,
            min_pack_bytes: DEFAULT_MIN_ADAPTIVE_PACK_BYTES,
            max_pack_bytes: DEFAULT_MAX_ADAPTIVE_PACK_BYTES,
            ttfb_max_sample_bytes: DEFAULT_BDP_TTFB_MAX_SAMPLE_BYTES,
            bw_min_sample_bytes: DEFAULT_BDP_BW_MIN_SAMPLE_BYTES,
            min_ttfb_samples: DEFAULT_BDP_MIN_TTFB_SAMPLES,
        }
    }

    /// Validates all field bounds and cross-field ordering invariants fail-closed.
    ///
    /// # Errors
    ///
    /// Returns a descriptive validation error if any field falls outside hard
    /// safety bounds or violates `min <= max` / `ttfb_max_sample_bytes <= bw_min_sample_bytes`.
    pub fn validate(&self) -> Result<(), String> {
        if self.min_lookahead_chunks == 0
            || self.max_lookahead_chunks == 0
            || self.max_lookahead_chunks > MAX_ADAPTIVE_LOOKAHEAD_CHUNKS_CEILING
        {
            return Err(format!(
                "lookahead chunks must be in 1..={MAX_ADAPTIVE_LOOKAHEAD_CHUNKS_CEILING}, got min={} max={}",
                self.min_lookahead_chunks, self.max_lookahead_chunks
            ));
        }
        if self.min_lookahead_chunks > self.max_lookahead_chunks {
            return Err(format!(
                "min_lookahead_chunks ({}) must be <= max_lookahead_chunks ({})",
                self.min_lookahead_chunks, self.max_lookahead_chunks
            ));
        }
        if self.min_pack_bytes < MIN_ADAPTIVE_PACK_BYTES_FLOOR
            || self.max_pack_bytes > MAX_ADAPTIVE_PACK_BYTES_CEILING
        {
            return Err(format!(
                "pack bytes must be in {MIN_ADAPTIVE_PACK_BYTES_FLOOR}..={MAX_ADAPTIVE_PACK_BYTES_CEILING}, got min={} max={}",
                self.min_pack_bytes, self.max_pack_bytes
            ));
        }
        if self.min_pack_bytes > self.max_pack_bytes {
            return Err(format!(
                "min_pack_bytes ({}) must be <= max_pack_bytes ({})",
                self.min_pack_bytes, self.max_pack_bytes
            ));
        }
        if !(MIN_TTFB_SAMPLE_BYTES_BOUND..=MAX_TTFB_SAMPLE_BYTES_BOUND)
            .contains(&self.ttfb_max_sample_bytes)
        {
            return Err(format!(
                "ttfb_max_sample_bytes ({}) must be in {MIN_TTFB_SAMPLE_BYTES_BOUND}..={MAX_TTFB_SAMPLE_BYTES_BOUND}",
                self.ttfb_max_sample_bytes
            ));
        }
        if self.bw_min_sample_bytes < self.ttfb_max_sample_bytes
            || self.bw_min_sample_bytes > MAX_BW_MIN_SAMPLE_BYTES_BOUND
        {
            return Err(format!(
                "bw_min_sample_bytes ({}) must be in {}..={MAX_BW_MIN_SAMPLE_BYTES_BOUND}",
                self.bw_min_sample_bytes, self.ttfb_max_sample_bytes
            ));
        }
        if !(1..=MAX_MIN_TTFB_SAMPLES_BOUND).contains(&self.min_ttfb_samples) {
            return Err(format!(
                "min_ttfb_samples ({}) must be in 1..={MAX_MIN_TTFB_SAMPLES_BOUND}",
                self.min_ttfb_samples
            ));
        }
        Ok(())
    }

    /// Returns a strictly hard-clamped copy enforcing every safety bound and
    /// cross-field ordering invariant even if constructed with raw struct literals.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let max_lookahead = self
            .max_lookahead_chunks
            .clamp(1, MAX_ADAPTIVE_LOOKAHEAD_CHUNKS_CEILING);
        let min_lookahead = self.min_lookahead_chunks.clamp(1, max_lookahead);
        let max_pack = self.max_pack_bytes.clamp(
            MIN_ADAPTIVE_PACK_BYTES_FLOOR,
            MAX_ADAPTIVE_PACK_BYTES_CEILING,
        );
        let min_pack = self
            .min_pack_bytes
            .clamp(MIN_ADAPTIVE_PACK_BYTES_FLOOR, max_pack);
        let ttfb_max = self
            .ttfb_max_sample_bytes
            .clamp(MIN_TTFB_SAMPLE_BYTES_BOUND, MAX_TTFB_SAMPLE_BYTES_BOUND);
        let bw_min = self
            .bw_min_sample_bytes
            .clamp(ttfb_max, MAX_BW_MIN_SAMPLE_BYTES_BOUND);
        let min_samples = self.min_ttfb_samples.clamp(1, MAX_MIN_TTFB_SAMPLES_BOUND);
        Self {
            auto_bdp: self.auto_bdp,
            min_lookahead_chunks: min_lookahead,
            max_lookahead_chunks: max_lookahead,
            min_pack_bytes: min_pack,
            max_pack_bytes: max_pack,
            ttfb_max_sample_bytes: ttfb_max,
            bw_min_sample_bytes: bw_min,
            min_ttfb_samples: min_samples,
        }
    }

    /// Evaluates the effective demand lookahead ceiling for `snap`, bounded by
    /// `hard_max_chunks` and this policy. Returns `hard_max_chunks` unchanged
    /// when `auto_bdp == false` or before `min_ttfb_samples` small TTFB samples
    /// have calibrated.
    #[must_use]
    pub fn effective_lookahead_ceiling(
        &self,
        snap: &OssBdpSnapshot,
        hard_max_chunks: usize,
        chunk_wire_bytes: u64,
    ) -> usize {
        if hard_max_chunks == 0 {
            return 0;
        }
        let policy = self.sanitized();
        if !policy.auto_bdp || !snap.is_calibrated(policy.min_ttfb_samples) {
            return hard_max_chunks;
        }
        let cap = hard_max_chunks.min(policy.max_lookahead_chunks);
        let floor = policy.min_lookahead_chunks.min(cap);
        compute_adaptive_lookahead_chunks(
            snap.ewma_ttfb_ms(),
            snap.ewma_bandwidth_bps,
            chunk_wire_bytes,
            floor,
            cap,
        )
    }

    /// Evaluates the effective coalesced pack auto-seal target in bytes for
    /// `snap`, bounded by `hard_max_pack_bytes` and this policy. Returns
    /// `hard_max_pack_bytes` unchanged when `auto_bdp == false` or before
    /// `min_ttfb_samples` small TTFB samples have calibrated.
    #[must_use]
    pub fn effective_pack_target_bytes(
        &self,
        snap: &OssBdpSnapshot,
        hard_max_pack_bytes: u64,
    ) -> u64 {
        let policy = self.sanitized();
        if !policy.auto_bdp || !snap.is_calibrated(policy.min_ttfb_samples) {
            return hard_max_pack_bytes;
        }
        let cap = hard_max_pack_bytes.min(policy.max_pack_bytes);
        let floor = policy.min_pack_bytes.min(cap);
        compute_adaptive_pack_target_bytes(snap.ewma_ttfb_ms(), snap.ewma_bandwidth_bps, floor, cap)
    }
}

/// Coarse observational latency label derived from measured OSS TTFB (`ADR-021`).
///
/// Used strictly for telemetry/reporting (never as a discontinuous control cliff
/// in [`compute_adaptive_lookahead_chunks`] or [`compute_adaptive_pack_target_bytes`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OssLatencyTier {
    /// Local NVMe/MinIO or AWS S3 Express One Zone (`< 10 ms` TTFB).
    UltraFastExpress,
    /// Same-region AWS S3 / GCS Standard (`10..80 ms` TTFB).
    StandardRegional,
    /// High-TTFB object stores such as Cloudflare R2 or cross-region OSS (`>= 80 ms`).
    HighLatencyCloud,
}

impl OssLatencyTier {
    /// Classifies an object store from its measured EWMA TTFB in milliseconds.
    #[must_use]
    pub const fn from_ttfb_ms(ttfb_ms: u64) -> Self {
        if ttfb_ms < 10 {
            Self::UltraFastExpress
        } else if ttfb_ms < 80 {
            Self::StandardRegional
        } else {
            Self::HighLatencyCloud
        }
    }
}

/// Point-in-time snapshot of observed OSS BDP telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OssBdpSnapshot {
    /// Total completed transfers and probes observed.
    pub samples: u64,
    /// Small-transfer / probe observations contributing to `ewma_ttfb_us`.
    pub ttfb_samples: u64,
    /// Large-transfer observations contributing to `ewma_bandwidth_bps`.
    pub bw_samples: u64,
    pub ewma_ttfb_us: u64,
    pub ewma_bandwidth_bps: u64,
}

impl OssBdpSnapshot {
    /// Returns `true` once at least `min_ttfb_samples` decoupled TTFB
    /// observations have been collected.
    #[must_use]
    pub const fn is_calibrated(&self, min_ttfb_samples: u64) -> bool {
        self.ttfb_samples >= min_ttfb_samples
    }

    /// Returns the EWMA TTFB rounded to whole milliseconds.
    #[must_use]
    pub const fn ewma_ttfb_ms(&self) -> u64 {
        self.ewma_ttfb_us / 1_000
    }

    /// Returns the estimated Bandwidth-Delay Product (`L * B`) in bytes.
    #[must_use]
    pub const fn bdp_bytes(&self) -> u64 {
        let num = (self.ewma_ttfb_us as u128).saturating_mul(self.ewma_bandwidth_bps as u128);
        let bytes = num / 1_000_000_u128;
        if bytes > u64::MAX as u128 {
            u64::MAX
        } else {
            #[allow(clippy::cast_possible_truncation)]
            {
                bytes as u64
            }
        }
    }

    /// Returns the observational latency tier corresponding to current TTFB.
    #[must_use]
    pub const fn tier(&self) -> OssLatencyTier {
        OssLatencyTier::from_ttfb_ms(self.ewma_ttfb_ms())
    }
}

/// Lock-free atomic EWMA tracker for observed object-store request latency and
/// streaming throughput with strict open-loop small-vs-large decoupling
/// (verified in `formal/ilvm/oss_bdp_estimator.ilvm`).
#[derive(Debug)]
pub struct OssBdpTelemetry {
    samples: AtomicU64,
    ttfb_samples: AtomicU64,
    bw_samples: AtomicU64,
    ewma_ttfb_us: AtomicU64,
    ewma_bandwidth_bps: AtomicU64,
    ttfb_max_sample_bytes: u64,
    bw_min_sample_bytes: u64,
}

impl Default for OssBdpTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

fn update_ewma_atomic(target: &AtomicU64, sample: u64, initialize: bool, min_v: u64, max_v: u64) {
    let clamped = sample.clamp(min_v, max_v);
    let mut cur = target.load(Ordering::Acquire);
    loop {
        let next = if initialize || cur == 0 {
            clamped
        } else {
            (cur.saturating_mul(3).saturating_add(clamped) / 4).clamp(min_v, max_v)
        };
        match target.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }
}

impl OssBdpTelemetry {
    /// Creates an empty telemetry observer (`samples == 0`) using default
    /// small/large decoupling thresholds (`256 KiB` / `512 KiB`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: AtomicU64::new(0),
            ttfb_samples: AtomicU64::new(0),
            bw_samples: AtomicU64::new(0),
            ewma_ttfb_us: AtomicU64::new(0),
            ewma_bandwidth_bps: AtomicU64::new(0),
            ttfb_max_sample_bytes: DEFAULT_BDP_TTFB_MAX_SAMPLE_BYTES,
            bw_min_sample_bytes: DEFAULT_BDP_BW_MIN_SAMPLE_BYTES,
        }
    }

    /// Creates an empty telemetry observer configured from `policy`'s sanitized
    /// sample-size thresholds.
    #[must_use]
    pub fn with_policy(policy: OssBdpPolicy) -> Self {
        let p = policy.sanitized();
        Self {
            samples: AtomicU64::new(0),
            ttfb_samples: AtomicU64::new(0),
            bw_samples: AtomicU64::new(0),
            ewma_ttfb_us: AtomicU64::new(0),
            ewma_bandwidth_bps: AtomicU64::new(0),
            ttfb_max_sample_bytes: p.ttfb_max_sample_bytes,
            bw_min_sample_bytes: p.bw_min_sample_bytes,
        }
    }

    /// Explicitly records a zero-body or header-only TTFB probe (e.g., `HEAD`).
    pub fn record_ttfb_probe(&self, elapsed: Duration) {
        self.record_transfer(0, elapsed);
    }

    /// Records one completed remote transfer of `wire_bytes` that took `elapsed`.
    ///
    /// Uses strictly decoupled open-loop estimation (`1/4` lock-free CAS EWMA):
    /// - Small transfers (`wire_bytes <= ttfb_max_sample_bytes`, default `256 KiB`)
    ///   update ONLY `ewma_ttfb_us` (optionally subtracting tiny known wire
    ///   serialization time once streaming BW is calibrated).
    /// - Large transfers (`wire_bytes >= bw_min_sample_bytes`, default `512 KiB`)
    ///   update ONLY `ewma_bandwidth_bps` and **NEVER** perturb `ewma_ttfb_us`,
    ///   making batch-size-induced TTFB positive feedback impossible.
    pub fn record_transfer(&self, wire_bytes: u64, elapsed: Duration) {
        let elapsed_us = u64::try_from(elapsed.as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        self.samples.fetch_add(1, Ordering::AcqRel);

        if wire_bytes <= self.ttfb_max_sample_bytes {
            let bw_count = self.bw_samples.load(Ordering::Acquire);
            let cur_bps = self.ewma_bandwidth_bps.load(Ordering::Acquire);
            let est_wire_us = if wire_bytes > 0 && bw_count > 0 && cur_bps >= MIN_OBSERVED_BPS {
                u64::try_from(
                    u128::from(wire_bytes).saturating_mul(1_000_000) / u128::from(cur_bps),
                )
                .unwrap_or(u64::MAX)
                .min(elapsed_us / 2)
            } else {
                0
            };
            let sample_ttfb_us = elapsed_us
                .saturating_sub(est_wire_us)
                .clamp(1, MAX_OBSERVED_TTFB_US);
            let prev_ttfb = self.ttfb_samples.fetch_add(1, Ordering::AcqRel);
            update_ewma_atomic(
                &self.ewma_ttfb_us,
                sample_ttfb_us,
                prev_ttfb == 0,
                1,
                MAX_OBSERVED_TTFB_US,
            );
            // Seed conservative streaming BW once TTFB initializes if no large
            // transfer has arrived yet so BDP calculations stay well-formed.
            let _ = self.ewma_bandwidth_bps.compare_exchange(
                0,
                DEFAULT_ASSUMED_STREAM_BPS,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return;
        }

        if wire_bytes >= self.bw_min_sample_bytes {
            let ttfb_count = self.ttfb_samples.load(Ordering::Acquire);
            let net_wire_us = if ttfb_count > 0 {
                let cur_ttfb = self.ewma_ttfb_us.load(Ordering::Acquire);
                let Some(diff) = elapsed_us.checked_sub(cur_ttfb) else {
                    // Faster than EWMA TTFB (jitter outlier): skip BW update.
                    return;
                };
                // Require the wire-serialization share to be distinguishable
                // above TTFB jitter (>= max(1 us, cur_ttfb / 8)).
                if diff < (cur_ttfb / 8).max(1) {
                    return;
                }
                diff
            } else {
                elapsed_us
            };
            let sample_bps = u64::try_from(
                (u128::from(wire_bytes).saturating_mul(1_000_000) / u128::from(net_wire_us))
                    .clamp(u128::from(MIN_OBSERVED_BPS), u128::from(MAX_OBSERVED_BPS)),
            )
            .unwrap_or(MAX_OBSERVED_BPS);
            let prev_bw = self.bw_samples.fetch_add(1, Ordering::AcqRel);
            update_ewma_atomic(
                &self.ewma_bandwidth_bps,
                sample_bps,
                prev_bw == 0,
                MIN_OBSERVED_BPS,
                MAX_OBSERVED_BPS,
            );
        }
    }

    /// Captures a consistent snapshot of the current EWMA telemetry.
    #[must_use]
    pub fn snapshot(&self) -> OssBdpSnapshot {
        OssBdpSnapshot {
            samples: self.samples.load(Ordering::Acquire),
            ttfb_samples: self.ttfb_samples.load(Ordering::Acquire),
            bw_samples: self.bw_samples.load(Ordering::Acquire),
            ewma_ttfb_us: self.ewma_ttfb_us.load(Ordering::Acquire),
            ewma_bandwidth_bps: self.ewma_bandwidth_bps.load(Ordering::Acquire),
        }
    }
}

/// Pure Sans-I/O Pareto policy (`ADR-021`, Issue #145 Phase 1): derives the
/// optimal demand-fault look-ahead chunk count `k*` from observed OSS TTFB
/// (`ewma_ttfb_ms`) and streaming bandwidth (`ewma_bandwidth_bps`).
///
/// Strictly continuous, Lipschitz-smooth, and monotone (zero discrete tier
/// cliff jumps):
/// `k* = clamp(floor(0.5 * L * clamp(B, 20 MB/s, 120 MB/s) / chunk_wire_bytes), min_chunks..=max_chunks)`.
#[must_use]
pub fn compute_adaptive_lookahead_chunks(
    ewma_ttfb_ms: u64,
    ewma_bandwidth_bps: u64,
    chunk_wire_bytes: u64,
    min_chunks: usize,
    max_chunks: usize,
) -> usize {
    if max_chunks == 0 {
        return 0;
    }
    let min_c = min_chunks.min(max_chunks);
    let wire = chunk_wire_bytes.max(16 * 1024);
    let bps = ewma_bandwidth_bps.clamp(MIN_BDP_EFF_BPS, MAX_BDP_SPECULATION_BPS);

    // Compute `0.5 * L * B_eff / chunk_wire_bytes` using overflow-safe u128 math.
    let half_bdp_bytes = u128::from(ewma_ttfb_ms).saturating_mul(u128::from(bps)) / 2_000_u128;
    let raw_chunks = usize::try_from(half_bdp_bytes / u128::from(wire)).unwrap_or(max_chunks);
    raw_chunks.clamp(min_c, max_chunks)
}

/// Pure Sans-I/O Pareto policy (`ADR-021`, Issue #145 Phase 1): derives the
/// optimal coalesced pack target byte size (`1.5 * L * clamp(B, 20 MB/s, 120 MB/s)`)
/// smoothly clamped to `[min_bytes, max_bytes]` with zero discrete tier cliffs.
#[must_use]
pub fn compute_adaptive_pack_target_bytes(
    ewma_ttfb_ms: u64,
    ewma_bandwidth_bps: u64,
    min_bytes: u64,
    max_bytes: u64,
) -> u64 {
    let min_b = min_bytes.min(max_bytes);
    let bps = ewma_bandwidth_bps.clamp(MIN_BDP_EFF_BPS, MAX_BDP_SPECULATION_BPS);
    let bdp_150pct = u128::from(ewma_ttfb_ms)
        .saturating_mul(u128::from(bps))
        .saturating_mul(3_u128)
        / 2_000_u128;
    u64::try_from(bdp_150pct)
        .unwrap_or(max_bytes)
        .clamp(min_b, max_bytes)
}

/// Pure Sans-I/O Linux `mm/readahead.c`-isomorphic sequentiality detector and
/// exponential ramp controller bounded by the OSS BDP look-ahead ceiling
/// (`ADR-021`, formally verified in `formal/ilvm/demand_readahead_bdp.ilvm`).
///
/// Replaces ad-hoc `if has_working_set && is_prefetch_active()` special cases
/// with one unified policy:
/// - **Start-of-file (`chunk_idx == 0`)**: grants an initial bounded sequential
///   window `min(4, bdp_ceiling)` (Linux `ondemand_readahead` `index == 0` rule).
/// - **Random jump (`chunk_idx > 0 && Some(chunk_idx) != expected_next_chunk`)**:
///   resets `ramp_level = 0` and returns `0` look-ahead (fetches ONLY the single
///   faulted chunk — zero wasted read amplification, zero contention with
///   directed working-set replay).
/// - **Sequential continuation (`Some(chunk_idx) == expected_next_chunk`)**:
///   exponentially ramps `2 -> 4 -> 8 -> 16 -> 32` clamped to `bdp_ceiling`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DemandReadaheadState {
    expected_next_chunk: Option<usize>,
    ramp_level: u8,
}

impl DemandReadaheadState {
    /// Creates a fresh cold readahead state (`expected_next_chunk = None`, `ramp_level = 0`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            expected_next_chunk: None,
            ramp_level: 0,
        }
    }

    /// Computes the look-ahead chunk count for a demand miss at `chunk_idx`
    /// given the OSS BDP ceiling `bdp_ceiling`, updating internal ramp state.
    #[must_use]
    pub fn on_demand_miss(&mut self, chunk_idx: usize, bdp_ceiling: usize) -> usize {
        if bdp_ceiling == 0 {
            self.ramp_level = 0;
            return 0;
        }
        if chunk_idx == 0 {
            self.ramp_level = 1;
            return 4.min(bdp_ceiling);
        }
        if self.expected_next_chunk == Some(chunk_idx) {
            let next_level = self.ramp_level.saturating_add(1).min(5);
            self.ramp_level = next_level;
            let raw_window = 1_usize << next_level;
            raw_window.min(bdp_ceiling)
        } else {
            self.ramp_level = 0;
            0
        }
    }

    /// Records the first non-zero chunk immediately following the just-claimed
    /// demand batch so the next contiguous fault is recognized as sequential.
    pub fn record_batch_end(&mut self, next_non_zero_chunk: Option<usize>) {
        self.expected_next_chunk = next_non_zero_chunk;
    }

    /// Returns the current sequential ramp level (`0` = cold/random, `1..=5` = sequential).
    #[must_use]
    pub const fn ramp_level(&self) -> u8 {
        self.ramp_level
    }

    /// Returns the next chunk index expected to continue a sequential run.
    #[must_use]
    pub const fn expected_next_chunk(&self) -> Option<usize> {
        self.expected_next_chunk
    }
}

/// Thread-safe wrapper around [`DemandReadaheadState`] for concurrent demand
/// fault dispatch inside `LazyChunkedMemory`.
#[derive(Debug, Default)]
pub struct DemandReadaheadTracker {
    state: Mutex<DemandReadaheadState>,
}

impl DemandReadaheadTracker {
    /// Creates a new tracker in cold state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(DemandReadaheadState::new()),
        }
    }

    /// Evaluates the look-ahead window for a miss at `chunk_idx` under `bdp_ceiling`.
    #[must_use]
    pub fn on_demand_miss(&self, chunk_idx: usize, bdp_ceiling: usize) -> usize {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.on_demand_miss(chunk_idx, bdp_ceiling)
    }

    /// Advances the expected next non-zero chunk after claiming a demand batch.
    pub fn record_batch_end(&self, next_non_zero_chunk: Option<usize>) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.record_batch_end(next_non_zero_chunk);
    }

    /// Returns a point-in-time snapshot of the pure [`DemandReadaheadState`].
    #[must_use]
    pub fn snapshot(&self) -> DemandReadaheadState {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Configuration for optional read-only Edge CDN acceleration (`ADR-021`).
///
/// Designed for immutable content-addressed CAS blobs (`blobs/sha256/...`)
/// backed by a Cloudflare R2 Custom Domain (`$0` egress, `$0` Class B on HIT)
/// or CloudFront/GCS CDN. Every full read is SHA-256 verified fail-closed, and
/// any miss, error, or checksum mismatch transparently falls back to the
/// authoritative inner [`ObjectStore`].
#[derive(Clone, Debug)]
pub struct CdnReadConfig {
    /// Base HTTP/HTTPS URL serving immutable keys (e.g. `https://cache.openma.dev`).
    pub base_url: String,
    /// Optional Bearer token for private Worker-authenticated R2 custom domains.
    pub auth_token: Option<String>,
    /// Optional custom `rustls` client configuration for `https://` CDN endpoints.
    pub tls_client_config: Option<Arc<ClientConfig>>,
    /// TCP connect timeout per CDN attempt.
    pub connect_timeout: Duration,
    /// Socket read/write timeout per CDN attempt.
    pub read_timeout: Duration,
}

impl CdnReadConfig {
    /// Creates a new CDN read configuration with conservative timeouts.
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            auth_token: None,
            tls_client_config: None,
            connect_timeout: DEFAULT_CDN_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_CDN_READ_TIMEOUT,
        }
    }

    /// Configures an optional Bearer token for Worker-authenticated private CDN reads.
    #[must_use]
    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        self.auth_token = Some(token.into());
        self
    }

    /// Configures a custom `rustls` [`ClientConfig`] for `https://` endpoints.
    #[must_use]
    pub fn with_tls_client_config(mut self, config: Arc<ClientConfig>) -> Self {
        self.tls_client_config = Some(config);
        self
    }
}

/// Atomic telemetry snapshot for [`CdnReadThroughObjectStore`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CdnReadStatsSnapshot {
    pub full_hits: u64,
    pub range_hits: u64,
    pub fallbacks: u64,
    pub tamper_rejections: u64,
    pub cdn_bytes_served: u64,
    /// Number of CDN requests served over a reused HTTP/1.1 Keep-Alive connection.
    pub pool_reuses: u64,
}

#[derive(Debug, Default)]
struct CdnReadStats {
    full_hits: AtomicU64,
    range_hits: AtomicU64,
    fallbacks: AtomicU64,
    tamper_rejections: AtomicU64,
    cdn_bytes_served: AtomicU64,
    pool_reuses: AtomicU64,
}

impl CdnReadStats {
    fn snapshot(&self) -> CdnReadStatsSnapshot {
        CdnReadStatsSnapshot {
            full_hits: self.full_hits.load(Ordering::Relaxed),
            range_hits: self.range_hits.load(Ordering::Relaxed),
            fallbacks: self.fallbacks.load(Ordering::Relaxed),
            tamper_rejections: self.tamper_rejections.load(Ordering::Relaxed),
            cdn_bytes_served: self.cdn_bytes_served.load(Ordering::Relaxed),
            pool_reuses: self.pool_reuses.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Debug)]
struct ParsedCdnEndpoint {
    is_https: bool,
    host: String,
    port: u16,
    base_path: String,
    host_header: String,
}

struct PooledCdnConn {
    reader: BufReader<CdnStream>,
    idle_since: Instant,
}

/// Read-only Edge CDN accelerator wrapping any authoritative [`ObjectStore`].
///
/// Only intercepts immutable CAS blob reads (`blobs/...`). Mutable keys
/// (`manifests/...`, `pending/...`, `rootfs-chunks/...`), writes (`put*`),
/// deletions (`delete*`), and listings always bypass the CDN and hit `inner`
/// directly. Maintains a bounded HTTP/1.1 Keep-Alive connection pool to avoid
/// per-request TCP/TLS handshake overhead on repeated Range-GETs.
pub struct CdnReadThroughObjectStore<S: ObjectStore> {
    inner: S,
    config: CdnReadConfig,
    endpoint: Option<ParsedCdnEndpoint>,
    pool: Mutex<Vec<PooledCdnConn>>,
    stats: CdnReadStats,
}

impl<S: ObjectStore> std::fmt::Debug for CdnReadThroughObjectStore<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdnReadThroughObjectStore")
            .field("inner", &self.inner)
            .field("config", &self.config)
            .field("stats", &self.stats.snapshot())
            .finish_non_exhaustive()
    }
}

impl<S: ObjectStore> CdnReadThroughObjectStore<S> {
    /// Wraps `inner` with an optional read-only Edge CDN accelerator.
    #[must_use]
    pub fn new(inner: S, config: CdnReadConfig) -> Self {
        let endpoint = Self::parse_endpoint_str(&config.base_url);
        Self {
            inner,
            config,
            endpoint,
            pool: Mutex::new(Vec::new()),
            stats: CdnReadStats::default(),
        }
    }

    /// Returns a reference to the wrapped authoritative [`ObjectStore`].
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }

    /// Returns a point-in-time snapshot of CDN hit/fallback/tamper counters.
    #[must_use]
    pub fn stats(&self) -> CdnReadStatsSnapshot {
        self.stats.snapshot()
    }

    fn is_immutable_blob_key(key: &str) -> bool {
        key.starts_with("blobs/") || key.contains("/blobs/")
    }

    fn expected_sha256_from_key(key: &str) -> Option<&str> {
        let leaf = key.rsplit('/').next()?;
        let hex = leaf.strip_suffix(".zst").unwrap_or(leaf);
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            // Only verify raw (uncompressed) keys against raw SHA-256 directly;
            // `.zst` transport blobs are verified by the outer `CompressedObjectStore`
            // / `ObjectArtifactBackend` layer after decompression.
            if Path::new(leaf)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("zst"))
            {
                None
            } else {
                Some(hex)
            }
        } else {
            None
        }
    }

    fn parse_endpoint_str(raw_url: &str) -> Option<ParsedCdnEndpoint> {
        let raw = raw_url.trim();
        let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
            (true, r)
        } else {
            let r = raw.strip_prefix("http://")?;
            (false, r)
        };
        let (host_port, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
            None => (rest, String::new()),
        };
        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = if let Some(stripped) = host_port.strip_prefix('[') {
            let end_bracket = stripped.find(']')?;
            let h = stripped[..end_bracket].to_owned();
            let after = &stripped[end_bracket + 1..];
            let p = if let Some(p_str) = after.strip_prefix(':') {
                p_str.parse::<u16>().ok()?
            } else {
                default_port
            };
            (h, p)
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            (h.to_owned(), p_str.parse::<u16>().ok()?)
        } else {
            (host_port.to_owned(), default_port)
        };
        if host.is_empty() {
            return None;
        }
        let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        Some(ParsedCdnEndpoint {
            is_https,
            host,
            port,
            base_path,
            host_header,
        })
    }

    fn open_stream(&self, ep: &ParsedCdnEndpoint) -> io::Result<BufReader<CdnStream>> {
        let addr = (ep.host.as_str(), ep.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "CDN DNS resolution empty"))?;
        let tcp = TcpStream::connect_timeout(&addr, self.config.connect_timeout)?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(self.config.read_timeout))?;
        tcp.set_write_timeout(Some(self.config.read_timeout))?;
        let stream = if ep.is_https {
            let tls_cfg = self.config.tls_client_config.clone().ok_or_else(|| {
                io::Error::other("https CDN endpoint requires tls_client_config on CdnReadConfig")
            })?;
            let server_name = ServerName::try_from(ep.host.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let conn = ClientConnection::new(tls_cfg, server_name)
                .map_err(|e| io::Error::other(e.to_string()))?;
            CdnStream::Tls(Box::new(StreamOwned::new(conn, tcp)))
        } else {
            CdnStream::Plain(tcp)
        };
        Ok(BufReader::new(stream))
    }

    fn take_pooled_conn(&self) -> Option<BufReader<CdnStream>> {
        let now = Instant::now();
        let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        while let Some(entry) = pool.pop() {
            if now.duration_since(entry.idle_since) <= CDN_POOL_IDLE_TTL {
                return Some(entry.reader);
            }
        }
        None
    }

    fn return_pooled_conn(&self, reader: BufReader<CdnStream>) {
        // Only pool clean connections whose internal read buffer has no leftover bytes.
        if !reader.buffer().is_empty() {
            return;
        }
        let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        if pool.len() < MAX_CDN_POOL_CONNS {
            pool.push(PooledCdnConn {
                reader,
                idle_since: Instant::now(),
            });
        }
    }

    fn send_http_get_on(
        mut reader: BufReader<CdnStream>,
        req_bytes: &[u8],
    ) -> Result<(u16, Option<u64>, bool, BufReader<CdnStream>), String> {
        reader
            .get_mut()
            .write_all(req_bytes)
            .map_err(|e| e.to_string())?;
        reader.get_mut().flush().map_err(|e| e.to_string())?;

        let mut status_line = String::new();
        let status_n = reader
            .read_line(&mut status_line)
            .map_err(|e| e.to_string())?;
        if status_n == 0 {
            return Err("CDN closed connection before status line".to_owned());
        }
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed CDN status line: {status_line:?}"))?;

        let mut header_bytes = status_line.len();
        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        let mut server_close = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            header_bytes = header_bytes.saturating_add(n);
            if header_bytes > MAX_CDN_HEADER_BYTES {
                return Err("CDN response headers exceeded limit".to_owned());
            }
            if let Some((name, val)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("content-length") {
                    content_length = val.trim().parse::<u64>().ok();
                } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                } else if name.trim().eq_ignore_ascii_case("connection")
                    && val.to_ascii_lowercase().contains("close")
                {
                    server_close = true;
                }
            }
        }
        if chunked {
            return Err(
                "chunked CDN transfer-encoding falls back to authoritative store".to_owned(),
            );
        }
        Ok((status, content_length, server_close, reader))
    }

    fn http_get_raw(
        &self,
        key: &str,
        range: Option<(u64, u64)>,
    ) -> Result<(u16, Option<u64>, bool, BufReader<CdnStream>), String> {
        let ep = self
            .endpoint
            .as_ref()
            .ok_or_else(|| "invalid CDN base_url".to_owned())?;
        let req_path = format!("{}/{}", ep.base_path, key.trim_start_matches('/'));
        let mut req = format!(
            "GET {req_path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nUser-Agent: mabox-storage-cdn/1.0\r\n",
            ep.host_header
        );
        if let Some((start, end_inclusive)) = range {
            let _ = write!(req, "Range: bytes={start}-{end_inclusive}\r\n");
        }
        if let Some(tok) = &self.config.auth_token {
            let _ = write!(req, "Authorization: Bearer {tok}\r\n");
        }
        req.push_str("\r\n");

        // Try reusing a pooled Keep-Alive connection first; if stale/closed by peer,
        // transparently retry once on a fresh TCP/TLS connection.
        if let Some(pooled) = self.take_pooled_conn()
            && let Ok(resp) = Self::send_http_get_on(pooled, req.as_bytes())
        {
            self.stats.pool_reuses.fetch_add(1, Ordering::Relaxed);
            return Ok(resp);
        }
        let fresh = self.open_stream(ep).map_err(|e| e.to_string())?;
        Self::send_http_get_on(fresh, req.as_bytes())
    }

    fn try_cdn_get_file(&self, key: &str, destination: &Path) -> Result<u64, (String, bool)> {
        let (status, content_len, server_close, mut reader) =
            self.http_get_raw(key, None).map_err(|e| (e, false))?;
        if status != 200 {
            return Err((format!("CDN GET returned HTTP {status}"), false));
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| (e.to_string(), false))?;
        }
        let temp = temp_sibling(destination);
        let mut file = File::create(&temp).map_err(|e| (e.to_string(), false))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; CDN_COPY_BUF_BYTES];
        let mut written = 0_u64;
        let mut read_body = |src: &mut dyn Read| -> Result<(), (String, bool)> {
            loop {
                match src.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(err) = file.write_all(&buf[..n]) {
                            let _ = fs::remove_file(&temp);
                            return Err((err.to_string(), false));
                        }
                        hasher.update(&buf[..n]);
                        written = written.saturating_add(n as u64);
                    }
                    Err(err) => {
                        let _ = fs::remove_file(&temp);
                        return Err((err.to_string(), false));
                    }
                }
            }
            Ok(())
        };
        if let Some(expected_len) = content_len {
            let mut limited = reader.by_ref().take(expected_len);
            read_body(&mut limited)?;
            if written != expected_len {
                let _ = fs::remove_file(&temp);
                return Err((
                    format!("CDN truncated response: got {written}, expected {expected_len}"),
                    false,
                ));
            }
        } else {
            read_body(&mut reader)?;
        }
        if let Some(expected_hex) = Self::expected_sha256_from_key(key) {
            let actual_hex = hex_encode(&hasher.finalize());
            if !actual_hex.eq_ignore_ascii_case(expected_hex) {
                let _ = fs::remove_file(&temp);
                return Err((
                    format!(
                        "CDN SHA-256 mismatch for {key}: expected {expected_hex}, got {actual_hex}"
                    ),
                    true,
                ));
            }
        }
        file.sync_all().map_err(|e| {
            let _ = fs::remove_file(&temp);
            (e.to_string(), false)
        })?;
        fs::rename(&temp, destination).map_err(|e| {
            let _ = fs::remove_file(&temp);
            (e.to_string(), false)
        })?;
        if !server_close && content_len.is_some() {
            self.return_pooled_conn(reader);
        }
        Ok(written)
    }

    fn try_cdn_get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, String> {
        let end_inclusive = offset
            .checked_add(length - 1)
            .ok_or_else(|| "CDN range overflow".to_owned())?;
        let expected_len =
            usize::try_from(length).map_err(|_| "CDN range exceeds usize".to_owned())?;
        let (status, content_len, server_close, mut reader) =
            self.http_get_raw(key, Some((offset, end_inclusive)))?;
        if status != 206 {
            return Err(format!(
                "CDN Range-GET returned HTTP {status} (expected 206)"
            ));
        }
        if let Some(len) = content_len
            && len != length
        {
            return Err(format!(
                "CDN Range-GET Content-Length mismatch: got {len}, expected {length}"
            ));
        }
        let mut out = vec![0_u8; expected_len];
        reader
            .read_exact(&mut out)
            .map_err(|e| format!("CDN Range-GET read_exact failed: {e}"))?;
        if !server_close && content_len == Some(length) {
            self.return_pooled_conn(reader);
        }
        Ok(out)
    }
}

enum CdnStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for CdnStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for CdnStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

impl<S: ObjectStore> ObjectStore for CdnReadThroughObjectStore<S> {
    fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
        self.inner.put(key, source)
    }

    fn contains(&self, key: &str) -> Result<bool, StorageError> {
        self.inner.contains(key)
    }

    fn put_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
        self.inner.put_if_absent(key, source)
    }

    fn put_raw_if_absent(&self, key: &str, source: &Path) -> Result<bool, StorageError> {
        self.inner.put_raw_if_absent(key, source)
    }

    fn supports_streaming_put(&self) -> bool {
        self.inner.supports_streaming_put()
    }

    fn put_reader(&self, key: &str, reader: Box<dyn Read + Send>) -> Result<u64, StorageError> {
        self.inner.put_reader(key, reader)
    }

    fn supports_range_get(&self) -> bool {
        self.inner.supports_range_get()
    }

    fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
        if Self::is_immutable_blob_key(key) {
            match self.try_cdn_get_file(key, destination) {
                Ok(bytes) => {
                    self.stats.full_hits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .cdn_bytes_served
                        .fetch_add(bytes, Ordering::Relaxed);
                    return Ok(bytes);
                }
                Err((_, is_tamper)) => {
                    if is_tamper {
                        self.stats.tamper_rejections.fetch_add(1, Ordering::Relaxed);
                    }
                    self.stats.fallbacks.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.inner.get(key, destination)
    }

    fn get_to_writer(
        &self,
        key: &str,
        writer: &mut (dyn std::io::Write + Send),
    ) -> Result<u64, StorageError> {
        if Self::is_immutable_blob_key(key) {
            let temporary = std::env::temp_dir().join(format!(
                "mabox-cdn-stream-{}-{}",
                std::process::id(),
                crate::TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            match self.try_cdn_get_file(key, &temporary) {
                Ok(bytes) => {
                    self.stats.full_hits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .cdn_bytes_served
                        .fetch_add(bytes, Ordering::Relaxed);
                    let res = (|| {
                        let mut input =
                            std::fs::File::open(&temporary).map_err(StorageError::Io)?;
                        let copied = std::io::copy(&mut input, writer).map_err(StorageError::Io)?;
                        Ok(copied)
                    })();
                    let _ = std::fs::remove_file(&temporary);
                    return res;
                }
                Err((_, is_tamper)) => {
                    let _ = std::fs::remove_file(&temporary);
                    if is_tamper {
                        self.stats.tamper_rejections.fetch_add(1, Ordering::Relaxed);
                    }
                    self.stats.fallbacks.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.inner.get_to_writer(key, writer)
    }

    fn get_and_hash(&self, key: &str, destination: &Path) -> Result<crate::BlobRef, StorageError> {
        if Self::is_immutable_blob_key(key) {
            match self.try_cdn_get_file(key, destination) {
                Ok(bytes) => {
                    self.stats.full_hits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .cdn_bytes_served
                        .fetch_add(bytes, Ordering::Relaxed);
                    return crate::file_blob_ref(destination);
                }
                Err((_, is_tamper)) => {
                    if is_tamper {
                        self.stats.tamper_rejections.fetch_add(1, Ordering::Relaxed);
                    }
                    self.stats.fallbacks.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.inner.get_and_hash(key, destination)
    }

    fn get_range(&self, key: &str, offset: u64, length: u64) -> Result<Vec<u8>, StorageError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        if Self::is_immutable_blob_key(key) {
            match self.try_cdn_get_range(key, offset, length) {
                Ok(bytes) => {
                    self.stats.range_hits.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .cdn_bytes_served
                        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    return Ok(bytes);
                }
                Err(_) => {
                    self.stats.fallbacks.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        self.inner.get_range(key, offset, length)
    }

    fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.inner.delete(key)
    }

    fn delete_batch(&self, keys: &[String]) -> Result<usize, StorageError> {
        self.inner.delete_batch(keys)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        self.inner.list(prefix)
    }

    fn list_with_metadata(&self, prefix: &str) -> Result<Vec<ObjectMetaEntry>, StorageError> {
        self.inner.list_with_metadata(prefix)
    }

    fn precompressed_minimum_bytes(&self) -> Option<u64> {
        self.inner.precompressed_minimum_bytes()
    }

    fn precompressed_level(&self) -> i32 {
        self.inner.precompressed_level()
    }

    fn put_precompressed(
        &self,
        key: &str,
        raw_source: &Path,
        prepared_source: Option<&Path>,
        precompression_attempted: bool,
        raw_bytes: u64,
    ) -> Result<u64, StorageError> {
        self.inner.put_precompressed(
            key,
            raw_source,
            prepared_source,
            precompression_attempted,
            raw_bytes,
        )
    }

    fn put_precompressed_if_absent(
        &self,
        key: &str,
        raw_source: &Path,
        prepared_source: Option<&Path>,
        precompression_attempted: bool,
        raw_bytes: u64,
    ) -> Result<bool, StorageError> {
        self.inner.put_precompressed_if_absent(
            key,
            raw_source,
            prepared_source,
            precompression_attempted,
            raw_bytes,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FilesystemObjectStore;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn bdp_adaptive_lookahead_and_pack_target_track_oss_tiers() {
        // S3 Express One Zone (2 ms TTFB, 1 GB/s): tight window (2..=4 chunks), small pack
        let express_k =
            compute_adaptive_lookahead_chunks(2, 1_000_000_000, DEFAULT_WIRE_CHUNK_BYTES, 2, 32);
        assert!(
            (2..=4).contains(&express_k),
            "S3 Express lookahead should stay tight: got {express_k}"
        );
        let express_pack = compute_adaptive_pack_target_bytes(
            2,
            1_000_000_000,
            DEFAULT_MIN_ADAPTIVE_PACK_BYTES,
            DEFAULT_MAX_ADAPTIVE_PACK_BYTES,
        );
        assert!(
            express_pack <= 4 * 1024 * 1024,
            "S3 Express pack target should stay small: {express_pack}"
        );

        // Standard AWS S3 / GCS (25 ms TTFB, 400 MB/s): moderate window
        let std_k =
            compute_adaptive_lookahead_chunks(25, 400_000_000, DEFAULT_WIRE_CHUNK_BYTES, 2, 16);
        assert!(
            (8..=16).contains(&std_k),
            "Standard S3 lookahead should be moderate: got {std_k}"
        );

        // Cloudflare R2 (160 ms TTFB, 50 MB/s): aggressive coalescing up to ceiling
        let r2_k =
            compute_adaptive_lookahead_chunks(160, 50_000_000, DEFAULT_WIRE_CHUNK_BYTES, 2, 32);
        assert!(
            r2_k >= 16,
            "High-TTFB R2 lookahead should coalesce aggressively: got {r2_k}"
        );
        let r2_pack = compute_adaptive_pack_target_bytes(
            160,
            50_000_000,
            DEFAULT_MIN_ADAPTIVE_PACK_BYTES,
            DEFAULT_MAX_ADAPTIVE_PACK_BYTES,
        );
        assert!(
            r2_pack >= 8 * 1024 * 1024,
            "High-TTFB R2 pack target should absorb TTFB: got {r2_pack}"
        );
    }

    #[test]
    fn telemetry_ewma_converges_without_locks() {
        let t = OssBdpTelemetry::new();
        assert_eq!(t.snapshot().samples, 0);
        assert_eq!(t.snapshot().ttfb_samples, 0);
        for _ in 0..8 {
            // Simulate 160 ms R2 fetch of 200 KiB
            t.record_transfer(200 * 1024, Duration::from_millis(160));
        }
        let snap = t.snapshot();
        assert_eq!(snap.samples, 8);
        assert_eq!(snap.ttfb_samples, 8);
        assert_eq!(snap.bw_samples, 0);
        assert_eq!(snap.tier(), OssLatencyTier::HighLatencyCloud);
        assert!(snap.ewma_ttfb_ms() >= 100);
    }

    #[test]
    fn decoupled_bdp_has_zero_positive_feedback_on_large_transfers_and_accepts_slow_r2_bw() {
        // 1. S3 Express (true L = 2 ms, B = 200 MB/s):
        //    First 2 small transfers calibrate TTFB (~2 ms). Then 32 huge 16 MiB
        //    transfers taking 82 ms MUST NEVER drag `ewma_ttfb_us` upward!
        let express = OssBdpTelemetry::new();
        express.record_transfer(64 * 1024, Duration::from_millis(2));
        express.record_transfer(64 * 1024, Duration::from_millis(2));
        for _ in 0..32 {
            express.record_transfer(16 * 1024 * 1024, Duration::from_millis(82));
        }
        let esnap = express.snapshot();
        assert_eq!(esnap.ttfb_samples, 2);
        assert_eq!(esnap.bw_samples, 32);
        assert_eq!(esnap.ewma_ttfb_ms(), 2);
        assert_eq!(esnap.tier(), OssLatencyTier::UltraFastExpress);
        assert!(
            (180_000_000..=230_000_000).contains(&esnap.ewma_bandwidth_bps),
            "S3 Express streaming BW should converge near ~209 MB/s, got {}",
            esnap.ewma_bandwidth_bps
        );
        let express_k = OssBdpPolicy::default().effective_lookahead_ceiling(
            &esnap,
            32,
            DEFAULT_WIRE_CHUNK_BYTES,
        );
        assert!(
            express_k <= 4,
            "S3 Express lookahead must remain tight after 16 MiB transfers, got {express_k}"
        );

        // 2. Real Vultr + R2 regime (true L = 53 ms, B = 23.3 MB/s):
        //    Slow BW (< 50 MB/s) MUST be learned faithfully without magic rejection,
        //    and fast jitter outliers (< ewma_ttfb) MUST be skipped cleanly.
        let r2 = OssBdpTelemetry::new();
        r2.record_ttfb_probe(Duration::from_millis(53));
        r2.record_ttfb_probe(Duration::from_millis(53));
        for _ in 0..16 {
            // 2 MiB at 23.3 MB/s = ~90 ms wire + 53 ms TTFB = 143 ms total
            r2.record_transfer(2 * 1024 * 1024, Duration::from_millis(143));
        }
        let before_outlier = r2.snapshot();
        assert_eq!(before_outlier.ttfb_samples, 2);
        assert_eq!(before_outlier.bw_samples, 16);
        assert_eq!(before_outlier.ewma_ttfb_ms(), 53);
        assert!(
            (20_000_000..=27_000_000).contains(&before_outlier.ewma_bandwidth_bps),
            "Real R2 23.3 MB/s BW must be learned faithfully, got {}",
            before_outlier.ewma_bandwidth_bps
        );

        // Fast outlier below EWMA TTFB must not corrupt BW.
        r2.record_transfer(2 * 1024 * 1024, Duration::from_millis(40));
        let after_outlier = r2.snapshot();
        assert_eq!(after_outlier.bw_samples, before_outlier.bw_samples);
        assert_eq!(
            after_outlier.ewma_bandwidth_bps,
            before_outlier.ewma_bandwidth_bps
        );
    }

    #[test]
    fn adaptive_bdp_curves_are_smooth_monotone_and_clamped_on_extremes() {
        // Verify zero cliff jumps across 9->10 ms and 79->80 ms (Lipschitz smooth + monotone).
        for bps in [23_300_000_u64, 50_000_000, 120_000_000, 1_000_000_000] {
            let mut prev_k = 0_usize;
            let mut prev_pack = 0_u64;
            for ttfb_ms in 0..=200_u64 {
                let k = compute_adaptive_lookahead_chunks(
                    ttfb_ms,
                    bps,
                    DEFAULT_WIRE_CHUNK_BYTES,
                    2,
                    32,
                );
                let pack = compute_adaptive_pack_target_bytes(
                    ttfb_ms,
                    bps,
                    DEFAULT_MIN_ADAPTIVE_PACK_BYTES,
                    DEFAULT_MAX_ADAPTIVE_PACK_BYTES,
                );
                assert!((2..=32).contains(&k));
                assert!(
                    (DEFAULT_MIN_ADAPTIVE_PACK_BYTES..=DEFAULT_MAX_ADAPTIVE_PACK_BYTES)
                        .contains(&pack)
                );
                if ttfb_ms > 0 {
                    assert!(
                        k >= prev_k,
                        "lookahead must be monotone at ttfb={ttfb_ms}ms"
                    );
                    assert!(
                        k - prev_k <= 1,
                        "lookahead must have no cliff jump at ttfb={ttfb_ms}ms: {prev_k} -> {k}"
                    );
                    assert!(
                        pack >= prev_pack,
                        "pack target must be monotone at ttfb={ttfb_ms}ms"
                    );
                    assert!(
                        pack - prev_pack <= 200_000,
                        "pack target must have no cliff jump at ttfb={ttfb_ms}ms: {prev_pack} -> {pack}"
                    );
                }
                prev_k = k;
                prev_pack = pack;
            }
        }

        // Extreme values: 0, 1, u64::MAX must never panic or escape bounds.
        assert_eq!(compute_adaptive_lookahead_chunks(0, 0, 0, 2, 32), 2);
        assert_eq!(
            compute_adaptive_lookahead_chunks(u64::MAX, u64::MAX, 0, 2, 32),
            32
        );
        assert_eq!(compute_adaptive_lookahead_chunks(100, 100, 100, 2, 0), 0);
        assert_eq!(
            compute_adaptive_pack_target_bytes(0, 0, DEFAULT_MIN_ADAPTIVE_PACK_BYTES, 16 << 20),
            DEFAULT_MIN_ADAPTIVE_PACK_BYTES
        );
        assert_eq!(
            compute_adaptive_pack_target_bytes(
                u64::MAX,
                u64::MAX,
                DEFAULT_MIN_ADAPTIVE_PACK_BYTES,
                16 << 20
            ),
            16 << 20
        );

        let extreme_tel = OssBdpTelemetry::new();
        extreme_tel.record_transfer(0, Duration::ZERO);
        extreme_tel.record_transfer(1, Duration::from_secs(3600));
        extreme_tel.record_transfer(u64::MAX, Duration::from_secs(3600));
        let snap = extreme_tel.snapshot();
        assert!(snap.ewma_ttfb_us <= MAX_OBSERVED_TTFB_US);
        assert!((MIN_OBSERVED_BPS..=MAX_OBSERVED_BPS).contains(&snap.ewma_bandwidth_bps));
    }

    #[test]
    fn bdp_policy_config_serde_validation_sanitization_and_off_lock() {
        // Omitted-by-default JSON deserializes cleanly to defaults.
        let from_empty: OssBdpPolicy = serde_json::from_str("{}").expect("empty serde default");
        assert_eq!(from_empty, OssBdpPolicy::default());
        assert!(from_empty.validate().is_ok());

        // Invalid / inverted / extreme configs fail closed on validate(), and sanitize cleanly.
        let broken = OssBdpPolicy {
            auto_bdp: true,
            min_lookahead_chunks: 40,
            max_lookahead_chunks: 999,
            min_pack_bytes: 100 * 1024 * 1024,
            max_pack_bytes: 1024,
            ttfb_max_sample_bytes: 4 * 1024 * 1024,
            bw_min_sample_bytes: 8 * 1024,
            min_ttfb_samples: 0,
        };
        assert!(broken.validate().is_err());
        let fixed = broken.sanitized();
        assert!(fixed.validate().is_ok());
        assert!(fixed.min_lookahead_chunks <= fixed.max_lookahead_chunks);
        assert!(fixed.min_pack_bytes <= fixed.max_pack_bytes);
        assert!(fixed.ttfb_max_sample_bytes <= fixed.bw_min_sample_bytes);

        // Disabled policy strictly pins lookahead and pack target to static caps.
        let express_snap = OssBdpSnapshot {
            samples: 10,
            ttfb_samples: 5,
            bw_samples: 5,
            ewma_ttfb_us: 2_000,
            ewma_bandwidth_bps: 200_000_000,
        };
        let off = OssBdpPolicy::disabled();
        assert_eq!(
            off.effective_lookahead_ceiling(&express_snap, 16, DEFAULT_WIRE_CHUNK_BYTES),
            16
        );
        assert_eq!(
            off.effective_pack_target_bytes(&express_snap, 16 * 1024 * 1024),
            16 * 1024 * 1024
        );

        // Custom sweep bounds are honored strictly.
        let custom = OssBdpPolicy {
            auto_bdp: true,
            min_lookahead_chunks: 5,
            max_lookahead_chunks: 9,
            min_pack_bytes: 3 * 1024 * 1024,
            max_pack_bytes: 6 * 1024 * 1024,
            ..OssBdpPolicy::default()
        };
        assert!(custom.validate().is_ok());
        assert_eq!(
            custom.effective_lookahead_ceiling(&express_snap, 32, DEFAULT_WIRE_CHUNK_BYTES),
            5
        );
        assert_eq!(
            custom.effective_pack_target_bytes(&express_snap, 16 * 1024 * 1024),
            3 * 1024 * 1024
        );
    }

    #[test]
    fn demand_readahead_state_matches_linux_sequential_ramp_and_random_reset() {
        let mut ra = DemandReadaheadState::new();

        // Start-of-file (`chunk 0`) gets initial sequential window min(4, ceiling).
        assert_eq!(ra.on_demand_miss(0, 16), 4);
        assert_eq!(ra.ramp_level(), 1);
        ra.record_batch_end(Some(5));

        // Random jump to chunk 50 resets ramp to 0 and issues ZERO look-ahead!
        assert_eq!(ra.on_demand_miss(50, 16), 0);
        assert_eq!(ra.ramp_level(), 0);
        ra.record_batch_end(Some(51));

        // Sequential continuation ramps exponentially: 2 -> 4 -> 8 -> 16 (R2 ceiling).
        assert_eq!(ra.on_demand_miss(51, 16), 2);
        ra.record_batch_end(Some(54));
        assert_eq!(ra.on_demand_miss(54, 16), 4);
        ra.record_batch_end(Some(59));
        assert_eq!(ra.on_demand_miss(59, 16), 8);
        ra.record_batch_end(Some(68));
        assert_eq!(ra.on_demand_miss(68, 16), 16);
        ra.record_batch_end(Some(85));

        // On S3 Express (`ceiling = 2`), sequential ramp stays tightly clamped at 2.
        assert_eq!(ra.on_demand_miss(85, 2), 2);
        ra.record_batch_end(Some(88));

        // Another random jump immediately resets ramp back to 0!
        assert_eq!(ra.on_demand_miss(200, 16), 0);
        assert_eq!(ra.ramp_level(), 0);
    }

    #[test]
    fn cdn_read_through_serves_hits_and_fails_over_on_tamper_or_503() {
        let tmp = std::env::temp_dir().join(format!(
            "mabox-cdn-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let payload = b"immutable-golden-snapshot-payload-bytes-for-cdn-edge-test".to_vec();
        let mut h = Sha256::new();
        h.update(&payload);
        let digest = hex_encode(&h.finalize());
        let blob_key = format!("blobs/sha256/{digest}");

        let src_file = tmp.join("src.bin");
        fs::write(&src_file, &payload).expect("write src");
        let fs_store = FilesystemObjectStore::new(tmp.join("origin"));
        fs_store.put(&blob_key, &src_file).expect("put origin");

        // Spin up a minimal HTTP/1.1 CDN mock supporting:
        //   req 1: 200 valid payload (HIT)
        //   req 2: 206 valid range [10..20) (Range HIT)
        //   req 3: 200 TAMPERED payload (MUST reject SHA-256 and fall back to origin!)
        //   req 4: 503 miss (MUST fall back to origin!)
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let payload_srv = payload.clone();
        let srv = thread::spawn(move || {
            for idx in 0..4_usize {
                let (mut sock, _) = listener.accept().expect("accept");
                let mut req_buf = [0_u8; 1024];
                let _ = sock.read(&mut req_buf);
                match idx {
                    0 => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload_srv.len()
                        );
                        sock.write_all(hdr.as_bytes()).expect("hdr");
                        sock.write_all(&payload_srv).expect("body");
                    }
                    1 => {
                        let slice = &payload_srv[10..20];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            slice.len()
                        );
                        sock.write_all(hdr.as_bytes()).expect("hdr");
                        sock.write_all(slice).expect("body");
                    }
                    2 => {
                        let mut bad = payload_srv.clone();
                        bad[0] ^= 0xFF;
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bad.len()
                        );
                        sock.write_all(hdr.as_bytes()).expect("hdr");
                        sock.write_all(&bad).expect("body");
                    }
                    _ => {
                        let resp = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        sock.write_all(resp).expect("503");
                    }
                }
            }
        });

        let cdn = CdnReadThroughObjectStore::new(
            fs_store,
            CdnReadConfig::new(format!("http://{addr}")).with_auth_token("edge-tok"),
        );

        // 1. Full GET hit from CDN
        let dst1 = tmp.join("got1.bin");
        assert_eq!(
            cdn.get(&blob_key, &dst1).expect("get1"),
            payload.len() as u64
        );
        assert_eq!(fs::read(&dst1).expect("read1"), payload);

        // 2. Range GET hit from CDN
        let got_range = cdn.get_range(&blob_key, 10, 10).expect("range");
        assert_eq!(got_range, &payload[10..20]);

        // 3. Tampered CDN body -> rejected fail-closed -> falls back to authentic origin!
        let dst2 = tmp.join("got2.bin");
        assert_eq!(
            cdn.get(&blob_key, &dst2).expect("get2"),
            payload.len() as u64
        );
        assert_eq!(fs::read(&dst2).expect("read2"), payload);

        // 4. 503 CDN miss -> falls back cleanly to origin!
        let got_range_fb = cdn.get_range(&blob_key, 0, 12).expect("range fb");
        assert_eq!(got_range_fb, &payload[0..12]);

        srv.join().expect("join server");
        let st = cdn.stats();
        assert_eq!(st.full_hits, 1);
        assert_eq!(st.range_hits, 1);
        assert_eq!(st.tamper_rejections, 1);
        assert_eq!(st.fallbacks, 2);

        let _ = fs::remove_dir_all(&tmp);
    }
}
