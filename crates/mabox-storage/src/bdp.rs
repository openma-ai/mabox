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

/// Default minimum adaptive pack target size (`1 MiB`).
pub const DEFAULT_MIN_ADAPTIVE_PACK_BYTES: u64 = 1024 * 1024;

/// Default maximum adaptive pack target size (`16 MiB`).
pub const DEFAULT_MAX_ADAPTIVE_PACK_BYTES: u64 = 16 * 1024 * 1024;

/// Coarse latency tier derived from observed object-store TTFB (`ADR-021`).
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
    pub samples: u64,
    pub ewma_ttfb_us: u64,
    pub ewma_bandwidth_bps: u64,
}

impl OssBdpSnapshot {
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

    /// Returns the latency tier corresponding to current observations.
    #[must_use]
    pub const fn tier(&self) -> OssLatencyTier {
        OssLatencyTier::from_ttfb_ms(self.ewma_ttfb_ms())
    }
}

/// Lock-free atomic EWMA tracker for observed object-store request latency and
/// streaming throughput.
#[derive(Debug, Default)]
pub struct OssBdpTelemetry {
    samples: AtomicU64,
    ewma_ttfb_us: AtomicU64,
    ewma_bandwidth_bps: AtomicU64,
}

impl OssBdpTelemetry {
    /// Creates an empty telemetry observer (`samples == 0`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: AtomicU64::new(0),
            ewma_ttfb_us: AtomicU64::new(0),
            ewma_bandwidth_bps: AtomicU64::new(0),
        }
    }

    /// Records one completed remote read/write transfer of `wire_bytes` that took `elapsed`.
    ///
    /// Uses a `1/4` EWMA smoothing factor (`new = (3 * old + sample) / 4`) with
    /// atomic lock-free updates. Separates fixed per-request TTFB (`L`) from
    /// wire serialization time (`W / B`) without circularly feeding TTFB-polluted
    /// `W / T_total` back into TTFB subtraction.
    pub fn record_transfer(&self, wire_bytes: u64, elapsed: Duration) {
        const BASELINE_STREAM_BPS: u64 = 200_000_000; // 200 MB/s baseline before large-transfer samples

        let elapsed_us = u64::try_from(elapsed.as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        let prev_samples = self.samples.fetch_add(1, Ordering::AcqRel);

        let cur_bps = self.ewma_bandwidth_bps.load(Ordering::Acquire);
        let cur_ttfb = self.ewma_ttfb_us.load(Ordering::Acquire);

        // Estimate the fixed TTFB component cleanly:
        // - Small transfers (<= 256 KiB) are dominated by fixed request TTFB.
        // - Larger transfers subtract estimated serialization time `W / B_stream`
        //   using a non-circular bandwidth estimate (clamped so moderate <= 2 MiB
        //   transfers never under-estimate high TTFB by more than 50%).
        let stream_bps_for_ttfb = if cur_bps >= 50_000_000 {
            cur_bps
        } else {
            BASELINE_STREAM_BPS
        };
        let est_transfer_us = if wire_bytes > 256 * 1024 {
            u64::try_from(
                u128::from(wire_bytes).saturating_mul(1_000_000) / u128::from(stream_bps_for_ttfb),
            )
            .unwrap_or(u64::MAX)
        } else {
            0
        };
        let ttfb_floor = if wire_bytes <= 2 * 1024 * 1024 {
            elapsed_us / 2
        } else {
            elapsed_us / 4
        };
        let sample_ttfb_us = elapsed_us
            .saturating_sub(est_transfer_us)
            .max(ttfb_floor)
            .max(1);

        // Estimate streaming bandwidth from wire bytes divided by post-TTFB
        // transfer time so high TTFB does not artificially depress bandwidth.
        let ttfb_est = if prev_samples == 0 {
            sample_ttfb_us
        } else {
            cur_ttfb
        };
        let net_transfer_us = elapsed_us
            .saturating_sub(ttfb_est.min(elapsed_us.saturating_mul(3) / 4))
            .max(1);
        let sample_bps = u64::try_from(
            (u128::from(wire_bytes).saturating_mul(1_000_000) / u128::from(net_transfer_us))
                .clamp(1_000_000, 4_000_000_000),
        )
        .unwrap_or(4_000_000_000);

        if prev_samples == 0 {
            self.ewma_ttfb_us.store(sample_ttfb_us, Ordering::Release);
            let init_bps = if wire_bytes >= 256 * 1024 {
                sample_bps
            } else {
                BASELINE_STREAM_BPS
            };
            self.ewma_bandwidth_bps.store(init_bps, Ordering::Release);
            return;
        }

        let next_ttfb = cur_ttfb.saturating_mul(3).saturating_add(sample_ttfb_us) / 4;
        self.ewma_ttfb_us.store(next_ttfb.max(1), Ordering::Release);

        // Update streaming bandwidth EWMA on meaningful payload transfers (>= 256 KiB).
        if wire_bytes >= 256 * 1024 {
            let next_bps = cur_bps.saturating_mul(3).saturating_add(sample_bps) / 4;
            self.ewma_bandwidth_bps
                .store(next_bps.max(1_000_000), Ordering::Release);
        }
    }

    /// Captures a consistent snapshot of the current EWMA telemetry.
    #[must_use]
    pub fn snapshot(&self) -> OssBdpSnapshot {
        OssBdpSnapshot {
            samples: self.samples.load(Ordering::Acquire),
            ewma_ttfb_us: self.ewma_ttfb_us.load(Ordering::Acquire),
            ewma_bandwidth_bps: self.ewma_bandwidth_bps.load(Ordering::Acquire),
        }
    }
}

/// Pure Sans-I/O Pareto policy (`ADR-021`): derives the optimal demand-fault
/// look-ahead chunk count `k*` from observed OSS TTFB (`ewma_ttfb_ms`) and
/// bandwidth (`ewma_bandwidth_bps`).
///
/// Closed-form operating point:
/// `k* = clamp(floor(0.5 * L * B / chunk_wire_bytes), tier_floor..=tier_cap)`
/// bounded inside `min_chunks..=max_chunks`.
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
    let bps = ewma_bandwidth_bps.max(1_000_000);

    // Compute `0.5 * L * B / chunk_wire_bytes` using integer arithmetic.
    let half_bdp_bytes = (u128::from(ewma_ttfb_ms) * u128::from(bps)) / 2_000_u128;
    let raw_chunks = usize::try_from(half_bdp_bytes / u128::from(wire)).unwrap_or(max_chunks);

    // Apply tier-aware dominance guards so ultra-fast Express stores stay tight
    // (avoiding read amplification) while high-TTFB cloud stores coalesce aggressively.
    let (tier_floor, tier_cap) = match OssLatencyTier::from_ttfb_ms(ewma_ttfb_ms) {
        OssLatencyTier::UltraFastExpress => (min_c, 4_usize.min(max_chunks).max(min_c)),
        OssLatencyTier::StandardRegional => (min_c.max(4).min(max_chunks), max_chunks),
        OssLatencyTier::HighLatencyCloud => (min_c.max(12).min(max_chunks), max_chunks),
    };

    raw_chunks
        .clamp(tier_floor, tier_cap)
        .clamp(min_c, max_chunks)
}

/// Pure Sans-I/O Pareto policy (`ADR-021`): derives the optimal coalesced pack
/// target byte size (`~1.5 * BDP`) clamped to `[min_bytes, max_bytes]`.
#[must_use]
pub fn compute_adaptive_pack_target_bytes(
    ewma_ttfb_ms: u64,
    ewma_bandwidth_bps: u64,
    min_bytes: u64,
    max_bytes: u64,
) -> u64 {
    let min_b = min_bytes.min(max_bytes);
    let bps = ewma_bandwidth_bps.max(1_000_000);
    // `1.5 * L * B`
    let bdp_150pct = (u128::from(ewma_ttfb_ms) * u128::from(bps) * 3_u128) / 2_000_u128;
    let target = u64::try_from(bdp_150pct).unwrap_or(max_bytes);
    let tier_floor = match OssLatencyTier::from_ttfb_ms(ewma_ttfb_ms) {
        OssLatencyTier::UltraFastExpress => min_b,
        OssLatencyTier::StandardRegional => (2 * 1024 * 1024_u64).clamp(min_b, max_bytes),
        OssLatencyTier::HighLatencyCloud => (4 * 1024 * 1024_u64).clamp(min_b, max_bytes),
    };
    target.max(tier_floor).clamp(min_b, max_bytes)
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
        for _ in 0..8 {
            // Simulate 160 ms R2 fetch of 200 KiB
            t.record_transfer(200 * 1024, Duration::from_millis(160));
        }
        let snap = t.snapshot();
        assert_eq!(snap.samples, 8);
        assert_eq!(snap.tier(), OssLatencyTier::HighLatencyCloud);
        assert!(snap.ewma_ttfb_ms() >= 100);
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
