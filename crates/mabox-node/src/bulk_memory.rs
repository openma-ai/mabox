//! `BulkMemory` binary persistent Keep-Alive Peer transport & explicit `QoS` scheduler
//! (Issue #231).
//!
//! Strictly decouples physical transport selection from user-configurable `QoS`:
//! 1. **Auto-promoted physical transport** (`AGENTS.md` §1, with optional override):
//!    - Same-host: `ShmMemfd` zero-copy file/RAM staging (`Tier-1 <-> Tier-1`);
//!    - Cross-host Ethernet: Linux `io_uring SEND_ZC` TCP (`mabox_ublk::zero_copy_send_memory_slice`
//!      + `send_tcp_header_more`), automatically falling back to standard TCP on non-Linux hosts;
//!    - Cross-host IB/RoCE: hardware-gated [`RdmaBulkTransport`] trait seam (aligned with `#147`).
//! 2. **Explicit user-configurable `QoS`** (`BulkTransferQos`):
//!    - `priority_class`: `Realtime` > `Interactive` > `Background`;
//!    - `bandwidth_min_mbps` (guaranteed floor) & `bandwidth_max_mbps` (hard cap), enforced via
//!      chunked user-space token-bucket pacing and active-`Realtime` preemption yielding so
//!      saturated `Background` traffic never starves `Realtime` `BatchGet` p99 latency.
//!
//! Supports direct Memory-to-Memory transfer (`Tier1HotMemory`), Tier-2 `VolatileCache`
//! (`BatchGet`/`BatchPut`/`BatchExists`/`Prefetch`/`Pin`/`Unpin`/`EvictByTag`), and
//! read-through CAS [`LayerStore`] serving for cross-node zero-disk `L3` Sandbox live Fork.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use mabox_control::constant_time_eq;
use mabox_protocol::{
    BulkPriorityClass, BulkTransferQos, BulkTransportKind, BulkTransportPreference,
};
use mabox_storage::{
    Digest, EvictByTagReport, LayerStore, Tier2VolatileCacheStore, crc32c_castagnoli,
};
use mabox_ublk::{Tier1RamManager, is_io_uring_dataplane_supported};
#[cfg(target_os = "linux")]
use mabox_ublk::{send_tcp_header_more, zero_copy_send_memory_slice};

/// Wire magic bytes identifying a persistent binary `BulkMemory` stream (`"MBBM"`).
pub const BULK_MEMORY_MAGIC: &[u8; 4] = b"MBBM";
/// Current wire protocol version.
pub const BULK_MEMORY_VERSION: u8 = 1;
/// Fixed binary header size in bytes.
pub const BULK_FRAME_HEADER_BYTES: usize = 24;
/// Hard ceiling on a single `BulkMemory` frame payload (128 MiB, fail-closed).
pub const MAX_BULK_FRAME_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;
/// Payload threshold at which `BulkMemoryClient` automatically promotes transfers to
/// striped multi-stream TCP (`>= 4 MiB`, Issue #268).
pub const STRIPED_AUTO_PROMOTE_BYTES: usize = 4_194_304; // 4 MiB
/// Default maximum chunk size per striped TCP frame (4 MiB).
pub const STRIPED_CHUNK_BYTES: usize = 4_194_304; // 4 MiB
/// Minimum parallel TCP streams when striped auto-promotion activates (`4 MiB..32 MiB`).
pub const MIN_STRIPED_TCP_STREAMS: usize = 4;
/// Maximum parallel TCP streams for large striped transfers (`>= 32 MiB`).
pub const MAX_STRIPED_TCP_STREAMS: usize = 8;
/// Payload threshold for scaling from `4` to `8` parallel TCP streams (32 MiB).
const STRIPED_MAX_STREAM_THRESHOLD_BYTES: usize = 33_554_432; // 32 MiB
/// Hard ceiling on a single striped `BulkMemory` object transfer (2 GiB, fail-closed).
pub const MAX_STRIPED_OBJECT_BYTES: u64 = 2_147_483_648; // 2 GiB
/// Default pacing slice size when bandwidth caps or priority yielding are active (64 KiB).
const QOS_PACING_SLICE_BYTES: usize = 64 * 1024;
/// Default I/O timeout for `BulkMemory` connections.
const DEFAULT_BULK_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Flag bit indicating `crc32c` header field validates the payload.
pub const BULK_FLAG_HAS_CRC32C: u8 = 0x01;
/// Flag bit indicating Tier-1 hot memory preference for `BatchPut`/`BatchGet`.
pub const BULK_FLAG_PREFER_TIER1_MEM: u8 = 0x02;

/// Zero-config striping plan selected from payload size (Issue #268).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StripePlan {
    /// Number of parallel TCP streams (`1` for `< 4 MiB`, `4` for `4..32 MiB`, `8` for `>= 32 MiB`).
    pub stream_count: usize,
    /// Target chunk size in bytes per striped frame (`<= 4 MiB`).
    pub chunk_bytes: usize,
}

/// Computes the zero-config multi-stream TCP stripe plan for a payload of `total_bytes`.
#[must_use]
pub fn choose_stripe_plan(total_bytes: usize) -> StripePlan {
    choose_stripe_plan_capped(total_bytes, MAX_STRIPED_TCP_STREAMS)
}

/// Computes the stripe plan for `total_bytes`, bounded by `max_streams` (`>= 1`).
#[must_use]
pub fn choose_stripe_plan_capped(total_bytes: usize, max_streams: usize) -> StripePlan {
    if total_bytes < STRIPED_AUTO_PROMOTE_BYTES || max_streams <= 1 {
        return StripePlan {
            stream_count: 1,
            chunk_bytes: total_bytes.min(STRIPED_CHUNK_BYTES),
        };
    }
    let desired = if total_bytes >= STRIPED_MAX_STREAM_THRESHOLD_BYTES {
        MAX_STRIPED_TCP_STREAMS
    } else {
        MIN_STRIPED_TCP_STREAMS
    };
    let stream_count = desired.min(max_streams);
    let chunk_bytes = total_bytes.div_ceil(stream_count).min(STRIPED_CHUNK_BYTES);
    StripePlan {
        stream_count,
        chunk_bytes,
    }
}

/// Binary wire opcodes for `BulkMemory` v1.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BulkOpcode {
    Auth = 1,
    BatchPut = 2,
    BatchGet = 3,
    BatchExists = 4,
    Prefetch = 5,
    Pin = 6,
    Unpin = 7,
    EvictByTag = 8,
    StripePutBegin = 9,
    StripePutChunk = 10,
    StripePutCommit = 11,
    StripeGetRange = 12,
    ResponseOk = 128,
    ResponseErr = 129,
}

impl BulkOpcode {
    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Auth),
            2 => Some(Self::BatchPut),
            3 => Some(Self::BatchGet),
            4 => Some(Self::BatchExists),
            5 => Some(Self::Prefetch),
            6 => Some(Self::Pin),
            7 => Some(Self::Unpin),
            8 => Some(Self::EvictByTag),
            9 => Some(Self::StripePutBegin),
            10 => Some(Self::StripePutChunk),
            11 => Some(Self::StripePutCommit),
            12 => Some(Self::StripeGetRange),
            128 => Some(Self::ResponseOk),
            129 => Some(Self::ResponseErr),
            _ => None,
        }
    }
}

/// Hardware-gated RDMA `ibverbs` / `GPUDirect RDMA` transport seam (aligned with `#147`).
pub trait RdmaBulkTransport: Send + Sync {
    /// Returns `true` when an active IB/RoCE HCA is ready for zero-copy transfers.
    fn is_available(&self) -> bool;

    /// Performs an RDMA read of `key` from `remote_addr`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if RDMA transport fails.
    fn rdma_get(&self, remote_addr: SocketAddr, key: &str) -> io::Result<Option<Vec<u8>>>;

    /// Performs an RDMA write of `(key, payload)` to `remote_addr`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if RDMA transport fails.
    fn rdma_put(&self, remote_addr: SocketAddr, key: &str, payload: &[u8]) -> io::Result<()>;
}

/// Auto-negotiates the strictly superior physical transport (`AGENTS.md` §1) while honoring
/// explicit overrides cleanly decoupled from `QoS` policy.
#[must_use]
pub fn negotiate_bulk_transport(
    preference: BulkTransportPreference,
    is_same_host: bool,
    rdma_available: bool,
) -> BulkTransportKind {
    match preference {
        BulkTransportPreference::Auto => {
            if is_same_host {
                BulkTransportKind::ShmMemfd
            } else if rdma_available {
                BulkTransportKind::Rdma
            } else if is_io_uring_dataplane_supported() {
                BulkTransportKind::IoUringSendZcTcp
            } else {
                BulkTransportKind::Tcp
            }
        }
        BulkTransportPreference::ShmMemfd => BulkTransportKind::ShmMemfd,
        BulkTransportPreference::IoUringSendZcTcp => {
            if is_io_uring_dataplane_supported() {
                BulkTransportKind::IoUringSendZcTcp
            } else {
                BulkTransportKind::Tcp
            }
        }
        BulkTransportPreference::Tcp => BulkTransportKind::Tcp,
        BulkTransportPreference::Rdma => {
            if rdma_available {
                BulkTransportKind::Rdma
            } else if is_io_uring_dataplane_supported() {
                BulkTransportKind::IoUringSendZcTcp
            } else {
                BulkTransportKind::Tcp
            }
        }
    }
}

/// Returns `true` if `addr` refers to a loopback address on the same host.
#[must_use]
pub const fn is_loopback_addr(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

/// Per-class `QoS` policies enforced by [`BulkQosScheduler`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BulkQosConfig {
    pub realtime: BulkTransferQos,
    pub interactive: BulkTransferQos,
    pub background: BulkTransferQos,
}

impl Default for BulkQosConfig {
    fn default() -> Self {
        Self {
            realtime: BulkTransferQos {
                priority_class: BulkPriorityClass::Realtime,
                bandwidth_min_mbps: None,
                bandwidth_max_mbps: None,
            },
            interactive: BulkTransferQos {
                priority_class: BulkPriorityClass::Interactive,
                bandwidth_min_mbps: None,
                bandwidth_max_mbps: None,
            },
            background: BulkTransferQos {
                priority_class: BulkPriorityClass::Background,
                bandwidth_min_mbps: None,
                bandwidth_max_mbps: None,
            },
        }
    }
}

impl BulkQosConfig {
    /// Returns the policy for `class`.
    #[must_use]
    pub const fn policy_for(&self, class: BulkPriorityClass) -> BulkTransferQos {
        match class {
            BulkPriorityClass::Realtime => self.realtime,
            BulkPriorityClass::Interactive => self.interactive,
            BulkPriorityClass::Background => self.background,
        }
    }
}

struct TokenBucketState {
    tokens_bytes: f64,
    last_refill: Instant,
}

impl TokenBucketState {
    fn new(burst_bytes: f64) -> Self {
        Self {
            tokens_bytes: burst_bytes,
            last_refill: Instant::now(),
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn consume_wait(&mut self, bytes: usize, rate_bytes_per_sec: u64) -> Duration {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        let rate = rate_bytes_per_sec as f64;
        let burst = (rate * 0.05).max(QOS_PACING_SLICE_BYTES as f64);
        self.tokens_bytes = (self.tokens_bytes + elapsed * rate).min(burst);
        self.last_refill = now;

        let need = bytes as f64;
        self.tokens_bytes -= need;
        if self.tokens_bytes >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(((-self.tokens_bytes) / rate).min(2.0))
        }
    }
}

/// Priority-aware `QoS` scheduler enforcing `Realtime > Interactive > Background` admission
/// and per-class `bandwidth_max_mbps` token-bucket pacing.
pub struct BulkQosScheduler {
    config: BulkQosConfig,
    active_realtime: AtomicUsize,
    active_interactive: AtomicUsize,
    realtime_cv: (Mutex<()>, Condvar),
    buckets: [Mutex<TokenBucketState>; 3],
    bytes_by_class: [AtomicU64; 3],
    background_yields: AtomicU64,
}

impl fmt::Debug for BulkQosScheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkQosScheduler")
            .field("config", &self.config)
            .field(
                "active_realtime",
                &self.active_realtime.load(Ordering::Relaxed),
            )
            .field(
                "background_yields",
                &self.background_yields.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl BulkQosScheduler {
    /// Creates a new `QoS` scheduler with the provided per-class policies.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn new(config: BulkQosConfig) -> Arc<Self> {
        let init_bucket = |qos: BulkTransferQos| {
            let burst = qos
                .max_bytes_per_sec()
                .map_or(QOS_PACING_SLICE_BYTES as f64, |r| {
                    (r as f64 * 0.05).max(QOS_PACING_SLICE_BYTES as f64)
                });
            Mutex::new(TokenBucketState::new(burst))
        };
        Arc::new(Self {
            config,
            active_realtime: AtomicUsize::new(0),
            active_interactive: AtomicUsize::new(0),
            realtime_cv: (Mutex::new(()), Condvar::new()),
            buckets: [
                init_bucket(config.realtime),
                init_bucket(config.interactive),
                init_bucket(config.background),
            ],
            bytes_by_class: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            background_yields: AtomicU64::new(0),
        })
    }

    /// Acquires an RAII priority scope for `class` so lower-priority transfers yield while
    /// `Realtime` traffic is active.
    #[must_use]
    pub fn enter(self: &Arc<Self>, class: BulkPriorityClass) -> BulkQosGuard {
        match class {
            BulkPriorityClass::Realtime => {
                self.active_realtime.fetch_add(1, Ordering::AcqRel);
            }
            BulkPriorityClass::Interactive => {
                self.active_interactive.fetch_add(1, Ordering::AcqRel);
            }
            BulkPriorityClass::Background => {}
        }
        BulkQosGuard {
            scheduler: Arc::clone(self),
            class,
        }
    }

    /// Paces one transfer slice of `bytes` for `class`, respecting `Realtime` preemption and
    /// configured `bandwidth_max_mbps`.
    pub fn pace_slice(&self, class: BulkPriorityClass, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if class == BulkPriorityClass::Background
            && self.active_realtime.load(Ordering::Acquire) > 0
        {
            self.background_yields.fetch_add(1, Ordering::Relaxed);
            let (lock, cv) = &self.realtime_cv;
            let guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = cv.wait_timeout(guard, Duration::from_millis(2));
        }

        let idx = usize::from(class.wire_byte());
        if let Some(max_bps) = self.config.policy_for(class).max_bytes_per_sec() {
            let wait = {
                let mut bucket = self.buckets[idx]
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                bucket.consume_wait(bytes, max_bps)
            };
            if !wait.is_zero() {
                thread::sleep(wait);
            }
        }
        self.bytes_by_class[idx].fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Returns total paced bytes transferred per `(Realtime, Interactive, Background)`.
    #[must_use]
    pub fn bytes_by_class(&self) -> (u64, u64, u64) {
        (
            self.bytes_by_class[0].load(Ordering::Relaxed),
            self.bytes_by_class[1].load(Ordering::Relaxed),
            self.bytes_by_class[2].load(Ordering::Relaxed),
        )
    }

    /// Returns how many times `Background` yielded to active `Realtime` transfers.
    #[must_use]
    pub fn background_yields(&self) -> u64 {
        self.background_yields.load(Ordering::Relaxed)
    }
}

/// RAII priority scope guard returned by [`BulkQosScheduler::enter`].
pub struct BulkQosGuard {
    scheduler: Arc<BulkQosScheduler>,
    class: BulkPriorityClass,
}

impl Drop for BulkQosGuard {
    fn drop(&mut self) {
        match self.class {
            BulkPriorityClass::Realtime => {
                if self
                    .scheduler
                    .active_realtime
                    .fetch_sub(1, Ordering::AcqRel)
                    == 1
                {
                    let (lock, cv) = &self.scheduler.realtime_cv;
                    let _g = lock
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    cv.notify_all();
                }
            }
            BulkPriorityClass::Interactive => {
                self.scheduler
                    .active_interactive
                    .fetch_sub(1, Ordering::AcqRel);
            }
            BulkPriorityClass::Background => {}
        }
    }
}

type HotMemEntries = HashMap<String, (Arc<[u8]>, Option<u64>)>;

/// In-memory Tier-1 hot slab map enabling zero-disk Memory-to-Memory `BulkMemory` transfers
/// (e.g., LLM PD KV handoff and cross-node zero-disk `L3` Sandbox live Fork).
#[derive(Default)]
pub struct Tier1HotMemoryMap {
    entries: Mutex<HotMemEntries>,
    bytes_used: AtomicU64,
    max_bytes: u64,
    tag_generations: Mutex<HashMap<u64, u64>>,
    entry_tag_gens: Mutex<HashMap<String, u64>>,
}

impl fmt::Debug for Tier1HotMemoryMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tier1HotMemoryMap")
            .field("bytes_used", &self.bytes_used.load(Ordering::Relaxed))
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl Tier1HotMemoryMap {
    /// Creates a bounded in-memory Tier-1 hot map capped at `max_bytes`.
    #[must_use]
    pub fn new(max_bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            entries: Mutex::new(HashMap::new()),
            bytes_used: AtomicU64::new(0),
            max_bytes: max_bytes.max(1),
            tag_generations: Mutex::new(HashMap::new()),
            entry_tag_gens: Mutex::new(HashMap::new()),
        })
    }

    /// Inserts `data` into Tier-1 hot memory when it fits within `max_bytes`.
    pub fn put(&self, key: &str, data: Arc<[u8]>, tag: Option<u64>) -> bool {
        let len = data.len() as u64;
        if len > self.max_bytes {
            return false;
        }
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old_len = map.get(key).map_or(0, |(b, _)| b.len() as u64);
        let cur = self.bytes_used.load(Ordering::Relaxed);
        let next = cur.saturating_sub(old_len).saturating_add(len);
        if next > self.max_bytes {
            return false;
        }
        map.insert(key.to_owned(), (data, tag));
        self.bytes_used.store(next, Ordering::Relaxed);
        if let Some(t) = tag {
            let tag_gen = self
                .tag_generations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&t)
                .copied()
                .unwrap_or(1);
            self.entry_tag_gens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key.to_owned(), tag_gen);
        }
        true
    }

    /// Reads `key` directly from Tier-1 hot memory (`O(1)`, zero disk I/O).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<Arc<[u8]>> {
        let map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (buf, tag) = map.get(key)?;
        if let Some(t) = tag {
            let cur_gen = self
                .tag_generations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(t)
                .copied()
                .unwrap_or(1);
            let entry_gen = self
                .entry_tag_gens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .copied()
                .unwrap_or(0);
            if entry_gen < cur_gen {
                return None;
            }
        }
        Some(Arc::clone(buf))
    }

    /// Returns `true` if `key` is currently valid in Tier-1 hot memory.
    #[must_use]
    pub fn exists(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// Invalidates all Tier-1 hot memory entries carrying `tag`.
    pub fn evict_by_tag(&self, tag: u64) -> (u64, u64) {
        let next_gen = {
            let mut gens = self
                .tag_generations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let next = gens.get(&tag).copied().unwrap_or(1).saturating_add(1);
            gens.insert(tag, next);
            next
        };
        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut entry_gens = self
            .entry_tag_gens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let doomed: Vec<String> = map
            .iter()
            .filter_map(|(k, (_, t))| {
                if *t == Some(tag) && entry_gens.get(k).copied().unwrap_or(0) < next_gen {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut removed = 0_u64;
        let mut bytes = 0_u64;
        for k in doomed {
            if let Some((b, _)) = map.remove(&k) {
                removed += 1;
                bytes = bytes.saturating_add(b.len() as u64);
            }
            entry_gens.remove(&k);
        }
        if bytes > 0 {
            let cur = self.bytes_used.load(Ordering::Relaxed);
            self.bytes_used
                .store(cur.saturating_sub(bytes), Ordering::Relaxed);
        }
        (removed, bytes)
    }

    /// Current resident bytes in Tier-1 hot memory.
    #[must_use]
    pub fn bytes_used(&self) -> u64 {
        self.bytes_used.load(Ordering::Relaxed)
    }
}

/// Metrics snapshot for [`BulkMemoryServer`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BulkMemoryMetricsSnapshot {
    pub connections_accepted: u64,
    pub auth_rejected: u64,
    pub batch_puts: u64,
    pub batch_gets: u64,
    pub striped_puts: u64,
    pub striped_gets: u64,
    pub striped_aborts: u64,
    pub active_staged_bytes: u64,
    pub batch_exists: u64,
    pub prefetches: u64,
    pub pins: u64,
    pub unpins: u64,
    pub tag_evictions: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub zero_copy_bytes_sent: u64,
    pub background_qos_yields: u64,
}

#[derive(Debug, Default)]
struct BulkMemoryMetrics {
    connections_accepted: AtomicU64,
    auth_rejected: AtomicU64,
    batch_puts: AtomicU64,
    batch_gets: AtomicU64,
    striped_puts: AtomicU64,
    striped_gets: AtomicU64,
    striped_aborts: AtomicU64,
    batch_exists: AtomicU64,
    prefetches: AtomicU64,
    pins: AtomicU64,
    unpins: AtomicU64,
    tag_evictions: AtomicU64,
    bytes_received: AtomicU64,
    bytes_sent: AtomicU64,
    zero_copy_bytes_sent: AtomicU64,
}

struct StagedStripeTransfer {
    key: String,
    total_len: u64,
    tag: Option<u64>,
    pin_ttl: Option<Duration>,
    prefer_tier1_mem: bool,
    created_at: Instant,
    chunks: Vec<Option<(u64, u32, Vec<u8>)>>,
}

#[derive(Default)]
struct StripeStagingInner {
    transfers: HashMap<u64, StagedStripeTransfer>,
    staged_bytes: u64,
}

/// Bounded server-side staging assembly table for multi-stream striped `PUT` transfers.
/// Enforces fail-closed `INV-S32` byte caps and reclaims expired/abandoned transfers.
struct StripeStagingTable {
    cap_bytes: u64,
    inner: Mutex<StripeStagingInner>,
}

impl StripeStagingTable {
    fn new(cap_bytes: u64) -> Self {
        Self {
            cap_bytes: cap_bytes.clamp(1, MAX_STRIPED_OBJECT_BYTES),
            inner: Mutex::new(StripeStagingInner::default()),
        }
    }

    fn active_staged_bytes(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .staged_bytes
    }

    #[allow(clippy::too_many_arguments)]
    fn begin(
        &self,
        transfer_id: u64,
        key: String,
        total_len: u64,
        expected_chunks: usize,
        tag: Option<u64>,
        pin_ttl: Option<Duration>,
        prefer_tier1_mem: bool,
        ttl: Duration,
    ) -> Result<(), String> {
        if total_len == 0 || expected_chunks == 0 {
            return Err("striped transfer requires non-zero total_len and chunks".to_owned());
        }
        if total_len > self.cap_bytes {
            return Err(format!(
                "striped transfer {total_len} bytes exceeds staging cap {}",
                self.cap_bytes
            ));
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        let expired: Vec<u64> = guard
            .transfers
            .iter()
            .filter_map(|(&id, st)| {
                (now.saturating_duration_since(st.created_at) >= ttl).then_some(id)
            })
            .collect();
        for id in expired {
            if let Some(removed) = guard.transfers.remove(&id) {
                guard.staged_bytes = guard.staged_bytes.saturating_sub(removed.total_len);
            }
        }

        if guard.transfers.contains_key(&transfer_id) {
            return Err(format!("duplicate striped transfer_id {transfer_id}"));
        }
        let next_staged = guard.staged_bytes.saturating_add(total_len);
        if next_staged > self.cap_bytes {
            return Err(format!(
                "striped staging cap exceeded: requested={total_len}, staged={}, cap={}",
                guard.staged_bytes, self.cap_bytes
            ));
        }
        guard.staged_bytes = next_staged;
        guard.transfers.insert(
            transfer_id,
            StagedStripeTransfer {
                key,
                total_len,
                tag,
                pin_ttl,
                prefer_tier1_mem,
                created_at: now,
                chunks: vec![None; expected_chunks],
            },
        );
        Ok(())
    }

    fn put_chunk(
        &self,
        transfer_id: u64,
        chunk_idx: usize,
        offset: u64,
        frame_crc32c: u32,
        data: Vec<u8>,
    ) -> Result<(), String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let transfer = guard
            .transfers
            .get_mut(&transfer_id)
            .ok_or_else(|| format!("unknown striped transfer_id {transfer_id}"))?;
        if chunk_idx >= transfer.chunks.len() {
            return Err(format!(
                "stripe chunk_idx {chunk_idx} out of bounds ({})",
                transfer.chunks.len()
            ));
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| "stripe chunk offset overflow".to_owned())?;
        if end > transfer.total_len {
            return Err(format!(
                "stripe chunk end {end} exceeds total_len {}",
                transfer.total_len
            ));
        }
        if transfer.chunks[chunk_idx].is_some() {
            return Err(format!("duplicate stripe chunk_idx {chunk_idx}"));
        }
        transfer.chunks[chunk_idx] = Some((offset, frame_crc32c, data));
        Ok(())
    }

    fn abort(&self, transfer_id: u64) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(removed) = guard.transfers.remove(&transfer_id) {
            guard.staged_bytes = guard.staged_bytes.saturating_sub(removed.total_len);
            true
        } else {
            false
        }
    }

    fn take_for_commit(&self, transfer_id: u64) -> Result<StagedStripeTransfer, String> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let removed = guard
            .transfers
            .remove(&transfer_id)
            .ok_or_else(|| format!("unknown striped transfer_id {transfer_id}"))?;
        guard.staged_bytes = guard.staged_bytes.saturating_sub(removed.total_len);
        Ok(removed)
    }
}

/// Configuration for [`BulkMemoryServer`].
#[derive(Clone)]
pub struct BulkMemoryServerConfig {
    /// Listen socket address (e.g. `"0.0.0.0:9202"` or `"127.0.0.1:0"`).
    pub listen_addr: String,
    /// Shared intra-cluster Bearer token (fail-closed unless `allow_insecure_no_auth`).
    pub auth_token: Option<String>,
    /// Explicitly allow unauthenticated connections (local dev/tests only).
    pub allow_insecure_no_auth: bool,
    /// Optional Tier-1 hot RAM map for direct Memory-to-Memory transfer.
    pub tier1_hot: Option<Arc<Tier1HotMemoryMap>>,
    /// Optional Tier-1 RAM manager (for pinned DMA slab integration).
    pub tier1_ram: Option<Arc<Tier1RamManager>>,
    /// Optional Tier-2 `VolatileCache` backing store.
    pub volatile_cache: Option<Arc<Tier2VolatileCacheStore>>,
    /// Optional CAS [`LayerStore`] read-through fallback (enables zero-disk L3 Fork pulls).
    pub layer_store: Option<Arc<LayerStore>>,
    /// Explicit user-configurable per-class `QoS` policies.
    pub qos: BulkQosConfig,
    /// Optional transport override (defaults to `Auto`).
    pub transport_preference: BulkTransportPreference,
    /// Optional hardware-gated RDMA transport hook.
    pub rdma_transport: Option<Arc<dyn RdmaBulkTransport>>,
    /// Connection read/write timeout.
    pub io_timeout: Duration,
}

impl Default for BulkMemoryServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: None,
            allow_insecure_no_auth: false,
            tier1_hot: None,
            tier1_ram: None,
            volatile_cache: None,
            layer_store: None,
            qos: BulkQosConfig::default(),
            transport_preference: BulkTransportPreference::Auto,
            rdma_transport: None,
            io_timeout: DEFAULT_BULK_IO_TIMEOUT,
        }
    }
}

/// Shared runtime state usable both by standalone [`BulkMemoryServer`] and by
/// [`crate::peer_server`] protocol multiplexing on the existing Peer CAS port.
pub struct SharedBulkMemoryState {
    auth_token: Option<String>,
    allow_insecure_no_auth: bool,
    tier1_hot: Option<Arc<Tier1HotMemoryMap>>,
    volatile_cache: Option<Arc<Tier2VolatileCacheStore>>,
    layer_store: Option<Arc<LayerStore>>,
    staging: StripeStagingTable,
    qos: Arc<BulkQosScheduler>,
    metrics: Arc<BulkMemoryMetrics>,
    io_timeout: Duration,
    prefer_send_zc: bool,
}

impl SharedBulkMemoryState {
    /// Builds shared server state from [`BulkMemoryServerConfig`].
    #[must_use]
    pub fn new(config: BulkMemoryServerConfig) -> Arc<Self> {
        let prefer_send_zc = matches!(
            config.transport_preference,
            BulkTransportPreference::Auto | BulkTransportPreference::IoUringSendZcTcp
        ) && is_io_uring_dataplane_supported();
        let staging_cap_bytes = if config.volatile_cache.is_none() {
            if let Some(mem) = &config.tier1_hot {
                mem.max_bytes
            } else if let Some(ram) = &config.tier1_ram {
                ram.pinned_cap_bytes()
            } else {
                MAX_STRIPED_OBJECT_BYTES
            }
        } else {
            MAX_STRIPED_OBJECT_BYTES
        };
        Arc::new(Self {
            auth_token: config.auth_token,
            allow_insecure_no_auth: config.allow_insecure_no_auth,
            tier1_hot: config.tier1_hot,
            volatile_cache: config.volatile_cache,
            layer_store: config.layer_store,
            staging: StripeStagingTable::new(staging_cap_bytes),
            qos: BulkQosScheduler::new(config.qos),
            metrics: Arc::new(BulkMemoryMetrics::default()),
            io_timeout: config.io_timeout,
            prefer_send_zc,
        })
    }

    /// Returns a point-in-time metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> BulkMemoryMetricsSnapshot {
        BulkMemoryMetricsSnapshot {
            connections_accepted: self.metrics.connections_accepted.load(Ordering::Relaxed),
            auth_rejected: self.metrics.auth_rejected.load(Ordering::Relaxed),
            batch_puts: self.metrics.batch_puts.load(Ordering::Relaxed),
            batch_gets: self.metrics.batch_gets.load(Ordering::Relaxed),
            striped_puts: self.metrics.striped_puts.load(Ordering::Relaxed),
            striped_gets: self.metrics.striped_gets.load(Ordering::Relaxed),
            striped_aborts: self.metrics.striped_aborts.load(Ordering::Relaxed),
            active_staged_bytes: self.staging.active_staged_bytes(),
            batch_exists: self.metrics.batch_exists.load(Ordering::Relaxed),
            prefetches: self.metrics.prefetches.load(Ordering::Relaxed),
            pins: self.metrics.pins.load(Ordering::Relaxed),
            unpins: self.metrics.unpins.load(Ordering::Relaxed),
            tag_evictions: self.metrics.tag_evictions.load(Ordering::Relaxed),
            bytes_received: self.metrics.bytes_received.load(Ordering::Relaxed),
            bytes_sent: self.metrics.bytes_sent.load(Ordering::Relaxed),
            zero_copy_bytes_sent: self.metrics.zero_copy_bytes_sent.load(Ordering::Relaxed),
            background_qos_yields: self.qos.background_yields(),
        }
    }

    /// Exposes the underlying [`BulkQosScheduler`].
    #[must_use]
    pub fn qos(&self) -> &Arc<BulkQosScheduler> {
        &self.qos
    }
}

/// Running handle for a standalone [`BulkMemoryServer`].
pub struct BulkMemoryServerHandle {
    addr: SocketAddr,
    state: Arc<SharedBulkMemoryState>,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl BulkMemoryServerHandle {
    /// Bound socket address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Point-in-time metrics snapshot.
    #[must_use]
    pub fn metrics(&self) -> BulkMemoryMetricsSnapshot {
        self.state.metrics()
    }

    /// Shared server state.
    #[must_use]
    pub fn state(&self) -> &Arc<SharedBulkMemoryState> {
        &self.state
    }
}

impl Drop for BulkMemoryServerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Starts a standalone persistent binary `BulkMemory` Peer server.
///
/// # Errors
///
/// Returns an I/O error if binding fails or if authentication is misconfigured (fail-closed).
pub fn start_bulk_memory_server(
    config: BulkMemoryServerConfig,
) -> io::Result<BulkMemoryServerHandle> {
    if !config.allow_insecure_no_auth && config.auth_token.as_deref().is_none_or(str::is_empty) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "BulkMemoryServer requires auth_token unless allow_insecure_no_auth is explicitly set",
        ));
    }

    let listener = TcpListener::bind(&config.listen_addr)?;
    let addr = listener.local_addr()?;
    let state = SharedBulkMemoryState::new(config);
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_loop = Arc::clone(&shutdown);
    let state_loop = Arc::clone(&state);

    let join = thread::Builder::new()
        .name("mabox-bulk-memory-accept".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_loop.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                let st = Arc::clone(&state_loop);
                let _ = thread::Builder::new()
                    .name("mabox-bulk-memory-conn".to_owned())
                    .spawn(move || {
                        let _ = handle_bulk_tcp_connection(stream, &st);
                    });
            }
        })?;

    Ok(BulkMemoryServerHandle {
        addr,
        state,
        shutdown,
        join: Some(join),
    })
}

#[derive(Clone, Copy, Debug)]
struct BulkFrameHeader {
    opcode: BulkOpcode,
    priority: BulkPriorityClass,
    flags: u8,
    req_id: u64,
    payload_len: usize,
    crc32c: u32,
}

fn encode_header(hdr: BulkFrameHeader) -> [u8; BULK_FRAME_HEADER_BYTES] {
    let mut out = [0_u8; BULK_FRAME_HEADER_BYTES];
    out[0..4].copy_from_slice(BULK_MEMORY_MAGIC);
    out[4] = BULK_MEMORY_VERSION;
    out[5] = hdr.opcode as u8;
    out[6] = hdr.priority.wire_byte();
    out[7] = hdr.flags;
    out[8..16].copy_from_slice(&hdr.req_id.to_be_bytes());
    let len_u32 = u32::try_from(hdr.payload_len).unwrap_or(u32::MAX);
    out[16..20].copy_from_slice(&len_u32.to_be_bytes());
    out[20..24].copy_from_slice(&hdr.crc32c.to_be_bytes());
    out
}

fn read_header_tcp(stream: &mut TcpStream) -> io::Result<Option<BulkFrameHeader>> {
    let mut raw_hdr = [0_u8; BULK_FRAME_HEADER_BYTES];
    match stream.read_exact(&mut raw_hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    if &raw_hdr[0..4] != BULK_MEMORY_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid BulkMemory frame magic",
        ));
    }
    if raw_hdr[4] != BULK_MEMORY_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported BulkMemory wire version {}", raw_hdr[4]),
        ));
    }
    let opcode = BulkOpcode::from_u8(raw_hdr[5]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown BulkMemory opcode {}", raw_hdr[5]),
        )
    })?;
    let priority = BulkPriorityClass::from_wire_byte(raw_hdr[6]).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown BulkMemory priority {}", raw_hdr[6]),
        )
    })?;
    let flags = raw_hdr[7];
    let req_id = u64::from_be_bytes(raw_hdr[8..16].try_into().unwrap_or([0; 8]));
    let payload_len = u32::from_be_bytes(raw_hdr[16..20].try_into().unwrap_or([0; 4])) as usize;
    let crc32c = u32::from_be_bytes(raw_hdr[20..24].try_into().unwrap_or([0; 4]));

    if payload_len > MAX_BULK_FRAME_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BulkMemory payload {payload_len} exceeds limit {MAX_BULK_FRAME_PAYLOAD_BYTES}"
            ),
        ));
    }
    Ok(Some(BulkFrameHeader {
        opcode,
        priority,
        flags,
        req_id,
        payload_len,
        crc32c,
    }))
}

fn read_frame_tcp(stream: &mut TcpStream) -> io::Result<Option<(BulkFrameHeader, Vec<u8>)>> {
    let Some(hdr) = read_header_tcp(stream)? else {
        return Ok(None);
    };
    let mut payload = Vec::with_capacity(hdr.payload_len);
    if hdr.payload_len > 0 {
        stream
            .take(hdr.payload_len as u64)
            .read_to_end(&mut payload)?;
        if payload.len() != hdr.payload_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated BulkMemory frame payload",
            ));
        }
    }
    if (hdr.flags & BULK_FLAG_HAS_CRC32C) != 0 {
        let actual = crc32c_castagnoli(&payload);
        if actual != hdr.crc32c {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "BulkMemory CRC32C mismatch: expected={:#x}, actual={actual:#x}",
                    hdr.crc32c
                ),
            ));
        }
    }
    Ok(Some((hdr, payload)))
}

fn write_frame_tcp_paced(
    stream: &mut TcpStream,
    hdr: BulkFrameHeader,
    payload: &[u8],
    qos: Option<&BulkQosScheduler>,
    prefer_send_zc: bool,
) -> io::Result<u64> {
    let raw_hdr = encode_header(hdr);

    // Fast path: uncapped large transfer over Linux `io_uring SEND_ZC` + `MSG_MORE`.
    #[cfg(target_os = "linux")]
    let can_direct_zc = prefer_send_zc
        && payload.len() >= 16 * 1024
        && qos.is_none_or(|q| {
            q.config
                .policy_for(hdr.priority)
                .max_bytes_per_sec()
                .is_none()
                && hdr.priority != BulkPriorityClass::Background
        });
    #[cfg(not(target_os = "linux"))]
    let can_direct_zc = {
        let _ = prefer_send_zc;
        false
    };

    if can_direct_zc {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let fd = stream.as_raw_fd();
            if send_tcp_header_more(fd, &raw_hdr).is_ok()
                && let Ok(sent) = zero_copy_send_memory_slice(fd, payload)
                && sent == payload.len()
            {
                if let Some(scheduler) = qos {
                    scheduler.pace_slice(hdr.priority, payload.len());
                }
                return Ok(payload.len() as u64);
            }
        }
    }

    stream.write_all(&raw_hdr)?;
    if payload.is_empty() {
        return Ok(0);
    }

    if let Some(scheduler) = qos {
        let mut offset = 0_usize;
        while offset < payload.len() {
            let end = (offset + QOS_PACING_SLICE_BYTES).min(payload.len());
            let slice = &payload[offset..end];
            scheduler.pace_slice(hdr.priority, slice.len());
            stream.write_all(slice)?;
            offset = end;
        }
    } else {
        stream.write_all(payload)?;
    }

    Ok(0)
}

/// Handles one persistent Keep-Alive `BulkMemory` TCP connection (invoked both by
/// [`start_bulk_memory_server`] and by [`crate::peer_server`] magic-byte multiplexing).
///
/// # Errors
///
/// Returns an I/O error if socket reads/writes fail.
#[allow(clippy::too_many_lines)]
pub fn handle_bulk_tcp_connection(
    mut stream: TcpStream,
    state: &SharedBulkMemoryState,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(state.io_timeout));
    let _ = stream.set_write_timeout(Some(state.io_timeout));
    state
        .metrics
        .connections_accepted
        .fetch_add(1, Ordering::Relaxed);

    let mut authenticated = state.allow_insecure_no_auth && state.auth_token.is_none();

    while let Some((hdr, payload)) = read_frame_tcp(&mut stream)? {
        state.metrics.bytes_received.fetch_add(
            (BULK_FRAME_HEADER_BYTES + payload.len()) as u64,
            Ordering::Relaxed,
        );

        if hdr.opcode == BulkOpcode::Auth {
            let token_ok = match &state.auth_token {
                Some(expected) => {
                    let supplied = String::from_utf8_lossy(&payload);
                    constant_time_eq(expected.as_bytes(), supplied.as_bytes())
                }
                None => state.allow_insecure_no_auth,
            };
            if token_ok {
                authenticated = true;
                send_response(
                    &mut stream,
                    state,
                    hdr.req_id,
                    hdr.priority,
                    BulkOpcode::ResponseOk,
                    &[],
                    0,
                )?;
            } else {
                state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
                send_response(
                    &mut stream,
                    state,
                    hdr.req_id,
                    hdr.priority,
                    BulkOpcode::ResponseErr,
                    b"unauthorized",
                    0,
                )?;
                return Ok(());
            }
            continue;
        }

        if !authenticated {
            state.metrics.auth_rejected.fetch_add(1, Ordering::Relaxed);
            send_response(
                &mut stream,
                state,
                hdr.req_id,
                hdr.priority,
                BulkOpcode::ResponseErr,
                b"authentication required",
                0,
            )?;
            return Ok(());
        }

        let _qos_guard = state.qos.enter(hdr.priority);
        // Zero-copy streaming fast path for untampered LAN `BatchGet` (eliminates
        // intermediate multi-MiB response `Vec` assembly and per-chunk `.to_vec()` copies).
        if hdr.opcode == BulkOpcode::BatchGet && (hdr.flags & BULK_FLAG_HAS_CRC32C) == 0 {
            match handle_streaming_batch_get(&mut stream, state, hdr, &payload) {
                Ok(()) => continue,
                Err(StreamBatchError::Io(e)) => return Err(e),
                Err(StreamBatchError::Protocol(msg)) => {
                    send_response(
                        &mut stream,
                        state,
                        hdr.req_id,
                        hdr.priority,
                        BulkOpcode::ResponseErr,
                        msg.as_bytes(),
                        0,
                    )?;
                    continue;
                }
            }
        }
        if hdr.opcode == BulkOpcode::StripeGetRange {
            match handle_stripe_get_range(&mut stream, state, hdr, &payload) {
                Ok(()) => continue,
                Err(StreamBatchError::Io(e)) => return Err(e),
                Err(StreamBatchError::Protocol(msg)) => {
                    send_response(
                        &mut stream,
                        state,
                        hdr.req_id,
                        hdr.priority,
                        BulkOpcode::ResponseErr,
                        msg.as_bytes(),
                        0,
                    )?;
                    continue;
                }
            }
        }
        let resp = dispatch_bulk_request(state, hdr, &payload);
        match resp {
            Ok(body) => {
                send_response(
                    &mut stream,
                    state,
                    hdr.req_id,
                    hdr.priority,
                    BulkOpcode::ResponseOk,
                    &body,
                    hdr.flags & BULK_FLAG_HAS_CRC32C,
                )?;
            }
            Err(msg) => {
                send_response(
                    &mut stream,
                    state,
                    hdr.req_id,
                    hdr.priority,
                    BulkOpcode::ResponseErr,
                    msg.as_bytes(),
                    0,
                )?;
            }
        }
    }

    Ok(())
}

enum StreamBatchError {
    Io(io::Error),
    Protocol(String),
}

enum BulkBlobData {
    Shared(Arc<[u8]>),
    Owned(Vec<u8>),
}

impl BulkBlobData {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Shared(b) => b,
            Self::Owned(v) => v,
        }
    }
}

fn resolve_key_shared(
    state: &SharedBulkMemoryState,
    key: &str,
) -> Result<Option<BulkBlobData>, String> {
    if let Some(mem) = &state.tier1_hot
        && let Some(buf) = mem.get(key)
    {
        return Ok(Some(BulkBlobData::Shared(buf)));
    }
    if let Some(vc) = &state.volatile_cache
        && let Some(buf) = vc.get(key).map_err(|e| e.to_string())?
    {
        return Ok(Some(BulkBlobData::Owned(buf)));
    }
    if let Some(store) = &state.layer_store
        && let Ok(digest) = Digest::parse(key)
        && let Some(path) = store.local_object_path(&digest)
        && let Ok(buf) = std::fs::read(&path)
    {
        return Ok(Some(BulkBlobData::Owned(buf)));
    }
    Ok(None)
}

fn write_slice_paced_or_zc(
    stream: &mut TcpStream,
    data: &[u8],
    priority: BulkPriorityClass,
    qos: &BulkQosScheduler,
    prefer_send_zc: bool,
) -> io::Result<u64> {
    if data.is_empty() {
        return Ok(0);
    }
    let uncapped_fast = qos
        .config
        .policy_for(priority)
        .max_bytes_per_sec()
        .is_none()
        && priority != BulkPriorityClass::Background;

    if uncapped_fast {
        #[cfg(target_os = "linux")]
        if prefer_send_zc && data.len() >= 64 * 1024 {
            use std::os::fd::AsRawFd;
            let fd = stream.as_raw_fd();
            if let Ok(sent) = zero_copy_send_memory_slice(fd, data)
                && sent == data.len()
            {
                qos.pace_slice(priority, data.len());
                return Ok(data.len() as u64);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = prefer_send_zc;
        qos.pace_slice(priority, data.len());
        stream.write_all(data)?;
        return Ok(0);
    }

    let mut offset = 0_usize;
    while offset < data.len() {
        let end = (offset + QOS_PACING_SLICE_BYTES).min(data.len());
        let slice = &data[offset..end];
        qos.pace_slice(priority, slice.len());
        stream.write_all(slice)?;
        offset = end;
    }
    Ok(0)
}

fn handle_streaming_batch_get(
    stream: &mut TcpStream,
    state: &SharedBulkMemoryState,
    hdr: BulkFrameHeader,
    payload: &[u8],
) -> Result<(), StreamBatchError> {
    state.metrics.batch_gets.fetch_add(1, Ordering::Relaxed);
    let mut cursor = payload;
    let count = read_u32(&mut cursor).map_err(StreamBatchError::Protocol)?;
    let mut items: Vec<Option<BulkBlobData>> = Vec::with_capacity(count as usize);
    let mut payload_len = 4_usize;
    for _ in 0..count {
        let key = read_string_u16(&mut cursor).map_err(StreamBatchError::Protocol)?;
        let maybe_blob = resolve_key_shared(state, &key).map_err(StreamBatchError::Protocol)?;
        payload_len = payload_len
            .checked_add(1)
            .ok_or_else(|| StreamBatchError::Protocol("BatchGet length overflow".to_owned()))?;
        if let Some(ref b) = maybe_blob {
            let blen = b.as_slice().len();
            let _ = u32::try_from(blen)
                .map_err(|_| StreamBatchError::Protocol("payload exceeds u32".to_owned()))?;
            payload_len = payload_len
                .checked_add(4 + blen)
                .ok_or_else(|| StreamBatchError::Protocol("BatchGet length overflow".to_owned()))?;
        }
        items.push(maybe_blob);
    }
    if payload_len > MAX_BULK_FRAME_PAYLOAD_BYTES {
        return Err(StreamBatchError::Protocol(format!(
            "BatchGet response {payload_len} exceeds limit {MAX_BULK_FRAME_PAYLOAD_BYTES}"
        )));
    }

    let resp_hdr = BulkFrameHeader {
        opcode: BulkOpcode::ResponseOk,
        priority: hdr.priority,
        flags: 0,
        req_id: hdr.req_id,
        payload_len,
        crc32c: 0,
    };
    let mut prefix = [0_u8; BULK_FRAME_HEADER_BYTES + 4];
    prefix[..BULK_FRAME_HEADER_BYTES].copy_from_slice(&encode_header(resp_hdr));
    prefix[BULK_FRAME_HEADER_BYTES..].copy_from_slice(&count.to_be_bytes());
    stream.write_all(&prefix).map_err(StreamBatchError::Io)?;

    let mut zc_total = 0_u64;
    for maybe_blob in &items {
        if let Some(blob) = maybe_blob {
            let slice = blob.as_slice();
            let mut item_hdr = [0_u8; 5];
            item_hdr[0] = 1;
            let len_u32 = u32::try_from(slice.len()).unwrap_or(u32::MAX);
            item_hdr[1..5].copy_from_slice(&len_u32.to_be_bytes());
            #[cfg(target_os = "linux")]
            if state.prefer_send_zc
                && slice.len() >= 64 * 1024
                && state
                    .qos
                    .config
                    .policy_for(hdr.priority)
                    .max_bytes_per_sec()
                    .is_none()
                && hdr.priority != BulkPriorityClass::Background
            {
                use std::os::fd::AsRawFd;
                let _ = send_tcp_header_more(stream.as_raw_fd(), &item_hdr);
            } else {
                stream.write_all(&item_hdr).map_err(StreamBatchError::Io)?;
            }
            #[cfg(not(target_os = "linux"))]
            stream.write_all(&item_hdr).map_err(StreamBatchError::Io)?;

            let zc = write_slice_paced_or_zc(
                stream,
                slice,
                hdr.priority,
                &state.qos,
                state.prefer_send_zc,
            )
            .map_err(StreamBatchError::Io)?;
            zc_total = zc_total.saturating_add(zc);
        } else {
            stream.write_all(&[0_u8]).map_err(StreamBatchError::Io)?;
        }
    }

    state.metrics.bytes_sent.fetch_add(
        (BULK_FRAME_HEADER_BYTES + payload_len) as u64,
        Ordering::Relaxed,
    );
    if zc_total > 0 {
        state
            .metrics
            .zero_copy_bytes_sent
            .fetch_add(zc_total, Ordering::Relaxed);
    }
    Ok(())
}

fn resolve_stripe_range(blob: &[u8], offset: u64, max_len: u32) -> Result<&[u8], String> {
    if (max_len as usize) > MAX_BULK_FRAME_PAYLOAD_BYTES - 13 {
        return Err(format!(
            "StripeGetRange max_len {max_len} exceeds frame limit {}",
            MAX_BULK_FRAME_PAYLOAD_BYTES - 13
        ));
    }
    let total = blob.len();
    let start = usize::try_from(offset).map_err(|_| "stripe offset overflows usize".to_owned())?;
    if start > total {
        return Err(format!("stripe offset {start} exceeds object size {total}"));
    }
    let end = start.saturating_add(max_len as usize).min(total);
    Ok(&blob[start..end])
}

fn handle_stripe_get_range(
    stream: &mut TcpStream,
    state: &SharedBulkMemoryState,
    hdr: BulkFrameHeader,
    payload: &[u8],
) -> Result<(), StreamBatchError> {
    state.metrics.striped_gets.fetch_add(1, Ordering::Relaxed);
    let mut cursor = payload;
    let key = read_string_u16(&mut cursor).map_err(StreamBatchError::Protocol)?;
    let offset = read_u64(&mut cursor).map_err(StreamBatchError::Protocol)?;
    let max_len = read_u32(&mut cursor).map_err(StreamBatchError::Protocol)?;

    let maybe_blob = resolve_key_shared(state, &key).map_err(StreamBatchError::Protocol)?;
    if (hdr.flags & BULK_FLAG_HAS_CRC32C) != 0 {
        let out = if let Some(blob) = maybe_blob {
            let full_slice = blob.as_slice();
            let range_slice = resolve_stripe_range(full_slice, offset, max_len)
                .map_err(StreamBatchError::Protocol)?;
            let mut out = Vec::with_capacity(range_slice.len().saturating_add(13));
            out.push(1);
            out.extend_from_slice(&(full_slice.len() as u64).to_be_bytes());
            let range_u32 = u32::try_from(range_slice.len()).unwrap_or(u32::MAX);
            out.extend_from_slice(&range_u32.to_be_bytes());
            out.extend_from_slice(range_slice);
            out
        } else {
            vec![0_u8]
        };
        return send_response(
            stream,
            state,
            hdr.req_id,
            hdr.priority,
            BulkOpcode::ResponseOk,
            &out,
            BULK_FLAG_HAS_CRC32C,
        )
        .map_err(StreamBatchError::Io);
    }

    let Some(blob) = maybe_blob else {
        let resp_hdr = BulkFrameHeader {
            opcode: BulkOpcode::ResponseOk,
            priority: hdr.priority,
            flags: 0,
            req_id: hdr.req_id,
            payload_len: 1,
            crc32c: 0,
        };
        let mut raw = [0_u8; BULK_FRAME_HEADER_BYTES + 1];
        raw[..BULK_FRAME_HEADER_BYTES].copy_from_slice(&encode_header(resp_hdr));
        raw[BULK_FRAME_HEADER_BYTES] = 0;
        stream.write_all(&raw).map_err(StreamBatchError::Io)?;
        state
            .metrics
            .bytes_sent
            .fetch_add((BULK_FRAME_HEADER_BYTES + 1) as u64, Ordering::Relaxed);
        return Ok(());
    };

    let full_slice = blob.as_slice();
    let range_slice =
        resolve_stripe_range(full_slice, offset, max_len).map_err(StreamBatchError::Protocol)?;
    let payload_len = 13 + range_slice.len();
    let resp_hdr = BulkFrameHeader {
        opcode: BulkOpcode::ResponseOk,
        priority: hdr.priority,
        flags: 0,
        req_id: hdr.req_id,
        payload_len,
        crc32c: 0,
    };
    let mut prefix = [0_u8; BULK_FRAME_HEADER_BYTES + 13];
    prefix[..BULK_FRAME_HEADER_BYTES].copy_from_slice(&encode_header(resp_hdr));
    prefix[BULK_FRAME_HEADER_BYTES] = 1;
    prefix[BULK_FRAME_HEADER_BYTES + 1..BULK_FRAME_HEADER_BYTES + 9]
        .copy_from_slice(&(full_slice.len() as u64).to_be_bytes());
    let range_u32 = u32::try_from(range_slice.len()).unwrap_or(u32::MAX);
    prefix[BULK_FRAME_HEADER_BYTES + 9..BULK_FRAME_HEADER_BYTES + 13]
        .copy_from_slice(&range_u32.to_be_bytes());

    stream.write_all(&prefix).map_err(StreamBatchError::Io)?;

    let zc = write_slice_paced_or_zc(
        stream,
        range_slice,
        hdr.priority,
        &state.qos,
        state.prefer_send_zc,
    )
    .map_err(StreamBatchError::Io)?;

    state.metrics.bytes_sent.fetch_add(
        (BULK_FRAME_HEADER_BYTES + payload_len) as u64,
        Ordering::Relaxed,
    );
    state
        .metrics
        .zero_copy_bytes_sent
        .fetch_add(zc, Ordering::Relaxed);
    Ok(())
}

fn send_response(
    stream: &mut TcpStream,
    state: &SharedBulkMemoryState,
    req_id: u64,
    priority: BulkPriorityClass,
    opcode: BulkOpcode,
    payload: &[u8],
    flags: u8,
) -> io::Result<()> {
    let crc32c = if (flags & BULK_FLAG_HAS_CRC32C) != 0 {
        crc32c_castagnoli(payload)
    } else {
        0
    };
    let resp_hdr = BulkFrameHeader {
        opcode,
        priority,
        flags,
        req_id,
        payload_len: payload.len(),
        crc32c,
    };
    let zc_bytes = write_frame_tcp_paced(
        stream,
        resp_hdr,
        payload,
        Some(&state.qos),
        state.prefer_send_zc,
    )?;
    state.metrics.bytes_sent.fetch_add(
        (BULK_FRAME_HEADER_BYTES + payload.len()) as u64,
        Ordering::Relaxed,
    );
    if zc_bytes > 0 {
        state
            .metrics
            .zero_copy_bytes_sent
            .fetch_add(zc_bytes, Ordering::Relaxed);
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn dispatch_bulk_request(
    state: &SharedBulkMemoryState,
    hdr: BulkFrameHeader,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let mut cursor = payload;
    match hdr.opcode {
        BulkOpcode::BatchPut => {
            state.metrics.batch_puts.fetch_add(1, Ordering::Relaxed);
            let count = read_u32(&mut cursor)?;
            let prefer_mem = (hdr.flags & BULK_FLAG_PREFER_TIER1_MEM) != 0;
            let mut stored = 0_u32;
            for _ in 0..count {
                let key = read_string_u16(&mut cursor)?;
                let has_tag = read_u8(&mut cursor)? != 0;
                let tag_raw = read_u64(&mut cursor)?;
                let tag = has_tag.then_some(tag_raw);
                let pin_ttl_ms = read_u64(&mut cursor)?;
                let pin_ttl = (pin_ttl_ms > 0).then(|| Duration::from_millis(pin_ttl_ms));
                let data = read_bytes_u32(&mut cursor)?;

                let mut wrote = false;
                if let Some(mem) = &state.tier1_hot
                    && (prefer_mem || state.volatile_cache.is_none())
                {
                    wrote = mem.put(&key, Arc::from(data), tag);
                }
                if let Some(vc) = &state.volatile_cache {
                    vc.put(&key, data, tag, pin_ttl)
                        .map_err(|e| e.to_string())?;
                    wrote = true;
                }
                if !wrote {
                    return Err("no Tier-1 or Tier-2 backing store accepted BatchPut".to_owned());
                }
                stored += 1;
            }
            Ok(stored.to_be_bytes().to_vec())
        }
        BulkOpcode::BatchGet => {
            state.metrics.batch_gets.fetch_add(1, Ordering::Relaxed);
            let count = read_u32(&mut cursor)?;
            let mut out = Vec::new();
            out.extend_from_slice(&count.to_be_bytes());
            for _ in 0..count {
                let key = read_string_u16(&mut cursor)?;
                if let Some(bytes) = resolve_key_bytes(state, &key)? {
                    out.push(1);
                    let len_u32 =
                        u32::try_from(bytes.len()).map_err(|_| "payload exceeds u32".to_owned())?;
                    out.extend_from_slice(&len_u32.to_be_bytes());
                    out.extend_from_slice(&bytes);
                } else {
                    out.push(0);
                }
            }
            Ok(out)
        }
        BulkOpcode::BatchExists => {
            state.metrics.batch_exists.fetch_add(1, Ordering::Relaxed);
            let count = read_u32(&mut cursor)?;
            let mut out = Vec::with_capacity(4 + count as usize);
            out.extend_from_slice(&count.to_be_bytes());
            for _ in 0..count {
                let key = read_string_u16(&mut cursor)?;
                let exists = key_exists(state, &key);
                out.push(u8::from(exists));
            }
            Ok(out)
        }
        BulkOpcode::Prefetch => {
            state.metrics.prefetches.fetch_add(1, Ordering::Relaxed);
            let count = read_u32(&mut cursor)?;
            let mut warmed = 0_u32;
            for _ in 0..count {
                let key = read_string_u16(&mut cursor)?;
                if let Some(mem) = &state.tier1_hot
                    && !mem.exists(&key)
                    && let Some(bytes) = resolve_key_bytes(state, &key)?
                    && mem.put(&key, Arc::from(bytes.as_slice()), None)
                {
                    warmed += 1;
                }
            }
            Ok(warmed.to_be_bytes().to_vec())
        }
        BulkOpcode::Pin => {
            state.metrics.pins.fetch_add(1, Ordering::Relaxed);
            let key = read_string_u16(&mut cursor)?;
            let ttl_ms = read_u64(&mut cursor)?;
            let vc = state
                .volatile_cache
                .as_ref()
                .ok_or_else(|| "VolatileCache not configured for Pin".to_owned())?;
            let receipt = vc
                .pin(&key, Duration::from_millis(ttl_ms.max(1)))
                .map_err(|e| e.to_string())?;
            Ok(receipt.pin_refs.to_be_bytes().to_vec())
        }
        BulkOpcode::Unpin => {
            state.metrics.unpins.fetch_add(1, Ordering::Relaxed);
            let key = read_string_u16(&mut cursor)?;
            let vc = state
                .volatile_cache
                .as_ref()
                .ok_or_else(|| "VolatileCache not configured for Unpin".to_owned())?;
            let remaining = vc.unpin(&key).map_err(|e| e.to_string())?;
            Ok(remaining.to_be_bytes().to_vec())
        }
        BulkOpcode::EvictByTag => {
            state.metrics.tag_evictions.fetch_add(1, Ordering::Relaxed);
            let tag = read_u64(&mut cursor)?;
            let mut report = EvictByTagReport::default();
            if let Some(mem) = &state.tier1_hot {
                let (entries, bytes) = mem.evict_by_tag(tag);
                report.reclaimed_entries = report.reclaimed_entries.saturating_add(entries);
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
            }
            if let Some(vc) = &state.volatile_cache {
                let vc_report = vc.evict_by_tag(tag);
                report.new_tag_gen = vc_report.new_tag_gen;
                report.reclaimed_entries = report
                    .reclaimed_entries
                    .saturating_add(vc_report.reclaimed_entries);
                report.reclaimed_bytes = report
                    .reclaimed_bytes
                    .saturating_add(vc_report.reclaimed_bytes);
                report.deferred_pinned_entries = vc_report.deferred_pinned_entries;
            }
            let mut out = Vec::with_capacity(32);
            out.extend_from_slice(&report.new_tag_gen.to_be_bytes());
            out.extend_from_slice(&report.reclaimed_entries.to_be_bytes());
            out.extend_from_slice(&report.reclaimed_bytes.to_be_bytes());
            out.extend_from_slice(&report.deferred_pinned_entries.to_be_bytes());
            Ok(out)
        }
        BulkOpcode::StripePutBegin => {
            let transfer_id = read_u64(&mut cursor)?;
            let key = read_string_u16(&mut cursor)?;
            let total_len = read_u64(&mut cursor)?;
            let expected_chunks = read_u32(&mut cursor)? as usize;
            let has_tag = read_u8(&mut cursor)? != 0;
            let tag_raw = read_u64(&mut cursor)?;
            let tag = has_tag.then_some(tag_raw);
            let pin_ttl_ms = read_u64(&mut cursor)?;
            let pin_ttl = (pin_ttl_ms != 0).then(|| Duration::from_millis(pin_ttl_ms));
            let prefer_mem = (hdr.flags & BULK_FLAG_PREFER_TIER1_MEM) != 0;

            state.staging.begin(
                transfer_id,
                key,
                total_len,
                expected_chunks,
                tag,
                pin_ttl,
                prefer_mem,
                state.io_timeout,
            )?;
            Ok(Vec::new())
        }
        BulkOpcode::StripePutChunk => {
            let transfer_id = read_u64(&mut cursor)?;
            let chunk_idx = read_u32(&mut cursor)? as usize;
            let offset = read_u64(&mut cursor)?;
            let data = read_bytes_u32(&mut cursor)?;
            state
                .staging
                .put_chunk(transfer_id, chunk_idx, offset, hdr.crc32c, data.to_vec())?;
            Ok(Vec::new())
        }
        BulkOpcode::StripePutCommit => {
            let transfer_id = read_u64(&mut cursor)?;
            let abort = read_u8(&mut cursor)? != 0;
            let has_manifest_crc = read_u8(&mut cursor)? != 0;
            let manifest_crc_raw = read_u32(&mut cursor)?;
            let expected_manifest_crc = has_manifest_crc.then_some(manifest_crc_raw);
            if abort {
                if state.staging.abort(transfer_id) {
                    state.metrics.striped_aborts.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(0_u32.to_be_bytes().to_vec());
            }
            let transfer = state.staging.take_for_commit(transfer_id)?;
            let total_usize = usize::try_from(transfer.total_len)
                .map_err(|_| "striped total_len overflows usize".to_owned())?;
            let mut assembled = Vec::with_capacity(total_usize);
            let mut chunk_crc_buf = Vec::with_capacity(transfer.chunks.len() * 4);
            let mut expected_offset = 0_u64;
            for (idx, slot) in transfer.chunks.into_iter().enumerate() {
                let Some((offset, frame_crc32c, chunk_bytes)) = slot else {
                    state.metrics.striped_aborts.fetch_add(1, Ordering::Relaxed);
                    return Err(format!("missing stripe chunk {idx} on commit"));
                };
                if offset != expected_offset {
                    state.metrics.striped_aborts.fetch_add(1, Ordering::Relaxed);
                    return Err(format!(
                        "non-contiguous stripe chunk {idx}: expected offset {expected_offset}, got {offset}"
                    ));
                }
                expected_offset = expected_offset.saturating_add(chunk_bytes.len() as u64);
                chunk_crc_buf.extend_from_slice(&frame_crc32c.to_be_bytes());
                assembled.extend_from_slice(&chunk_bytes);
            }
            if expected_offset != transfer.total_len {
                state.metrics.striped_aborts.fetch_add(1, Ordering::Relaxed);
                return Err(format!(
                    "striped length mismatch: expected {}, assembled {expected_offset}",
                    transfer.total_len
                ));
            }
            if let Some(expected_crc) = expected_manifest_crc {
                let actual_crc = crc32c_castagnoli(&chunk_crc_buf);
                if actual_crc != expected_crc {
                    state.metrics.striped_aborts.fetch_add(1, Ordering::Relaxed);
                    return Err(format!(
                        "striped manifest CRC32C mismatch: expected={expected_crc:#x}, actual={actual_crc:#x}"
                    ));
                }
            }

            let arc_data: Arc<[u8]> = Arc::from(assembled);
            let mut wrote = false;
            if let Some(mem) = &state.tier1_hot
                && (transfer.prefer_tier1_mem || state.volatile_cache.is_none())
            {
                wrote = mem.put(&transfer.key, Arc::clone(&arc_data), transfer.tag);
            }
            if let Some(vc) = &state.volatile_cache {
                vc.put(&transfer.key, &arc_data, transfer.tag, transfer.pin_ttl)
                    .map_err(|e| e.to_string())?;
                wrote = true;
            }
            if !wrote {
                return Err("no Tier-1 or Tier-2 backing store accepted StripePutCommit".to_owned());
            }
            state.metrics.striped_puts.fetch_add(1, Ordering::Relaxed);
            Ok(1_u32.to_be_bytes().to_vec())
        }
        BulkOpcode::Auth
        | BulkOpcode::ResponseOk
        | BulkOpcode::ResponseErr
        | BulkOpcode::StripeGetRange => Err("unexpected opcode in request".to_owned()),
    }
}

fn resolve_key_bytes(state: &SharedBulkMemoryState, key: &str) -> Result<Option<Vec<u8>>, String> {
    if let Some(mem) = &state.tier1_hot
        && let Some(buf) = mem.get(key)
    {
        return Ok(Some(buf.to_vec()));
    }
    if let Some(vc) = &state.volatile_cache
        && let Some(buf) = vc.get(key).map_err(|e| e.to_string())?
    {
        return Ok(Some(buf));
    }
    if let Some(store) = &state.layer_store
        && let Ok(digest) = Digest::parse(key)
        && let Some(path) = store.local_object_path(&digest)
        && let Ok(buf) = std::fs::read(&path)
    {
        return Ok(Some(buf));
    }
    Ok(None)
}

fn key_exists(state: &SharedBulkMemoryState, key: &str) -> bool {
    if state.tier1_hot.as_ref().is_some_and(|m| m.exists(key)) {
        return true;
    }
    if state
        .volatile_cache
        .as_ref()
        .is_some_and(|vc| vc.exists(key))
    {
        return true;
    }
    if let Some(store) = &state.layer_store
        && let Ok(digest) = Digest::parse(key)
        && store.local_object_path(&digest).is_some()
    {
        return true;
    }
    false
}

/// One item in a [`BulkMemoryClient::batch_put`] request.
#[derive(Clone, Debug)]
pub struct BulkPutItem<'a> {
    pub key: &'a str,
    pub data: &'a [u8],
    pub tag: Option<u64>,
    pub pin_lease_ttl: Option<Duration>,
}

static NEXT_STRIPE_TRANSFER_ID: AtomicU64 = AtomicU64::new(1);

/// Persistent Keep-Alive `BulkMemory` Peer client with zero-config striped multi-stream TCP
/// auto-promotion for large payloads (`>= 4 MiB`, Issue #268).
pub struct BulkMemoryClient {
    addr: SocketAddr,
    auth_token: Option<String>,
    stream: TcpStream,
    stripe_pool: Vec<TcpStream>,
    max_stripe_streams: usize,
    transport_kind: BulkTransportKind,
    next_req_id: u64,
    verify_crc32c: bool,
    prefer_send_zc: bool,
}

impl BulkMemoryClient {
    /// Connects a persistent binary `BulkMemory` session to `addr` and authenticates if `auth_token`
    /// is provided.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if connection or authentication fails.
    pub fn connect(
        addr: SocketAddr,
        auth_token: Option<&str>,
        preference: BulkTransportPreference,
        verify_crc32c: bool,
    ) -> io::Result<Self> {
        let transport_kind = negotiate_bulk_transport(preference, is_loopback_addr(addr), false);
        let prefer_send_zc = matches!(transport_kind, BulkTransportKind::IoUringSendZcTcp);
        let stream = open_authenticated_stream(addr, auth_token, prefer_send_zc)?;

        Ok(Self {
            addr,
            auth_token: auth_token.map(str::to_owned),
            stream,
            stripe_pool: Vec::new(),
            max_stripe_streams: MAX_STRIPED_TCP_STREAMS,
            transport_kind,
            next_req_id: 2,
            verify_crc32c,
            prefer_send_zc,
        })
    }

    /// Negotiated physical transport kind for this session.
    #[must_use]
    pub const fn transport_kind(&self) -> BulkTransportKind {
        self.transport_kind
    }

    /// Sends a `BatchPut` with explicit `priority` and optional Tier-1 hot memory preference.
    /// Automatically promotes items `>= 4 MiB` to striped multi-stream TCP (`Issue #268`).
    ///
    /// # Errors
    ///
    /// Returns an I/O error on wire failure or server rejection.
    pub fn batch_put(
        &mut self,
        items: &[BulkPutItem<'_>],
        priority: BulkPriorityClass,
        prefer_tier1_mem: bool,
    ) -> io::Result<u32> {
        if self.max_stripe_streams > 1
            && items
                .iter()
                .any(|item| item.data.len() >= STRIPED_AUTO_PROMOTE_BYTES)
        {
            return self.batch_put_mixed_striped(items, priority, prefer_tier1_mem);
        }
        let mut body = Vec::new();
        let count = u32::try_from(items.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many batch_put items"))?;
        body.extend_from_slice(&count.to_be_bytes());
        for item in items {
            write_string_u16(&mut body, item.key)?;
            if let Some(t) = item.tag {
                body.push(1);
                body.extend_from_slice(&t.to_be_bytes());
            } else {
                body.push(0);
                body.extend_from_slice(&0_u64.to_be_bytes());
            }
            let ttl_ms = item
                .pin_lease_ttl
                .map_or(0_u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            body.extend_from_slice(&ttl_ms.to_be_bytes());
            let data_len = u32::try_from(item.data.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "item exceeds u32"))?;
            body.extend_from_slice(&data_len.to_be_bytes());
            body.extend_from_slice(item.data);
        }
        let mut flags = u8::from(self.verify_crc32c) * BULK_FLAG_HAS_CRC32C;
        if prefer_tier1_mem {
            flags |= BULK_FLAG_PREFER_TIER1_MEM;
        }
        let resp = self.roundtrip(BulkOpcode::BatchPut, priority, flags, &body)?;
        let mut cur = resp.as_slice();
        read_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))
    }

    /// Sends a `BatchGet` with explicit `priority`.
    /// Single-key requests automatically promote large objects (`> 4 MiB`) to striped
    /// multi-stream TCP while serving small objects in 1 RTT on the primary stream.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on wire failure or server error.
    #[allow(clippy::too_many_lines)]
    pub fn batch_get(
        &mut self,
        keys: &[&str],
        priority: BulkPriorityClass,
    ) -> io::Result<Vec<Option<Vec<u8>>>> {
        if keys.len() == 1 && self.max_stripe_streams > 1 {
            return Ok(vec![self.get_striped(keys[0], priority)?]);
        }
        let mut body = Vec::new();
        let count = u32::try_from(keys.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many batch_get keys"))?;
        body.extend_from_slice(&count.to_be_bytes());
        for k in keys {
            write_string_u16(&mut body, k)?;
        }

        // Zero-copy streaming client path when CRC32C is disabled (trusted AZ LAN):
        // avoids allocating a giant intermediate frame buffer and copying every chunk twice.
        if !self.verify_crc32c {
            let req_id = self.next_req_id;
            self.next_req_id = self.next_req_id.wrapping_add(1);
            let hdr = BulkFrameHeader {
                opcode: BulkOpcode::BatchGet,
                priority,
                flags: 0,
                req_id,
                payload_len: body.len(),
                crc32c: 0,
            };
            write_frame_tcp_paced(&mut self.stream, hdr, &body, None, false)?;

            let resp_hdr = read_header_tcp(&mut self.stream)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "BulkMemory peer closed connection before replying",
                )
            })?;
            if resp_hdr.req_id != req_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "BulkMemory response req_id mismatch: expected={req_id}, got={}",
                        resp_hdr.req_id
                    ),
                ));
            }
            if resp_hdr.opcode == BulkOpcode::ResponseErr {
                let mut err_buf = vec![0_u8; resp_hdr.payload_len];
                if !err_buf.is_empty() {
                    self.stream.read_exact(&mut err_buf)?;
                }
                return Err(io::Error::other(
                    String::from_utf8_lossy(&err_buf).into_owned(),
                ));
            }
            if resp_hdr.opcode != BulkOpcode::ResponseOk {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "unexpected BulkMemory response opcode {:?}",
                        resp_hdr.opcode
                    ),
                ));
            }
            let mut count_bytes = [0_u8; 4];
            self.stream.read_exact(&mut count_bytes)?;
            let resp_count = u32::from_be_bytes(count_bytes) as usize;
            let mut out = Vec::with_capacity(resp_count);
            for _ in 0..resp_count {
                let mut found = [0_u8; 1];
                self.stream.read_exact(&mut found)?;
                if found[0] == 0 {
                    out.push(None);
                } else {
                    let mut len_bytes = [0_u8; 4];
                    self.stream.read_exact(&mut len_bytes)?;
                    let item_len = u32::from_be_bytes(len_bytes) as usize;
                    if item_len > MAX_BULK_FRAME_PAYLOAD_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "BulkMemory item exceeds max frame size",
                        ));
                    }
                    let mut buf = Vec::with_capacity(item_len);
                    (&mut self.stream)
                        .take(item_len as u64)
                        .read_to_end(&mut buf)?;
                    if buf.len() != item_len {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated BulkMemory streaming BatchGet item",
                        ));
                    }
                    out.push(Some(buf));
                }
            }
            return Ok(out);
        }

        let flags = BULK_FLAG_HAS_CRC32C;
        let resp = self.roundtrip(BulkOpcode::BatchGet, priority, flags, &body)?;
        let mut cur = resp.as_slice();
        let resp_count =
            read_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
        let mut out = Vec::with_capacity(resp_count as usize);
        for _ in 0..resp_count {
            let found =
                read_u8(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
            if found == 0 {
                out.push(None);
            } else {
                let slice = read_bytes_u32(&mut cur)
                    .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
                out.push(Some(slice.to_vec()));
            }
        }
        Ok(out)
    }

    /// Sends a `BatchExists` probe.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on wire failure.
    pub fn batch_exists(
        &mut self,
        keys: &[&str],
        priority: BulkPriorityClass,
    ) -> io::Result<Vec<bool>> {
        let mut body = Vec::new();
        let count = u32::try_from(keys.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "too many batch_exists keys")
        })?;
        body.extend_from_slice(&count.to_be_bytes());
        for k in keys {
            write_string_u16(&mut body, k)?;
        }
        let resp = self.roundtrip(BulkOpcode::BatchExists, priority, 0, &body)?;
        let mut cur = resp.as_slice();
        let resp_count =
            read_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
        let mut out = Vec::with_capacity(resp_count as usize);
        for _ in 0..resp_count {
            let flag =
                read_u8(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
            out.push(flag != 0);
        }
        Ok(out)
    }

    /// Sends a `Prefetch` hint warming keys into the peer's Tier-1 hot memory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on wire failure.
    pub fn prefetch(&mut self, keys: &[&str], priority: BulkPriorityClass) -> io::Result<u32> {
        let mut body = Vec::new();
        let count = u32::try_from(keys.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many prefetch keys"))?;
        body.extend_from_slice(&count.to_be_bytes());
        for k in keys {
            write_string_u16(&mut body, k)?;
        }
        let resp = self.roundtrip(BulkOpcode::Prefetch, priority, 0, &body)?;
        let mut cur = resp.as_slice();
        read_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))
    }

    /// Acquires a reference-counted pin on `key` for `lease_ttl`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `key` is missing or the server rejects the pin.
    pub fn pin(&mut self, key: &str, lease_ttl: Duration) -> io::Result<u32> {
        let mut body = Vec::new();
        write_string_u16(&mut body, key)?;
        let ttl_ms = u64::try_from(lease_ttl.as_millis()).unwrap_or(u64::MAX);
        body.extend_from_slice(&ttl_ms.to_be_bytes());
        let resp = self.roundtrip(BulkOpcode::Pin, BulkPriorityClass::Interactive, 0, &body)?;
        let mut cur = resp.as_slice();
        read_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))
    }

    /// Releases one pin reference on `key`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `key` is missing or pin count underflows.
    pub fn unpin(&mut self, key: &str) -> io::Result<u32> {
        let mut body = Vec::new();
        write_string_u16(&mut body, key)?;
        let resp = self.roundtrip(BulkOpcode::Unpin, BulkPriorityClass::Interactive, 0, &body)?;
        let mut cur = resp.as_slice();
        read_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))
    }

    /// Invalidates all keys stamped with `tag` in `O(1)`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on wire failure.
    pub fn evict_by_tag(&mut self, tag: u64) -> io::Result<EvictByTagReport> {
        let resp = self.roundtrip(
            BulkOpcode::EvictByTag,
            BulkPriorityClass::Interactive,
            0,
            &tag.to_be_bytes(),
        )?;
        let mut cur = resp.as_slice();
        Ok(EvictByTagReport {
            new_tag_gen: read_u64(&mut cur)
                .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?,
            reclaimed_entries: read_u64(&mut cur)
                .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?,
            reclaimed_bytes: read_u64(&mut cur)
                .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?,
            deferred_pinned_entries: read_u64(&mut cur)
                .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?,
        })
    }

    fn roundtrip(
        &mut self,
        opcode: BulkOpcode,
        priority: BulkPriorityClass,
        flags: u8,
        payload: &[u8],
    ) -> io::Result<Vec<u8>> {
        roundtrip_on_stream(
            &mut self.stream,
            &mut self.next_req_id,
            opcode,
            priority,
            flags,
            payload,
            self.prefer_send_zc,
        )
    }
}

fn write_string_u16(out: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "key length exceeds u16"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_u8(cur: &mut &[u8]) -> Result<u8, String> {
    if cur.is_empty() {
        return Err("truncated BulkMemory payload (u8)".to_owned());
    }
    let val = cur[0];
    *cur = &cur[1..];
    Ok(val)
}

fn read_u16(cur: &mut &[u8]) -> Result<u16, String> {
    if cur.len() < 2 {
        return Err("truncated BulkMemory payload (u16)".to_owned());
    }
    let val = u16::from_be_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(val)
}

fn read_u32(cur: &mut &[u8]) -> Result<u32, String> {
    if cur.len() < 4 {
        return Err("truncated BulkMemory payload (u32)".to_owned());
    }
    let val = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(val)
}

fn read_u64(cur: &mut &[u8]) -> Result<u64, String> {
    if cur.len() < 8 {
        return Err("truncated BulkMemory payload (u64)".to_owned());
    }
    let val = u64::from_be_bytes([
        cur[0], cur[1], cur[2], cur[3], cur[4], cur[5], cur[6], cur[7],
    ]);
    *cur = &cur[8..];
    Ok(val)
}

fn read_string_u16(cur: &mut &[u8]) -> Result<String, String> {
    let len = usize::from(read_u16(cur)?);
    if cur.len() < len {
        return Err("truncated BulkMemory string".to_owned());
    }
    let raw = &cur[..len];
    *cur = &cur[len..];
    String::from_utf8(raw.to_vec()).map_err(|e| format!("invalid UTF-8 key: {e}"))
}

fn read_bytes_u32<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let len = read_u32(cur)? as usize;
    if cur.len() < len {
        return Err("truncated BulkMemory byte slice".to_owned());
    }
    let raw = &cur[..len];
    *cur = &cur[len..];
    Ok(raw)
}

fn open_authenticated_stream(
    addr: SocketAddr,
    auth_token: Option<&str>,
    prefer_send_zc: bool,
) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&addr, DEFAULT_BULK_IO_TIMEOUT)?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(DEFAULT_BULK_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_BULK_IO_TIMEOUT));
    if let Some(token) = auth_token {
        let mut req_id = 1_u64;
        roundtrip_on_stream(
            &mut stream,
            &mut req_id,
            BulkOpcode::Auth,
            BulkPriorityClass::Realtime,
            0,
            token.as_bytes(),
            prefer_send_zc,
        )?;
    }
    Ok(stream)
}

fn roundtrip_on_stream_with_crc(
    stream: &mut TcpStream,
    next_req_id: &mut u64,
    opcode: BulkOpcode,
    priority: BulkPriorityClass,
    flags: u8,
    payload: &[u8],
    prefer_send_zc: bool,
) -> io::Result<(u32, Vec<u8>)> {
    let req_id = *next_req_id;
    *next_req_id = next_req_id.wrapping_add(1);
    let crc32c = if (flags & BULK_FLAG_HAS_CRC32C) != 0 {
        crc32c_castagnoli(payload)
    } else {
        0
    };
    let hdr = BulkFrameHeader {
        opcode,
        priority,
        flags,
        req_id,
        payload_len: payload.len(),
        crc32c,
    };
    write_frame_tcp_paced(stream, hdr, payload, None, prefer_send_zc)?;

    let Some((resp_hdr, resp_body)) = read_frame_tcp(stream)? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "BulkMemory peer closed connection before replying",
        ));
    };
    if resp_hdr.req_id != req_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BulkMemory response req_id mismatch: expected={req_id}, got={}",
                resp_hdr.req_id
            ),
        ));
    }
    match resp_hdr.opcode {
        BulkOpcode::ResponseOk => {
            if (flags & BULK_FLAG_HAS_CRC32C) != 0 && (resp_hdr.flags & BULK_FLAG_HAS_CRC32C) == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "BulkMemory peer omitted requested CRC32C flag on ResponseOk",
                ));
            }
            Ok((crc32c, resp_body))
        }
        BulkOpcode::ResponseErr => Err(io::Error::other(
            String::from_utf8_lossy(&resp_body).into_owned(),
        )),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected BulkMemory response opcode {other:?}"),
        )),
    }
}

fn roundtrip_on_stream(
    stream: &mut TcpStream,
    next_req_id: &mut u64,
    opcode: BulkOpcode,
    priority: BulkPriorityClass,
    flags: u8,
    payload: &[u8],
    prefer_send_zc: bool,
) -> io::Result<Vec<u8>> {
    roundtrip_on_stream_with_crc(
        stream,
        next_req_id,
        opcode,
        priority,
        flags,
        payload,
        prefer_send_zc,
    )
    .map(|(_, body)| body)
}

fn send_stripe_get_range_streaming_header(
    stream: &mut TcpStream,
    next_req_id: &mut u64,
    key: &str,
    offset: u64,
    max_len: u32,
    priority: BulkPriorityClass,
) -> io::Result<Option<(u64, usize)>> {
    let mut body = Vec::with_capacity(2 + key.len() + 12);
    write_string_u16(&mut body, key)?;
    body.extend_from_slice(&offset.to_be_bytes());
    body.extend_from_slice(&max_len.to_be_bytes());

    let req_id = *next_req_id;
    *next_req_id = next_req_id.wrapping_add(1);
    let hdr = BulkFrameHeader {
        opcode: BulkOpcode::StripeGetRange,
        priority,
        flags: 0,
        req_id,
        payload_len: body.len(),
        crc32c: 0,
    };
    write_frame_tcp_paced(stream, hdr, &body, None, false)?;
    let resp_hdr = read_header_tcp(stream)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "BulkMemory peer closed connection before replying",
        )
    })?;
    if resp_hdr.req_id != req_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BulkMemory response req_id mismatch: expected={req_id}, got={}",
                resp_hdr.req_id
            ),
        ));
    }
    if resp_hdr.opcode == BulkOpcode::ResponseErr {
        let mut err_buf = vec![0_u8; resp_hdr.payload_len];
        if !err_buf.is_empty() {
            stream.read_exact(&mut err_buf)?;
        }
        return Err(io::Error::other(
            String::from_utf8_lossy(&err_buf).into_owned(),
        ));
    }
    if resp_hdr.opcode != BulkOpcode::ResponseOk {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected BulkMemory response opcode {:?}",
                resp_hdr.opcode
            ),
        ));
    }
    if resp_hdr.flags != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected BulkMemory flags on streaming StripeGetRange: {}",
                resp_hdr.flags
            ),
        ));
    }
    let mut found = [0_u8; 1];
    stream.read_exact(&mut found)?;
    if found[0] == 0 {
        return Ok(None);
    }
    let mut meta = [0_u8; 12];
    stream.read_exact(&mut meta)?;
    let total_len = u64::from_be_bytes(meta[0..8].try_into().unwrap_or([0; 8]));
    let slice_len = u32::from_be_bytes(meta[8..12].try_into().unwrap_or([0; 4])) as usize;
    if resp_hdr.payload_len != 13 + slice_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "BulkMemory stripe payload_len mismatch: header={}, slice={slice_len}",
                resp_hdr.payload_len
            ),
        ));
    }
    Ok(Some((total_len, slice_len)))
}

#[allow(clippy::too_many_arguments)]
fn fetch_stripe_range_into_slice(
    stream: &mut TcpStream,
    next_req_id: &mut u64,
    key: &str,
    offset: u64,
    expected_total_len: u64,
    dst: &mut [u8],
    priority: BulkPriorityClass,
    verify_crc32c: bool,
) -> io::Result<()> {
    let len_u32 = u32::try_from(dst.len()).unwrap_or(u32::MAX);
    if verify_crc32c {
        let Some((seen_total, bytes)) = fetch_stripe_range_on_stream(
            stream,
            next_req_id,
            key,
            offset,
            len_u32,
            priority,
            true,
        )?
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "striped GET missing object mid-transfer",
            ));
        };
        if seen_total != expected_total_len || bytes.len() != dst.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "striped GET concurrent object mutation or truncated slice",
            ));
        }
        dst.copy_from_slice(&bytes);
        return Ok(());
    }

    let Some((seen_total, slice_len)) = send_stripe_get_range_streaming_header(
        stream,
        next_req_id,
        key,
        offset,
        len_u32,
        priority,
    )?
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "striped GET missing object mid-transfer",
        ));
    };
    if seen_total != expected_total_len || slice_len != dst.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "striped GET concurrent object mutation or truncated slice",
        ));
    }
    stream.read_exact(dst)
}

fn fetch_stripe_range_on_stream(
    stream: &mut TcpStream,
    next_req_id: &mut u64,
    key: &str,
    offset: u64,
    max_len: u32,
    priority: BulkPriorityClass,
    verify_crc32c: bool,
) -> io::Result<Option<(u64, Vec<u8>)>> {
    if !verify_crc32c {
        let Some((total_len, slice_len)) = send_stripe_get_range_streaming_header(
            stream,
            next_req_id,
            key,
            offset,
            max_len,
            priority,
        )?
        else {
            return Ok(None);
        };
        let mut buf = vec![0_u8; slice_len];
        stream.read_exact(&mut buf)?;
        return Ok(Some((total_len, buf)));
    }

    let mut body = Vec::with_capacity(2 + key.len() + 12);
    write_string_u16(&mut body, key)?;
    body.extend_from_slice(&offset.to_be_bytes());
    body.extend_from_slice(&max_len.to_be_bytes());
    let resp = roundtrip_on_stream(
        stream,
        next_req_id,
        BulkOpcode::StripeGetRange,
        priority,
        BULK_FLAG_HAS_CRC32C,
        &body,
        false,
    )?;
    let mut cur = resp.as_slice();
    let found = read_u8(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
    if found == 0 {
        return Ok(None);
    }
    let total_len =
        read_u64(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
    let slice =
        read_bytes_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
    Ok(Some((total_len, slice.to_vec())))
}

impl BulkMemoryClient {
    /// Bounds the maximum number of parallel striped TCP streams (`1..=8`).
    /// Setting `1` disables multi-stream striping (useful for OFF-vs-ON ablations).
    #[must_use]
    pub fn with_max_stripe_streams(mut self, max_streams: usize) -> Self {
        self.max_stripe_streams = max_streams.clamp(1, MAX_STRIPED_TCP_STREAMS);
        self
    }

    /// Number of currently warm keep-alive worker sockets in the client stripe pool.
    #[must_use]
    pub fn active_stripe_connections(&self) -> usize {
        self.stripe_pool.len()
    }

    fn take_stripe_workers(&mut self, count: usize) -> io::Result<Vec<TcpStream>> {
        let mut workers = Vec::with_capacity(count);
        while workers.len() < count {
            if let Some(conn) = self.stripe_pool.pop() {
                workers.push(conn);
            } else {
                workers.push(open_authenticated_stream(
                    self.addr,
                    self.auth_token.as_deref(),
                    self.prefer_send_zc,
                )?);
            }
        }
        Ok(workers)
    }

    fn batch_put_mixed_striped(
        &mut self,
        items: &[BulkPutItem<'_>],
        priority: BulkPriorityClass,
        prefer_tier1_mem: bool,
    ) -> io::Result<u32> {
        let mut stored = 0_u32;
        let mut small_items = Vec::new();
        for item in items {
            if item.data.len() >= STRIPED_AUTO_PROMOTE_BYTES {
                stored =
                    stored.saturating_add(self.put_striped(item, priority, prefer_tier1_mem)?);
            } else {
                small_items.push(item.clone());
            }
        }
        if !small_items.is_empty() {
            stored =
                stored.saturating_add(self.batch_put(&small_items, priority, prefer_tier1_mem)?);
        }
        Ok(stored)
    }

    /// Uploads a single item using zero-config striped multi-stream TCP (`4..=8` parallel
    /// keep-alive streams for payloads `>= 4 MiB`, falling back to single-frame `BatchPut` for
    /// small payloads `< 4 MiB`). Fails closed with automatic server-side staging abort on any
    /// partial-stripe error.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on wire failure, staging cap rejection, or integrity mismatch.
    #[allow(clippy::too_many_lines)]
    pub fn put_striped(
        &mut self,
        item: &BulkPutItem<'_>,
        priority: BulkPriorityClass,
        prefer_tier1_mem: bool,
    ) -> io::Result<u32> {
        let plan = choose_stripe_plan_capped(item.data.len(), self.max_stripe_streams);
        if plan.stream_count <= 1 && item.data.len() < MAX_BULK_FRAME_PAYLOAD_BYTES {
            return self.batch_put(std::slice::from_ref(item), priority, prefer_tier1_mem);
        }

        let transfer_id = NEXT_STRIPE_TRANSFER_ID.fetch_add(1, Ordering::Relaxed);
        let chunk_size = plan.chunk_bytes.max(1);
        let chunk_count = item.data.len().div_ceil(chunk_size);
        let chunk_count_u32 = u32::try_from(chunk_count).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "striped chunk count exceeds u32",
            )
        })?;

        let mut begin_body = Vec::with_capacity(48 + item.key.len());
        begin_body.extend_from_slice(&transfer_id.to_be_bytes());
        write_string_u16(&mut begin_body, item.key)?;
        begin_body.extend_from_slice(&(item.data.len() as u64).to_be_bytes());
        begin_body.extend_from_slice(&chunk_count_u32.to_be_bytes());
        if let Some(t) = item.tag {
            begin_body.push(1);
            begin_body.extend_from_slice(&t.to_be_bytes());
        } else {
            begin_body.push(0);
            begin_body.extend_from_slice(&0_u64.to_be_bytes());
        }
        let ttl_ms = item
            .pin_lease_ttl
            .map_or(0_u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        begin_body.extend_from_slice(&ttl_ms.to_be_bytes());

        let mut begin_flags = if self.verify_crc32c {
            BULK_FLAG_HAS_CRC32C
        } else {
            0
        };
        if prefer_tier1_mem {
            begin_flags |= BULK_FLAG_PREFER_TIER1_MEM;
        }
        self.roundtrip(
            BulkOpcode::StripePutBegin,
            priority,
            begin_flags,
            &begin_body,
        )?;

        let worker_count = plan.stream_count.min(chunk_count);
        let workers = match self.take_stripe_workers(worker_count) {
            Ok(w) => w,
            Err(err) => {
                let _ = self.send_stripe_commit(transfer_id, true, None, priority);
                return Err(err);
            }
        };

        let next_chunk = AtomicUsize::new(0);
        let failed = AtomicBool::new(false);
        let chunk_frame_crcs = Mutex::new(vec![0_u32; chunk_count]);
        let verify_crc32c = self.verify_crc32c;
        let prefer_send_zc = self.prefer_send_zc;
        let data = item.data;

        let mut first_err: Option<io::Error> = None;
        let mut healthy_workers = Vec::with_capacity(worker_count);

        thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for mut conn in workers {
                let next_chunk_ref = &next_chunk;
                let failed_ref = &failed;
                let crcs_ref = &chunk_frame_crcs;
                handles.push(scope.spawn(move || -> Result<TcpStream, io::Error> {
                    let mut req_id = 1000_u64;
                    let chunk_flags = if verify_crc32c {
                        BULK_FLAG_HAS_CRC32C
                    } else {
                        0
                    };
                    loop {
                        if failed_ref.load(Ordering::Acquire) {
                            return Ok(conn);
                        }
                        let idx = next_chunk_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= chunk_count {
                            return Ok(conn);
                        }
                        let start = idx * chunk_size;
                        let end = (start + chunk_size).min(data.len());
                        let slice = &data[start..end];
                        let mut body = Vec::with_capacity(24 + slice.len());
                        body.extend_from_slice(&transfer_id.to_be_bytes());
                        let idx_u32 = u32::try_from(idx).unwrap_or(u32::MAX);
                        body.extend_from_slice(&idx_u32.to_be_bytes());
                        body.extend_from_slice(&(start as u64).to_be_bytes());
                        let slice_u32 = u32::try_from(slice.len()).unwrap_or(u32::MAX);
                        body.extend_from_slice(&slice_u32.to_be_bytes());
                        body.extend_from_slice(slice);

                        match roundtrip_on_stream_with_crc(
                            &mut conn,
                            &mut req_id,
                            BulkOpcode::StripePutChunk,
                            priority,
                            chunk_flags,
                            &body,
                            prefer_send_zc,
                        ) {
                            Ok((sent_crc, _)) => {
                                if verify_crc32c {
                                    crcs_ref
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)[idx] =
                                        sent_crc;
                                }
                            }
                            Err(err) => {
                                failed_ref.store(true, Ordering::Release);
                                return Err(err);
                            }
                        }
                    }
                }));
            }

            for handle in handles {
                match handle.join() {
                    Ok(Ok(conn)) => healthy_workers.push(conn),
                    Ok(Err(err)) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                    Err(_) => {
                        if first_err.is_none() {
                            first_err = Some(io::Error::other("striped PUT worker panicked"));
                        }
                    }
                }
            }
        });

        self.stripe_pool.extend(healthy_workers);

        if let Some(err) = first_err {
            let _ = self.send_stripe_commit(transfer_id, true, None, priority);
            return Err(err);
        }

        let manifest_crc = if self.verify_crc32c {
            let crcs = chunk_frame_crcs
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut crc_bytes = Vec::with_capacity(crcs.len() * 4);
            for c in crcs {
                crc_bytes.extend_from_slice(&c.to_be_bytes());
            }
            Some(crc32c_castagnoli(&crc_bytes))
        } else {
            None
        };

        self.send_stripe_commit(transfer_id, false, manifest_crc, priority)
    }

    fn send_stripe_commit(
        &mut self,
        transfer_id: u64,
        abort: bool,
        manifest_crc32c: Option<u32>,
        priority: BulkPriorityClass,
    ) -> io::Result<u32> {
        let mut body = [0_u8; 14];
        body[0..8].copy_from_slice(&transfer_id.to_be_bytes());
        body[8] = u8::from(abort);
        if let Some(crc) = manifest_crc32c {
            body[9] = 1;
            body[10..14].copy_from_slice(&crc.to_be_bytes());
        }
        let resp = self.roundtrip(BulkOpcode::StripePutCommit, priority, 0, &body)?;
        let mut cur = resp.as_slice();
        read_u32(&mut cur).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))
    }

    /// Fetches a single key with zero-config striped multi-stream TCP auto-promotion:
    /// payloads `<= 4 MiB` complete in a single RTT on the primary connection, while larger
    /// payloads stream remaining chunks concurrently across `4..=8` keep-alive TCP connections
    /// directly into the final destination buffer.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on wire failure, concurrent size mismatch, or integrity failure.
    #[allow(clippy::too_many_lines)]
    pub fn get_striped(
        &mut self,
        key: &str,
        priority: BulkPriorityClass,
    ) -> io::Result<Option<Vec<u8>>> {
        if self.max_stripe_streams <= 1 {
            let mut single = self.batch_get(&[key], priority)?;
            return Ok(single.pop().flatten());
        }

        let initial_len = u32::try_from(STRIPED_CHUNK_BYTES).unwrap_or(u32::MAX);
        let Some((total_len_u64, first_chunk)) = fetch_stripe_range_on_stream(
            &mut self.stream,
            &mut self.next_req_id,
            key,
            0,
            initial_len,
            priority,
            self.verify_crc32c,
        )?
        else {
            return Ok(None);
        };

        let total_len = usize::try_from(total_len_u64).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "striped total_len overflows usize",
            )
        })?;
        if first_chunk.len() >= total_len {
            return Ok(Some(first_chunk));
        }

        let plan = choose_stripe_plan_capped(total_len, self.max_stripe_streams);
        let chunk_size = plan.chunk_bytes.max(1);
        let first_len = first_chunk.len();

        let mut assembled = vec![0_u8; total_len];
        assembled[..first_len].copy_from_slice(&first_chunk);
        drop(first_chunk);

        let failed = AtomicBool::new(false);
        let verify_crc32c = self.verify_crc32c;
        let mut first_err: Option<io::Error> = None;
        let mut healthy_workers = Vec::new();

        {
            let tasks: VecDeque<(usize, &mut [u8])> = assembled[first_len..]
                .chunks_mut(chunk_size)
                .enumerate()
                .map(|(i, dst)| (first_len + i * chunk_size, dst))
                .collect();
            let worker_count = plan.stream_count.min(tasks.len());
            let workers = self.take_stripe_workers(worker_count)?;
            healthy_workers.reserve(worker_count);
            let work_queue = Mutex::new(tasks);

            thread::scope(|scope| {
                let mut handles = Vec::with_capacity(worker_count);
                for mut conn in workers {
                    let failed_ref = &failed;
                    let queue_ref = &work_queue;
                    handles.push(scope.spawn(move || -> Result<TcpStream, io::Error> {
                        let mut req_id = 2000_u64;
                        loop {
                            if failed_ref.load(Ordering::Acquire) {
                                return Ok(conn);
                            }
                            let maybe_task = queue_ref
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .pop_front();
                            let Some((offset, dst)) = maybe_task else {
                                return Ok(conn);
                            };
                            if let Err(err) = fetch_stripe_range_into_slice(
                                &mut conn,
                                &mut req_id,
                                key,
                                offset as u64,
                                total_len_u64,
                                dst,
                                priority,
                                verify_crc32c,
                            ) {
                                failed_ref.store(true, Ordering::Release);
                                return Err(err);
                            }
                        }
                    }));
                }

                for handle in handles {
                    match handle.join() {
                        Ok(Ok(conn)) => healthy_workers.push(conn),
                        Ok(Err(err)) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                        Err(_) => {
                            if first_err.is_none() {
                                first_err = Some(io::Error::other("striped GET worker panicked"));
                            }
                        }
                    }
                }
            });
        }

        self.stripe_pool.extend(healthy_workers);

        if let Some(err) = first_err {
            return Err(err);
        }

        Ok(Some(assembled))
    }
}

#[cfg(test)]
mod tests {
    use mabox_storage::VolatileCacheConfig;

    use super::*;

    #[test]
    fn bulk_memory_batch_ops_pin_evict_by_tag_and_auth_fail_closed() {
        let dir = std::env::temp_dir().join(format!("mabox-bulk-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let vc = Tier2VolatileCacheStore::open(VolatileCacheConfig::new(&dir, 16 * 1024 * 1024))
            .expect("open volatile cache");
        let mem = Tier1HotMemoryMap::new(8 * 1024 * 1024);

        let srv = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("secret-bulk-token".to_owned()),
            allow_insecure_no_auth: false,
            tier1_hot: Some(mem.clone()),
            tier1_ram: None,
            volatile_cache: Some(vc.clone()),
            layer_store: None,
            qos: BulkQosConfig::default(),
            transport_preference: BulkTransportPreference::Auto,
            rdma_transport: None,
            io_timeout: Duration::from_secs(10),
        })
        .expect("start bulk server");

        // Unauthenticated client MUST fail closed.
        let bad = BulkMemoryClient::connect(
            srv.addr(),
            Some("wrong-token"),
            BulkTransportPreference::Auto,
            false,
        );
        assert!(bad.is_err());

        // Authenticated Keep-Alive client exercises all ops over one connection.
        let mut client = BulkMemoryClient::connect(
            srv.addr(),
            Some("secret-bulk-token"),
            BulkTransportPreference::Auto,
            true,
        )
        .expect("connect");
        assert_eq!(client.transport_kind(), BulkTransportKind::ShmMemfd);

        let p1 = vec![0x42_u8; 64 * 1024];
        let p2 = vec![0x77_u8; 32 * 1024];
        let stored = client
            .batch_put(
                &[
                    BulkPutItem {
                        key: "kv/block/1",
                        data: &p1,
                        tag: Some(10),
                        pin_lease_ttl: None,
                    },
                    BulkPutItem {
                        key: "kv/block/2",
                        data: &p2,
                        tag: Some(10),
                        pin_lease_ttl: Some(Duration::from_secs(30)),
                    },
                ],
                BulkPriorityClass::Interactive,
                true,
            )
            .expect("batch_put");
        assert_eq!(stored, 2);

        let exists = client
            .batch_exists(
                &["kv/block/1", "kv/block/2", "kv/missing"],
                BulkPriorityClass::Realtime,
            )
            .expect("batch_exists");
        assert_eq!(exists, vec![true, true, false]);

        let got = client
            .batch_get(&["kv/block/1", "kv/missing"], BulkPriorityClass::Realtime)
            .expect("batch_get");
        assert_eq!(got[0].as_deref(), Some(p1.as_slice()));
        assert!(got[1].is_none());

        assert_eq!(
            client
                .pin("kv/block/1", Duration::from_secs(10))
                .expect("pin"),
            1
        );
        assert_eq!(client.unpin("kv/block/1").expect("unpin"), 0);

        // EvictByTag(10): reclaims unpinned kv/block/1 immediately, defers pinned kv/block/2.
        let report = client.evict_by_tag(10).expect("evict_by_tag");
        assert_eq!(report.new_tag_gen, 2);
        assert!(report.reclaimed_entries >= 1);
        assert_eq!(report.deferred_pinned_entries, 1);

        let after = client
            .batch_get(&["kv/block/1", "kv/block/2"], BulkPriorityClass::Realtime)
            .expect("batch_get after evict_by_tag");
        assert!(after[0].is_none());
        assert!(after[1].is_none());

        // Prefetch warms CAS/Tier-2 into Tier-1 hot memory.
        vc.put("warm/key", b"warm-bytes", None, None)
            .expect("vc put");
        assert!(!mem.exists("warm/key"));
        assert_eq!(
            client
                .prefetch(&["warm/key"], BulkPriorityClass::Interactive)
                .expect("prefetch"),
            1
        );
        assert!(mem.exists("warm/key"));
        drop(srv);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_server_multiplexes_http_and_bulk_memory_on_same_port() {
        let dir = std::env::temp_dir().join(format!("mabox-mux-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store = Arc::new(LayerStore::new(&dir));
        let blob = b"shared-cas-blob-for-http-and-bulk-memory";
        let blob_src = dir.join("blob.bin");
        std::fs::write(&blob_src, blob).expect("write src");
        let digest = store
            .put_file_local_only(&blob_src)
            .expect("ingest blob")
            .digest;

        let bulk_state = SharedBulkMemoryState::new(BulkMemoryServerConfig {
            allow_insecure_no_auth: true,
            layer_store: Some(Arc::clone(&store)),
            ..Default::default()
        });
        let peer_srv = crate::peer_server::start_peer_artifact_server(
            Arc::clone(&store),
            crate::peer_server::PeerServerConfig {
                listen_addr: "127.0.0.1:0".to_owned(),
                allow_insecure_no_auth: true,
                bulk_memory: Some(bulk_state),
                ..Default::default()
            },
        )
        .expect("start multiplexed peer server");

        // 1. BulkMemory binary client hits the same port via MBBM magic.
        let mut bulk =
            BulkMemoryClient::connect(peer_srv.addr(), None, BulkTransportPreference::Tcp, true)
                .expect("bulk connect");
        let got = bulk
            .batch_get(&[digest.as_str()], BulkPriorityClass::Realtime)
            .expect("bulk batch_get");
        assert_eq!(got[0].as_deref(), Some(blob.as_slice()));

        // 2. Classic HTTP/1.1 client hits the same port.
        let mut http = TcpStream::connect(peer_srv.addr()).expect("http connect");
        let req = format!(
            "GET /v1/peer/blobs/{} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            digest.as_str()
        );
        http.write_all(req.as_bytes()).expect("write http");
        let mut resp = Vec::new();
        http.read_to_end(&mut resp).expect("read http");
        assert!(resp.ends_with(blob));

        drop(peer_srv);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn qos_isolation_caps_background_bandwidth_and_protects_realtime_p99() {
        let mem = Tier1HotMemoryMap::new(32 * 1024 * 1024);
        let bg_payload = vec![0x99_u8; 1024 * 1024]; // 1 MiB background dump chunk
        let rt_payload = vec![0x11_u8; 64 * 1024]; // 64 KiB realtime KV fetch
        mem.put("bg-dump", Arc::from(bg_payload.as_slice()), None);
        mem.put("rt-kv", Arc::from(rt_payload.as_slice()), None);

        // Cap Background hard at 16 Mbps (2 MiB/s) so a 1 MiB dump must take >= ~400 ms,
        // while Realtime stays uncapped and preempts Background.
        let qos = BulkQosConfig {
            realtime: BulkTransferQos {
                priority_class: BulkPriorityClass::Realtime,
                bandwidth_min_mbps: Some(200),
                bandwidth_max_mbps: None,
            },
            interactive: BulkTransferQos {
                priority_class: BulkPriorityClass::Interactive,
                bandwidth_min_mbps: None,
                bandwidth_max_mbps: None,
            },
            background: BulkTransferQos {
                priority_class: BulkPriorityClass::Background,
                bandwidth_min_mbps: None,
                bandwidth_max_mbps: Some(16),
            },
        };

        let srv = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: None,
            allow_insecure_no_auth: true,
            tier1_hot: Some(mem),
            tier1_ram: None,
            volatile_cache: None,
            layer_store: None,
            qos,
            transport_preference: BulkTransportPreference::Tcp,
            rdma_transport: None,
            io_timeout: Duration::from_secs(10),
        })
        .expect("start bulk qos server");

        let addr = srv.addr();
        let bg_handle = thread::spawn(move || {
            let mut bg = BulkMemoryClient::connect(addr, None, BulkTransportPreference::Tcp, false)
                .expect("bg connect");
            let start = Instant::now();
            let res = bg
                .batch_get(&["bg-dump"], BulkPriorityClass::Background)
                .expect("bg get");
            assert_eq!(res[0].as_ref().map(Vec::len), Some(1024 * 1024));
            start.elapsed()
        });

        // Give background transfer a brief head start to saturate its channel.
        thread::sleep(Duration::from_millis(30));

        let mut rt = BulkMemoryClient::connect(addr, None, BulkTransportPreference::Tcp, false)
            .expect("rt connect");
        let mut rt_latencies_ms = Vec::with_capacity(20);
        for _ in 0..20 {
            let t0 = Instant::now();
            let got = rt
                .batch_get(&["rt-kv"], BulkPriorityClass::Realtime)
                .expect("rt get");
            assert_eq!(got[0].as_ref().map(Vec::len), Some(64 * 1024));
            rt_latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        rt_latencies_ms.sort_by(f64::total_cmp);
        let p99_ms = rt_latencies_ms[rt_latencies_ms.len() - 1];

        let bg_elapsed = bg_handle.join().expect("bg thread");
        // Background respected 16 Mbps (2 MB/s) cap for 1 MiB (~500ms, allowing burst headroom >= 250ms).
        assert!(
            bg_elapsed >= Duration::from_millis(250),
            "background transfer was not bandwidth-capped: elapsed={bg_elapsed:?}"
        );
        // Realtime p99 stayed well below 50ms despite concurrent saturated Background traffic.
        assert!(
            p99_ms < 50.0,
            "realtime p99 degraded under background load: p99={p99_ms:.2} ms"
        );
    }

    #[test]
    fn transport_auto_promotion_decoupled_from_qos() {
        assert_eq!(
            negotiate_bulk_transport(BulkTransportPreference::Auto, true, false),
            BulkTransportKind::ShmMemfd
        );
        assert_eq!(
            negotiate_bulk_transport(BulkTransportPreference::Auto, false, true),
            BulkTransportKind::Rdma
        );
        assert_eq!(
            negotiate_bulk_transport(BulkTransportPreference::Tcp, true, true),
            BulkTransportKind::Tcp
        );
        assert_eq!(
            negotiate_bulk_transport(BulkTransportPreference::Rdma, false, true),
            BulkTransportKind::Rdma
        );
    }

    #[allow(clippy::cast_possible_truncation)]
    fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
        let mut out = vec![0_u8; len];
        for (i, b) in out.iter_mut().enumerate() {
            *b = seed
                .wrapping_add((i % 251) as u8)
                .wrapping_add((i >> 12) as u8);
        }
        out
    }

    #[test]
    fn stripe_plan_auto_promotes_monotonically_and_honors_cap() {
        assert_eq!(
            choose_stripe_plan(0),
            StripePlan {
                stream_count: 1,
                chunk_bytes: 0,
            }
        );
        assert_eq!(
            choose_stripe_plan(STRIPED_AUTO_PROMOTE_BYTES - 1),
            StripePlan {
                stream_count: 1,
                chunk_bytes: STRIPED_AUTO_PROMOTE_BYTES - 1,
            }
        );
        assert_eq!(
            choose_stripe_plan(STRIPED_AUTO_PROMOTE_BYTES),
            StripePlan {
                stream_count: MIN_STRIPED_TCP_STREAMS,
                chunk_bytes: 1024 * 1024,
            }
        );
        assert_eq!(
            choose_stripe_plan(16 * 1024 * 1024),
            StripePlan {
                stream_count: MIN_STRIPED_TCP_STREAMS,
                chunk_bytes: STRIPED_CHUNK_BYTES,
            }
        );
        assert_eq!(
            choose_stripe_plan(32 * 1024 * 1024 - 1),
            StripePlan {
                stream_count: MIN_STRIPED_TCP_STREAMS,
                chunk_bytes: STRIPED_CHUNK_BYTES,
            }
        );
        assert_eq!(
            choose_stripe_plan(32 * 1024 * 1024),
            StripePlan {
                stream_count: MAX_STRIPED_TCP_STREAMS,
                chunk_bytes: STRIPED_CHUNK_BYTES,
            }
        );
        assert_eq!(
            choose_stripe_plan_capped(64 * 1024 * 1024, 1),
            StripePlan {
                stream_count: 1,
                chunk_bytes: STRIPED_CHUNK_BYTES,
            }
        );
        assert_eq!(
            choose_stripe_plan_capped(64 * 1024 * 1024, 3),
            StripePlan {
                stream_count: 3,
                chunk_bytes: STRIPED_CHUNK_BYTES,
            }
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn striped_multi_stream_put_and_get_roundtrip_auto_promotes_and_preserves_legacy_interop() {
        let dir = std::env::temp_dir().join(format!("mabox-striped-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let vc = Tier2VolatileCacheStore::open(VolatileCacheConfig::new(&dir, 96 * 1024 * 1024))
            .expect("open vc");
        let mem = Tier1HotMemoryMap::new(96 * 1024 * 1024);

        let srv = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("striped-secret".to_owned()),
            allow_insecure_no_auth: false,
            tier1_hot: Some(Arc::clone(&mem)),
            tier1_ram: None,
            volatile_cache: Some(Arc::clone(&vc)),
            layer_store: None,
            qos: BulkQosConfig::default(),
            transport_preference: BulkTransportPreference::Tcp,
            rdma_transport: None,
            io_timeout: Duration::from_secs(60),
        })
        .expect("start striped server");

        // 1. Streaming path (verify_crc32c = false): small payload stays single-stream.
        let mut client = BulkMemoryClient::connect(
            srv.addr(),
            Some("striped-secret"),
            BulkTransportPreference::Tcp,
            false,
        )
        .expect("connect fast client");

        let small = pattern_bytes(256 * 1024, 0x11);
        assert_eq!(
            client
                .batch_put(
                    &[BulkPutItem {
                        key: "small/1",
                        data: &small,
                        tag: None,
                        pin_lease_ttl: None,
                    }],
                    BulkPriorityClass::Interactive,
                    true,
                )
                .expect("small put"),
            1
        );
        assert_eq!(client.active_stripe_connections(), 0);
        assert_eq!(srv.metrics().striped_puts, 0);
        assert_eq!(
            client
                .get_striped("missing/key", BulkPriorityClass::Realtime)
                .expect("missing get"),
            None
        );

        // 2. Mixed batch_put (16 MiB large + 16 KiB small) auto-promotes the 16 MiB payload.
        let large_16m = pattern_bytes(16 * 1024 * 1024, 0x3A);
        let tiny = pattern_bytes(16 * 1024, 0x55);
        assert_eq!(
            client
                .batch_put(
                    &[
                        BulkPutItem {
                            key: "snap/16m",
                            data: &large_16m,
                            tag: Some(77),
                            pin_lease_ttl: Some(Duration::from_secs(30)),
                        },
                        BulkPutItem {
                            key: "snap/tiny",
                            data: &tiny,
                            tag: None,
                            pin_lease_ttl: None,
                        },
                    ],
                    BulkPriorityClass::Interactive,
                    true,
                )
                .expect("mixed batch_put"),
            2
        );
        assert_eq!(client.active_stripe_connections(), MIN_STRIPED_TCP_STREAMS);
        assert_eq!(srv.metrics().striped_puts, 1);
        assert_eq!(srv.metrics().active_staged_bytes, 0);
        assert!(mem.exists("snap/16m"));

        // Exact auto-promotion threshold (`4 MiB`) also promotes through `batch_put` and
        // honors `prefer_tier1_mem = false` (stored only in Tier-2 VolatileCache, not Tier-1 RAM).
        let exact_4m = pattern_bytes(STRIPED_AUTO_PROMOTE_BYTES, 0x2B);
        assert_eq!(
            client
                .batch_put(
                    &[BulkPutItem {
                        key: "snap/4m-exact",
                        data: &exact_4m,
                        tag: None,
                        pin_lease_ttl: None,
                    }],
                    BulkPriorityClass::Interactive,
                    false,
                )
                .expect("exact 4m batch_put"),
            1
        );
        assert_eq!(srv.metrics().striped_puts, 2);
        assert!(!mem.exists("snap/4m-exact"));
        let fetched_4m = client
            .batch_get(&["snap/4m-exact"], BulkPriorityClass::Realtime)
            .expect("read Tier-2-only striped 4m");
        assert_eq!(fetched_4m[0].as_deref(), Some(exact_4m.as_slice()));

        let fetched = client
            .batch_get(&["snap/16m"], BulkPriorityClass::Realtime)
            .expect("striped batch_get");
        assert_eq!(fetched[0].as_deref(), Some(large_16m.as_slice()));
        assert!(srv.metrics().striped_gets >= 4);

        // 3. CRC32C verified path (`verify_crc32c = true`) on 4 MiB + 137 B striped PUT & GET
        // (exercises 4 parallel PUT stripes + multi-stream tail GET without slowing llvm-cov).
        let mut crc_client = BulkMemoryClient::connect(
            srv.addr(),
            Some("striped-secret"),
            BulkTransportPreference::Tcp,
            true,
        )
        .expect("connect crc client");
        let large_crc = pattern_bytes(4 * 1024 * 1024 + 137, 0x7C);
        assert_eq!(
            crc_client
                .put_striped(
                    &BulkPutItem {
                        key: "snap/16m-crc",
                        data: &large_crc,
                        tag: None,
                        pin_lease_ttl: None,
                    },
                    BulkPriorityClass::Interactive,
                    true,
                )
                .expect("crc striped put"),
            1
        );
        assert_eq!(
            crc_client
                .get_striped("snap/missing-crc", BulkPriorityClass::Realtime)
                .expect("crc missing"),
            None
        );
        assert_eq!(
            crc_client
                .get_striped("snap/16m-crc", BulkPriorityClass::Realtime)
                .expect("crc striped get")
                .as_deref(),
            Some(large_crc.as_slice())
        );
        assert_eq!(srv.metrics().active_staged_bytes, 0);

        // 4. Legacy single-stream client interoperates seamlessly with striped objects.
        let mut single = BulkMemoryClient::connect(
            srv.addr(),
            Some("striped-secret"),
            BulkTransportPreference::Tcp,
            false,
        )
        .expect("connect single-stream client")
        .with_max_stripe_streams(1);
        let striped_puts_before_single = srv.metrics().striped_puts;
        assert_eq!(
            single
                .batch_put(
                    &[BulkPutItem {
                        key: "snap/4m-single",
                        data: &exact_4m,
                        tag: None,
                        pin_lease_ttl: None,
                    }],
                    BulkPriorityClass::Interactive,
                    true,
                )
                .expect("single-stream 4m batch_put"),
            1
        );
        assert_eq!(srv.metrics().striped_puts, striped_puts_before_single);
        assert_eq!(single.active_stripe_connections(), 0);
        let legacy_read = single
            .batch_get(&["snap/16m"], BulkPriorityClass::Interactive)
            .expect("single-stream read of striped key");
        assert_eq!(legacy_read[0].as_deref(), Some(large_16m.as_slice()));
        assert_eq!(single.active_stripe_connections(), 0);
        assert_eq!(
            single
                .get_striped("snap/tiny", BulkPriorityClass::Interactive)
                .expect("single-stream get_striped")
                .as_deref(),
            Some(tiny.as_slice())
        );

        // Tag & pin TTL from striped PUT are preserved in VolatileCache.
        let report = single.evict_by_tag(77).expect("evict tag 77");
        assert_eq!(report.deferred_pinned_entries, 1);

        drop(srv);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn striped_put_staging_enforces_cap_integrity_and_zero_leak_abort_rollback() {
        // Unit-test StripeStagingTable invariants directly (bounds, cap, expiry sweep).
        let table = StripeStagingTable::new(1024);
        assert!(
            table
                .begin(
                    1,
                    "k".into(),
                    0,
                    1,
                    None,
                    None,
                    true,
                    Duration::from_secs(5)
                )
                .is_err()
        );
        assert!(
            table
                .begin(
                    1,
                    "k".into(),
                    512,
                    0,
                    None,
                    None,
                    true,
                    Duration::from_secs(5)
                )
                .is_err()
        );
        assert!(
            table
                .begin(
                    1,
                    "k".into(),
                    2048,
                    1,
                    None,
                    None,
                    true,
                    Duration::from_secs(5)
                )
                .is_err()
        );
        assert_eq!(table.active_staged_bytes(), 0);

        // Exact-cap single transfer (`1024 == cap`) succeeds, then aborts cleanly.
        table
            .begin(
                90,
                "exact".into(),
                1024,
                1,
                None,
                None,
                true,
                Duration::from_secs(5),
            )
            .expect("exact cap begin");
        assert_eq!(table.active_staged_bytes(), 1024);
        assert!(table.abort(90));
        assert_eq!(table.active_staged_bytes(), 0);
        assert!(table.take_for_commit(999).is_err());

        table
            .begin(
                1,
                "k1".into(),
                600,
                2,
                None,
                None,
                true,
                Duration::from_secs(5),
            )
            .expect("begin 1");
        assert_eq!(table.active_staged_bytes(), 600);
        // Exact remaining cap (`600 + 424 == 1024`) succeeds (`>` not `>=`).
        table
            .begin(
                91,
                "fit".into(),
                424,
                1,
                None,
                None,
                true,
                Duration::from_secs(5),
            )
            .expect("exact remaining cap");
        assert!(table.abort(91));
        assert_eq!(table.active_staged_bytes(), 600);
        // Duplicate transfer_id and over-cap concurrent transfer both fail closed.
        assert!(
            table
                .begin(
                    1,
                    "k1".into(),
                    100,
                    1,
                    None,
                    None,
                    true,
                    Duration::from_secs(5)
                )
                .is_err()
        );
        assert!(
            table
                .begin(
                    2,
                    "k2".into(),
                    500,
                    1,
                    None,
                    None,
                    true,
                    Duration::from_secs(5)
                )
                .is_err()
        );
        assert_eq!(table.active_staged_bytes(), 600);

        // Chunk bounds (including exact end == total_len) and duplicate detection.
        assert!(table.put_chunk(999, 0, 0, 0, vec![1; 10]).is_err());
        assert!(table.put_chunk(1, 2, 0, 0, vec![1; 10]).is_err());
        assert!(table.put_chunk(1, 0, 595, 0, vec![1; 10]).is_err());
        table.put_chunk(1, 0, 0, 0, vec![1; 300]).expect("chunk 0");
        table
            .put_chunk(1, 1, 300, 0, vec![1; 300])
            .expect("chunk 1 exact end");
        assert!(table.put_chunk(1, 0, 0, 0, vec![1; 300]).is_err());

        // `resolve_stripe_range` boundary checks (exact frame limit & exact EOF offset).
        let max_slice = u32::try_from(MAX_BULK_FRAME_PAYLOAD_BYTES - 13).expect("u32");
        assert_eq!(
            resolve_stripe_range(&[7_u8; 64], 0, max_slice)
                .unwrap()
                .len(),
            64
        );
        assert!(resolve_stripe_range(&[7_u8; 64], 0, max_slice + 1).is_err());
        assert_eq!(resolve_stripe_range(&[7_u8; 64], 64, 16).unwrap(), b"");
        assert_eq!(resolve_stripe_range(&[7_u8; 64], 32, 64).unwrap().len(), 32);

        // `SharedBulkMemoryState` derives staging cap from `tier1_ram` when `tier1_hot` & `volatile_cache` are absent.
        let ram = Tier1RamManager::new(mabox_ublk::Tier1RamConfig::from_total_and_percent(
            100_000, 20,
        ));
        let ram_only_state = SharedBulkMemoryState::new(BulkMemoryServerConfig {
            allow_insecure_no_auth: true,
            tier1_ram: Some(ram),
            ..Default::default()
        });
        assert_eq!(ram_only_state.staging.cap_bytes, 20_000);

        // Expiry sweep reclaims abandoned transfer on next begin.
        table
            .begin(3, "k3".into(), 900, 1, None, None, true, Duration::ZERO)
            .expect("sweep expired transfer 1");
        assert_eq!(table.active_staged_bytes(), 900);
        assert!(table.abort(3));
        assert!(!table.abort(3));
        assert_eq!(table.active_staged_bytes(), 0);

        // Wire-level partial failure, explicit abort, missing chunk, offset gap, and bad CRC32C.
        let mem = Tier1HotMemoryMap::new(16 * 1024 * 1024);
        let srv = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: None,
            allow_insecure_no_auth: true,
            tier1_hot: Some(Arc::clone(&mem)),
            ..Default::default()
        })
        .expect("start wire staging server");

        let mut client =
            BulkMemoryClient::connect(srv.addr(), None, BulkTransportPreference::Tcp, false)
                .expect("connect");

        // Helper to send raw StripePutBegin + optional chunk + StripePutCommit.
        let send_begin =
            |c: &mut BulkMemoryClient, tid: u64, key: &str, total_len: u64, chunks: u32| {
                let mut body = Vec::new();
                body.extend_from_slice(&tid.to_be_bytes());
                write_string_u16(&mut body, key).expect("key");
                body.extend_from_slice(&total_len.to_be_bytes());
                body.extend_from_slice(&chunks.to_be_bytes());
                body.push(0);
                body.extend_from_slice(&0_u64.to_be_bytes());
                body.extend_from_slice(&0_u64.to_be_bytes());
                c.roundtrip(
                    BulkOpcode::StripePutBegin,
                    BulkPriorityClass::Interactive,
                    BULK_FLAG_PREFER_TIER1_MEM,
                    &body,
                )
            };
        let send_chunk =
            |c: &mut BulkMemoryClient, tid: u64, idx: u32, offset: u64, data: &[u8]| {
                let mut body = Vec::new();
                body.extend_from_slice(&tid.to_be_bytes());
                body.extend_from_slice(&idx.to_be_bytes());
                body.extend_from_slice(&offset.to_be_bytes());
                body.extend_from_slice(&u32::try_from(data.len()).expect("len u32").to_be_bytes());
                body.extend_from_slice(data);
                c.roundtrip(
                    BulkOpcode::StripePutChunk,
                    BulkPriorityClass::Interactive,
                    0,
                    &body,
                )
            };

        // Case A: Explicit abort after partial upload reclaims staged bytes cleanly.
        send_begin(&mut client, 501, "aborted/key", 8192, 2).expect("begin 501");
        assert_eq!(srv.metrics().active_staged_bytes, 8192);
        send_chunk(&mut client, 501, 0, 0, &[0xAA; 4096]).expect("chunk 0");
        assert_eq!(
            client
                .send_stripe_commit(501, true, None, BulkPriorityClass::Interactive)
                .expect("abort 501"),
            0
        );
        assert_eq!(srv.metrics().active_staged_bytes, 0);
        assert_eq!(srv.metrics().striped_aborts, 1);
        assert!(!mem.exists("aborted/key"));

        // Case B: Missing chunk on commit fails closed and reclaims staged bytes.
        send_begin(&mut client, 502, "missing/chunk", 8192, 2).expect("begin 502");
        send_chunk(&mut client, 502, 0, 0, &[0xBB; 4096]).expect("chunk 0");
        assert!(
            client
                .send_stripe_commit(502, false, None, BulkPriorityClass::Interactive)
                .is_err()
        );
        assert_eq!(srv.metrics().active_staged_bytes, 0);
        assert!(!mem.exists("missing/chunk"));

        // Case C: Non-contiguous chunk offset fails closed.
        send_begin(&mut client, 503, "bad/offset", 8192, 2).expect("begin 503");
        send_chunk(&mut client, 503, 0, 0, &[0xCC; 4096]).expect("chunk 0");
        send_chunk(&mut client, 503, 1, 4097, &[0xCC; 4095]).expect("chunk 1 gap");
        assert!(
            client
                .send_stripe_commit(503, false, None, BulkPriorityClass::Interactive)
                .is_err()
        );
        assert_eq!(srv.metrics().active_staged_bytes, 0);

        // Case C2: Assembled byte total shorter than declared `total_len` fails closed.
        send_begin(&mut client, 505, "short/total", 4096, 1).expect("begin 505");
        send_chunk(&mut client, 505, 0, 0, &[0xEE; 2048]).expect("short chunk");
        assert!(
            client
                .send_stripe_commit(505, false, None, BulkPriorityClass::Interactive)
                .is_err()
        );
        assert_eq!(srv.metrics().active_staged_bytes, 0);
        assert!(!mem.exists("short/total"));

        // Small `put_striped` falls back to single-frame BatchPut without opening stripe workers.
        assert_eq!(
            client
                .put_striped(
                    &BulkPutItem {
                        key: "small/fallback",
                        data: &[0x42_u8; 1024],
                        tag: None,
                        pin_lease_ttl: None,
                    },
                    BulkPriorityClass::Interactive,
                    true,
                )
                .expect("small put_striped fallback"),
            1
        );
        assert_eq!(client.active_stripe_connections(), 0);
        assert!(mem.exists("small/fallback"));
        assert!(srv.metrics().bytes_sent > 0);

        // Case D: Bad manifest CRC32C fails closed.
        send_begin(&mut client, 504, "bad/crc", 4096, 1).expect("begin 504");
        send_chunk(&mut client, 504, 0, 0, &[0xDD; 4096]).expect("chunk 0");
        assert!(
            client
                .send_stripe_commit(
                    504,
                    false,
                    Some(0xDEAD_BEEF),
                    BulkPriorityClass::Interactive
                )
                .is_err()
        );
        assert_eq!(srv.metrics().active_staged_bytes, 0);
        assert!(!mem.exists("bad/crc"));

        // Case E: Over-cap striped PUT fails closed before staging any chunk.
        let oversized = vec![0x11_u8; 17 * 1024 * 1024];
        assert!(
            client
                .put_striped(
                    &BulkPutItem {
                        key: "too/big",
                        data: &oversized,
                        tag: None,
                        pin_lease_ttl: None,
                    },
                    BulkPriorityClass::Interactive,
                    true,
                )
                .is_err()
        );
        assert_eq!(srv.metrics().active_staged_bytes, 0);
        assert!(!mem.exists("too/big"));

        // Case F: Out-of-bounds StripeGetRange offset returns protocol error cleanly,
        // and streaming `StripeGetRange` accounts exact `bytes_sent` on miss & hit.
        mem.put("tiny/obj", Arc::from(&[1_u8; 64][..]), None);
        assert!(
            fetch_stripe_range_on_stream(
                &mut client.stream,
                &mut client.next_req_id,
                "tiny/obj",
                128,
                64,
                BulkPriorityClass::Realtime,
                false,
            )
            .is_err()
        );
        // Use a fresh server with `bytes_sent == 0` so prior responses cannot race the counter.
        let acct_srv = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            allow_insecure_no_auth: true,
            tier1_hot: Some(Arc::clone(&mem)),
            ..Default::default()
        })
        .expect("start accounting server");
        let mut acct_client =
            BulkMemoryClient::connect(acct_srv.addr(), None, BulkTransportPreference::Tcp, false)
                .expect("connect acct");
        assert_eq!(acct_srv.metrics().bytes_sent, 0);
        assert_eq!(
            fetch_stripe_range_on_stream(
                &mut acct_client.stream,
                &mut acct_client.next_req_id,
                "no/such/key",
                0,
                64,
                BulkPriorityClass::Realtime,
                false,
            )
            .expect("miss"),
            None
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while acct_srv.metrics().bytes_sent == 0 && Instant::now() < deadline {
            thread::yield_now();
        }
        let after_miss = acct_srv.metrics().bytes_sent;
        assert_eq!(after_miss, (BULK_FRAME_HEADER_BYTES + 1) as u64);

        let hit = fetch_stripe_range_on_stream(
            &mut acct_client.stream,
            &mut acct_client.next_req_id,
            "tiny/obj",
            0,
            64,
            BulkPriorityClass::Realtime,
            false,
        )
        .expect("hit")
        .expect("some");
        assert_eq!(hit.0, 64);
        assert_eq!(hit.1.len(), 64);
        let deadline = Instant::now() + Duration::from_secs(2);
        while acct_srv.metrics().bytes_sent == after_miss && Instant::now() < deadline {
            thread::yield_now();
        }
        assert_eq!(
            acct_srv.metrics().bytes_sent - after_miss,
            (BULK_FRAME_HEADER_BYTES + 13 + 64) as u64
        );
        drop(acct_client);
        drop(acct_srv);

        // Case G: `roundtrip_on_stream_with_crc` returns `0` when CRC flag is unset.
        let mut exists_body = Vec::new();
        exists_body.extend_from_slice(&1_u32.to_be_bytes());
        write_string_u16(&mut exists_body, "tiny/obj").expect("key");
        let (sent_crc, _) = roundtrip_on_stream_with_crc(
            &mut client.stream,
            &mut client.next_req_id,
            BulkOpcode::BatchExists,
            BulkPriorityClass::Realtime,
            0,
            &exists_body,
            false,
        )
        .expect("roundtrip nocrc");
        assert_eq!(sent_crc, 0);

        // Case H: `fetch_stripe_range_into_slice` rejects total_len mismatch OR slice len mismatch
        // independently on both `verify_crc32c = false` and `true`.
        for verify_crc in [false, true] {
            let mut dst_ok_len = [0_u8; 64];
            assert!(
                fetch_stripe_range_into_slice(
                    &mut client.stream,
                    &mut client.next_req_id,
                    "tiny/obj",
                    0,
                    999, // wrong expected_total_len while dst len matches
                    &mut dst_ok_len,
                    BulkPriorityClass::Realtime,
                    verify_crc,
                )
                .is_err()
            );
            let mut dst_too_long = [0_u8; 80];
            assert!(
                fetch_stripe_range_into_slice(
                    &mut client.stream,
                    &mut client.next_req_id,
                    "tiny/obj",
                    0,
                    64, // matching expected_total_len while returned slice (64) != dst.len() (80)
                    &mut dst_too_long,
                    BulkPriorityClass::Realtime,
                    verify_crc,
                )
                .is_err()
            );
            // Re-open clean stream after streaming slice-length mismatch leaves 64 bytes unread.
            client =
                BulkMemoryClient::connect(srv.addr(), None, BulkTransportPreference::Tcp, false)
                    .expect("reconnect");
        }

        // Case I: Wire-level verification that `fetch_stripe_range_on_stream` sets
        // `BULK_FLAG_HAS_CRC32C` iff `verify_crc32c == true` and rejects omitted server CRC flag.
        let probe_listener = TcpListener::bind("127.0.0.1:0").expect("bind probe");
        let probe_addr = probe_listener.local_addr().expect("probe addr");
        let probe_srv = thread::spawn(move || {
            let (mut s, _) = probe_listener.accept().expect("accept");
            // 1. Expect verify_crc32c = false -> flags == 0
            let (h1, _) = read_frame_tcp(&mut s).expect("r1").expect("f1");
            assert_eq!(h1.flags & BULK_FLAG_HAS_CRC32C, 0);
            let rh1 = BulkFrameHeader {
                opcode: BulkOpcode::ResponseOk,
                priority: h1.priority,
                flags: 0,
                req_id: h1.req_id,
                payload_len: 1,
                crc32c: 0,
            };
            s.write_all(&encode_header(rh1)).expect("wh1");
            s.write_all(&[0_u8]).expect("wb1");

            // 2. Expect verify_crc32c = true -> flags has BULK_FLAG_HAS_CRC32C; reply with flags=0
            //    to prove client fails closed when server omits requested CRC32C flag.
            let (h2, _) = read_frame_tcp(&mut s).expect("r2").expect("f2");
            assert_ne!(h2.flags & BULK_FLAG_HAS_CRC32C, 0);
            let rh2 = BulkFrameHeader {
                opcode: BulkOpcode::ResponseOk,
                priority: h2.priority,
                flags: 0,
                req_id: h2.req_id,
                payload_len: 1,
                crc32c: 0,
            };
            s.write_all(&encode_header(rh2)).expect("wh2");
            s.write_all(&[0_u8]).expect("wb2");
        });
        let mut probe_stream = TcpStream::connect(probe_addr).expect("connect probe");
        let mut req_id = 1_u64;
        assert_eq!(
            fetch_stripe_range_on_stream(
                &mut probe_stream,
                &mut req_id,
                "k",
                0,
                64,
                BulkPriorityClass::Realtime,
                false,
            )
            .expect("nocrc ok"),
            None
        );
        assert!(
            fetch_stripe_range_on_stream(
                &mut probe_stream,
                &mut req_id,
                "k",
                0,
                64,
                BulkPriorityClass::Realtime,
                true,
            )
            .is_err()
        );
        probe_srv.join().expect("probe server join");
    }

    #[test]
    fn striped_qos_pacing_caps_background_stripes_and_protects_realtime() {
        let mem = Tier1HotMemoryMap::new(32 * 1024 * 1024);
        let bg_obj = pattern_bytes(8 * 1024 * 1024, 0x44); // 8 MiB -> auto-striped
        let rt_obj = vec![0x22_u8; 64 * 1024];
        mem.put("striped-bg", Arc::from(bg_obj.as_slice()), None);
        mem.put("striped-rt", Arc::from(rt_obj.as_slice()), None);

        // Cap Background at 128 Mbps (16 MiB/s) so 8 MiB takes ~500 ms across all parallel stripes.
        let qos = BulkQosConfig {
            realtime: BulkTransferQos {
                priority_class: BulkPriorityClass::Realtime,
                bandwidth_min_mbps: Some(200),
                bandwidth_max_mbps: None,
            },
            interactive: BulkTransferQos {
                priority_class: BulkPriorityClass::Interactive,
                bandwidth_min_mbps: None,
                bandwidth_max_mbps: None,
            },
            background: BulkTransferQos {
                priority_class: BulkPriorityClass::Background,
                bandwidth_min_mbps: None,
                bandwidth_max_mbps: Some(128),
            },
        };
        let srv = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            allow_insecure_no_auth: true,
            tier1_hot: Some(mem),
            qos,
            transport_preference: BulkTransportPreference::Tcp,
            ..Default::default()
        })
        .expect("start striped qos server");

        let addr = srv.addr();
        let bg_handle = thread::spawn(move || {
            let mut bg = BulkMemoryClient::connect(addr, None, BulkTransportPreference::Tcp, false)
                .expect("bg connect");
            let t0 = Instant::now();
            let got = bg
                .get_striped("striped-bg", BulkPriorityClass::Background)
                .expect("bg striped get");
            assert_eq!(got.as_ref().map(Vec::len), Some(8 * 1024 * 1024));
            t0.elapsed()
        });

        thread::sleep(Duration::from_millis(30));
        let mut rt = BulkMemoryClient::connect(addr, None, BulkTransportPreference::Tcp, false)
            .expect("rt connect");
        let mut rt_ms = Vec::with_capacity(10);
        for _ in 0..10 {
            let t0 = Instant::now();
            let got = rt
                .batch_get(&["striped-rt"], BulkPriorityClass::Realtime)
                .expect("rt get");
            assert_eq!(got[0].as_ref().map(Vec::len), Some(64 * 1024));
            rt_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        rt_ms.sort_by(f64::total_cmp);
        let p99_ms = rt_ms[rt_ms.len() - 1];
        let bg_elapsed = bg_handle.join().expect("bg join");
        assert!(
            bg_elapsed >= Duration::from_millis(250),
            "striped background transfer was not bandwidth-capped: {bg_elapsed:?}"
        );
        assert!(
            p99_ms < 50.0,
            "realtime p99 degraded under striped background load: {p99_ms:.2} ms"
        );
    }
}
