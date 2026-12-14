//! Multi-core `256 KiB` streaming LZ4 + incompressible raw-block bypass +
//! single-pass inline SHA-256 codec for sub-100ms live migration (Issue #246,
//! ADR-025, consolidating `#103` codec split).
//!
//! ## Wire Format (`MBLZ4S01`)
//!
//! ```text
//! [8 bytes]  Magic: b"MBLZ4S01"
//! Repeat 0..N blocks:
//!   [1 byte]  flag: 0x01 = Raw (bypass), 0x02 = LZ4 block
//!   [4 bytes] raw_len  (u32 LE, 1..=MAX_LIVE_STREAM_BLOCK_BYTES)
//!   [4 bytes] wire_len (u32 LE, 1..=MAX_WIRE_BLOCK_BYTES; == raw_len for Raw)
//!   [wire_len bytes] payload
//! Trailer:
//!   [1 byte]  flag: 0x00 = EOF
//!   [32 bytes] SHA-256 digest of the concatenated uncompressed payload
//! ```
//!
//! Both encoder and decoder compute SHA-256 in the exact same streaming pass as
//! compression/decompression, eliminating a separate post-copy full-file hash
//! scan during the live-migration freeze window (`INV-S35`).

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use mabox_core::fsm::live_migration::parse_proc_meminfo_used_pct;
use mabox_core::fsm::live_migration::{
    DEFAULT_SHM_QUOTA_BYTES, HostMigrationPacingInput, MigrationPacingPlan, StagingMedium,
    compute_pacing_sleep_micros, plan_staging_and_pacing,
};
use ring::digest::{Context, SHA256};

/// 8-byte self-identifying magic header for `mabox` live migration streams.
pub const LIVE_STREAM_MAGIC: [u8; 8] = *b"MBLZ4S01";

/// Default per-block unit for multi-core streaming LZ4 (`256 KiB`).
pub const LIVE_STREAM_BLOCK_BYTES: usize = 256 * 1024;

/// Minimum block unit enforced by encoder clamping (`4 KiB`).
const MIN_LIVE_STREAM_BLOCK_BYTES: usize = 4096;

/// Maximum accepted uncompressed block size on decode (4 MiB fail-closed cap).
pub const MAX_LIVE_STREAM_BLOCK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted compressed wire block size on decode (fail-closed cap).
pub const MAX_WIRE_BLOCK_BYTES: usize = MAX_LIVE_STREAM_BLOCK_BYTES + 64 * 1024;

/// Maximum parallel worker threads used by a single live migration encoder.
pub const MAX_LZ4_WORKERS: usize = 8;

/// Incompressible bypass threshold (%): if `lz4_len * 100 >= raw_len * 95`,
/// transmit the raw block directly to save CPU and avoid expansion.
pub const INCOMPRESSIBLE_BYPASS_PCT: usize = 95;

const BLOCK_FLAG_EOF: u8 = 0x00;
const BLOCK_FLAG_RAW: u8 = 0x01;
const BLOCK_FLAG_LZ4: u8 = 0x02;

/// Explicit Pareto codec split (Issue #246 / consolidating #103):
/// - WORM checkpoints / object-store archives use `zstd` for storage ratio.
/// - Live-migration freeze-window transfers use multi-core `256 KiB` streaming
///   `LZ4` with incompressible raw-block bypass for multi-GB/s throughput.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferCodecKind {
    WormCheckpointZstd,
    LiveMigrationLz4Streaming,
}

/// Returns the Pareto-optimal codec for the transfer workload.
#[must_use]
pub const fn select_transfer_codec(is_live_migration: bool) -> TransferCodecKind {
    if is_live_migration {
        TransferCodecKind::LiveMigrationLz4Streaming
    } else {
        TransferCodecKind::WormCheckpointZstd
    }
}

/// Configuration for [`encode_live_stream`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveStreamEncodeConfig {
    /// Uncompressed block size in bytes (clamped to `4 KiB..=MAX_LIVE_STREAM_BLOCK_BYTES`).
    pub block_bytes: usize,
    /// Parallel LZ4 worker threads (clamped to `1..=MAX_LZ4_WORKERS`).
    pub worker_threads: usize,
    /// Incompressible bypass ratio percentage (`1..=100`, default `95`).
    pub bypass_threshold_pct: usize,
}

impl Default for LiveStreamEncodeConfig {
    fn default() -> Self {
        Self {
            block_bytes: LIVE_STREAM_BLOCK_BYTES,
            worker_threads: 4,
            bypass_threshold_pct: INCOMPRESSIBLE_BYPASS_PCT,
        }
    }
}

/// Telemetry and verified digest produced by [`encode_live_stream`] or
/// [`decode_live_stream`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveStreamStats {
    pub raw_bytes: u64,
    pub wire_bytes: u64,
    pub total_blocks: u64,
    pub lz4_blocks: u64,
    pub raw_bypass_blocks: u64,
    pub sha256: [u8; 32],
    pub sha256_hex: String,
}

struct EncodedBlock {
    is_lz4: bool,
    raw_len: usize,
    payload: Vec<u8>,
}

fn compress_single_block(raw: Vec<u8>, bypass_threshold_pct: usize) -> EncodedBlock {
    let raw_len = raw.len();
    let compressed = lz4_flex::block::compress(&raw);
    let bypass_limit = (raw_len as u128) * (bypass_threshold_pct as u128);
    if (compressed.len() as u128) * 100 >= bypass_limit {
        EncodedBlock {
            is_lz4: false,
            raw_len,
            payload: raw,
        }
    } else {
        EncodedBlock {
            is_lz4: true,
            raw_len,
            payload: compressed,
        }
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Streams `reader` into `writer` as `MBLZ4S01` blocks with parallel `256 KiB`
/// LZ4 compression, incompressible raw-block bypass, and single-pass inline
/// SHA-256 trailer calculation.
///
/// # Errors
///
/// Returns any underlying I/O error from `reader` or `writer`.
pub fn encode_live_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    config: LiveStreamEncodeConfig,
) -> io::Result<LiveStreamStats> {
    let block_bytes = config
        .block_bytes
        .clamp(MIN_LIVE_STREAM_BLOCK_BYTES, MAX_LIVE_STREAM_BLOCK_BYTES);
    let workers = config.worker_threads.clamp(1, MAX_LZ4_WORKERS);
    let bypass_pct = config.bypass_threshold_pct.clamp(1, 100);

    writer.write_all(&LIVE_STREAM_MAGIC)?;
    let mut wire_bytes = LIVE_STREAM_MAGIC.len() as u64;
    let mut raw_bytes = 0_u64;
    let mut total_blocks = 0_u64;
    let mut lz4_blocks = 0_u64;
    let mut raw_bypass_blocks = 0_u64;
    let mut hasher = Context::new(&SHA256);

    loop {
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(workers);
        for _ in 0..workers {
            let mut block = Vec::with_capacity(block_bytes);
            reader
                .by_ref()
                .take(block_bytes as u64)
                .read_to_end(&mut block)?;
            if block.is_empty() {
                break;
            }
            hasher.update(&block);
            raw_bytes = raw_bytes.saturating_add(block.len() as u64);
            batch.push(block);
        }
        if batch.is_empty() {
            break;
        }

        let mut iter = batch.into_iter();
        let encoded_batch: Vec<EncodedBlock> = if let Some(first_raw) = iter.next() {
            std::thread::scope(|scope| {
                let handles: Vec<_> = iter
                    .map(|raw| scope.spawn(move || compress_single_block(raw, bypass_pct)))
                    .collect();
                let mut out = Vec::with_capacity(1 + handles.len());
                out.push(compress_single_block(first_raw, bypass_pct));
                for handle in handles {
                    out.push(handle.join().unwrap_or_else(|_| EncodedBlock {
                        is_lz4: false,
                        raw_len: 0,
                        payload: Vec::new(),
                    }));
                }
                out
            })
        } else {
            Vec::new()
        };

        for block in encoded_batch {
            let flag = if block.is_lz4 {
                lz4_blocks += 1;
                BLOCK_FLAG_LZ4
            } else {
                raw_bypass_blocks += 1;
                BLOCK_FLAG_RAW
            };
            total_blocks += 1;
            let raw_len_u32 = u32::try_from(block.raw_len).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "block raw_len exceeds u32")
            })?;
            let wire_len_u32 = u32::try_from(block.payload.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "block wire_len exceeds u32")
            })?;
            let mut header = [0_u8; 9];
            header[0] = flag;
            header[1..5].copy_from_slice(&raw_len_u32.to_le_bytes());
            header[5..9].copy_from_slice(&wire_len_u32.to_le_bytes());
            writer.write_all(&header)?;
            writer.write_all(&block.payload)?;
            wire_bytes = wire_bytes
                .saturating_add(header.len() as u64)
                .saturating_add(block.payload.len() as u64);
        }
    }

    let digest = hasher.finish();
    let mut sha256 = [0_u8; 32];
    sha256.copy_from_slice(digest.as_ref());
    writer.write_all(&[BLOCK_FLAG_EOF])?;
    writer.write_all(&sha256)?;
    writer.flush()?;
    wire_bytes = wire_bytes.saturating_add(1 + 32);

    Ok(LiveStreamStats {
        raw_bytes,
        wire_bytes,
        total_blocks,
        lz4_blocks,
        raw_bypass_blocks,
        sha256_hex: encode_hex_32(&sha256),
        sha256,
    })
}

/// Decodes an `MBLZ4S01` stream into `writer`, verifying the inline SHA-256
/// trailer in the same streaming pass.
///
/// Fails closed (`io::ErrorKind::InvalidData`) on magic mismatch, unknown block
/// flag, oversized block, LZ4 decompression failure, SHA-256 mismatch,
/// truncation, or trailing bytes after the EOF trailer (`INV-S35`).
///
/// # Errors
///
/// Returns an `io::Error` on I/O failure or any stream integrity violation.
#[allow(clippy::too_many_lines)]
pub fn decode_live_stream<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
) -> io::Result<LiveStreamStats> {
    let mut magic = [0_u8; 8];
    reader.read_exact(&mut magic)?;
    if magic != LIVE_STREAM_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid live migration stream magic header",
        ));
    }

    let mut wire_bytes = LIVE_STREAM_MAGIC.len() as u64;
    let mut raw_bytes = 0_u64;
    let mut total_blocks = 0_u64;
    let mut lz4_blocks = 0_u64;
    let mut raw_bypass_blocks = 0_u64;
    let mut hasher = Context::new(&SHA256);

    let mut flag = [0_u8; 1];
    let mut wire_buf: Vec<u8> = Vec::new();
    loop {
        reader.read_exact(&mut flag)?;
        wire_bytes = wire_bytes.saturating_add(1);
        match flag[0] {
            BLOCK_FLAG_EOF => {
                let mut expected_sha256 = [0_u8; 32];
                reader.read_exact(&mut expected_sha256)?;
                wire_bytes = wire_bytes.saturating_add(32);

                // Reject unexpected trailing bytes after EOF trailer.
                let mut extra = [0_u8; 1];
                if reader.read(&mut extra)? != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected trailing bytes after live stream EOF trailer",
                    ));
                }

                let digest = hasher.finish();
                let mut computed_sha256 = [0_u8; 32];
                computed_sha256.copy_from_slice(digest.as_ref());
                if computed_sha256 != expected_sha256 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "live stream inline SHA-256 trailer mismatch",
                    ));
                }

                writer.flush()?;
                return Ok(LiveStreamStats {
                    raw_bytes,
                    wire_bytes,
                    total_blocks,
                    lz4_blocks,
                    raw_bypass_blocks,
                    sha256_hex: encode_hex_32(&computed_sha256),
                    sha256: computed_sha256,
                });
            }
            BLOCK_FLAG_RAW | BLOCK_FLAG_LZ4 => {
                let mut lens = [0_u8; 8];
                reader.read_exact(&mut lens)?;
                wire_bytes = wire_bytes.saturating_add(8);
                let raw_len = u32::from_le_bytes([lens[0], lens[1], lens[2], lens[3]]) as usize;
                let wire_len = u32::from_le_bytes([lens[4], lens[5], lens[6], lens[7]]) as usize;
                if raw_len == 0 || raw_len > MAX_LIVE_STREAM_BLOCK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "live stream block raw_len out of bounds",
                    ));
                }
                if wire_len == 0 || wire_len > MAX_WIRE_BLOCK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "live stream block wire_len out of bounds",
                    ));
                }
                wire_buf.resize(wire_len, 0);
                reader.read_exact(&mut wire_buf)?;
                wire_bytes = wire_bytes.saturating_add(wire_len as u64);
                total_blocks += 1;

                if flag[0] == BLOCK_FLAG_RAW {
                    if wire_len != raw_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "raw bypass block wire_len != raw_len",
                        ));
                    }
                    raw_bypass_blocks += 1;
                    hasher.update(&wire_buf);
                    writer.write_all(&wire_buf)?;
                    raw_bytes = raw_bytes.saturating_add(raw_len as u64);
                } else {
                    lz4_blocks += 1;
                    let decompressed =
                        lz4_flex::block::decompress(&wire_buf, raw_len).map_err(|err| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("lz4 block decompression failed: {err}"),
                            )
                        })?;
                    if decompressed.len() != raw_len {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "lz4 decompressed block size mismatch",
                        ));
                    }
                    hasher.update(&decompressed);
                    writer.write_all(&decompressed)?;
                    raw_bytes = raw_bytes.saturating_add(raw_len as u64);
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown live migration stream block flag",
                ));
            }
        }
    }
}

/// Token-bucket paced writer enforcing the `85–90%` NIC bandwidth cap so bulk
/// migrations never starve neighbor sandboxes.
pub struct PacedWriter<W: Write> {
    inner: W,
    bytes_per_sec_cap: u64,
    bytes_written: u64,
    total_sleep_micros: u64,
    started_at: Instant,
}

impl<W: Write> PacedWriter<W> {
    /// Creates a paced writer capped at `bandwidth_max_mbps` (in megabits/sec),
    /// or uncapped when `None` or `Some(0)`.
    #[must_use]
    pub fn with_bandwidth_cap_mbps(inner: W, bandwidth_max_mbps: Option<u64>) -> Self {
        let cap_mbps = bandwidth_max_mbps.unwrap_or(0);
        let bytes_per_sec_cap = cap_mbps.saturating_mul(1_000_000) / 8;
        Self {
            inner,
            bytes_per_sec_cap,
            bytes_written: 0,
            total_sleep_micros: 0,
            started_at: Instant::now(),
        }
    }

    /// Consumes the wrapper and returns the inner writer.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Returns cumulative pacing sleep duration in microseconds.
    #[must_use]
    pub const fn total_sleep_micros(&self) -> u64 {
        self.total_sleep_micros
    }
}

impl<W: Write> Write for PacedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let slice_len = if self.bytes_per_sec_cap > 0 {
            buf.len().min(LIVE_STREAM_BLOCK_BYTES)
        } else {
            buf.len()
        };
        let written = self.inner.write(&buf[..slice_len])?;
        self.bytes_written = self.bytes_written.saturating_add(written as u64);
        let sleep_micros = compute_pacing_sleep_micros(
            self.bytes_written,
            self.bytes_per_sec_cap,
            self.started_at.elapsed().as_micros(),
        );
        if sleep_micros != 0 {
            std::thread::sleep(Duration::from_micros(sleep_micros));
            self.total_sleep_micros = self.total_sleep_micros.saturating_add(sleep_micros);
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Probes host physical RAM utilization percentage (`0..=100`).
///
/// On Linux reads `/proc/meminfo` (`MemTotal` / `MemAvailable`). On non-Linux
/// platforms returns `0` so unit tests and cross-platform builds remain
/// deterministic without OS-specific syscalls.
#[must_use]
pub fn probe_host_ram_used_pct() -> u8 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) = fs::read_to_string("/proc/meminfo") {
            return parse_proc_meminfo_used_pct(&contents).unwrap_or(100);
        }
        100
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Bounded `/dev/shm` staging pool with hard byte quota, 85% host RAM guardrail,
/// and transparent `NVMe` scratch fallback (`INV-S35`, `INV-L22`).
#[derive(Debug)]
pub struct BoundedShmStagingPool {
    shm_root: Option<PathBuf>,
    nvme_fallback_root: PathBuf,
    quota_bytes: u64,
    reserved_bytes: Mutex<u64>,
    ram_used_pct_override: Option<u8>,
    next_seq: AtomicU64,
}

impl BoundedShmStagingPool {
    /// Creates a new staging pool backed by `shm_root` (when available) and
    /// `nvme_fallback_root` for transparent fallback.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `nvme_fallback_root` cannot be created.
    pub fn new(
        shm_root: Option<PathBuf>,
        nvme_fallback_root: PathBuf,
        quota_bytes: u64,
    ) -> io::Result<Self> {
        fs::create_dir_all(&nvme_fallback_root)?;
        let usable_shm = match shm_root {
            Some(path) if fs::create_dir_all(&path).is_ok() => Some(path),
            _ => None,
        };
        Ok(Self {
            shm_root: usable_shm,
            nvme_fallback_root,
            quota_bytes,
            reserved_bytes: Mutex::new(0),
            ram_used_pct_override: None,
            next_seq: AtomicU64::new(1),
        })
    }

    /// Creates a pool using standard defaults (`DEFAULT_SHM_QUOTA_BYTES = 512 MiB`,
    /// `/dev/shm/mabox-live-mig` on Linux when present).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `nvme_fallback_root` cannot be created.
    pub fn with_defaults(nvme_fallback_root: PathBuf) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let shm_root = Path::new("/dev/shm")
            .is_dir()
            .then(|| PathBuf::from("/dev/shm/mabox-live-mig"));
        #[cfg(not(target_os = "linux"))]
        let shm_root = None;

        Self::new(shm_root, nvme_fallback_root, DEFAULT_SHM_QUOTA_BYTES)
    }

    /// Overrides the host RAM utilization probe (primarily for deterministic testing).
    #[must_use]
    pub const fn with_ram_used_pct_override(mut self, pct: u8) -> Self {
        self.ram_used_pct_override = Some(pct);
        self
    }

    /// Returns the configured `/dev/shm` hard quota in bytes.
    #[must_use]
    pub const fn quota_bytes(&self) -> u64 {
        self.quota_bytes
    }

    /// Returns the currently reserved `/dev/shm` bytes across active staging guards.
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        *self
            .reserved_bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns whether `/dev/shm` is currently available on this host.
    #[must_use]
    pub const fn has_shm_root(&self) -> bool {
        self.shm_root.is_some()
    }

    /// Reserves a staging file path for `sandbox_id` using the pure Ring-1
    /// [`plan_staging_and_pacing`] policy. Automatically falls back to local `NVMe`
    /// when `/dev/shm` is unavailable, host RAM exceeds 85%, or quota is full.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the staging directory cannot be prepared.
    pub fn reserve(
        self: &Arc<Self>,
        sandbox_id: &str,
        estimated_diff_bytes: u64,
        host_cpus: usize,
        link_capacity_mbps: u64,
        emergency_drain: bool,
    ) -> io::Result<(StagingGuard, MigrationPacingPlan)> {
        let host_ram_used_pct = self
            .ram_used_pct_override
            .unwrap_or_else(probe_host_ram_used_pct);
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let safe_id: String = sandbox_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let file_name = format!("mig-{safe_id}-{seq}.diff");

        let mut reserved = self
            .reserved_bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let plan = plan_staging_and_pacing(&HostMigrationPacingInput {
            host_logical_cpus: host_cpus,
            emergency_drain,
            link_capacity_mbps,
            shm_available: self.shm_root.is_some(),
            host_ram_used_pct,
            shm_used_bytes: *reserved,
            shm_quota_bytes: self.quota_bytes,
            diff_bytes: estimated_diff_bytes,
        });

        let (medium, path, reserved_for_guard) = match (plan.staging_medium, &self.shm_root) {
            (StagingMedium::ShmBounded, Some(shm_dir)) => {
                *reserved = reserved.saturating_add(estimated_diff_bytes);
                (
                    StagingMedium::ShmBounded,
                    shm_dir.join(&file_name),
                    estimated_diff_bytes,
                )
            }
            _ => (
                StagingMedium::NvmeFallback,
                self.nvme_fallback_root.join(&file_name),
                0,
            ),
        };
        drop(reserved);

        Ok((
            StagingGuard {
                pool: Arc::clone(self),
                path,
                medium,
                reserved_bytes: reserved_for_guard,
            },
            plan,
        ))
    }

    fn release_bytes(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut reserved = self
            .reserved_bytes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *reserved = reserved.saturating_sub(bytes);
    }
}

/// RAII guard for a staged migration diff file. Dropping this guard removes the
/// staged file (best effort) and refunds any reserved `/dev/shm` bytes to
/// [`BoundedShmStagingPool`], guaranteeing zero resource leaks (`INV-S35`, `INV-L22`).
#[derive(Debug)]
pub struct StagingGuard {
    pool: Arc<BoundedShmStagingPool>,
    path: PathBuf,
    medium: StagingMedium,
    reserved_bytes: u64,
}

impl StagingGuard {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn medium(&self) -> StagingMedium {
        self.medium
    }

    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        self.pool.release_bytes(self.reserved_bytes);
    }
}

/// Streams `source_staging_path` through `encode_live_stream` -> [`PacedWriter`]
/// -> `decode_live_stream` into `target_decoded_path`, verifying end-to-end
/// single-pass SHA-256 parity.
///
/// # Errors
///
/// Returns an I/O error on file I/O failure or inline SHA-256 divergence.
pub fn stream_and_verify_diff_files(
    source_staging_path: &Path,
    target_decoded_path: &Path,
    encode_config: LiveStreamEncodeConfig,
    bandwidth_max_mbps: Option<u64>,
) -> io::Result<LiveStreamStats> {
    let src = BufReader::new(File::open(source_staging_path)?);
    let mut wire = PacedWriter::with_bandwidth_cap_mbps(Vec::new(), bandwidth_max_mbps);
    let enc_stats = encode_live_stream(src, &mut wire, encode_config)?;
    let wire_buf = wire.into_inner();
    let dst = BufWriter::new(File::create(target_decoded_path)?);
    let dec_stats = decode_live_stream(io::Cursor::new(wire_buf), dst)?;
    if dec_stats.sha256 != enc_stats.sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "live stream decode digest diverged from encoder",
        ));
    }
    Ok(dec_stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn pseudo_incompressible_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..len {
            // SplitMix64 stream: high-entropy bytes that LZ4 cannot compress.
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            out.push((z & 0xff) as u8);
        }
        out
    }

    #[test]
    fn codec_split_selects_lz4_for_live_migration_and_zstd_for_worm() {
        assert_eq!(MAX_LIVE_STREAM_BLOCK_BYTES, 4_194_304);
        assert_eq!(MAX_WIRE_BLOCK_BYTES, 4_259_840);
        assert_eq!(
            select_transfer_codec(true),
            TransferCodecKind::LiveMigrationLz4Streaming
        );
        assert_eq!(
            select_transfer_codec(false),
            TransferCodecKind::WormCheckpointZstd
        );
    }

    #[test]
    fn round_trip_mixed_compressible_and_incompressible_blocks_multicore() {
        let mut payload = Vec::new();
        // 3 compressible 256 KiB blocks
        payload.extend(std::iter::repeat_n(0x42_u8, LIVE_STREAM_BLOCK_BYTES));
        payload.extend((0..LIVE_STREAM_BLOCK_BYTES).map(|i| u8::try_from(i % 17).unwrap_or(0)));
        payload.extend(std::iter::repeat_n(0x00_u8, LIVE_STREAM_BLOCK_BYTES));
        // 2 incompressible high-entropy 256 KiB blocks
        payload.extend(pseudo_incompressible_bytes(LIVE_STREAM_BLOCK_BYTES * 2));
        // 1 partial compressible tail block
        payload.extend(std::iter::repeat_n(b'A', 13_579));

        let mut multi_wire = Vec::new();
        let multi_stats = encode_live_stream(
            Cursor::new(&payload),
            &mut multi_wire,
            LiveStreamEncodeConfig {
                block_bytes: LIVE_STREAM_BLOCK_BYTES,
                worker_threads: 4,
                bypass_threshold_pct: INCOMPRESSIBLE_BYPASS_PCT,
            },
        )
        .expect("multicore encode");
        assert_eq!(multi_stats.raw_bytes, payload.len() as u64);
        assert_eq!(multi_stats.total_blocks, 6);
        assert_eq!(multi_stats.lz4_blocks, 4);
        assert_eq!(multi_stats.raw_bypass_blocks, 2);
        assert!(multi_stats.wire_bytes < multi_stats.raw_bytes);
        assert_eq!(multi_stats.sha256_hex.len(), 64);

        // Single-core parity must produce byte-for-byte identical wire output and digest.
        let mut single_wire = Vec::new();
        let single_stats = encode_live_stream(
            Cursor::new(&payload),
            &mut single_wire,
            LiveStreamEncodeConfig {
                block_bytes: LIVE_STREAM_BLOCK_BYTES,
                worker_threads: 1,
                bypass_threshold_pct: INCOMPRESSIBLE_BYPASS_PCT,
            },
        )
        .expect("single-core encode");
        assert_eq!(multi_wire, single_wire);
        assert_eq!(multi_stats, single_stats);

        let mut decoded = Vec::new();
        let dec = decode_live_stream(Cursor::new(&multi_wire), &mut decoded).expect("decode ok");
        assert_eq!(decoded, payload);
        assert_eq!(dec, multi_stats);
    }

    #[test]
    fn round_trip_empty_stream() {
        let mut wire = Vec::new();
        let enc = encode_live_stream(
            Cursor::new(Vec::<u8>::new()),
            &mut wire,
            LiveStreamEncodeConfig::default(),
        )
        .expect("encode empty");
        assert_eq!(enc.raw_bytes, 0);
        assert_eq!(enc.total_blocks, 0);
        assert_eq!(enc.wire_bytes, 8 + 1 + 32);
        assert_eq!(
            enc.sha256_hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let mut decoded = Vec::new();
        let dec = decode_live_stream(Cursor::new(&wire), &mut decoded).expect("decode empty");
        assert_eq!(decoded, [] as [u8; 0]);
        assert_eq!(dec, enc);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fail_closed_on_corruption_truncation_bad_magic_and_trailing_bytes() {
        let payload = pseudo_incompressible_bytes(16 * 1024);
        let mut wire = Vec::new();
        encode_live_stream(
            Cursor::new(&payload),
            &mut wire,
            LiveStreamEncodeConfig {
                block_bytes: 8 * 1024,
                worker_threads: 2,
                bypass_threshold_pct: INCOMPRESSIBLE_BYPASS_PCT,
            },
        )
        .expect("encode");

        // 1. Flip a bit in the payload -> SHA-256 trailer mismatch.
        let mut flipped_payload = wire.clone();
        flipped_payload[20] ^= 0x01;
        let err = decode_live_stream(Cursor::new(&flipped_payload), Vec::new())
            .expect_err("payload bit-flip must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Flip a bit in the SHA-256 trailer -> mismatch.
        let mut flipped_trailer = wire.clone();
        let last = flipped_trailer.len() - 1;
        flipped_trailer[last] ^= 0x80;
        let err = decode_live_stream(Cursor::new(&flipped_trailer), Vec::new())
            .expect_err("trailer bit-flip must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 3. Truncated stream -> UnexpectedEof.
        let truncated = &wire[..wire.len() - 5];
        let err = decode_live_stream(Cursor::new(truncated), Vec::new())
            .expect_err("truncated stream must fail");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // 4. Bad magic -> InvalidData.
        let mut bad_magic = wire.clone();
        bad_magic[0] = b'X';
        let err = decode_live_stream(Cursor::new(&bad_magic), Vec::new())
            .expect_err("bad magic must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 5. Trailing garbage after EOF trailer -> InvalidData.
        let mut trailing = wire.clone();
        trailing.push(0x99);
        let err = decode_live_stream(Cursor::new(&trailing), Vec::new())
            .expect_err("trailing bytes must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 6. Unknown block flag -> InvalidData.
        let mut bad_flag = wire;
        bad_flag[8] = 0x7f;
        let err = decode_live_stream(Cursor::new(&bad_flag), Vec::new())
            .expect_err("unknown flag must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 7. Malformed raw_len / wire_len bounds (0 and > MAX) -> InvalidData.
        let make_header_frame = |flag: u8, raw_len: u32, wire_len: u32| {
            let mut f = Vec::from(LIVE_STREAM_MAGIC);
            f.push(flag);
            f.extend_from_slice(&raw_len.to_le_bytes());
            f.extend_from_slice(&wire_len.to_le_bytes());
            f
        };
        let zero_raw = make_header_frame(BLOCK_FLAG_RAW, 0, 1);
        assert_eq!(
            decode_live_stream(Cursor::new(&zero_raw), Vec::new())
                .expect_err("raw_len=0")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let huge_raw = make_header_frame(
            BLOCK_FLAG_RAW,
            u32::try_from(MAX_LIVE_STREAM_BLOCK_BYTES + 1).expect("u32"),
            1,
        );
        assert_eq!(
            decode_live_stream(Cursor::new(&huge_raw), Vec::new())
                .expect_err("raw_len>max")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let zero_wire = make_header_frame(BLOCK_FLAG_LZ4, 16, 0);
        assert_eq!(
            decode_live_stream(Cursor::new(&zero_wire), Vec::new())
                .expect_err("wire_len=0")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let huge_wire = make_header_frame(
            BLOCK_FLAG_LZ4,
            16,
            u32::try_from(MAX_WIRE_BLOCK_BYTES + 1).expect("u32"),
        );
        assert_eq!(
            decode_live_stream(Cursor::new(&huge_wire), Vec::new())
                .expect_err("wire_len>max")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let raw_len_mismatch = {
            let mut f = make_header_frame(BLOCK_FLAG_RAW, 16, 8);
            f.extend_from_slice(&[0_u8; 8]);
            f
        };
        assert_eq!(
            decode_live_stream(Cursor::new(&raw_len_mismatch), Vec::new())
                .expect_err("raw block wire_len != raw_len")
                .kind(),
            io::ErrorKind::InvalidData
        );
        // Exact MAX_WIRE_BLOCK_BYTES must pass bounds check (hitting UnexpectedEof on short body).
        let exact_max_wire = make_header_frame(
            BLOCK_FLAG_LZ4,
            u32::try_from(MAX_LIVE_STREAM_BLOCK_BYTES).expect("u32"),
            u32::try_from(MAX_WIRE_BLOCK_BYTES).expect("u32"),
        );
        assert_eq!(
            decode_live_stream(Cursor::new(&exact_max_wire), Vec::new())
                .expect_err("exact max bounds hit EOF on missing body, not InvalidData")
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn moderate_compression_ratio_and_interrupted_reader_semantics() {
        struct ScriptedReader {
            step: usize,
            fail_fatal: bool,
        }
        impl Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.step += 1;
                if self.fail_fatal {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "fatal read"));
                }
                match self.step {
                    1 => Err(io::Error::new(io::ErrorKind::Interrupted, "eintr")),
                    2 => {
                        let msg = b"after-eintr";
                        buf[..msg.len()].copy_from_slice(msg);
                        Ok(msg.len())
                    }
                    _ => Ok(0),
                }
            }
        }

        // 50% compressible block (~32 KiB compressed out of 64 KiB raw): kills `* -> +`
        // in bypass_limit calculation because 32_000 * 100 > 65_536 + 95, yet < 65_536 * 95.
        let mut mixed = vec![0x11_u8; 32 * 1024];
        mixed.extend(pseudo_incompressible_bytes(32 * 1024));
        let mut wire = Vec::new();
        let stats = encode_live_stream(
            Cursor::new(&mixed),
            &mut wire,
            LiveStreamEncodeConfig {
                block_bytes: 64 * 1024,
                worker_threads: 1,
                bypass_threshold_pct: INCOMPRESSIBLE_BYPASS_PCT,
            },
        )
        .expect("encode 50% compressible block");
        assert_eq!(stats.lz4_blocks, 1);
        assert_eq!(stats.raw_bypass_blocks, 0);

        // Interrupted reads must retry transparently; fatal I/O errors must propagate.
        let mut ok_wire = Vec::new();
        let ok_stats = encode_live_stream(
            ScriptedReader {
                step: 0,
                fail_fatal: false,
            },
            &mut ok_wire,
            LiveStreamEncodeConfig::default(),
        )
        .expect("EINTR must retry cleanly");
        assert_eq!(ok_stats.raw_bytes, 11);

        let fatal_err = encode_live_stream(
            ScriptedReader {
                step: 0,
                fail_fatal: true,
            },
            Vec::new(),
            LiveStreamEncodeConfig::default(),
        )
        .expect_err("non-EINTR read error must fail closed");
        assert_eq!(fatal_err.kind(), io::ErrorKind::BrokenPipe);

        // Verify tiny block_bytes clamps up to MIN_LIVE_STREAM_BLOCK_BYTES (4 KiB):
        // 5000 bytes must produce exactly 2 blocks (4096 + 904).
        let clamp_input = vec![0x33_u8; 5000];
        let mut clamp_wire = Vec::new();
        let clamp_stats = encode_live_stream(
            Cursor::new(&clamp_input),
            &mut clamp_wire,
            LiveStreamEncodeConfig {
                block_bytes: 1,
                worker_threads: 1,
                bypass_threshold_pct: INCOMPRESSIBLE_BYPASS_PCT,
            },
        )
        .expect("clamp block_bytes");
        assert_eq!(clamp_stats.total_blocks, 2);
        assert_eq!(clamp_stats.raw_bytes, 5000);
    }

    #[test]
    fn paced_writer_enforces_cap_chunking_and_flush_propagation() {
        struct CountingWriter {
            last_write_len: usize,
            fail_flush: bool,
        }
        impl Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.last_write_len = buf.len();
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                if self.fail_flush {
                    Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"))
                } else {
                    Ok(())
                }
            }
        }

        // Uncapped writer writes > 256 KiB in a single call with zero pacing sleep.
        let big = vec![0x55_u8; LIVE_STREAM_BLOCK_BYTES + 128];
        let mut uncapped = PacedWriter::with_bandwidth_cap_mbps(
            CountingWriter {
                last_write_len: 0,
                fail_flush: false,
            },
            None,
        );
        let n = uncapped.write(&big).expect("uncapped write");
        assert_eq!(n, big.len());
        assert_eq!(uncapped.total_sleep_micros(), 0);
        assert_eq!(uncapped.into_inner().last_write_len, big.len());

        // Capped writer slices writes at LIVE_STREAM_BLOCK_BYTES and sleeps when ahead of budget.
        let mut capped = PacedWriter::with_bandwidth_cap_mbps(
            CountingWriter {
                last_write_len: 0,
                fail_flush: true,
            },
            Some(8), // 1_000_000 B/s -> 4_000 B needs ~4 ms sleep
        );
        let written_small = capped.write(&[0x77_u8; 4_000]).expect("capped small write");
        assert_eq!(written_small, 4_000);
        assert!(capped.total_sleep_micros() >= 1_000);
        // Flush error propagates through PacedWriter.
        assert_eq!(
            capped.flush().expect_err("flush err").kind(),
            io::ErrorKind::BrokenPipe
        );

        // Large write under high cap slices to LIVE_STREAM_BLOCK_BYTES without long sleep.
        let mut high_cap = PacedWriter::with_bandwidth_cap_mbps(
            CountingWriter {
                last_write_len: 0,
                fail_flush: false,
            },
            Some(100_000), // 100 Gbps -> negligible sleep
        );
        let sliced = high_cap.write(&big).expect("high cap write");
        assert_eq!(sliced, LIVE_STREAM_BLOCK_BYTES);
    }

    #[test]
    fn bounded_shm_staging_pool_quota_guardrail_sanitization_and_raii_refund() {
        #[cfg(target_os = "linux")]
        {
            let pct = probe_host_ram_used_pct();
            assert!((2..=100).contains(&pct), "linux RAM pct={pct}");
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(probe_host_ram_used_pct(), 0);

        let root = std::env::temp_dir().join(format!("mabox-shm-pool-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let shm_dir = root.join("shm");
        let nvme_dir = root.join("nvme");

        let pool = Arc::new(
            BoundedShmStagingPool::new(Some(shm_dir), nvme_dir.clone(), 1024 * 1024)
                .expect("pool")
                .with_ram_used_pct_override(50),
        );
        assert_eq!(pool.quota_bytes(), 1024 * 1024);
        assert!(pool.has_shm_root());

        let (g1, _) = pool
            .reserve("sb-1_ok/bad", 600 * 1024, 16, 10_000, false)
            .expect("g1");
        assert_eq!(g1.medium(), StagingMedium::ShmBounded);
        assert_eq!(g1.reserved_bytes(), 600 * 1024);
        assert_eq!(pool.reserved_bytes(), 600 * 1024);
        let fname = g1
            .path()
            .file_name()
            .and_then(|s| s.to_str())
            .expect("filename");
        assert!(fname.contains("sb-1_ok_bad"), "unexpected name {fname}");

        // Second reservation exceeds 1 MiB quota -> transparent NVMe fallback.
        let (g2, _) = pool
            .reserve("sb-2", 600 * 1024, 16, 10_000, false)
            .expect("g2");
        assert_eq!(g2.medium(), StagingMedium::NvmeFallback);
        assert_eq!(g2.reserved_bytes(), 0);
        assert_eq!(pool.reserved_bytes(), 600 * 1024);

        // Drop g1 -> full byte refund and file cleanup.
        fs::write(g1.path(), b"temp").expect("write staged");
        let g1_path = g1.path().to_path_buf();
        drop(g1);
        assert_eq!(pool.reserved_bytes(), 0);
        assert!(!g1_path.exists());
        drop(g2);

        // Host RAM >= 85% -> forced NVMe fallback even when quota is empty.
        let hot_pool = Arc::new(
            BoundedShmStagingPool::new(Some(root.join("shm2")), nvme_dir, 1024 * 1024)
                .expect("hot pool")
                .with_ram_used_pct_override(85),
        );
        let (g3, _) = hot_pool
            .reserve("sb-3", 64 * 1024, 16, 10_000, false)
            .expect("g3");
        assert_eq!(g3.medium(), StagingMedium::NvmeFallback);
        assert_eq!(hot_pool.reserved_bytes(), 0);
        drop(g3);

        // No-shm pool reports has_shm_root() == false and falls back cleanly.
        let no_shm = Arc::new(
            BoundedShmStagingPool::new(None, root.join("nvme2"), 1024 * 1024).expect("no shm"),
        );
        assert!(!no_shm.has_shm_root());
        let (g4, _) = no_shm
            .reserve("sb-4", 64 * 1024, 16, 10_000, false)
            .expect("g4");
        assert_eq!(g4.medium(), StagingMedium::NvmeFallback);
        drop(g4);

        let src_file = root.join("loopback.src");
        let dst_file = root.join("loopback.dst");
        fs::write(&src_file, b"stream-and-verify-diff-files").expect("write src");
        let stats = stream_and_verify_diff_files(
            &src_file,
            &dst_file,
            LiveStreamEncodeConfig::default(),
            None,
        )
        .expect("stream_and_verify_diff_files");
        assert_eq!(stats.raw_bytes, 28);
        assert_eq!(
            fs::read(&dst_file).expect("read dst"),
            b"stream-and-verify-diff-files"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
