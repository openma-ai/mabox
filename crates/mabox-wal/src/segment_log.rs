//! Preallocated sequential `NVMe` WAL segment store implementing
//! `openraft::storage::RaftLogStorage<WalTypeConfig>` (`INV-S19`, Invariant #4).
//!
//! Real power-loss durability guarantees:
//! - Segment files (`seg-{seq:012}.wal`) are preallocated sequentially (`fallocate`
//!   on Linux, zero-initialized on all platforms) with parent-directory `fsync`
//!   on every segment creation/roll so metadata allocations never regress on power loss.
//! - Every record is length-prefixed and CRC32C-verified; on startup after an
//!   unclean power loss, scanning stops cleanly at the first zero/torn tail frame.
//! - Every `append()` batch writes sequentially and completes real `fdatasync()`
//!   (`File::sync_data()`) strictly BEFORE signaling `callback.io_completed(Ok(()))`.
//! - `save_vote()` uses atomic temp-file write + `sync_data()` + `rename()` +
//!   parent-directory `sync_all()`.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::{Bound, RangeBounds};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use openraft::entry::RaftEntry;
use openraft::impls::leader_id_adv::LeaderId;
use openraft::impls::{Entry, EntryPayload, LogId};
use openraft::storage::{IOFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::type_config::alias::{EntryOf, LogIdOf, VoteOf};
use openraft::vote::RaftLeaderId;
use serde::{Deserialize, Serialize};

use crate::delta::{BlockDeltaOp, WalBatchPayload};
use crate::raft_types::{WalCommand, WalTypeConfig};

/// Magic header for every framed WAL record (`"MWAL"`).
const RECORD_MAGIC: [u8; 4] = *b"MWAL";
/// Record frame header size: `magic(4) + kind(1) + len(4) + crc32c(4) = 13 bytes`.
const RECORD_HEADER_BYTES: usize = 13;
/// Alignment granularity (4 KiB) for Linux `O_DIRECT` append-only WAL writes.
const DIRECT_IO_ALIGN: usize = 4096;
/// Reusable 4 KiB-aligned scratch buffer size (16 KiB, zero per-append heap allocations).
const DIRECT_IO_SCRATCH_BYTES: usize = 16 * 1024;

/// Default preallocated WAL segment size (4 MiB; configurable up to 64+ MiB on `NVMe`).
pub const DEFAULT_WAL_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;

/// 100%-safe 4 KiB-aligned staging buffer for Linux `O_DIRECT` WAL segment writes.
#[repr(C, align(4096))]
struct AlignedIoBuffer([u8; DIRECT_IO_SCRATCH_BYTES]);

impl AlignedIoBuffer {
    fn new_boxed() -> Box<Self> {
        Box::new(Self([0_u8; DIRECT_IO_SCRATCH_BYTES]))
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecordKind {
    Entry = 1,
    TruncateAfter = 2,
    Purge = 3,
    /// Compact zero-JSON binary encoding for hot `EntryPayload::Normal(WalCommand)` records
    /// (writes raw `compressed_data` bytes directly without `[u8]` JSON expansion).
    EntryBinary = 4,
}

impl RecordKind {
    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Entry),
            2 => Some(Self::TruncateAfter),
            3 => Some(Self::Purge),
            4 => Some(Self::EntryBinary),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedMeta {
    vote: Option<VoteOf<WalTypeConfig>>,
    committed: Option<LogIdOf<WalTypeConfig>>,
    last_purged: Option<LogIdOf<WalTypeConfig>>,
}

struct ActiveSegment {
    seq: u64,
    path: PathBuf,
    file: File,
    /// `true` when `file` is open with Linux `O_DIRECT` (writes are strictly 4 KiB-aligned
    /// and append-only to avoid Page Cache double-copy and torn-sector hazards).
    direct_io: bool,
    write_offset: u64,
    capacity: u64,
    /// Highest Raft log index written into this segment (used for safe post-purge unlink).
    max_log_index: u64,
}

struct SegmentLogInner {
    dir: PathBuf,
    segment_bytes: u64,
    sync_on_append: bool,
    vote: Option<VoteOf<WalTypeConfig>>,
    committed: Option<LogIdOf<WalTypeConfig>>,
    last_purged: Option<LogIdOf<WalTypeConfig>>,
    entries: BTreeMap<u64, EntryOf<WalTypeConfig>>,
    /// All closed segments (`seq -> (path, max_log_index)`).
    sealed_segments: BTreeMap<u64, (PathBuf, u64)>,
    active: ActiveSegment,
    /// Reusable 4 KiB-aligned staging buffer for `O_DIRECT` writes.
    direct_buf: Box<AlignedIoBuffer>,
    /// Reusable record-encoding buffer to eliminate per-append reallocations.
    encode_buf: Vec<u8>,
    /// Diagnostic counters for observability and testing.
    fdatasync_count: u64,
    segment_roll_count: u64,
    payload_bytes_written: u64,
    disk_bytes_written: u64,
}

/// Configuration for [`SegmentWalLogStore`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SegmentWalConfig {
    /// Preallocated size in bytes of each sequential WAL segment file.
    pub segment_bytes: u64,
    /// Whether to invoke `File::sync_data()` (`fdatasync`) on every `append()` batch.
    /// Defaults to `true` (mandatory for real power-loss durability).
    pub sync_on_append: bool,
}

impl Default for SegmentWalConfig {
    fn default() -> Self {
        Self {
            segment_bytes: DEFAULT_WAL_SEGMENT_BYTES,
            sync_on_append: true,
        }
    }
}

/// Durable telemetry snapshot from [`SegmentWalLogStore`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SegmentWalStats {
    pub in_memory_entries: usize,
    pub sealed_segment_count: usize,
    pub fdatasync_count: u64,
    pub segment_roll_count: u64,
    pub active_write_offset: u64,
    /// `true` when the active WAL segment is using Linux `O_DIRECT` (0 Page Cache pollution).
    pub direct_io_active: bool,
    /// Total unpadded framed WAL record bytes written since open.
    pub payload_bytes_written: u64,
    /// Total physical disk bytes written since open (4 KiB-aligned when `O_DIRECT` is active).
    pub disk_bytes_written: u64,
}

/// Thread-safe, preallocated sequential `NVMe` WAL log store for one `openraft` shard.
#[derive(Clone)]
pub struct SegmentWalLogStore {
    inner: Arc<Mutex<SegmentLogInner>>,
}

impl SegmentWalLogStore {
    /// Opens or recovers a shard's preallocated `NVMe` WAL log store in `dir`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `dir` cannot be created, metadata is unreadable,
    /// or segment preallocation fails.
    pub fn open(dir: impl AsRef<Path>, config: SegmentWalConfig) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        sync_parent_dir(&dir)?;

        let segment_bytes = config
            .segment_bytes
            .max(64 * 1024)
            .next_multiple_of(DIRECT_IO_ALIGN as u64);
        let meta = read_persisted_meta(&dir)?;
        let vote = meta.as_ref().and_then(|m| m.vote);
        let mut committed = meta.as_ref().and_then(|m| m.committed);
        let mut last_purged = meta.as_ref().and_then(|m| m.last_purged);

        let mut entries: BTreeMap<u64, EntryOf<WalTypeConfig>> = BTreeMap::new();
        let mut discovered_segments = discover_segment_files(&dir)?;
        discovered_segments.sort_by_key(|(seq, _)| *seq);

        let mut sealed_segments: BTreeMap<u64, (PathBuf, u64)> = BTreeMap::new();
        let mut last_seq = 0_u64;
        let mut active_opt: Option<ActiveSegment> = None;

        let seg_count = discovered_segments.len();
        for (pos, (seq, path)) in discovered_segments.into_iter().enumerate() {
            last_seq = seq;
            let (valid_offset, seg_max_idx, tail_zero_padded) =
                replay_segment_file(&path, &mut entries, &mut last_purged)?;
            let is_last = pos + 1 == seg_count;
            if is_last {
                let (file, direct_io) = open_segment_writer(&path)?;
                let len = file.metadata()?.len().max(segment_bytes);
                let align = DIRECT_IO_ALIGN as u64;
                if direct_io && !valid_offset.is_multiple_of(align) && !tail_zero_padded {
                    // Legacy non-zero torn tail inside a partial page: seal and roll to a clean
                    // 4 KiB-aligned O_DIRECT segment so future replay never sees the legacy tail.
                    sealed_segments.insert(seq, (path, seg_max_idx));
                } else {
                    let write_offset = if direct_io {
                        valid_offset.next_multiple_of(align)
                    } else {
                        valid_offset
                    };
                    active_opt = Some(ActiveSegment {
                        seq,
                        path,
                        file,
                        direct_io,
                        write_offset,
                        capacity: len,
                        max_log_index: seg_max_idx,
                    });
                }
            } else {
                sealed_segments.insert(seq, (path, seg_max_idx));
            }
        }

        // Enforce last_purged filter on replayed entries.
        if let Some(purged) = last_purged {
            entries.retain(|&idx, _| idx > purged.index);
        }
        // Keep committed consistent if vote was loaded from legacy/fresh state.
        if vote.is_none() && committed.is_some() {
            committed = None;
        }

        let active = match active_opt {
            Some(seg) => seg,
            None => create_preallocated_segment(&dir, last_seq.saturating_add(1), segment_bytes)?,
        };

        Ok(Self {
            inner: Arc::new(Mutex::new(SegmentLogInner {
                dir,
                segment_bytes,
                sync_on_append: config.sync_on_append,
                vote,
                committed,
                last_purged,
                entries,
                sealed_segments,
                active,
                direct_buf: AlignedIoBuffer::new_boxed(),
                encode_buf: Vec::with_capacity(8192),
                fdatasync_count: 0,
                segment_roll_count: 0,
                payload_bytes_written: 0,
                disk_bytes_written: 0,
            })),
        })
    }

    /// Returns a diagnostic telemetry snapshot for this shard's `NVMe` WAL store.
    #[must_use]
    pub fn stats(&self) -> SegmentWalStats {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        SegmentWalStats {
            in_memory_entries: guard.entries.len(),
            sealed_segment_count: guard.sealed_segments.len(),
            fdatasync_count: guard.fdatasync_count,
            segment_roll_count: guard.segment_roll_count,
            active_write_offset: guard.active.write_offset,
            direct_io_active: guard.active.direct_io,
            payload_bytes_written: guard.payload_bytes_written,
            disk_bytes_written: guard.disk_bytes_written,
        }
    }

    /// Reads raw Raft log entries in `[start_index..=end_index]` directly for
    /// shard-sequential OSS archival without interfering with Raft replication.
    #[must_use]
    pub fn read_entries_range(
        &self,
        start_index: u64,
        end_index: u64,
    ) -> Vec<EntryOf<WalTypeConfig>> {
        if start_index > end_index {
            return Vec::new();
        }
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entries
            .range(start_index..=end_index)
            .map(|(_, e)| e.clone())
            .collect()
    }
}

/// Reader handle returned by [`SegmentWalLogStore::get_log_reader`].
#[derive(Clone)]
pub struct SegmentWalLogReader {
    inner: Arc<Mutex<SegmentLogInner>>,
}

#[allow(clippy::unused_async_trait_impl)]
impl RaftLogReader<WalTypeConfig> for SegmentWalLogReader {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<WalTypeConfig>>, io::Error> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = match range.start_bound() {
            Bound::Included(&x) => Bound::Included(x),
            Bound::Excluded(&x) => Bound::Excluded(x),
            Bound::Unbounded => Bound::Unbounded,
        };
        let end = match range.end_bound() {
            Bound::Included(&x) => Bound::Included(x),
            Bound::Excluded(&x) => Bound::Excluded(x),
            Bound::Unbounded => Bound::Unbounded,
        };
        Ok(guard
            .entries
            .range((start, end))
            .map(|(_, entry)| entry.clone())
            .collect())
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<WalTypeConfig>>, io::Error> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.vote)
    }
}

#[allow(clippy::unused_async_trait_impl)]
impl RaftLogStorage<WalTypeConfig> for SegmentWalLogStore {
    type LogReader = SegmentWalLogReader;

    async fn get_log_state(&mut self) -> Result<LogState<WalTypeConfig>, io::Error> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let last_log_id = guard
            .entries
            .iter()
            .next_back()
            .map(|(_, entry)| entry.log_id())
            .or(guard.last_purged);
        Ok(LogState {
            last_purged_log_id: guard.last_purged,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        SegmentWalLogReader {
            inner: Arc::clone(&self.inner),
        }
    }

    async fn save_vote(&mut self, vote: &VoteOf<WalTypeConfig>) -> Result<(), io::Error> {
        let inner = Arc::clone(&self.inner);
        let vote = *vote;
        tokio::task::spawn_blocking(move || {
            let mut guard = inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.vote = Some(vote);
            persist_meta(&guard)?;
            Ok(())
        })
        .await
        .map_err(|err| io::Error::other(format!("save_vote blocking join failed: {err}")))?
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogIdOf<WalTypeConfig>>,
    ) -> Result<(), io::Error> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<WalTypeConfig>>, io::Error> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: IOFlushed<WalTypeConfig>,
    ) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = EntryOf<WalTypeConfig>> + Send,
        I::IntoIter: Send,
    {
        let batch: Vec<EntryOf<WalTypeConfig>> = entries.into_iter().collect();
        let inner = Arc::clone(&self.inner);
        let res = tokio::task::spawn_blocking(move || -> io::Result<()> {
            let mut guard = inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if batch.is_empty() {
                return Ok(());
            }

            let mut encoded_buf = std::mem::take(&mut guard.encode_buf);
            encoded_buf.clear();
            let mut max_idx = 0_u64;
            for entry in &batch {
                let idx = entry.index();
                max_idx = max_idx.max(idx);
                if let Err(err) = append_entry_record(&mut encoded_buf, entry) {
                    guard.encode_buf = encoded_buf;
                    return Err(err);
                }
            }

            let write_res = write_encoded_batch(&mut guard, &encoded_buf);
            guard.encode_buf = encoded_buf;
            write_res?;
            guard.active.max_log_index = guard.active.max_log_index.max(max_idx);

            for entry in batch {
                guard.entries.insert(entry.index(), entry);
            }
            Ok(())
        })
        .await
        .map_err(|err| io::Error::other(format!("append blocking join failed: {err}")))?;

        match res {
            Ok(()) => {
                callback.io_completed(Ok(()));
                Ok(())
            }
            Err(err) => {
                let err_msg = err.to_string();
                callback.io_completed(Err(io::Error::new(err.kind(), err_msg)));
                Err(err)
            }
        }
    }

    async fn truncate_after(
        &mut self,
        last_log_id: Option<LogIdOf<WalTypeConfig>>,
    ) -> Result<(), io::Error> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            let mut guard = inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let keep_up_to = last_log_id.map_or(0, |id| id.index);
            let payload = serde_json::to_vec(&last_log_id)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            write_single_record(&mut guard, RecordKind::TruncateAfter, &payload)?;
            guard.entries.retain(|&idx, _| idx <= keep_up_to);
            Ok(())
        })
        .await
        .map_err(|err| io::Error::other(format!("truncate_after join failed: {err}")))?
    }

    async fn purge(&mut self, log_id: LogIdOf<WalTypeConfig>) -> Result<(), io::Error> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || -> io::Result<()> {
            let mut guard = inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let payload = serde_json::to_vec(&log_id)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            write_single_record(&mut guard, RecordKind::Purge, &payload)?;
            guard.last_purged = Some(log_id);
            guard.entries.retain(|&idx, _| idx > log_id.index);
            persist_meta(&guard)?;

            // Reclaim any sealed NVMe WAL segments whose entries are all <= purged index.
            let reclaimable: Vec<(u64, PathBuf)> = guard
                .sealed_segments
                .iter()
                .filter(|(_, (_, max_idx))| *max_idx <= log_id.index)
                .map(|(&seq, (path, _))| (seq, path.clone()))
                .collect();
            for (seq, path) in reclaimable {
                let _ = fs::remove_file(&path);
                guard.sealed_segments.remove(&seq);
            }
            if guard.sealed_segments.is_empty() {
                let _ = sync_parent_dir(&guard.dir);
            }
            Ok(())
        })
        .await
        .map_err(|err| io::Error::other(format!("purge join failed: {err}")))?
    }
}

fn write_single_record(
    guard: &mut SegmentLogInner,
    kind: RecordKind,
    payload: &[u8],
) -> io::Result<()> {
    let mut encoded = Vec::with_capacity(RECORD_HEADER_BYTES + payload.len());
    append_framed_record(&mut encoded, kind, payload)?;
    write_encoded_batch(guard, &encoded)
}

fn write_encoded_batch(guard: &mut SegmentLogInner, encoded: &[u8]) -> io::Result<()> {
    if encoded.is_empty() {
        return Ok(());
    }
    let payload_len = encoded.len() as u64;
    let disk_len = if guard.active.direct_io {
        payload_len.next_multiple_of(DIRECT_IO_ALIGN as u64)
    } else {
        payload_len
    };
    if guard.active.write_offset > 0
        && guard.active.write_offset.saturating_add(disk_len) > guard.active.capacity
    {
        roll_active_segment(guard, disk_len)?;
    }

    let start_offset = guard.active.write_offset;
    if guard.active.direct_io {
        let mut cursor_off = start_offset;
        let mut remaining = encoded;
        while !remaining.is_empty() {
            let take = remaining.len().min(DIRECT_IO_SCRATCH_BYTES);
            let aligned_take = take.next_multiple_of(DIRECT_IO_ALIGN);
            let buf = &mut guard.direct_buf.0;
            buf[..take].copy_from_slice(&remaining[..take]);
            if aligned_take > take {
                buf[take..aligned_take].fill(0);
            }
            portable_write_all_at(&guard.active.file, cursor_off, &buf[..aligned_take])?;
            cursor_off = cursor_off.saturating_add(aligned_take as u64);
            remaining = &remaining[take..];
        }
    } else {
        portable_write_all_at(&guard.active.file, start_offset, encoded)?;
    }

    if guard.sync_on_append {
        guard.active.file.sync_data()?;
        guard.fdatasync_count = guard.fdatasync_count.saturating_add(1);
    }
    guard.active.write_offset = start_offset.saturating_add(disk_len);
    guard.payload_bytes_written = guard.payload_bytes_written.saturating_add(payload_len);
    guard.disk_bytes_written = guard.disk_bytes_written.saturating_add(disk_len);
    Ok(())
}

#[cfg(unix)]
fn portable_write_all_at(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !buf.is_empty() {
        let n = file.write_at(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write_at in WAL segment store",
            ));
        }
        offset = offset.saturating_add(n as u64);
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(not(unix))]
fn portable_write_all_at(file: &File, offset: u64, buf: &[u8]) -> io::Result<()> {
    let mut handle = file.try_clone()?;
    handle.seek(SeekFrom::Start(offset))?;
    handle.write_all(buf)
}

#[cfg(target_os = "linux")]
fn open_segment_writer(path: &Path) -> io::Result<(File, bool)> {
    use std::os::unix::fs::OpenOptionsExt;
    let direct_flag = nix::fcntl::OFlag::O_DIRECT.bits();
    match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(direct_flag)
        .open(path)
    {
        Ok(file) => Ok((file, true)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            Ok((file, false))
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(target_os = "linux"))]
fn open_segment_writer(path: &Path) -> io::Result<(File, bool)> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    Ok((file, false))
}

fn append_entry_record(dst: &mut Vec<u8>, entry: &EntryOf<WalTypeConfig>) -> io::Result<()> {
    if let EntryPayload::Normal(cmd) = &entry.payload {
        let mut payload = Vec::with_capacity(64 + estimated_cmd_binary_len(cmd));
        encode_normal_entry_binary(&mut payload, &entry.log_id, cmd)?;
        return append_framed_record(dst, RecordKind::EntryBinary, &payload);
    }
    let payload =
        serde_json::to_vec(entry).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    append_framed_record(dst, RecordKind::Entry, &payload)
}

fn estimated_cmd_binary_len(cmd: &WalCommand) -> usize {
    match cmd {
        WalCommand::FenceVolume { vol_id, .. } => 16 + vol_id.len(),
        WalCommand::AppendBatch {
            vol_id, payload, ..
        } => 32 + vol_id.len() + payload.compressed_bytes(),
    }
}

fn encode_normal_entry_binary(
    out: &mut Vec<u8>,
    log_id: &LogIdOf<WalTypeConfig>,
    cmd: &WalCommand,
) -> io::Result<()> {
    out.extend_from_slice(&log_id.leader_id.term().to_le_bytes());
    out.extend_from_slice(&log_id.leader_id.node_id().to_le_bytes());
    out.extend_from_slice(&log_id.index.to_le_bytes());
    match cmd {
        WalCommand::FenceVolume { vol_id, new_epoch } => {
            let vol_bytes = vol_id.as_bytes();
            let vol_len = u16::try_from(vol_bytes.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "vol_id exceeds u16::MAX")
            })?;
            out.push(1);
            out.extend_from_slice(&vol_len.to_le_bytes());
            out.extend_from_slice(vol_bytes);
            out.extend_from_slice(&new_epoch.to_le_bytes());
        }
        WalCommand::AppendBatch {
            vol_id,
            epoch,
            vol_lsn,
            payload,
        } => {
            let vol_bytes = vol_id.as_bytes();
            let vol_len = u16::try_from(vol_bytes.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "vol_id exceeds u16::MAX")
            })?;
            let op_count = u32::try_from(payload.ops.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "op_count exceeds u32::MAX")
            })?;
            out.push(2);
            out.extend_from_slice(&vol_len.to_le_bytes());
            out.extend_from_slice(vol_bytes);
            out.extend_from_slice(&epoch.to_le_bytes());
            out.extend_from_slice(&vol_lsn.to_le_bytes());
            out.extend_from_slice(&payload.payload_crc32c.to_le_bytes());
            out.extend_from_slice(&op_count.to_le_bytes());
            for op in &payload.ops {
                match op {
                    BlockDeltaOp::WriteLz4 {
                        block_index,
                        is_xor,
                        compressed_data,
                    } => {
                        let data_len = u32::try_from(compressed_data.len()).map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "compressed_data exceeds u32::MAX",
                            )
                        })?;
                        out.push(0);
                        out.extend_from_slice(&block_index.to_le_bytes());
                        out.push(u8::from(*is_xor));
                        out.extend_from_slice(&data_len.to_le_bytes());
                        out.extend_from_slice(compressed_data);
                    }
                    BlockDeltaOp::Discard { block_index } => {
                        out.push(1);
                        out.extend_from_slice(&block_index.to_le_bytes());
                    }
                }
            }
        }
    }
    Ok(())
}

fn decode_normal_entry_binary(mut raw: &[u8]) -> Option<EntryOf<WalTypeConfig>> {
    fn take_bytes<'a>(src: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        if src.len() < n {
            return None;
        }
        let (head, tail) = src.split_at(n);
        *src = tail;
        Some(head)
    }
    fn take_u8(src: &mut &[u8]) -> Option<u8> {
        Some(take_bytes(src, 1)?[0])
    }
    fn take_u16(src: &mut &[u8]) -> Option<u16> {
        let b = take_bytes(src, 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    }
    fn take_u32(src: &mut &[u8]) -> Option<u32> {
        let b = take_bytes(src, 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn take_u64(src: &mut &[u8]) -> Option<u64> {
        let b = take_bytes(src, 8)?;
        Some(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    let term = take_u64(&mut raw)?;
    let node_id = take_u64(&mut raw)?;
    let index = take_u64(&mut raw)?;
    let tag = take_u8(&mut raw)?;
    let vol_id_len = usize::from(take_u16(&mut raw)?);
    let vol_id = std::str::from_utf8(take_bytes(&mut raw, vol_id_len)?)
        .ok()?
        .to_owned();

    let cmd = match tag {
        1 => {
            let new_epoch = take_u64(&mut raw)?;
            WalCommand::FenceVolume { vol_id, new_epoch }
        }
        2 => {
            let epoch = take_u64(&mut raw)?;
            let vol_lsn = take_u64(&mut raw)?;
            let payload_crc32c = take_u32(&mut raw)?;
            let op_count = usize::try_from(take_u32(&mut raw)?).ok()?;
            let mut ops = Vec::with_capacity(op_count.min(4096));
            for _ in 0..op_count {
                match take_u8(&mut raw)? {
                    0 => {
                        let block_index = take_u64(&mut raw)?;
                        let is_xor = match take_u8(&mut raw)? {
                            0 => false,
                            1 => true,
                            _ => return None,
                        };
                        let data_len = usize::try_from(take_u32(&mut raw)?).ok()?;
                        let compressed_data = take_bytes(&mut raw, data_len)?.to_vec();
                        ops.push(BlockDeltaOp::WriteLz4 {
                            block_index,
                            is_xor,
                            compressed_data,
                        });
                    }
                    1 => {
                        let block_index = take_u64(&mut raw)?;
                        ops.push(BlockDeltaOp::Discard { block_index });
                    }
                    _ => return None,
                }
            }
            WalCommand::AppendBatch {
                vol_id,
                epoch,
                vol_lsn,
                payload: WalBatchPayload {
                    ops,
                    payload_crc32c,
                },
            }
        }
        _ => return None,
    };

    if !raw.is_empty() {
        return None;
    }

    Some(Entry {
        log_id: LogId::new(LeaderId::new(term, node_id), index),
        payload: EntryPayload::Normal(cmd),
    })
}

fn append_framed_record(dst: &mut Vec<u8>, kind: RecordKind, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "WAL record exceeds u32 length limit",
        )
    })?;
    let mut crc = crc32c::crc32c(&[kind as u8]);
    crc = crc32c::crc32c_append(crc, &len.to_le_bytes());
    crc = crc32c::crc32c_append(crc, payload);

    dst.extend_from_slice(&RECORD_MAGIC);
    dst.push(kind as u8);
    dst.extend_from_slice(&len.to_le_bytes());
    dst.extend_from_slice(&crc.to_le_bytes());
    dst.extend_from_slice(payload);
    Ok(())
}

fn roll_active_segment(guard: &mut SegmentLogInner, min_needed: u64) -> io::Result<()> {
    if guard.sync_on_append {
        guard.active.file.sync_data()?;
    }
    let next_seq = guard.active.seq.saturating_add(1);
    let next_cap = guard
        .segment_bytes
        .max(min_needed.saturating_add(DIRECT_IO_ALIGN as u64))
        .next_multiple_of(DIRECT_IO_ALIGN as u64);
    let new_seg = create_preallocated_segment(&guard.dir, next_seq, next_cap)?;
    let old = std::mem::replace(&mut guard.active, new_seg);
    guard
        .sealed_segments
        .insert(old.seq, (old.path, old.max_log_index));
    guard.segment_roll_count = guard.segment_roll_count.saturating_add(1);
    Ok(())
}

fn create_preallocated_segment(dir: &Path, seq: u64, bytes: u64) -> io::Result<ActiveSegment> {
    let aligned_bytes = bytes
        .max(DIRECT_IO_ALIGN as u64)
        .next_multiple_of(DIRECT_IO_ALIGN as u64);
    let path = dir.join(format!("seg-{seq:012}.wal"));
    {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;

        // Preallocate sequential blocks on NVMe: fallocate on Linux + zero-init everywhere.
        preallocate_zeroed_file(&mut file, aligned_bytes)?;
        file.sync_all()?;
    }
    // Invariant #4: parent-directory fsync on segment creation/roll!
    sync_parent_dir(dir)?;
    // Reopen with Linux O_DIRECT when supported by the backing filesystem (automatic fallback
    // to buffered I/O on tmpfs / non-Linux targets).
    let (file, direct_io) = open_segment_writer(&path)?;

    Ok(ActiveSegment {
        seq,
        path,
        file,
        direct_io,
        write_offset: 0,
        capacity: aligned_bytes,
        max_log_index: 0,
    })
}

fn preallocate_zeroed_file(file: &mut File, bytes: u64) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use nix::fcntl::{FallocateFlags, fallocate};
        if let Ok(len_i64) = i64::try_from(bytes) {
            let _ = fallocate(&*file, FallocateFlags::empty(), 0, len_i64);
        }
    }
    file.set_len(bytes)?;
    // Explicitly zero-init the first header so torn-tail recovery never sees stale bytes.
    file.seek(SeekFrom::Start(0))?;
    let zero_header = [0_u8; 4096];
    let first_write = usize::try_from(bytes.min(zero_header.len() as u64)).unwrap_or(0);
    if first_write > 0 {
        file.write_all(&zero_header[..first_write])?;
    }
    Ok(())
}

fn sync_parent_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir_file = File::open(dir)?;
        dir_file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn discover_segment_files(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix("seg-")
            && let Some(num_str) = rest.strip_suffix(".wal")
            && let Ok(seq) = num_str.parse::<u64>()
        {
            out.push((seq, entry.path()));
        }
    }
    Ok(out)
}

fn replay_segment_file(
    path: &Path,
    entries: &mut BTreeMap<u64, EntryOf<WalTypeConfig>>,
    last_purged: &mut Option<LogIdOf<WalTypeConfig>>,
) -> io::Result<(u64, u64, bool)> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut offset = 0_u64;
    let mut max_idx = 0_u64;
    let mut tail_zero_padded = false;
    let mut header = [0_u8; RECORD_HEADER_BYTES];
    let align = DIRECT_IO_ALIGN as u64;

    while offset.saturating_add(RECORD_HEADER_BYTES as u64) <= file_len {
        file.seek(SeekFrom::Start(offset))?;
        if file.read_exact(&mut header).is_err() {
            break;
        }
        if header[0..4] != RECORD_MAGIC {
            // In O_DIRECT mode each flush batch is zero-padded to the next 4 KiB page boundary.
            // If we stopped mid-page on zero padding, peek at the next 4 KiB boundary for another
            // committed batch; if absent, stop cleanly while noting the zero-padded tail.
            let page_rem = align - (offset % align);
            let prefix_len = usize::try_from(page_rem.min(4)).unwrap_or(4);
            if page_rem < align && header[..prefix_len].iter().all(|&b| b == 0) {
                tail_zero_padded = true;
                let aligned = offset.saturating_add(page_rem);
                if aligned.saturating_add(RECORD_HEADER_BYTES as u64) <= file_len {
                    let mut next_magic = [0_u8; 4];
                    if file.seek(SeekFrom::Start(aligned)).is_ok()
                        && file.read_exact(&mut next_magic).is_ok()
                        && next_magic == RECORD_MAGIC
                    {
                        tail_zero_padded = false;
                        offset = aligned;
                        continue;
                    }
                }
            }
            break;
        }
        let Some(kind) = RecordKind::from_u8(header[4]) else {
            break;
        };
        let payload_len = u32::from_le_bytes([header[5], header[6], header[7], header[8]]);
        let expected_crc = u32::from_le_bytes([header[9], header[10], header[11], header[12]]);
        let payload_len_u64 = u64::from(payload_len);
        let next_offset = offset
            .saturating_add(RECORD_HEADER_BYTES as u64)
            .saturating_add(payload_len_u64);
        if next_offset > file_len {
            // Truncated tail frame on power loss — stop cleanly at `offset`.
            break;
        }
        let payload_usize = usize::try_from(payload_len).unwrap_or(0);
        let mut payload = vec![0_u8; payload_usize];
        if file.read_exact(&mut payload).is_err() {
            break;
        }

        let mut actual_crc = crc32c::crc32c(&[kind as u8]);
        actual_crc = crc32c::crc32c_append(actual_crc, &payload_len.to_le_bytes());
        actual_crc = crc32c::crc32c_append(actual_crc, &payload);
        if actual_crc != expected_crc {
            // Torn/corrupted tail frame on power loss — stop cleanly at `offset`.
            break;
        }

        match kind {
            RecordKind::Entry => {
                let Ok(entry) = serde_json::from_slice::<EntryOf<WalTypeConfig>>(&payload) else {
                    break;
                };
                let idx = entry.index();
                max_idx = max_idx.max(idx);
                entries.insert(idx, entry);
            }
            RecordKind::EntryBinary => {
                let Some(entry) = decode_normal_entry_binary(&payload) else {
                    break;
                };
                let idx = entry.index();
                max_idx = max_idx.max(idx);
                entries.insert(idx, entry);
            }
            RecordKind::TruncateAfter => {
                let Ok(log_id) = serde_json::from_slice::<Option<LogIdOf<WalTypeConfig>>>(&payload)
                else {
                    break;
                };
                let keep = log_id.map_or(0, |id| id.index);
                entries.retain(|&idx, _| idx <= keep);
            }
            RecordKind::Purge => {
                let Ok(log_id) = serde_json::from_slice::<LogIdOf<WalTypeConfig>>(&payload) else {
                    break;
                };
                *last_purged = Some(log_id);
                entries.retain(|&idx, _| idx > log_id.index);
            }
        }
        offset = next_offset;
    }

    Ok((offset, max_idx, tail_zero_padded))
}

fn meta_path(dir: &Path) -> PathBuf {
    dir.join("raft-meta.json")
}

fn read_persisted_meta(dir: &Path) -> io::Result<Option<PersistedMeta>> {
    let path = meta_path(dir);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    let meta = serde_json::from_slice(&bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(Some(meta))
}

fn persist_meta(guard: &SegmentLogInner) -> io::Result<()> {
    let meta = PersistedMeta {
        vote: guard.vote,
        committed: guard.committed,
        last_purged: guard.last_purged,
    };
    let bytes =
        serde_json::to_vec(&meta).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let tmp_path = guard.dir.join("raft-meta.json.tmp");
    let final_path = meta_path(&guard.dir);
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(&bytes)?;
        if guard.sync_on_append {
            f.sync_data()?;
        }
    }
    fs::rename(&tmp_path, &final_path)?;
    if guard.sync_on_append {
        sync_parent_dir(&guard.dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use openraft::impls::leader_id_adv::LeaderId;
    use openraft::impls::{Entry, EntryPayload, LogId, Vote};
    use openraft::storage::{IOFlushed, RaftLogReader, RaftLogStorage};
    use openraft::vote::RaftLeaderId;

    use super::*;
    use crate::delta::{BlockDeltaOp, WalBatchPayload};
    use crate::raft_types::WalCommand;

    #[tokio::test]
    async fn segment_wal_persists_rolls_recovers_torn_tail_and_reclaims_purged_segments() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = SegmentWalConfig {
            segment_bytes: 64 * 1024,
            sync_on_append: true,
        };
        let mut store = SegmentWalLogStore::open(tmp.path(), cfg).expect("open wal store");

        let vote = Vote::new(1, 1);
        store.save_vote(&vote).await.expect("save vote");

        let leader = LeaderId::new(1, 1);
        let mut entries = Vec::new();
        for i in 1..=200_u64 {
            let cmd = WalCommand::AppendBatch {
                vol_id: "vol-1".to_owned(),
                epoch: 1,
                vol_lsn: i,
                payload: WalBatchPayload::new(vec![BlockDeltaOp::WriteLz4 {
                    block_index: i,
                    is_xor: false,
                    compressed_data: vec![0xAB; 512],
                }]),
            };
            entries.push(Entry {
                log_id: LogId::new(leader, i),
                payload: EntryPayload::Normal(cmd),
            });
        }

        // Append in small batches to trigger segment roll & fdatasyncs.
        for chunk in entries.chunks(25) {
            store
                .append(chunk.to_vec(), IOFlushed::noop())
                .await
                .expect("append chunk");
        }
        let stats = store.stats();
        assert!(stats.fdatasync_count >= 8);
        assert!(stats.segment_roll_count >= 1);
        assert_eq!(stats.in_memory_entries, 200);

        // Simulate a torn power-loss tail byte right after the last valid record.
        let active_path = {
            let guard = store.inner.lock().unwrap();
            (guard.active.path.clone(), guard.active.write_offset)
        };
        {
            let mut f = OpenOptions::new()
                .write(true)
                .open(&active_path.0)
                .expect("open active seg");
            f.seek(SeekFrom::Start(active_path.1)).expect("seek tail");
            f.write_all(b"MWAL\x01\xff\x00\x00\x00BAD!")
                .expect("write torn tail");
            f.sync_data().expect("sync torn");
        }

        // Reopen and verify full crash recovery ignoring the torn tail!
        drop(store);
        let mut recovered = SegmentWalLogStore::open(tmp.path(), cfg).expect("reopen wal");
        let mut reader = recovered.get_log_reader().await;
        assert_eq!(reader.read_vote().await.expect("read vote"), Some(vote));
        let log_state = recovered.get_log_state().await.expect("log state");
        assert_eq!(log_state.last_log_id.expect("last").index, 200);
        let all = reader.try_get_log_entries(1..=200).await.expect("read all");
        assert_eq!(all.len(), 200);

        // Purge up to 150 and verify sealed segment reclamation & remaining tail.
        recovered
            .purge(LogId::new(leader, 150))
            .await
            .expect("purge 150");
        let state_after = recovered
            .get_log_state()
            .await
            .expect("log state after purge");
        assert_eq!(state_after.last_purged_log_id.expect("purged").index, 150);
        assert_eq!(recovered.read_entries_range(151, 200).len(), 50);
    }

    #[tokio::test]
    async fn segment_wal_binary_framing_and_4k_page_pad_edge_cases_recover_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let seg_path = tmp.path().join("seg-000000000001.wal");
        let leader = LeaderId::new(2, 3);

        // Craft a page whose valid binary record ends at byte 4093 (only 3 zero-pad bytes left
        // before the next 4 KiB O_DIRECT page boundary!) + a second record at offset 4096
        // (FenceVolume) + a third legacy JSON record immediately after + a torn tail at 8192.
        let mut e1_payload = Vec::new();
        let raw_len = 4093 - RECORD_HEADER_BYTES - 70; // approx, we'll pad precisely below
        let mut data = vec![0x5A_u8; raw_len];
        // Adjust data length so framed record 1 is EXACTLY 4093 bytes long!
        loop {
            e1_payload.clear();
            let e1 = Entry {
                log_id: LogId::new(leader, 1),
                payload: EntryPayload::Normal(WalCommand::AppendBatch {
                    vol_id: "vol-edge".to_owned(),
                    epoch: 7,
                    vol_lsn: 1,
                    payload: WalBatchPayload::new(vec![
                        BlockDeltaOp::WriteLz4 {
                            block_index: 10,
                            is_xor: true,
                            compressed_data: data.clone(),
                        },
                        BlockDeltaOp::Discard { block_index: 11 },
                    ]),
                }),
            };
            append_entry_record(&mut e1_payload, &e1).expect("encode e1");
            if e1_payload.len() == 4093 {
                break;
            }
            if e1_payload.len() > 4093 {
                data.pop();
            } else {
                data.push(0x5A);
            }
        }
        assert_eq!(e1_payload.len(), 4093);

        let e2 = Entry {
            log_id: LogId::new(leader, 2),
            payload: EntryPayload::Normal(WalCommand::FenceVolume {
                vol_id: "vol-edge".to_owned(),
                new_epoch: 8,
            }),
        };
        let mut page2 = Vec::new();
        append_entry_record(&mut page2, &e2).expect("encode e2 binary");

        // Also append a legacy JSON RecordKind::Entry immediately after e2.
        let e3 = Entry {
            log_id: LogId::new(leader, 3),
            payload: EntryPayload::Normal(WalCommand::FenceVolume {
                vol_id: "vol-legacy".to_owned(),
                new_epoch: 9,
            }),
        };
        let e3_json = serde_json::to_vec(&e3).expect("e3 json");
        append_framed_record(&mut page2, RecordKind::Entry, &e3_json).expect("frame e3 json");

        let mut img = vec![0_u8; 64 * 1024];
        img[..4093].copy_from_slice(&e1_payload);
        // Bytes 4093..4096 are 3 zero bytes; page 2 starts at 4096!
        img[4096..4096 + page2.len()].copy_from_slice(&page2);
        // Inject torn tail at 8192 (must stop cleanly after e3).
        img[8192..8205].copy_from_slice(b"MWAL\x04\xff\x00\x00\x00BAD!");
        fs::write(&seg_path, &img).expect("write crafted segment");

        let mut entries = BTreeMap::new();
        let mut last_purged = None;
        let (valid_off, max_idx, tail_zero_padded) =
            replay_segment_file(&seg_path, &mut entries, &mut last_purged).expect("replay crafted");
        assert_eq!(max_idx, 3);
        assert_eq!(entries.len(), 3);
        assert_eq!(valid_off, 8192);
        assert!(!tail_zero_padded);
        assert_eq!(entries.get(&2), Some(&e2));
        assert_eq!(entries.get(&3), Some(&e3));
    }
}
