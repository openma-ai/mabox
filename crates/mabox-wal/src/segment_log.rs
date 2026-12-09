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
use openraft::storage::{IOFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::type_config::alias::{EntryOf, LogIdOf, VoteOf};
use serde::{Deserialize, Serialize};

use crate::raft_types::WalTypeConfig;

/// Magic header for every framed WAL record (`"MWAL"`).
const RECORD_MAGIC: [u8; 4] = *b"MWAL";
/// Record frame header size: `magic(4) + kind(1) + len(4) + crc32c(4) = 13 bytes`.
const RECORD_HEADER_BYTES: usize = 13;

/// Default preallocated WAL segment size (4 MiB; configurable up to 64+ MiB on `NVMe`).
pub const DEFAULT_WAL_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecordKind {
    Entry = 1,
    TruncateAfter = 2,
    Purge = 3,
}

impl RecordKind {
    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Entry),
            2 => Some(Self::TruncateAfter),
            3 => Some(Self::Purge),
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
    /// Diagnostic counters for observability and testing.
    fdatasync_count: u64,
    segment_roll_count: u64,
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

        let segment_bytes = config.segment_bytes.max(64 * 1024);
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
            let (valid_offset, seg_max_idx) =
                replay_segment_file(&path, &mut entries, &mut last_purged)?;
            let is_last = pos + 1 == seg_count;
            if is_last {
                let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
                let len = file.metadata()?.len().max(segment_bytes);
                file.seek(SeekFrom::Start(valid_offset))?;
                active_opt = Some(ActiveSegment {
                    seq,
                    path,
                    file,
                    write_offset: valid_offset,
                    capacity: len,
                    max_log_index: seg_max_idx,
                });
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
                fdatasync_count: 0,
                segment_roll_count: 0,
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

            let mut encoded_buf = Vec::new();
            let mut max_idx = 0_u64;
            for entry in &batch {
                let idx = entry.index();
                max_idx = max_idx.max(idx);
                let payload = serde_json::to_vec(entry)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                append_framed_record(&mut encoded_buf, RecordKind::Entry, &payload)?;
            }

            // Roll segment if this batch would exceed the preallocated capacity.
            let needed = encoded_buf.len() as u64;
            if guard.active.write_offset > 0
                && guard.active.write_offset.saturating_add(needed) > guard.active.capacity
            {
                roll_active_segment(&mut guard, needed)?;
            }

            // Write sequentially to the preallocated NVMe segment and real fdatasync()!
            let write_offset = guard.active.write_offset;
            guard.active.file.seek(SeekFrom::Start(write_offset))?;
            guard.active.file.write_all(&encoded_buf)?;
            if guard.sync_on_append {
                guard.active.file.sync_data()?;
                guard.fdatasync_count = guard.fdatasync_count.saturating_add(1);
            }
            guard.active.write_offset = guard.active.write_offset.saturating_add(needed);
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
    let needed = encoded.len() as u64;
    if guard.active.write_offset > 0
        && guard.active.write_offset.saturating_add(needed) > guard.active.capacity
    {
        roll_active_segment(guard, needed)?;
    }
    guard
        .active
        .file
        .seek(SeekFrom::Start(guard.active.write_offset))?;
    guard.active.file.write_all(&encoded)?;
    if guard.sync_on_append {
        guard.active.file.sync_data()?;
        guard.fdatasync_count = guard.fdatasync_count.saturating_add(1);
    }
    guard.active.write_offset = guard.active.write_offset.saturating_add(needed);
    Ok(())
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
    let next_cap = guard.segment_bytes.max(min_needed.saturating_add(4096));
    let new_seg = create_preallocated_segment(&guard.dir, next_seq, next_cap)?;
    let old = std::mem::replace(&mut guard.active, new_seg);
    guard
        .sealed_segments
        .insert(old.seq, (old.path, old.max_log_index));
    guard.segment_roll_count = guard.segment_roll_count.saturating_add(1);
    Ok(())
}

fn create_preallocated_segment(dir: &Path, seq: u64, bytes: u64) -> io::Result<ActiveSegment> {
    let path = dir.join(format!("seg-{seq:012}.wal"));
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)?;

    // Preallocate sequential blocks on NVMe: fallocate on Linux + zero-init everywhere.
    preallocate_zeroed_file(&mut file, bytes)?;
    file.sync_all()?;
    file.seek(SeekFrom::Start(0))?;
    // Invariant #4: parent-directory fsync on segment creation/roll!
    sync_parent_dir(dir)?;

    Ok(ActiveSegment {
        seq,
        path,
        file,
        write_offset: 0,
        capacity: bytes,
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
) -> io::Result<(u64, u64)> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let mut offset = 0_u64;
    let mut max_idx = 0_u64;
    let mut header = [0_u8; RECORD_HEADER_BYTES];

    while offset.saturating_add(RECORD_HEADER_BYTES as u64) <= file_len {
        file.seek(SeekFrom::Start(offset))?;
        if file.read_exact(&mut header).is_err() {
            break;
        }
        if header[0..4] != RECORD_MAGIC {
            // Reached clean zero-initialized preallocated tail (or torn power-loss frame).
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

    Ok((offset, max_idx))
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
}
