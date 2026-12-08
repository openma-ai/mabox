//! Contiguous working-set access profiles, validation, and streaming segment
//! planning for Golden Snapshot record/replay prefetch (Issue #92).
//!
//! Instead of blind offset-`0` eager prefetch (which wastes wire bandwidth on
//! cold pages while scattered hot pages trigger synchronous page-fault storms),
//! a [`WorkingSetProfile`] records hot chunk indices (and optional 4 KiB page
//! offsets) in exact first-access order together with an optional contiguous
//! packed CAS blob ([`WorkingSetPackedBlob`]). On cross-node or cold-cache
//! restores, [`crate::LayerStore`] streams that single contiguous blob in
//! recorded access order, verifying per-chunk and whole-blob SHA-256 digests
//! fail-closed before populating the local sparse chunk cache.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{BlobRef, Digest, MemoryChunkIndex, StorageError};

/// Schema version for [`WorkingSetProfile`] metadata.
pub const WORKING_SET_SCHEMA_VERSION: u32 = 1;

/// Default maximum logical guest-memory working-set bytes captured during a
/// Golden Snapshot probe window (64 MiB).
pub const DEFAULT_WORKING_SET_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum logical rootfs working-set bytes captured during a Golden
/// Snapshot probe window (16 MiB).
pub const DEFAULT_ROOTFS_WORKING_SET_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum packed working-set wire size fetched in a single sequential GET
/// with full-blob SHA-256 verification (8 MiB).
pub(crate) const WORKING_SET_SINGLE_FETCH_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Leading sequential segment wire size when streaming larger packed
/// working-set blobs so the earliest hot chunks arrive in 1 RTT (4 MiB).
pub(crate) const WORKING_SET_FIRST_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;

/// Subsequent sequential segment wire size for larger packed working-set blobs (8 MiB).
pub(crate) const WORKING_SET_SEGMENT_BYTES: u64 = 8 * 1024 * 1024;

const fn default_working_set_schema_version() -> u32 {
    WORKING_SET_SCHEMA_VERSION
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

/// One non-zero hot chunk stored inside a contiguous [`WorkingSetPackedBlob`]
/// in exact recorded first-access order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WorkingSetChunkEntry {
    /// Zero-based chunk index in the backing [`MemoryChunkIndex::chunks`] table
    /// (`logical_offset = u64::from(chunk_index) * u64::from(chunk_bytes)`).
    pub chunk_index: u32,
    /// Byte offset of this chunk's encoded payload inside [`WorkingSetPackedBlob::blob`].
    pub blob_offset: u64,
    /// Encoded wire length in bytes inside [`WorkingSetPackedBlob::blob`].
    pub blob_len: u32,
    /// Uncompressed logical byte length of this chunk (`<= chunk_bytes`).
    pub raw_len: u32,
    /// `true` when the payload in [`WorkingSetPackedBlob::blob`] is zstd-compressed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub compressed: bool,
    /// SHA-256 digest of the uncompressed chunk bytes for fail-closed
    /// per-chunk verification during streaming replay.
    pub raw_sha256: Digest,
}

/// Reference to a single contiguous CAS blob packing a checkpoint's hot working
/// set sequentially in recorded first-access order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WorkingSetPackedBlob {
    /// Content-addressed digest and total encoded byte length of the packed blob.
    pub blob: BlobRef,
    /// Total uncompressed logical bytes represented by `entries`.
    pub total_raw_bytes: u64,
    /// Ordered hot chunk slices laid out sequentially inside `blob`.
    pub entries: Vec<WorkingSetChunkEntry>,
}

/// Ordered hot working-set profile persisted on [`MemoryChunkIndex`],
/// [`crate::RootfsChunkIndex`], or [`crate::CheckpointManifest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WorkingSetProfile {
    /// Format schema version (`WORKING_SET_SCHEMA_VERSION = 1`).
    #[serde(default = "default_working_set_schema_version")]
    pub schema_version: u32,
    /// Logical chunk granularity in bytes (typically 256 KiB).
    pub chunk_bytes: u32,
    /// Unique hot chunk indices in exact recorded first-access order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hot_chunk_indices: Vec<u32>,
    /// Optional unique hot 4 KiB page logical byte offsets in exact recorded
    /// first-access order for fine-grained proactive `UFFDIO_COPY` replay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hot_page_offsets: Vec<u64>,
    /// Optional contiguous packed CAS blob containing the non-zero hot chunks
    /// laid out sequentially in `hot_chunk_indices` order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packed_blob: Option<WorkingSetPackedBlob>,
}

impl WorkingSetProfile {
    /// Returns `true` when this profile carries no hot chunks, hot pages, or
    /// packed working-set entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hot_chunk_indices.is_empty()
            && self.hot_page_offsets.is_empty()
            && self
                .packed_blob
                .as_ref()
                .is_none_or(|packed| packed.entries.is_empty())
    }

    /// Returns the content-addressed digest of the packed working-set CAS blob,
    /// if present.
    #[must_use]
    pub fn packed_blob_digest(&self) -> Option<&Digest> {
        self.packed_blob.as_ref().map(|packed| &packed.blob.digest)
    }

    /// Returns the encoded wire length of the packed working-set CAS blob, or `0`
    /// when no packed blob is attached.
    #[must_use]
    pub fn packed_wire_bytes(&self) -> u64 {
        self.packed_blob
            .as_ref()
            .map_or(0, |packed| packed.blob.bytes)
    }

    /// Returns the number of hot chunks referenced by this profile.
    #[must_use]
    pub fn hot_chunk_count(&self) -> usize {
        if self.hot_chunk_indices.is_empty() {
            self.packed_blob
                .as_ref()
                .map_or(0, |packed| packed.entries.len())
        } else {
            self.hot_chunk_indices.len()
        }
    }
}

/// Optional checkpoint-level working-set prefetch bundle attached to a
/// [`crate::CheckpointManifest`].
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CheckpointWorkingSet {
    /// Optional guest-memory working-set profile (used when overriding or when
    /// `MemoryChunkIndex::working_set` is absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<WorkingSetProfile>,
    /// Optional rootfs working-set profile (template-specific override when a
    /// base rootfs image is shared across multiple templates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<WorkingSetProfile>,
}

impl CheckpointWorkingSet {
    /// Returns `true` when neither memory nor rootfs profiles are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.memory.as_ref().is_none_or(WorkingSetProfile::is_empty)
            && self.rootfs.as_ref().is_none_or(WorkingSetProfile::is_empty)
    }

    /// Appends every referenced packed working-set CAS blob digest to `out`.
    pub fn collect_digests(&self, out: &mut Vec<Digest>) {
        if let Some(digest) = self
            .memory
            .as_ref()
            .and_then(WorkingSetProfile::packed_blob_digest)
        {
            out.push(digest.clone());
        }
        if let Some(digest) = self
            .rootfs
            .as_ref()
            .and_then(WorkingSetProfile::packed_blob_digest)
        {
            out.push(digest.clone());
        }
    }
}

/// Deduplicates `indices` while preserving exact first-access order, bounded to
/// at most `max_chunks` entries.
#[must_use]
pub fn dedup_preserve_order_u32(indices: &[u32], max_chunks: usize) -> Vec<u32> {
    if max_chunks == 0 || indices.is_empty() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(indices.len().min(max_chunks));
    for &idx in indices {
        if out.len() >= max_chunks {
            break;
        }
        if seen.insert(idx) {
            out.push(idx);
        }
    }
    out
}

/// Deduplicates `offsets` while preserving exact first-access order, bounded to
/// at most `max_pages` entries.
#[must_use]
pub fn dedup_preserve_order_u64(offsets: &[u64], max_pages: usize) -> Vec<u64> {
    if max_pages == 0 || offsets.is_empty() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(offsets.len().min(max_pages));
    for &offset in offsets {
        if out.len() >= max_pages {
            break;
        }
        if seen.insert(offset) {
            out.push(offset);
        }
    }
    out
}

/// Validates a [`WorkingSetProfile`] against a backing [`MemoryChunkIndex`]
/// fail-closed.
///
/// # Errors
///
/// Returns [`StorageError`] if schema version, chunk size, chunk index bounds,
/// duplicate chunk entries, packed blob offsets/lengths, or per-chunk digests
/// are inconsistent with `chunk_index`.
pub fn validate_working_set_profile(
    profile: &WorkingSetProfile,
    chunk_index: &MemoryChunkIndex,
) -> Result<(), StorageError> {
    if profile.schema_version != WORKING_SET_SCHEMA_VERSION {
        return Err(StorageError::Backend(format!(
            "unsupported working set schema version {}",
            profile.schema_version
        )));
    }
    if profile.chunk_bytes == 0 || profile.chunk_bytes != chunk_index.chunk_bytes {
        return Err(StorageError::Backend(format!(
            "working set chunk_bytes {} does not match chunk index chunk_bytes {}",
            profile.chunk_bytes, chunk_index.chunk_bytes
        )));
    }
    let chunk_count = chunk_index.chunks.len();
    let logical_bytes = chunk_index
        .chunks
        .iter()
        .fold(0_u64, |acc, c| acc.saturating_add(u64::from(c.raw_len)));

    let mut seen_hot = BTreeSet::new();
    for &ci in &profile.hot_chunk_indices {
        let idx = usize::try_from(ci).map_err(|_| {
            StorageError::Backend("working set hot chunk index exceeds usize".into())
        })?;
        if idx >= chunk_count {
            return Err(StorageError::Backend(format!(
                "working set hot chunk index {ci} out of bounds (chunks={chunk_count})"
            )));
        }
        if !seen_hot.insert(ci) {
            return Err(StorageError::Backend(format!(
                "working set contains duplicate hot chunk index {ci}"
            )));
        }
    }

    let mut seen_pages = BTreeSet::new();
    for &page_off in &profile.hot_page_offsets {
        if page_off >= logical_bytes {
            return Err(StorageError::Backend(format!(
                "working set hot page offset {page_off} exceeds logical bytes {logical_bytes}"
            )));
        }
        if !seen_pages.insert(page_off) {
            return Err(StorageError::Backend(format!(
                "working set contains duplicate hot page offset {page_off}"
            )));
        }
    }

    if let Some(packed) = &profile.packed_blob {
        validate_packed_blob_entries(
            packed,
            profile.chunk_bytes,
            Some(chunk_index),
            logical_bytes,
        )?;
    }
    Ok(())
}

/// Validates a [`WorkingSetProfile`] against a logical image byte length when
/// no [`MemoryChunkIndex`] is present alongside it (for example, a checkpoint-
/// level rootfs working-set override).
///
/// # Errors
///
/// Returns [`StorageError`] if schema version, chunk geometry, bounds,
/// duplicates, or packed blob entry slices are malformed.
pub fn validate_working_set_profile_standalone(
    profile: &WorkingSetProfile,
    logical_bytes: u64,
) -> Result<(), StorageError> {
    if profile.schema_version != WORKING_SET_SCHEMA_VERSION {
        return Err(StorageError::Backend(format!(
            "unsupported working set schema version {}",
            profile.schema_version
        )));
    }
    if profile.chunk_bytes == 0 {
        return Err(StorageError::Backend(
            "working set chunk_bytes must be non-zero".into(),
        ));
    }
    let chunk_size = u64::from(profile.chunk_bytes);
    let max_chunks = logical_bytes.div_ceil(chunk_size);
    let mut seen_hot = BTreeSet::new();
    for &ci in &profile.hot_chunk_indices {
        if u64::from(ci) >= max_chunks {
            return Err(StorageError::Backend(format!(
                "working set hot chunk index {ci} out of bounds for logical_bytes {logical_bytes}"
            )));
        }
        if !seen_hot.insert(ci) {
            return Err(StorageError::Backend(format!(
                "working set contains duplicate hot chunk index {ci}"
            )));
        }
    }
    let mut seen_pages = BTreeSet::new();
    for &page_off in &profile.hot_page_offsets {
        if page_off >= logical_bytes {
            return Err(StorageError::Backend(format!(
                "working set hot page offset {page_off} exceeds logical bytes {logical_bytes}"
            )));
        }
        if !seen_pages.insert(page_off) {
            return Err(StorageError::Backend(format!(
                "working set contains duplicate hot page offset {page_off}"
            )));
        }
    }
    if let Some(packed) = &profile.packed_blob {
        validate_packed_blob_entries(packed, profile.chunk_bytes, None, logical_bytes)?;
    }
    Ok(())
}

fn validate_packed_blob_entries(
    packed: &WorkingSetPackedBlob,
    chunk_bytes: u32,
    chunk_index: Option<&MemoryChunkIndex>,
    logical_bytes: u64,
) -> Result<(), StorageError> {
    let chunk_size = u64::from(chunk_bytes);
    let max_chunks = logical_bytes.div_ceil(chunk_size);
    let mut seen_entries = BTreeSet::new();
    let mut expected_raw_total = 0_u64;
    let mut prev_end = 0_u64;

    for (pos, entry) in packed.entries.iter().enumerate() {
        if u64::from(entry.chunk_index) >= max_chunks {
            return Err(StorageError::Backend(format!(
                "working set packed entry {pos} chunk_index {} out of bounds",
                entry.chunk_index
            )));
        }
        if !seen_entries.insert(entry.chunk_index) {
            return Err(StorageError::Backend(format!(
                "working set packed blob contains duplicate chunk_index {}",
                entry.chunk_index
            )));
        }
        if entry.blob_len == 0 || entry.raw_len == 0 || entry.raw_len > chunk_bytes {
            return Err(StorageError::Backend(format!(
                "working set packed entry {pos} has invalid lengths blob_len={} raw_len={} chunk_bytes={chunk_bytes}",
                entry.blob_len, entry.raw_len
            )));
        }
        if entry.blob_offset < prev_end {
            return Err(StorageError::Backend(format!(
                "working set packed entry {pos} offset {} overlaps previous end {prev_end}",
                entry.blob_offset
            )));
        }
        let end = entry
            .blob_offset
            .checked_add(u64::from(entry.blob_len))
            .ok_or_else(|| {
                StorageError::Backend("working set packed entry offset overflow".into())
            })?;
        if end > packed.blob.bytes {
            return Err(StorageError::Backend(format!(
                "working set packed entry {pos} slice [{}..{end}) exceeds packed blob bytes {}",
                entry.blob_offset, packed.blob.bytes
            )));
        }
        if let Some(index) = chunk_index {
            let ci = usize::try_from(entry.chunk_index).map_err(|_| {
                StorageError::Backend("working set chunk index exceeds usize".into())
            })?;
            let backing = &index.chunks[ci];
            if backing.raw_len != entry.raw_len {
                return Err(StorageError::Backend(format!(
                    "working set packed entry {pos} raw_len {} does not match chunk index raw_len {}",
                    entry.raw_len, backing.raw_len
                )));
            }
            if let Some(expected_sha) = &backing.raw_sha256
                && *expected_sha != entry.raw_sha256
            {
                return Err(StorageError::Backend(format!(
                    "working set packed entry {pos} raw_sha256 does not match backing chunk {}",
                    entry.chunk_index
                )));
            }
        }
        prev_end = end;
        expected_raw_total = expected_raw_total
            .checked_add(u64::from(entry.raw_len))
            .ok_or_else(|| StorageError::Backend("working set total_raw_bytes overflow".into()))?;
    }

    if expected_raw_total != packed.total_raw_bytes {
        return Err(StorageError::Backend(format!(
            "working set total_raw_bytes {} does not match sum of entries {expected_raw_total}",
            packed.total_raw_bytes
        )));
    }
    Ok(())
}

/// One contiguous byte-range segment of a [`WorkingSetPackedBlob`] aligned on
/// chunk entry boundaries for sequential streaming replay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct WorkingSetStreamSegment {
    pub blob_offset: u64,
    pub blob_len: u64,
    pub entry_indices: Vec<usize>,
    /// `true` when this segment spans the entire `packed.blob` (`0..bytes`),
    /// enabling whole-blob SHA-256 verification alongside per-chunk SHA-256.
    pub covers_full_blob: bool,
}

/// Partitions `packed.entries` into ordered sequential byte-range segments
/// bounded by `budget_bytes` compressed wire bytes.
///
/// When `packed.blob.bytes <= WORKING_SET_SINGLE_FETCH_MAX_BYTES` and fits
/// inside `budget_bytes`, emits a single sequential segment spanning the whole
/// packed blob so remote restores download the entire working set in 1 RTT.
#[must_use]
pub(crate) fn plan_working_set_stream_segments(
    packed: &WorkingSetPackedBlob,
    budget_bytes: u64,
) -> Vec<WorkingSetStreamSegment> {
    if packed.entries.is_empty() || packed.blob.bytes == 0 || budget_bytes == 0 {
        return Vec::new();
    }

    // Fast path: stream the entire packed working-set blob in a single GET when
    // entries are tightly packed and within the single-fetch threshold.
    let contiguous_full = packed
        .entries
        .first()
        .is_some_and(|first| first.blob_offset == 0)
        && packed.entries.windows(2).all(|pair| {
            pair[0]
                .blob_offset
                .saturating_add(u64::from(pair[0].blob_len))
                == pair[1].blob_offset
        })
        && packed.entries.last().is_some_and(|last| {
            last.blob_offset.saturating_add(u64::from(last.blob_len)) == packed.blob.bytes
        });

    if contiguous_full
        && packed.blob.bytes <= WORKING_SET_SINGLE_FETCH_MAX_BYTES
        && packed.blob.bytes <= budget_bytes
    {
        return vec![WorkingSetStreamSegment {
            blob_offset: 0,
            blob_len: packed.blob.bytes,
            entry_indices: (0..packed.entries.len()).collect(),
            covers_full_blob: true,
        }];
    }

    let mut segments = Vec::new();
    let mut cur_entries = Vec::new();
    let mut cur_start = 0_u64;
    let mut cur_end = 0_u64;
    let mut total_wire = 0_u64;

    for (entry_idx, entry) in packed.entries.iter().enumerate() {
        let len = u64::from(entry.blob_len);
        if total_wire > 0 && total_wire.saturating_add(len) > budget_bytes {
            break;
        }
        let seg_cap = if segments.is_empty() {
            WORKING_SET_FIRST_SEGMENT_BYTES
        } else {
            WORKING_SET_SEGMENT_BYTES
        };
        let contiguous = !cur_entries.is_empty() && entry.blob_offset == cur_end;
        let current_len = cur_end.saturating_sub(cur_start);
        if !cur_entries.is_empty() && (!contiguous || current_len.saturating_add(len) > seg_cap) {
            segments.push(WorkingSetStreamSegment {
                blob_offset: cur_start,
                blob_len: current_len,
                entry_indices: std::mem::take(&mut cur_entries),
                covers_full_blob: false,
            });
        }
        if cur_entries.is_empty() {
            cur_start = entry.blob_offset;
        }
        cur_end = entry.blob_offset.saturating_add(len);
        cur_entries.push(entry_idx);
        total_wire = total_wire.saturating_add(len);
    }

    if !cur_entries.is_empty() {
        let blob_len = cur_end.saturating_sub(cur_start);
        let covers_full_blob =
            segments.is_empty() && cur_start == 0 && blob_len == packed.blob.bytes;
        segments.push(WorkingSetStreamSegment {
            blob_offset: cur_start,
            blob_len,
            entry_indices: cur_entries,
            covers_full_blob,
        });
    }

    segments
}

/// Decodes and SHA-256 verifies one [`WorkingSetChunkEntry`] slice from a
/// fetched wire buffer fail-closed.
pub(crate) fn decode_and_verify_working_set_entry(
    entry: &WorkingSetChunkEntry,
    wire_slice: &[u8],
    decompressor: &mut Option<zstd::bulk::Decompressor<'static>>,
) -> Result<Vec<u8>, StorageError> {
    let raw_len = usize::try_from(entry.raw_len)
        .map_err(|_| StorageError::Backend("working set chunk raw_len exceeds usize".into()))?;
    let raw = if entry.compressed {
        let dec = if let Some(dec) = decompressor.as_mut() {
            dec
        } else {
            let created = zstd::bulk::Decompressor::new()
                .map_err(|err| StorageError::Backend(err.to_string()))?;
            decompressor.insert(created)
        };
        match dec.decompress(wire_slice, raw_len) {
            Ok(decoded) if decoded.len() == raw_len => decoded,
            Ok(_) | Err(_) => {
                return Err(StorageError::CorruptBlob {
                    expected: entry.raw_sha256.clone(),
                    actual: Digest::from_bytes(wire_slice),
                });
            }
        }
    } else {
        if wire_slice.len() != raw_len {
            return Err(StorageError::CorruptBlob {
                expected: entry.raw_sha256.clone(),
                actual: Digest::from_bytes(wire_slice),
            });
        }
        wire_slice.to_vec()
    };
    let actual_digest = Digest::from_bytes(&raw);
    if actual_digest != entry.raw_sha256 {
        return Err(StorageError::CorruptBlob {
            expected: entry.raw_sha256.clone(),
            actual: actual_digest,
        });
    }
    Ok(raw)
}
