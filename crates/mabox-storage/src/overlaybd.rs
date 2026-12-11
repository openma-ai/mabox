//! Pure-Rust seekable `OverlayBD` / `zfile` reader and stacked read-only layer
//! resolver for zero-conversion streaming of pre-accelerated OCI images
//! (ADR-024 Phase 3).
//!
//! Zero external C++ toolchain and `unsafe_code = "forbid"`. Backed by any
//! [`OverlayBdRangeSource`] (including [`ArtifactBackendRangeSource`] for
//! S3/R2/GCS HTTP Range-GETs or in-memory/local files).

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::{ArtifactBackend, Digest, StorageError};

/// Magic prefix identifying a seekable `zfile` header/trailer (`"ZFile\0\x01\0"`).
pub const ZFILE_MAGIC: [u8; 8] = *b"ZFile\0\x01\0";
/// Fixed byte size of the encoded [`ZfileTrailer`] located at EOF.
pub const ZFILE_TRAILER_BYTES: usize = 48;
/// Fixed byte size of each [`ZfileJumpEntry`] in the seekable jump table.
pub const ZFILE_JUMP_ENTRY_BYTES: usize = 24;
/// Default `zfile` block size (64 KiB, matching `OverlayBD`'s default seekable
/// compression block size).
pub const DEFAULT_ZFILE_BLOCK_BYTES: u32 = 64 * 1024;

/// Block compression algorithm stored inside a `zfile` blob.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum ZfileAlgorithm {
    Raw = 0,
    Zstd = 1,
}

impl ZfileAlgorithm {
    fn from_u16(raw: u16) -> Result<Self, StorageError> {
        match raw {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Zstd),
            other => Err(StorageError::Backend(format!(
                "unsupported zfile compression algorithm {other}"
            ))),
        }
    }
}

/// Trailer located at the final [`ZFILE_TRAILER_BYTES`] of a seekable `zfile`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZfileTrailer {
    pub algorithm: ZfileAlgorithm,
    pub block_bytes: u32,
    pub logical_bytes: u64,
    pub jump_table_offset: u64,
    pub jump_table_entries: u64,
}

impl ZfileTrailer {
    /// Encodes this trailer into a deterministic 48-byte little-endian buffer.
    #[must_use]
    pub fn encode(&self) -> [u8; ZFILE_TRAILER_BYTES] {
        let mut buf = [0_u8; ZFILE_TRAILER_BYTES];
        buf[0..8].copy_from_slice(&ZFILE_MAGIC);
        buf[8..10].copy_from_slice(&(self.algorithm as u16).to_le_bytes());
        buf[12..16].copy_from_slice(&self.block_bytes.to_le_bytes());
        buf[16..24].copy_from_slice(&self.logical_bytes.to_le_bytes());
        buf[24..32].copy_from_slice(&self.jump_table_offset.to_le_bytes());
        buf[32..40].copy_from_slice(&self.jump_table_entries.to_le_bytes());
        // Final 8 bytes repeat magic as EOF sentinel.
        buf[40..48].copy_from_slice(&ZFILE_MAGIC);
        buf
    }

    /// Parses and validates a 48-byte [`ZfileTrailer`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] if the magic bytes, algorithm, or
    /// geometry fields are invalid.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != ZFILE_TRAILER_BYTES {
            return Err(StorageError::Backend(format!(
                "zfile trailer length {} != {ZFILE_TRAILER_BYTES}",
                bytes.len()
            )));
        }
        if bytes[0..8] != ZFILE_MAGIC || bytes[40..48] != ZFILE_MAGIC {
            return Err(StorageError::Backend("invalid zfile trailer magic".into()));
        }
        let alg = ZfileAlgorithm::from_u16(u16::from_le_bytes([bytes[8], bytes[9]]))?;
        let block_bytes = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let logical_bytes = u64::from_le_bytes(
            bytes[16..24]
                .try_into()
                .map_err(|_| StorageError::Backend("zfile logical_bytes slice".into()))?,
        );
        let jump_table_offset = u64::from_le_bytes(
            bytes[24..32]
                .try_into()
                .map_err(|_| StorageError::Backend("zfile jump_table_offset slice".into()))?,
        );
        let jump_table_entries = u64::from_le_bytes(
            bytes[32..40]
                .try_into()
                .map_err(|_| StorageError::Backend("zfile jump_table_entries slice".into()))?,
        );
        if block_bytes == 0 || !block_bytes.is_power_of_two() {
            return Err(StorageError::Backend(format!(
                "invalid zfile block_bytes {block_bytes}"
            )));
        }
        if logical_bytes == 0 {
            return Err(StorageError::Backend(
                "zfile logical_bytes must be non-zero".into(),
            ));
        }
        Ok(Self {
            algorithm: alg,
            block_bytes,
            logical_bytes,
            jump_table_offset,
            jump_table_entries,
        })
    }
}

/// One sparse block mapping inside a `zfile` jump table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ZfileJumpEntry {
    /// Logical block index (`offset = logical_block_idx * block_bytes`).
    pub logical_block_idx: u64,
    /// Byte offset inside the compressed `zfile` blob.
    pub blob_offset: u64,
    /// Compressed payload length in bytes (`0` = explicit zero/whiteout block).
    pub compressed_len: u32,
    /// Uncompressed block byte length (`<= block_bytes`).
    pub raw_len: u32,
}

impl ZfileJumpEntry {
    #[must_use]
    pub fn encode(&self) -> [u8; ZFILE_JUMP_ENTRY_BYTES] {
        let mut buf = [0_u8; ZFILE_JUMP_ENTRY_BYTES];
        buf[0..8].copy_from_slice(&self.logical_block_idx.to_le_bytes());
        buf[8..16].copy_from_slice(&self.blob_offset.to_le_bytes());
        buf[16..20].copy_from_slice(&self.compressed_len.to_le_bytes());
        buf[20..24].copy_from_slice(&self.raw_len.to_le_bytes());
        buf
    }

    /// Parses one 24-byte jump-table entry.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Backend`] on length mismatch.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != ZFILE_JUMP_ENTRY_BYTES {
            return Err(StorageError::Backend(
                "invalid zfile jump entry size".into(),
            ));
        }
        Ok(Self {
            logical_block_idx: u64::from_le_bytes(
                bytes[0..8]
                    .try_into()
                    .map_err(|_| StorageError::Backend("jump logical_block_idx".into()))?,
            ),
            blob_offset: u64::from_le_bytes(
                bytes[8..16]
                    .try_into()
                    .map_err(|_| StorageError::Backend("jump blob_offset".into()))?,
            ),
            compressed_len: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            raw_len: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
        })
    }
}

/// Encodes a sparse set of `(logical_block_idx, raw_block_bytes)` blocks into a
/// self-describing seekable `zfile` blob (using Zstd compression).
///
/// # Errors
///
/// Returns [`StorageError`] if `block_bytes` or any block slice is invalid or
/// compression fails.
pub fn encode_zfile_layer(
    logical_bytes: u64,
    block_bytes: u32,
    present_blocks: &BTreeMap<u64, Vec<u8>>,
    algorithm: ZfileAlgorithm,
) -> Result<Vec<u8>, StorageError> {
    if block_bytes == 0 || !block_bytes.is_power_of_two() || logical_bytes == 0 {
        return Err(StorageError::Backend(
            "invalid zfile logical_bytes or block_bytes".into(),
        ));
    }
    let mut out = Vec::new();
    let mut entries = Vec::with_capacity(present_blocks.len());
    let mut compressor = match algorithm {
        ZfileAlgorithm::Zstd => Some(
            zstd::bulk::Compressor::new(3)
                .map_err(|err| StorageError::Backend(format!("zfile zstd init: {err}")))?,
        ),
        ZfileAlgorithm::Raw => None,
    };

    for (&block_idx, raw) in present_blocks {
        let raw_len = u32::try_from(raw.len())
            .map_err(|_| StorageError::Backend("zfile block length overflow".into()))?;
        if raw_len == 0 || raw_len > block_bytes {
            return Err(StorageError::Backend(format!(
                "zfile block {block_idx} raw_len {raw_len} out of range 1..={block_bytes}"
            )));
        }
        let blob_offset = u64::try_from(out.len())
            .map_err(|_| StorageError::Backend("zfile offset overflow".into()))?;
        if raw.iter().all(|&b| b == 0) {
            entries.push(ZfileJumpEntry {
                logical_block_idx: block_idx,
                blob_offset,
                compressed_len: 0,
                raw_len,
            });
            continue;
        }
        let payload = if let Some(comp) = compressor.as_mut() {
            comp.compress(raw)
                .map_err(|err| StorageError::Backend(format!("zfile compress failed: {err}")))?
        } else {
            raw.clone()
        };
        let compressed_len = u32::try_from(payload.len())
            .map_err(|_| StorageError::Backend("zfile compressed block length overflow".into()))?;
        out.extend_from_slice(&payload);
        entries.push(ZfileJumpEntry {
            logical_block_idx: block_idx,
            blob_offset,
            compressed_len,
            raw_len,
        });
    }

    let jump_table_offset = u64::try_from(out.len())
        .map_err(|_| StorageError::Backend("zfile jump_table_offset overflow".into()))?;
    for entry in &entries {
        out.extend_from_slice(&entry.encode());
    }
    let trailer = ZfileTrailer {
        algorithm,
        block_bytes,
        logical_bytes,
        jump_table_offset,
        jump_table_entries: u64::try_from(entries.len())
            .map_err(|_| StorageError::Backend("zfile entries overflow".into()))?,
    };
    out.extend_from_slice(&trailer.encode());
    Ok(out)
}

/// Abstract byte-range source backing a remote or local `OverlayBD` `zfile`.
pub trait OverlayBdRangeSource: Send + Sync {
    /// Total compressed byte size of the `zfile` blob.
    fn blob_bytes(&self) -> u64;

    /// Fetches `[offset..offset + len)` from the underlying blob.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] on out-of-bounds or transport failure.
    fn read_blob_range(&self, offset: u64, len: u64) -> Result<Vec<u8>, StorageError>;
}

/// In-memory byte-buffer [`OverlayBdRangeSource`] (useful for unit tests and
/// locally cached `zfile` blobs).
#[derive(Clone, Debug)]
pub struct MemoryRangeSource {
    bytes: Arc<[u8]>,
}

impl MemoryRangeSource {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }
}

impl OverlayBdRangeSource for MemoryRangeSource {
    fn blob_bytes(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    fn read_blob_range(&self, offset: u64, len: u64) -> Result<Vec<u8>, StorageError> {
        let start = usize::try_from(offset)
            .map_err(|_| StorageError::Backend("zfile range start overflow".into()))?;
        let count = usize::try_from(len)
            .map_err(|_| StorageError::Backend("zfile range len overflow".into()))?;
        let end = start
            .checked_add(count)
            .ok_or_else(|| StorageError::Backend("zfile range end overflow".into()))?;
        let slice = self.bytes.get(start..end).ok_or_else(|| {
            StorageError::Backend(format!(
                "zfile range [{start}..{end}) out of bounds {}",
                self.bytes.len()
            ))
        })?;
        Ok(slice.to_vec())
    }
}

/// Remote S3/R2/GCS/CAS [`ArtifactBackend`]-backed [`OverlayBdRangeSource`]
/// streaming `zfile` blocks via HTTP Range-GET without full blob download.
pub struct ArtifactBackendRangeSource {
    backend: Arc<dyn ArtifactBackend>,
    digest: Digest,
    blob_bytes: u64,
}

impl ArtifactBackendRangeSource {
    #[must_use]
    pub fn new(backend: Arc<dyn ArtifactBackend>, digest: Digest, blob_bytes: u64) -> Self {
        Self {
            backend,
            digest,
            blob_bytes,
        }
    }
}

impl OverlayBdRangeSource for ArtifactBackendRangeSource {
    fn blob_bytes(&self) -> u64 {
        self.blob_bytes
    }

    fn read_blob_range(&self, offset: u64, len: u64) -> Result<Vec<u8>, StorageError> {
        let mut out = Vec::new();
        let _ =
            self.backend
                .fetch_blob_range_verified(&self.digest, offset, len, &mut |bytes| {
                    out = bytes.to_vec();
                    Ok(())
                })?;
        Ok(out)
    }
}

/// Telemetry counters for [`OverlayBdStackedView`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OverlayBdReadStats {
    pub range_fetches: u64,
    pub wire_bytes_fetched: u64,
    pub cache_hits: u64,
    pub zero_block_hits: u64,
}

/// Opened single seekable `zfile` layer reader.
pub struct ZfileReader<S: OverlayBdRangeSource> {
    source: S,
    trailer: ZfileTrailer,
    jump_table: BTreeMap<u64, ZfileJumpEntry>,
}

impl<S: OverlayBdRangeSource> ZfileReader<S> {
    /// Opens a `zfile` by fetching its trailing window (`min(total, 64 KiB)`)
    /// in a single Range-GET whenever the jump table + 48-byte trailer fit
    /// inside 64 KiB (covering up to ~170 MiB layers in 1 RTT instead of 2),
    /// falling back to a second Range-GET only for larger jump tables.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if the trailer or jump table is corrupt or
    /// out of bounds.
    pub fn open(source: S) -> Result<Self, StorageError> {
        const TAIL_WINDOW_BYTES: u64 = 64 * 1024;
        let total = source.blob_bytes();
        let trailer_len = ZFILE_TRAILER_BYTES as u64;
        if total < trailer_len {
            return Err(StorageError::Backend(format!(
                "zfile blob length {total} smaller than trailer ({trailer_len})"
            )));
        }
        let tail_len = total.min(TAIL_WINDOW_BYTES);
        let tail_start = total - tail_len;
        let tail_raw = source.read_blob_range(tail_start, tail_len)?;
        if tail_raw.len() < ZFILE_TRAILER_BYTES {
            return Err(StorageError::Backend(
                "zfile tail read returned fewer bytes than trailer".into(),
            ));
        }
        let trailer = ZfileTrailer::decode(&tail_raw[tail_raw.len() - ZFILE_TRAILER_BYTES..])?;
        let table_bytes = trailer
            .jump_table_entries
            .checked_mul(ZFILE_JUMP_ENTRY_BYTES as u64)
            .ok_or_else(|| StorageError::Backend("zfile jump table byte length overflow".into()))?;
        let table_end = trailer
            .jump_table_offset
            .checked_add(table_bytes)
            .ok_or_else(|| StorageError::Backend("zfile jump table end overflow".into()))?;
        if table_end > total - trailer_len {
            return Err(StorageError::Backend(
                "zfile jump table extends past trailer".into(),
            ));
        }
        let mut jump_table = BTreeMap::new();
        if table_bytes > 0 {
            let owned_table;
            let table_slice: &[u8] = if trailer.jump_table_offset >= tail_start {
                let rel_start = usize::try_from(trailer.jump_table_offset - tail_start)
                    .map_err(|_| StorageError::Backend("zfile jump table rel_start".into()))?;
                let rel_end = usize::try_from(table_end - tail_start)
                    .map_err(|_| StorageError::Backend("zfile jump table rel_end".into()))?;
                tail_raw.get(rel_start..rel_end).ok_or_else(|| {
                    StorageError::Backend("zfile jump table slice out of tail window".into())
                })?
            } else {
                owned_table = source.read_blob_range(trailer.jump_table_offset, table_bytes)?;
                &owned_table
            };
            let (chunks, _) = table_slice.as_chunks::<ZFILE_JUMP_ENTRY_BYTES>();
            for chunk in chunks {
                let entry = ZfileJumpEntry::decode(chunk)?;
                let entry_end = entry
                    .blob_offset
                    .checked_add(u64::from(entry.compressed_len))
                    .ok_or_else(|| StorageError::Backend("zfile entry end overflow".into()))?;
                if entry_end > trailer.jump_table_offset {
                    return Err(StorageError::Backend(
                        "zfile block slice extends into jump table".into(),
                    ));
                }
                jump_table.insert(entry.logical_block_idx, entry);
            }
        }
        Ok(Self {
            source,
            trailer,
            jump_table,
        })
    }

    #[must_use]
    pub const fn trailer(&self) -> ZfileTrailer {
        self.trailer
    }

    fn read_block(&self, entry: ZfileJumpEntry) -> Result<(Vec<u8>, u64), StorageError> {
        if entry.compressed_len == 0 {
            return Ok((vec![0_u8; entry.raw_len as usize], 0));
        }
        let wire = self
            .source
            .read_blob_range(entry.blob_offset, u64::from(entry.compressed_len))?;
        let wire_len = u64::try_from(wire.len()).unwrap_or(0);
        let raw = match self.trailer.algorithm {
            ZfileAlgorithm::Raw => wire,
            ZfileAlgorithm::Zstd => zstd::bulk::decompress(&wire, entry.raw_len as usize)
                .map_err(|err| StorageError::Backend(format!("zfile zstd decompress: {err}")))?,
        };
        if raw.len() != entry.raw_len as usize {
            return Err(StorageError::Backend(format!(
                "zfile decompressed length {} != expected {}",
                raw.len(),
                entry.raw_len
            )));
        }
        Ok((raw, wire_len))
    }
}

/// Multi-layer read-only `OverlayBD` stacked view compiled into a flat $O(\log N)$
/// block-owner table (highest layer owning each block wins) with an in-memory
/// decompressed block cache.
pub struct OverlayBdStackedView<S: OverlayBdRangeSource> {
    layers: Vec<ZfileReader<S>>,
    logical_bytes: u64,
    block_bytes: u32,
    /// Flattened block map: `logical_block_idx -> (layer_idx, ZfileJumpEntry)`.
    /// Compiled once at open time so runtime reads NEVER walk the layer stack.
    flat_blocks: BTreeMap<u64, (usize, ZfileJumpEntry)>,
    block_cache: RwLock<BTreeMap<u64, Arc<[u8]>>>,
    max_cached_blocks: usize,
    range_fetches: AtomicU64,
    wire_bytes_fetched: AtomicU64,
    cache_hits: AtomicU64,
    zero_block_hits: AtomicU64,
}

impl<S: OverlayBdRangeSource> OverlayBdStackedView<S> {
    /// Opens an ordered list of read-only `zfile` layers (bottom-to-top; last
    /// layer overrides earlier layers) and compiles them into a single flat
    /// runtime block map.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if `layers` is empty or layers disagree on
    /// `block_bytes`.
    pub fn new(
        layers: Vec<ZfileReader<S>>,
        max_cached_blocks: usize,
    ) -> Result<Self, StorageError> {
        if layers.is_empty() {
            return Err(StorageError::Backend(
                "OverlayBD stacked view requires at least one layer".into(),
            ));
        }
        let block_bytes = layers[0].trailer.block_bytes;
        let mut logical_bytes = 0_u64;
        let mut flat_blocks = BTreeMap::new();
        for (layer_idx, layer) in layers.iter().enumerate() {
            if layer.trailer.block_bytes != block_bytes {
                return Err(StorageError::Backend(format!(
                    "OverlayBD layer {layer_idx} block_bytes {} != base {}",
                    layer.trailer.block_bytes, block_bytes
                )));
            }
            logical_bytes = logical_bytes.max(layer.trailer.logical_bytes);
            for (&blk_idx, &entry) in &layer.jump_table {
                flat_blocks.insert(blk_idx, (layer_idx, entry));
            }
        }
        Ok(Self {
            layers,
            logical_bytes,
            block_bytes,
            flat_blocks,
            block_cache: RwLock::new(BTreeMap::new()),
            max_cached_blocks: max_cached_blocks.max(16),
            range_fetches: AtomicU64::new(0),
            wire_bytes_fetched: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            zero_block_hits: AtomicU64::new(0),
        })
    }

    #[must_use]
    pub const fn logical_bytes(&self) -> u64 {
        self.logical_bytes
    }

    #[must_use]
    pub const fn block_bytes(&self) -> u32 {
        self.block_bytes
    }

    #[must_use]
    pub fn stats(&self) -> OverlayBdReadStats {
        OverlayBdReadStats {
            range_fetches: self.range_fetches.load(Ordering::Relaxed),
            wire_bytes_fetched: self.wire_bytes_fetched.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            zero_block_hits: self.zero_block_hits.load(Ordering::Relaxed),
        }
    }

    /// Reads `[offset..offset + buf.len())` from the compiled flat `OverlayBD`
    /// view via minimal on-demand Range-GETs + local decompressed block cache.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] on out-of-bounds access or remote fetch/decode
    /// failure.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let len = u64::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "read length overflow"))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        if end > self.logical_bytes {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "OverlayBD read [{offset}..{end}) exceeds logical size {}",
                    self.logical_bytes
                ),
            ));
        }

        let blk_size = u64::from(self.block_bytes);
        let mut cursor = offset;
        let mut pos = 0_usize;
        while cursor < end {
            let blk_idx = cursor / blk_size;
            let in_blk = usize::try_from(cursor % blk_size)
                .map_err(|_| io::Error::other("block offset overflow"))?;
            let take = ((self.block_bytes as usize) - in_blk).min(buf.len() - pos);
            let dst = &mut buf[pos..pos + take];

            let Some(&(layer_idx, entry)) = self.flat_blocks.get(&blk_idx) else {
                dst.fill(0);
                self.zero_block_hits.fetch_add(1, Ordering::Relaxed);
                cursor += take as u64;
                pos += take;
                continue;
            };
            if entry.compressed_len == 0 {
                dst.fill(0);
                self.zero_block_hits.fetch_add(1, Ordering::Relaxed);
                cursor += take as u64;
                pos += take;
                continue;
            }

            if let Some(cached) = self
                .block_cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&blk_idx)
                .cloned()
            {
                self.cache_hits.fetch_add(1, Ordering::Relaxed);
                crate::record_overlaybd_cache_hit();
                copy_block_slice(&cached, in_blk, dst);
                cursor += take as u64;
                pos += take;
                continue;
            }

            let (raw, wire_len) = self.layers[layer_idx]
                .read_block(entry)
                .map_err(|err| io::Error::other(err.to_string()))?;
            self.range_fetches.fetch_add(1, Ordering::Relaxed);
            self.wire_bytes_fetched
                .fetch_add(wire_len, Ordering::Relaxed);
            crate::record_overlaybd_range_fetch(wire_len);
            copy_block_slice(&raw, in_blk, dst);

            let mut cache = self
                .block_cache
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= self.max_cached_blocks
                && let Some(&oldest_key) = cache.keys().next()
            {
                cache.remove(&oldest_key);
            }
            cache.insert(blk_idx, raw.into());

            cursor += take as u64;
            pos += take;
        }
        Ok(())
    }
}

fn copy_block_slice(block: &[u8], in_blk: usize, dst: &mut [u8]) {
    if in_blk >= block.len() {
        dst.fill(0);
        return;
    }
    let avail = (block.len() - in_blk).min(dst.len());
    dst[..avail].copy_from_slice(&block[in_blk..in_blk + avail]);
    if avail < dst.len() {
        dst[avail..].fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zfile_stacked_view_resolves_upper_layer_overrides_and_caches_reads() {
        let mut base_blocks = BTreeMap::new();
        base_blocks.insert(0, vec![0x11_u8; 4096]);
        base_blocks.insert(2, vec![0x22_u8; 4096]);
        let base_bytes = encode_zfile_layer(16 * 1024, 4096, &base_blocks, ZfileAlgorithm::Zstd)
            .expect("encode base");

        let mut upper_blocks = BTreeMap::new();
        upper_blocks.insert(2, vec![0x99_u8; 4096]); // overrides base block 2
        upper_blocks.insert(3, vec![0x33_u8; 4096]);
        let upper_bytes = encode_zfile_layer(16 * 1024, 4096, &upper_blocks, ZfileAlgorithm::Zstd)
            .expect("encode upper");

        let r0 = ZfileReader::open(MemoryRangeSource::new(base_bytes)).expect("open base");
        let r1 = ZfileReader::open(MemoryRangeSource::new(upper_bytes)).expect("open upper");
        let view = OverlayBdStackedView::new(vec![r0, r1], 64).expect("stacked view");

        let mut buf = vec![0_u8; 4096];
        view.read_at(0, &mut buf).expect("read block 0");
        assert_eq!(buf, vec![0x11_u8; 4096]);
        view.read_at(4096, &mut buf).expect("read sparse block 1");
        assert_eq!(buf, vec![0_u8; 4096]);
        view.read_at(8192, &mut buf)
            .expect("read overridden block 2");
        assert_eq!(buf, vec![0x99_u8; 4096]);
        view.read_at(12288, &mut buf).expect("read upper block 3");
        assert_eq!(buf, vec![0x33_u8; 4096]);

        // Repeat read of block 2 hits local block cache with 0 additional range fetches.
        let before = view.stats().range_fetches;
        view.read_at(8192, &mut buf).expect("cached read");
        assert_eq!(view.stats().range_fetches, before);
        assert_eq!(view.stats().cache_hits, 1);
    }
}
