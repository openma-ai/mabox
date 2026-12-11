//! Read-only `OverlayBD` / `zfile` streaming adapter wrapped with a local 4 KiB
//! writable `CoW` overlay implementing [`CowBlockDevice`] (ADR-024 Phase 3).
//!
//! Enables zero-conversion streaming launches of pre-accelerated ACR/`OverlayBD`
//! OCI images inside Firecracker / `mabox-ublk` without external C++ tooling
//! and without guest `overlayfs` whole-file `copy-up`.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

#[cfg(unix)]
use std::os::unix::fs::FileExt;
#[cfg(not(unix))]
use std::io::{Read, Seek, SeekFrom, Write};

use mabox_storage::overlaybd::{OverlayBdRangeSource, OverlayBdReadStats, OverlayBdStackedView};

use crate::rootfs::{COW_BLOCK_BYTES, CowBlockDevice};

/// Writable 4 KiB block-level `CoW` device backed by a read-only streaming
/// [`OverlayBdStackedView`] (zero conversion, zero C++ toolchain).
pub struct OverlayBdCowBlockDevice<S: OverlayBdRangeSource> {
    base: Arc<OverlayBdStackedView<S>>,
    overlay_path: PathBuf,
    overlay_file: File,
    dirty_blocks: RwLock<BTreeSet<u64>>,
    zeroed_blocks: RwLock<BTreeSet<u64>>,
}

impl<S: OverlayBdRangeSource> OverlayBdCowBlockDevice<S> {
    /// Opens or creates a writable 4 KiB `CoW` overlay on top of a read-only
    /// [`OverlayBdStackedView`].
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the sparse overlay file cannot be created or
    /// sized.
    pub fn open(base: Arc<OverlayBdStackedView<S>>, overlay_path: &Path) -> io::Result<Self> {
        if let Some(parent) = overlay_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let overlay_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(overlay_path)?;
        overlay_file.set_len(base.logical_bytes())?;
        Ok(Self {
            base,
            overlay_path: overlay_path.to_path_buf(),
            overlay_file,
            dirty_blocks: RwLock::new(BTreeSet::new()),
            zeroed_blocks: RwLock::new(BTreeSet::new()),
        })
    }

    /// Returns streaming read statistics from the underlying `OverlayBD` layers.
    #[must_use]
    pub fn base_stats(&self) -> OverlayBdReadStats {
        self.base.stats()
    }

    /// Returns the number of 4 KiB blocks written to the local writable overlay.
    #[must_use]
    pub fn dirty_block_count(&self) -> usize {
        self.dirty_blocks
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[must_use]
    pub fn overlay_path(&self) -> &Path {
        &self.overlay_path
    }

    fn read_overlay_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.overlay_file.read_exact_at(buf, offset)
        }
        #[cfg(not(unix))]
        {
            let mut file = File::open(&self.overlay_path)?;
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(buf)
        }
    }

    fn write_overlay_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.overlay_file.write_all_at(data, offset)
        }
        #[cfg(not(unix))]
        {
            let mut file = OpenOptions::new().write(true).open(&self.overlay_path)?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(data)
        }
    }
}

impl<S: OverlayBdRangeSource> CowBlockDevice for OverlayBdCowBlockDevice<S> {
    fn logical_bytes(&self) -> u64 {
        self.base.logical_bytes()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let len = u64::try_from(buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "read length overflow"))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        if end > self.logical_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read past end of OverlayBD CoW device",
            ));
        }

        let blk = COW_BLOCK_BYTES as u64;
        let mut cursor = offset;
        let mut pos = 0_usize;
        while cursor < end {
            let blk_idx = cursor / blk;
            let in_blk = usize::try_from(cursor % blk)
                .map_err(|_| io::Error::other("cow block offset overflow"))?;
            let take = (COW_BLOCK_BYTES - in_blk).min(buf.len() - pos);
            let dst = &mut buf[pos..pos + take];

            let is_dirty = self
                .dirty_blocks
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&blk_idx);
            if is_dirty {
                self.read_overlay_at(cursor, dst)?;
            } else if self
                .zeroed_blocks
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&blk_idx)
            {
                dst.fill(0);
            } else {
                self.base.read_at(cursor, dst)?;
            }

            cursor += take as u64;
            pos += take;
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let len = u64::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "write length overflow"))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write offset overflow"))?;
        if end > self.logical_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "write past end of OverlayBD CoW device",
            ));
        }

        let blk = COW_BLOCK_BYTES as u64;
        let mut cursor = offset;
        let mut pos = 0_usize;
        while cursor < end {
            let blk_idx = cursor / blk;
            let blk_start = blk_idx * blk;
            let in_blk = usize::try_from(cursor % blk)
                .map_err(|_| io::Error::other("cow block offset overflow"))?;
            let blk_len = usize::try_from((self.logical_bytes() - blk_start).min(blk))
                .map_err(|_| io::Error::other("cow block len overflow"))?;
            let take = (blk_len - in_blk).min(data.len() - pos);
            let src = &data[pos..pos + take];

            let already_dirty = self
                .dirty_blocks
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&blk_idx);
            if !already_dirty && (in_blk != 0 || take < blk_len) {
                // Partial 4 KiB write into clean block: RMW from base (or zeroed) first.
                let mut full_blk = vec![0_u8; blk_len];
                let was_zeroed = self
                    .zeroed_blocks
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .contains(&blk_idx);
                if !was_zeroed {
                    self.base.read_at(blk_start, &mut full_blk)?;
                }
                full_blk[in_blk..in_blk + take].copy_from_slice(src);
                self.write_overlay_at(blk_start, &full_blk)?;
            } else {
                self.write_overlay_at(cursor, src)?;
            }

            self.zeroed_blocks
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&blk_idx);
            self.dirty_blocks
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(blk_idx);

            cursor += take as u64;
            pos += take;
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        self.overlay_file.sync_data()
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "discard offset overflow"))?;
        if end > self.logical_bytes() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "discard past end of OverlayBD CoW device",
            ));
        }
        let blk = COW_BLOCK_BYTES as u64;
        let mut cursor = offset;
        while cursor < end {
            let blk_idx = cursor / blk;
            let blk_start = blk_idx * blk;
            let in_blk = usize::try_from(cursor % blk)
                .map_err(|_| io::Error::other("discard block offset overflow"))?;
            let blk_len = usize::try_from((self.logical_bytes() - blk_start).min(blk))
                .map_err(|_| io::Error::other("discard block len overflow"))?;
            let take = usize::try_from((end - cursor).min((blk_len - in_blk) as u64))
                .map_err(|_| io::Error::other("discard take overflow"))?;
            if in_blk == 0 && take == blk_len {
                self.dirty_blocks
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&blk_idx);
                self.zeroed_blocks
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(blk_idx);
            } else {
                let zeros = vec![0_u8; take];
                self.write_at(cursor, &zeros)?;
            }
            cursor += take as u64;
        }
        Ok(())
    }

    fn is_local_fast_read(&self, offset: u64, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let blk = COW_BLOCK_BYTES as u64;
        let first = offset / blk;
        let last = (offset + len as u64 - 1) / blk;
        let dirty = self
            .dirty_blocks
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let zeroed = self
            .zeroed_blocks
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (first..=last).all(|idx| dirty.contains(&idx) || zeroed.contains(&idx))
    }

    fn is_local_fast_write(&self, offset: u64, len: usize) -> bool {
        let blk = COW_BLOCK_BYTES as u64;
        offset.is_multiple_of(blk) && (len as u64).is_multiple_of(blk)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use mabox_storage::overlaybd::{
        MemoryRangeSource, ZfileAlgorithm, ZfileReader, encode_zfile_layer,
    };

    use super::*;

    #[test]
    fn overlaybd_cow_block_device_streams_readonly_zfile_with_4k_writable_overlay() {
        let mut l0 = BTreeMap::new();
        l0.insert(0, vec![0xAA_u8; 4096]);
        l0.insert(1, vec![0xBB_u8; 4096]);
        let l0_bytes =
            encode_zfile_layer(16 * 1024, 4096, &l0, ZfileAlgorithm::Zstd).expect("encode l0");
        let view = Arc::new(
            OverlayBdStackedView::new(
                vec![ZfileReader::open(MemoryRangeSource::new(l0_bytes)).expect("open l0")],
                32,
            )
            .expect("view"),
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let dev = OverlayBdCowBlockDevice::open(view, &dir.path().join("cow.overlay"))
            .expect("open cow dev");

        // Partial write at offset 512 inside block 0 triggers RMW from streaming zfile.
        dev.write_at(512, &[0x42_u8; 256]).expect("partial write");
        assert_eq!(dev.dirty_block_count(), 1);
        assert!(dev.is_local_fast_read(0, 4096));

        let mut blk0 = vec![0_u8; 4096];
        dev.read_at(0, &mut blk0).expect("read blk0");
        assert!(blk0[..512].iter().all(|&b| b == 0xAA));
        assert!(blk0[512..768].iter().all(|&b| b == 0x42));
        assert!(blk0[768..].iter().all(|&b| b == 0xAA));

        // Untouched block 1 streams straight from OverlayBD zfile.
        let mut blk1 = vec![0_u8; 4096];
        dev.read_at(4096, &mut blk1).expect("read blk1");
        assert!(blk1.iter().all(|&b| b == 0xBB));

        // Discard block 1 zeroes it cleanly without mutating the read-only zfile.
        dev.discard(4096, 4096).expect("discard blk1");
        dev.read_at(4096, &mut blk1).expect("read discarded blk1");
        assert!(blk1.iter().all(|&b| b == 0));
        dev.flush().expect("flush");
    }
}
