//! Portable cross-platform sparse-extent file export/import primitives for
//! cross-control-plane migration (Issue #243, `INV-S52`).
//!
//! Uses safe, zero-`unsafe` zero-block scanning (`64 KiB` granularity) paired
//! with hardware-accelerated streaming SHA-256 (`mabox_storage::Sha256`) and
//! atomic `.tmp -> rename` staging so multi-GiB sparse `ext4` volumes and
//! rootfs images transfer only their allocated non-zero bytes while preserving
//! sparseness and full end-to-end cryptographic integrity.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Block granularity used to detect zero holes when scanning sparse disk images.
pub const SPARSE_SCAN_BLOCK_BYTES: usize = 65_536;

/// Maximum raw byte length of a single extent returned in a manifest or HTTP transfer.
pub const MAX_MIGRATION_EXTENT_BYTES: u64 = 4_194_304;

/// Hard upper bound for any single extent read/write HTTP call (`8 MiB`).
pub const MAX_EXTENT_RPC_BYTES: u64 = 8_388_608;

/// A contiguous non-zero byte range within a logical file.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SparseExtent {
    pub offset: u64,
    pub len: u64,
}

/// Cryptographically bound sparse-file transfer manifest.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SparseFileManifest {
    pub name: String,
    pub total_bytes: u64,
    pub non_zero_bytes: u64,
    pub sha256: String,
    pub extents: Vec<SparseExtent>,
}

/// Encodes a 32-byte digest as lowercase hex.
#[must_use]
pub fn hex_sha256(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the full-file SHA-256 lowercase hex digest of `path`.
///
/// # Errors
///
/// Returns an I/O error if reading `path` fails.
pub fn compute_file_sha256_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = mabox_storage::Sha256::new();
    let mut buf = vec![0u8; SPARSE_SCAN_BLOCK_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_sha256(&hasher.finalize()))
}

/// Scans `path` once to compute its logical length, full-file SHA-256 digest,
/// and coalesced non-zero sparse extents (capped at [`MAX_MIGRATION_EXTENT_BYTES`]
/// per extent for bounded HTTP chunk transfers).
///
/// # Errors
///
/// Returns an I/O error if opening or reading `path` fails.
pub fn scan_sparse_file_manifest(
    path: &Path,
    name: impl Into<String>,
) -> io::Result<SparseFileManifest> {
    let mut file = File::open(path)?;
    let total_bytes = file.metadata()?.len();
    let mut hasher = mabox_storage::Sha256::new();
    let mut buf = vec![0u8; SPARSE_SCAN_BLOCK_BYTES];
    let mut extents: Vec<SparseExtent> = Vec::new();
    let mut non_zero_bytes = 0u64;
    let mut offset = 0u64;

    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        hasher.update(slice);
        let is_zero = slice.iter().all(|&b| b == 0);
        if !is_zero {
            let chunk_len = n as u64;
            non_zero_bytes = non_zero_bytes.saturating_add(chunk_len);
            if let Some(last) = extents.last_mut()
                && last.offset.saturating_add(last.len) == offset
                && last.len.saturating_add(chunk_len) <= MAX_MIGRATION_EXTENT_BYTES
            {
                last.len += chunk_len;
            } else {
                extents.push(SparseExtent {
                    offset,
                    len: chunk_len,
                });
            }
        }
        offset = offset.saturating_add(n as u64);
    }

    Ok(SparseFileManifest {
        name: name.into(),
        total_bytes,
        non_zero_bytes,
        sha256: hex_sha256(&hasher.finalize()),
        extents,
    })
}

/// Reads an exact `[offset, offset + len)` byte extent from `path`.
///
/// # Errors
///
/// Fails closed if `len > MAX_EXTENT_RPC_BYTES`, if the range exceeds the file
/// size, or on I/O failure.
pub fn read_file_extent(path: &Path, offset: u64, len: u64) -> io::Result<Vec<u8>> {
    if len > MAX_EXTENT_RPC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("extent length {len} exceeds maximum {MAX_EXTENT_RPC_BYTES}"),
        ));
    }
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let end = offset
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "extent offset+len overflow"))?;
    if end > file_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("extent [{offset}, {end}) exceeds file length {file_len}"),
        ));
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "extent length too large"))?;
    let mut buf = vec![0u8; len_usize];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut buf)?;
    Ok(buf)
}

/// Atomic sparse-file staging handle for fail-closed SHA-256-verified imports.
#[derive(Clone, Debug)]
pub struct SparseStageFile {
    pub temp_path: PathBuf,
    pub final_path: PathBuf,
    pub total_bytes: u64,
    pub expected_sha256: String,
}

impl SparseStageFile {
    /// Creates a pre-sized sparse staging file in `final_path`'s parent directory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if creating parent directories or the staging file fails.
    pub fn create(
        final_path: PathBuf,
        total_bytes: u64,
        expected_sha256: &str,
        nonce: &str,
    ) -> io::Result<Self> {
        let parent = final_path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "final_path has no parent dir")
        })?;
        fs::create_dir_all(parent)?;
        let safe_nonce: String = nonce
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(48)
            .collect();
        let file_name = final_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("blob");
        let temp_path = parent.join(format!(".{file_name}.mig-{safe_nonce}.tmp"));
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp_path)?;
        file.set_len(total_bytes)?;
        Ok(Self {
            temp_path,
            final_path,
            total_bytes,
            expected_sha256: expected_sha256.to_ascii_lowercase(),
        })
    }

    /// Writes a non-zero extent at `offset` into the staged sparse file.
    ///
    /// # Errors
    ///
    /// Fails closed if `offset + data.len() > total_bytes` or on I/O failure.
    pub fn write_extent(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "extent offset+len overflow")
        })?;
        if end > self.total_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "extent [{offset}, {end}) exceeds declared total_bytes {}",
                    self.total_bytes
                ),
            ));
        }
        let mut file = OpenOptions::new().write(true).open(&self.temp_path)?;
        file.seek(SeekFrom::Start(offset))?;
        file.write_all(data)?;
        Ok(())
    }

    /// Verifies the full logical SHA-256 digest of the staged file, `fsync`s it,
    /// and atomically renames it into `final_path`.
    ///
    /// On digest mismatch, deletes the temporary file and fails closed.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] on SHA-256 mismatch, or an I/O
    /// error if `fsync`/rename fails.
    pub fn commit(self) -> io::Result<()> {
        let actual = compute_file_sha256_hex(&self.temp_path)?;
        if actual != self.expected_sha256 {
            let _ = fs::remove_file(&self.temp_path);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "migration SHA-256 mismatch for {}: expected {}, got {actual}",
                    self.final_path.display(),
                    self.expected_sha256
                ),
            ));
        }
        {
            let file = OpenOptions::new().write(true).open(&self.temp_path)?;
            file.sync_all()?;
        }
        fs::rename(&self.temp_path, &self.final_path)?;
        Ok(())
    }

    /// Cleans up the uncommitted staging file on rollback/abort.
    pub fn abort(self) {
        let _ = fs::remove_file(&self.temp_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_manifest_round_trip_preserves_holes_and_fails_closed_on_tamper() {
        let dir =
            std::env::temp_dir().join(format!("mabox-sparse-mig-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // Build a 16 MiB sparse file with only two small non-zero islands.
        let src = dir.join("src.ext4");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&src)
                .expect("create src");
            f.set_len(16 * 1024 * 1024).expect("set_len");
            f.seek(SeekFrom::Start(1024)).expect("seek 1");
            f.write_all(b"ext4-superblock-marker").expect("write 1");
            f.seek(SeekFrom::Start(12 * 1024 * 1024 + 4096))
                .expect("seek 2");
            f.write_all(b"persisted-user-payload").expect("write 2");
            f.sync_all().expect("sync");
        }

        let manifest = scan_sparse_file_manifest(&src, "vol.ext4").expect("scan");
        assert_eq!(manifest.total_bytes, 16 * 1024 * 1024);
        assert_eq!(manifest.extents.len(), 2);
        assert!(manifest.non_zero_bytes <= 256 * 1024);

        let dst = dir.join("dst.ext4");
        let stage =
            SparseStageFile::create(dst.clone(), manifest.total_bytes, &manifest.sha256, "ok-1")
                .expect("stage");
        for ext in &manifest.extents {
            let bytes = read_file_extent(&src, ext.offset, ext.len).expect("read ext");
            stage.write_extent(ext.offset, &bytes).expect("write ext");
        }
        stage.commit().expect("commit verified");
        assert_eq!(
            compute_file_sha256_hex(&dst).expect("sha dst"),
            manifest.sha256
        );

        // Fail-closed SHA-256 verification on tampered extent.
        let bad_dst = dir.join("bad.ext4");
        let bad_stage = SparseStageFile::create(
            bad_dst.clone(),
            manifest.total_bytes,
            &manifest.sha256,
            "bad-1",
        )
        .expect("bad stage");
        bad_stage
            .write_extent(1024, b"tampered-bytes")
            .expect("write tampered");
        let err = bad_stage.commit().expect_err("must reject sha256 mismatch");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(!bad_dst.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sparse_manifest_coalescing_bounds_and_stage_abort() {
        let dir =
            std::env::temp_dir().join(format!("mabox-sparse-mig-bounds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // Coalescing up to exact MAX_MIGRATION_EXTENT_BYTES (4 MiB) and splitting beyond it.
        let big = dir.join("big.bin");
        let big_len = MAX_MIGRATION_EXTENT_BYTES + SPARSE_SCAN_BLOCK_BYTES as u64;
        fs::write(&big, vec![0xABu8; usize::try_from(big_len).expect("usize")]).expect("write big");
        let big_manifest = scan_sparse_file_manifest(&big, "big.bin").expect("scan big");
        assert_eq!(big_manifest.total_bytes, big_len);
        assert_eq!(big_manifest.non_zero_bytes, big_len);
        assert_eq!(
            big_manifest.extents,
            vec![
                SparseExtent {
                    offset: 0,
                    len: MAX_MIGRATION_EXTENT_BYTES,
                },
                SparseExtent {
                    offset: MAX_MIGRATION_EXTENT_BYTES,
                    len: SPARSE_SCAN_BLOCK_BYTES as u64,
                },
            ]
        );

        // read_file_extent boundary checks (exact MAX_EXTENT_RPC_BYTES ok, exact end ok, +1 err, +2 > MAX err, overflow err)
        let max_file = dir.join("max_rpc.bin");
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&max_file)
            .expect("create max_rpc")
            .set_len(MAX_EXTENT_RPC_BYTES)
            .expect("set_len max_rpc");
        let max_rpc_slice =
            read_file_extent(&max_file, 0, MAX_EXTENT_RPC_BYTES).expect("exact max rpc");
        assert_eq!(max_rpc_slice.len() as u64, MAX_EXTENT_RPC_BYTES);
        let exact_tail = read_file_extent(&big, big_len - 4, 4).expect("exact tail");
        assert_eq!(exact_tail, vec![0xABu8; 4]);
        assert!(read_file_extent(&big, big_len - 3, 4).is_err());
        assert!(read_file_extent(&big, 0, MAX_EXTENT_RPC_BYTES + 1).is_err());
        assert!(read_file_extent(&big, 0, MAX_EXTENT_RPC_BYTES + 2).is_err());
        assert!(read_file_extent(&big, u64::MAX, 1).is_err());

        // SparseStageFile nonce sanitization, write_extent bounds, and abort cleanup
        let abort_dst = dir.join("abort.ext4");
        let abort_stage = SparseStageFile::create(
            abort_dst.clone(),
            16,
            &"0".repeat(64),
            "bad/nonce..with-ok_chars!1234567890123456789012345678901234567890",
        )
        .expect("abort stage");
        let temp_name = abort_stage
            .temp_path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("temp name")
            .to_owned();
        assert!(temp_name.contains("badnoncewith-ok_chars1234567890"));
        assert!(!temp_name.contains('/'));
        assert!(abort_stage.write_extent(12, b"abcd").is_ok());
        assert!(abort_stage.write_extent(13, b"abcd").is_err());
        assert!(abort_stage.write_extent(u64::MAX, b"a").is_err());
        let temp_path_copy = abort_stage.temp_path.clone();
        assert!(temp_path_copy.is_file());
        abort_stage.abort();
        assert!(!temp_path_copy.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
