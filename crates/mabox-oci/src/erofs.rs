//! Deterministic cross-platform EROFS v1 rootfs packer and structural verifier
//! (Issue #91).
//!
//! Produces Linux kernel & gVisor Sentry (`pkg/erofs`) compatible EROFS v1
//! filesystem images (`0xE0F5E1E2`, 4 KiB blocks, CRC32C superblock checksum,
//! 64-byte extended inodes, `FLAT_PLAIN` block layout, lexicographically sorted
//! binary-searchable directory blocks, and deterministic timestamps/ordering
//! for bit-identical CAS deduplication across Linux, macOS, and Windows).
//!
//! Also supports optional `mkfs.erofs` execution when compressed EROFS
//! (`LZ4` / `Zstd`) is explicitly requested on hosts where `erofs-utils` is
//! installed. Zero `unsafe` code.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest as ShaDigest, Sha256};

use crate::{OciError, hex_encode};

static EROFS_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// EROFS v1 on-disk superblock magic (`fs/erofs/erofs_fs.h`).
pub const EROFS_SUPER_MAGIC_V1: u32 = 0xE0F5_E1E2;
/// Fixed byte offset of `struct erofs_super_block` from start of image.
pub const EROFS_SUPER_OFFSET: usize = 1024;
/// Base byte length of `struct erofs_super_block`.
pub const EROFS_SUPER_BLOCK_SIZE: usize = 128;
/// Default EROFS block size (4 KiB).
pub const EROFS_BLOCK_SIZE: usize = 4096;
/// `log2(EROFS_BLOCK_SIZE)`.
pub const EROFS_BLKSZBITS: u8 = 12;
/// Inode slot granularity bit shift (`1 << 5 = 32` bytes per slot).
pub const EROFS_ISLOTBITS: u32 = 5;
/// Compact on-disk inode size (32 bytes).
pub const EROFS_INODE_COMPACT_SIZE: usize = 32;
/// Extended on-disk inode size (64 bytes).
pub const EROFS_INODE_EXTENDED_SIZE: usize = 64;
/// On-disk `struct erofs_dirent` header size (12 bytes).
pub const EROFS_DIRENT_SIZE: usize = 12;
/// Deterministic root directory NID (`1152 / 32 = 36`, placed immediately after
/// the 128-byte superblock at offset `1024 + 128 = 1152`).
pub const EROFS_ROOT_NID: u16 = 36;
/// Compatible feature flag indicating superblock CRC32C checksum is populated.
pub const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;

/// `i_format` version bit 0 = 0: compact 32-byte inode.
pub const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
/// `i_format` version bit 0 = 1: extended 64-byte inode.
pub const EROFS_INODE_LAYOUT_EXTENDED: u16 = 1;
/// `i_format` data layout bits 1..=3 = 0: uncompressed flat blocks.
pub const EROFS_INODE_FLAT_PLAIN: u16 = 0;
/// `i_format` data layout bits 1..=3 = 2: uncompressed flat blocks with inline tail.
pub const EROFS_INODE_FLAT_INLINE: u16 = 2;

/// EROFS dirent file type constants (`fs/erofs/erofs_fs.h`).
pub const EROFS_FT_UNKNOWN: u8 = 0;
pub const EROFS_FT_REG_FILE: u8 = 1;
pub const EROFS_FT_DIR: u8 = 2;
pub const EROFS_FT_CHRDEV: u8 = 3;
pub const EROFS_FT_BLKDEV: u8 = 4;
pub const EROFS_FT_FIFO: u8 = 5;
pub const EROFS_FT_SOCK: u8 = 6;
pub const EROFS_FT_SYMLINK: u8 = 7;

const S_IFMT: u16 = 0o170_000;
const S_IFIFO: u16 = 0o010_000;
const S_IFDIR: u16 = 0o040_000;
const S_IFREG: u16 = 0o100_000;
const S_IFLNK: u16 = 0o120_000;
const S_IFSOCK: u16 = 0o140_000;

/// Compression algorithm selection for [`pack_erofs_rootfs`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ErofsCompression {
    /// Uncompressed 4 KiB blocks (default): optimal for gVisor Sentry direct
    /// mmap speed & Linux kernel Page Cache, while wire/OSS compression is
    /// handled once by `mabox-storage`'s 256 KiB zstd `RootfsChunkIndex`.
    #[default]
    Uncompressed,
    /// LZ4HC compressed EROFS (requires external `mkfs.erofs`).
    Lz4,
    /// Zstandard compressed EROFS (requires external `mkfs.erofs`).
    Zstd,
}

impl ErofsCompression {
    /// Returns the `mkfs.erofs -z` argument when compressed.
    #[must_use]
    pub const fn mkfs_arg(self) -> Option<&'static str> {
        match self {
            Self::Uncompressed => None,
            Self::Lz4 => Some("lz4hc"),
            Self::Zstd => Some("zstd"),
        }
    }
}

/// Options governing [`pack_erofs_rootfs`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErofsPackOptions {
    /// Volume name written to the superblock (truncated to 16 UTF-8 bytes).
    pub label: String,
    /// Compression mode (`Uncompressed` default uses the pure-Rust builder).
    pub compression: ErofsCompression,
    /// When `true`, prefer external `mkfs.erofs` even for uncompressed images
    /// (falling back to the pure-Rust builder if `mkfs.erofs` is absent).
    pub prefer_mkfs_erofs: bool,
    /// Optional explicit path to `mkfs.erofs`.
    pub mkfs_erofs_bin: Option<PathBuf>,
    /// Deterministic timestamps (`mtime = 0`), ownership (`0:0`), and UUID for
    /// bit-identical CAS deduplication (default `true`).
    pub deterministic: bool,
}

impl Default for ErofsPackOptions {
    fn default() -> Self {
        Self {
            label: "mabox-root".to_owned(),
            compression: ErofsCompression::Uncompressed,
            prefer_mkfs_erofs: false,
            mkfs_erofs_bin: None,
            deterministic: true,
        }
    }
}

/// Output summary produced by [`pack_erofs_rootfs`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErofsPackResult {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub content_bytes: u64,
    pub inodes: u64,
    pub blocks: u32,
    pub sha256: String,
    pub used_mkfs_erofs: bool,
}

/// Computes the raw Castagnoli CRC32C checksum matching Linux kernel's
/// `crc32c(~0, data, len)` (`fs/erofs/super.c`, without final bitwise inversion).
#[must_use]
pub fn linux_erofs_crc32c(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = 0xFFFF_FFFF_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Computes the superblock block checksum over `block0[1024..4096]` with the
/// 4-byte `checksum` field (`block0[1028..1032]`) treated as zero.
#[must_use]
pub fn compute_erofs_superblock_checksum(block0: &[u8; EROFS_BLOCK_SIZE]) -> u32 {
    let mut region = [0_u8; EROFS_BLOCK_SIZE - EROFS_SUPER_OFFSET];
    region.copy_from_slice(&block0[EROFS_SUPER_OFFSET..EROFS_BLOCK_SIZE]);
    region[4..8].fill(0);
    linux_erofs_crc32c(&region)
}

/// Locates `mkfs.erofs` across `MABOX_MKFS_EROFS_BIN`, standard Linux/Homebrew
/// binary paths, and `PATH`.
#[must_use]
pub fn find_mkfs_erofs_bin() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_MKFS_EROFS_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    for candidate in [
        "/usr/bin/mkfs.erofs",
        "/usr/local/bin/mkfs.erofs",
        "/sbin/mkfs.erofs",
        "/usr/sbin/mkfs.erofs",
        "/opt/homebrew/bin/mkfs.erofs",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("mkfs.erofs");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Quickly checks whether `path` begins with a valid EROFS v1 superblock magic
/// (`0xE0F5E1E2`) and 4 KiB block size (`blkszbits == 12`).
///
/// # Errors
///
/// Returns [`OciError::Io`] if opening or reading `path` fails.
pub fn is_erofs_image_file(path: &Path) -> Result<bool, OciError> {
    let mut file = File::open(path)?;
    let mut buf = [0_u8; EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE];
    let mut read_total = 0_usize;
    while read_total < buf.len() {
        let n = file.read(&mut buf[read_total..])?;
        if n == 0 {
            return Ok(false);
        }
        read_total += n;
    }
    Ok(has_erofs_superblock_magic(&buf))
}

/// Returns `true` when `bytes` starts with an EROFS v1 superblock magic at
/// offset `1024` and `blkszbits == 12`.
#[must_use]
pub fn has_erofs_superblock_magic(bytes: &[u8]) -> bool {
    if bytes.len() < EROFS_SUPER_OFFSET + 16 {
        return false;
    }
    let sb = &bytes[EROFS_SUPER_OFFSET..];
    let magic = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
    let blkszbits = sb[12];
    magic == EROFS_SUPER_MAGIC_V1 && blkszbits == EROFS_BLKSZBITS
}

/// Packs `rootfs_dir` into a deterministic EROFS v1 image at `output_erofs`.
///
/// Uses the built-in pure-Rust EROFS v1 builder by default for uncompressed
/// images (zero external tool dependencies across Linux, macOS, and Windows),
/// or invokes `mkfs.erofs` when compressed EROFS (`Lz4` / `Zstd`) or
/// `prefer_mkfs_erofs` is requested.
///
/// # Errors
///
/// Returns [`OciError::ErofsPack`] or [`OciError::Io`] if the source directory
/// is invalid, `mkfs.erofs` fails (or is missing when compression is requested),
/// or filesystem I/O fails.
pub fn pack_erofs_rootfs(
    rootfs_dir: &Path,
    output_erofs: &Path,
    options: &ErofsPackOptions,
) -> Result<ErofsPackResult, OciError> {
    if !rootfs_dir.is_dir() {
        return Err(OciError::ErofsPack(format!(
            "rootfs directory {} does not exist",
            rootfs_dir.display()
        )));
    }
    if let Some(parent) = output_erofs.parent() {
        fs::create_dir_all(parent)?;
    }

    let wants_mkfs = options.compression != ErofsCompression::Uncompressed
        || options.prefer_mkfs_erofs
        || options.mkfs_erofs_bin.is_some();

    if wants_mkfs {
        let mkfs_bin = options.mkfs_erofs_bin.clone().or_else(find_mkfs_erofs_bin);
        if let Some(bin) = mkfs_bin {
            return pack_erofs_via_mkfs(rootfs_dir, output_erofs, &bin, options);
        }
        if options.compression != ErofsCompression::Uncompressed {
            return Err(OciError::ErofsPack(format!(
                "mkfs.erofs not found for {:?} compression; install erofs-utils or use ErofsCompression::Uncompressed",
                options.compression
            )));
        }
    }

    pack_erofs_pure_rust(rootfs_dir, output_erofs, options)
}

fn pack_erofs_via_mkfs(
    rootfs_dir: &Path,
    output_erofs: &Path,
    mkfs_bin: &Path,
    options: &ErofsPackOptions,
) -> Result<ErofsPackResult, OciError> {
    let temp_path = unique_erofs_temp_path(output_erofs);
    let _ = fs::remove_file(&temp_path);

    let mut cmd = Command::new(mkfs_bin);
    cmd.arg("-b").arg(EROFS_BLOCK_SIZE.to_string());
    if let Some(algo) = options.compression.mkfs_arg() {
        cmd.arg(format!("-z{algo}"));
    }
    if options.deterministic {
        cmd.arg("-T").arg("0");
        cmd.arg("-U").arg("00000000-0000-0000-0000-000000000000");
        cmd.arg("--all-root");
    }
    if !options.label.is_empty() {
        cmd.arg("-L").arg(&options.label);
    }
    cmd.arg(&temp_path).arg(rootfs_dir);

    let output = cmd.output().map_err(|err| {
        let _ = fs::remove_file(&temp_path);
        OciError::ErofsPack(format!("failed to run {}: {err}", mkfs_bin.display()))
    })?;
    if !output.status.success() {
        let _ = fs::remove_file(&temp_path);
        return Err(OciError::ErofsPack(format!(
            "{} exited with {:?}: {}",
            mkfs_bin.display(),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let (size_bytes, sha256, inodes, blocks) = inspect_packed_erofs_file(&temp_path)?;
    let content_bytes = crate::dir_disk_usage_bytes(rootfs_dir)?;
    fs::rename(&temp_path, output_erofs)?;
    Ok(ErofsPackResult {
        path: output_erofs.to_path_buf(),
        size_bytes,
        content_bytes,
        inodes,
        blocks,
        sha256,
        used_mkfs_erofs: true,
    })
}

fn inspect_packed_erofs_file(path: &Path) -> Result<(u64, String, u64, u32), OciError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut first_block = [0_u8; EROFS_BLOCK_SIZE];
    let mut first_filled = 0_usize;
    let mut total = 0_u64;
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if first_filled < first_block.len() {
            let take = (first_block.len() - first_filled).min(n);
            first_block[first_filled..first_filled + take].copy_from_slice(&buf[..take]);
            first_filled += take;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let (inodes, blocks) = if first_filled >= EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE
        && has_erofs_superblock_magic(&first_block)
    {
        let sb = &first_block[EROFS_SUPER_OFFSET..];
        let inos = u64::from_le_bytes(sb[16..24].try_into().unwrap_or([0; 8]));
        let blks = u32::from_le_bytes(sb[36..40].try_into().unwrap_or([0; 4]));
        (inos, blks)
    } else {
        (
            0,
            u32::try_from(total.div_ceil(EROFS_BLOCK_SIZE as u64)).unwrap_or(u32::MAX),
        )
    };
    Ok((total, hex_encode(&hasher.finalize()), inodes, blocks))
}

// ---------------------------------------------------------------------------
// Pure-Rust Deterministic EROFS v1 Writer
// ---------------------------------------------------------------------------

enum BuildNodeKind {
    Dir {
        parent_idx: usize,
        children: Vec<(Vec<u8>, usize, u8)>,
        /// Pre-encoded 4 KiB-padded directory blocks and exact logical `i_size`.
        encoded_blocks: Vec<u8>,
        logical_size: u64,
        subdir_count: u32,
    },
    File {
        host_path: PathBuf,
        size_bytes: u64,
    },
    Symlink {
        target: Vec<u8>,
    },
    Special,
}

struct BuildNode {
    mode: u16,
    uid: u32,
    gid: u32,
    nid: u64,
    ino: u32,
    raw_blkaddr: u32,
    kind: BuildNodeKind,
}

impl BuildNode {
    fn logical_size(&self) -> u64 {
        match &self.kind {
            BuildNodeKind::Dir { logical_size, .. } => *logical_size,
            BuildNodeKind::File { size_bytes, .. } => *size_bytes,
            BuildNodeKind::Symlink { target } => target.len() as u64,
            BuildNodeKind::Special => 0,
        }
    }

    fn nlink(&self) -> u32 {
        match &self.kind {
            BuildNodeKind::Dir { subdir_count, .. } => 2_u32.saturating_add(*subdir_count),
            BuildNodeKind::File { .. } | BuildNodeKind::Symlink { .. } | BuildNodeKind::Special => {
                1
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn pack_erofs_pure_rust(
    rootfs_dir: &Path,
    output_erofs: &Path,
    options: &ErofsPackOptions,
) -> Result<ErofsPackResult, OciError> {
    let mut nodes: Vec<BuildNode> = Vec::new();
    let mut content_bytes = 0_u64;

    let root_meta = fs::symlink_metadata(rootfs_dir)?;
    let root_perm = extract_unix_perm(&root_meta, 0o755);
    let (owner_uid, group_gid) = extract_unix_ugid(&root_meta, options.deterministic);
    nodes.push(BuildNode {
        mode: S_IFDIR | root_perm,
        uid: owner_uid,
        gid: group_gid,
        nid: u64::from(EROFS_ROOT_NID),
        ino: 1,
        raw_blkaddr: 0,
        kind: BuildNodeKind::Dir {
            parent_idx: 0,
            children: Vec::new(),
            encoded_blocks: Vec::new(),
            logical_size: 0,
            subdir_count: 0,
        },
    });

    collect_dir_recursive(
        rootfs_dir,
        0,
        options.deterministic,
        &mut nodes,
        &mut content_bytes,
    )?;

    // Assign deterministic NIDs (`root_nid = 36`, +2 slots per 64-byte extended inode)
    // and 1-based serial inode numbers.
    for (idx, node) in nodes.iter_mut().enumerate() {
        let idx_u64 = u64::try_from(idx)
            .map_err(|_| OciError::ErofsPack("inode count overflow".to_owned()))?;
        node.nid = u64::from(EROFS_ROOT_NID)
            .checked_add(idx_u64.saturating_mul(2))
            .ok_or_else(|| OciError::ErofsPack("EROFS NID overflow".to_owned()))?;
        node.ino = u32::try_from(idx.saturating_add(1))
            .map_err(|_| OciError::ErofsPack("EROFS inode number overflow".to_owned()))?;
    }

    // Encode every directory's sorted binary-searchable dirent blocks.
    let nids: Vec<u64> = nodes.iter().map(|n| n.nid).collect();
    for idx in 0..nodes.len() {
        let own_nid = nids[idx];
        if let BuildNodeKind::Dir {
            parent_idx,
            children,
            encoded_blocks,
            logical_size,
            ..
        } = &mut nodes[idx].kind
        {
            let parent_nid = nids[*parent_idx];
            let mut entries: Vec<(Vec<u8>, u64, u8)> = Vec::with_capacity(children.len() + 2);
            entries.push((b".".to_vec(), own_nid, EROFS_FT_DIR));
            entries.push((b"..".to_vec(), parent_nid, EROFS_FT_DIR));
            for (name, child_idx, file_type) in children.iter() {
                entries.push((name.clone(), nids[*child_idx], *file_type));
            }
            // CRITICAL: EROFS performs binary search over raw filename bytes across
            // ALL entries including "." and "..".
            entries.sort_by(|a, b| a.0.cmp(&b.0));

            let (blocks_buf, exact_size) = encode_erofs_dir_blocks(&entries)?;
            *encoded_blocks = blocks_buf;
            *logical_size = exact_size;
        }
    }

    // Compute metadata area length (starts at meta_blkaddr = 0, byte 1152) and
    // assign contiguous 4 KiB data blocks starting at `data_start_blk`.
    let inode_table_end_bytes = (EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE)
        .checked_add(
            nodes
                .len()
                .checked_mul(EROFS_INODE_EXTENDED_SIZE)
                .ok_or_else(|| OciError::ErofsPack("inode table byte size overflow".to_owned()))?,
        )
        .ok_or_else(|| OciError::ErofsPack("metadata area overflow".to_owned()))?;
    let data_start_blk = u32::try_from(inode_table_end_bytes.div_ceil(EROFS_BLOCK_SIZE))
        .map_err(|_| OciError::ErofsPack("EROFS metadata block count overflow".to_owned()))?;

    let mut next_blk = data_start_blk;
    for node in &mut nodes {
        let logical_size = node.logical_size();
        if logical_size == 0 {
            node.raw_blkaddr = 0;
        } else {
            let num_blks = u32::try_from(logical_size.div_ceil(EROFS_BLOCK_SIZE as u64))
                .map_err(|_| OciError::ErofsPack("EROFS file block count overflow".to_owned()))?;
            node.raw_blkaddr = next_blk;
            next_blk = next_blk.checked_add(num_blks).ok_or_else(|| {
                OciError::ErofsPack("EROFS image exceeds 16 TiB u32 block limit".to_owned())
            })?;
        }
    }
    let total_blocks = next_blk;
    let total_bytes = u64::from(total_blocks) * (EROFS_BLOCK_SIZE as u64);

    // Derive deterministic 16-byte volume UUID from canonical layout metadata.
    let uuid = compute_deterministic_uuid(&options.label, nodes.len() as u64, total_blocks, &nodes);

    // Build metadata blocks `0..data_start_blk` in memory, write superblock +
    // extended inodes, and patch block 0 CRC32C checksum.
    let meta_bytes_len = usize::try_from(data_start_blk)
        .ok()
        .and_then(|b| b.checked_mul(EROFS_BLOCK_SIZE))
        .ok_or_else(|| OciError::ErofsPack("metadata allocation overflow".to_owned()))?;
    let mut meta_buf = vec![0_u8; meta_bytes_len];
    write_erofs_superblock(
        &mut meta_buf[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE],
        nodes.len() as u64,
        total_blocks,
        &uuid,
        &options.label,
    );

    let inode_base = EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE;
    for (idx, node) in nodes.iter().enumerate() {
        let off = inode_base + idx * EROFS_INODE_EXTENDED_SIZE;
        write_erofs_inode_extended(&mut meta_buf[off..off + EROFS_INODE_EXTENDED_SIZE], node);
    }

    let mut block0 = [0_u8; EROFS_BLOCK_SIZE];
    block0.copy_from_slice(&meta_buf[..EROFS_BLOCK_SIZE]);
    let checksum = compute_erofs_superblock_checksum(&block0);
    meta_buf[EROFS_SUPER_OFFSET + 4..EROFS_SUPER_OFFSET + 8]
        .copy_from_slice(&checksum.to_le_bytes());

    // Stream metadata + data blocks to a unique temp file while hashing SHA-256.
    let temp_path = unique_erofs_temp_path(output_erofs);
    let _ = fs::remove_file(&temp_path);

    let write_res: Result<String, OciError> = (|| {
        let file = File::create(&temp_path)?;
        let mut writer = HashingWriter::new(BufWriter::with_capacity(256 * 1024, file));
        writer.write_all(&meta_buf)?;

        let zero_pad = [0_u8; EROFS_BLOCK_SIZE];
        let mut copy_buf = vec![0_u8; 64 * 1024];
        for node in &nodes {
            match &node.kind {
                BuildNodeKind::Dir { encoded_blocks, .. } => {
                    writer.write_all(encoded_blocks)?;
                }
                BuildNodeKind::Symlink { target } => {
                    if !target.is_empty() {
                        writer.write_all(target)?;
                        let rem = target.len() % EROFS_BLOCK_SIZE;
                        if rem != 0 {
                            writer.write_all(&zero_pad[..EROFS_BLOCK_SIZE - rem])?;
                        }
                    }
                }
                BuildNodeKind::File {
                    host_path,
                    size_bytes,
                } => {
                    if *size_bytes > 0 {
                        let mut src = File::open(host_path)?;
                        let mut remaining = *size_bytes;
                        while remaining > 0 {
                            let want = usize::try_from(remaining.min(copy_buf.len() as u64))
                                .unwrap_or(copy_buf.len());
                            let n = src.read(&mut copy_buf[..want])?;
                            if n == 0 {
                                return Err(OciError::ErofsPack(format!(
                                    "file {} truncated while packing EROFS",
                                    host_path.display()
                                )));
                            }
                            writer.write_all(&copy_buf[..n])?;
                            remaining -= n as u64;
                        }
                        let rem =
                            usize::try_from(*size_bytes % (EROFS_BLOCK_SIZE as u64)).unwrap_or(0);
                        if rem != 0 {
                            writer.write_all(&zero_pad[..EROFS_BLOCK_SIZE - rem])?;
                        }
                    }
                }
                BuildNodeKind::Special => {}
            }
        }
        writer.flush()?;
        Ok(writer.finish_sha256_hex())
    })();

    let sha256 = match write_res {
        Ok(hex) => hex,
        Err(err) => {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
    };

    fs::rename(&temp_path, output_erofs)?;
    Ok(ErofsPackResult {
        path: output_erofs.to_path_buf(),
        size_bytes: total_bytes,
        content_bytes,
        inodes: nodes.len() as u64,
        blocks: total_blocks,
        sha256,
        used_mkfs_erofs: false,
    })
}

#[allow(clippy::too_many_lines)]
fn collect_dir_recursive(
    dir_path: &Path,
    dir_idx: usize,
    deterministic: bool,
    nodes: &mut Vec<BuildNode>,
    content_bytes: &mut u64,
) -> Result<(), OciError> {
    let mut sorted_entries: BTreeMap<Vec<u8>, PathBuf> = BTreeMap::new();
    for entry in fs::read_dir(dir_path)? {
        let entry = entry?;
        let name_bytes = os_str_to_bytes(&entry.file_name())?;
        if name_bytes.is_empty()
            || name_bytes == b"."
            || name_bytes == b".."
            || name_bytes.contains(&0)
            || name_bytes.contains(&b'/')
        {
            return Err(OciError::ErofsPack(format!(
                "invalid directory entry name under {}",
                dir_path.display()
            )));
        }
        sorted_entries.insert(name_bytes, entry.path());
    }

    let mut children: Vec<(Vec<u8>, usize, u8)> = Vec::with_capacity(sorted_entries.len());
    let mut subdir_count = 0_u32;

    for (name_bytes, path) in sorted_entries {
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        let (uid, gid) = extract_unix_ugid(&meta, deterministic);

        if ft.is_dir() {
            let child_idx = nodes.len();
            let perm = extract_unix_perm(&meta, 0o755);
            nodes.push(BuildNode {
                mode: S_IFDIR | perm,
                uid,
                gid,
                nid: 0,
                ino: 0,
                raw_blkaddr: 0,
                kind: BuildNodeKind::Dir {
                    parent_idx: dir_idx,
                    children: Vec::new(),
                    encoded_blocks: Vec::new(),
                    logical_size: 0,
                    subdir_count: 0,
                },
            });
            children.push((name_bytes, child_idx, EROFS_FT_DIR));
            subdir_count = subdir_count.saturating_add(1);
            collect_dir_recursive(&path, child_idx, deterministic, nodes, content_bytes)?;
        } else if ft.is_file() {
            let child_idx = nodes.len();
            let perm = extract_unix_perm(&meta, 0o644);
            let len = meta.len();
            *content_bytes = content_bytes.saturating_add(len);
            nodes.push(BuildNode {
                mode: S_IFREG | perm,
                uid,
                gid,
                nid: 0,
                ino: 0,
                raw_blkaddr: 0,
                kind: BuildNodeKind::File {
                    host_path: path,
                    size_bytes: len,
                },
            });
            children.push((name_bytes, child_idx, EROFS_FT_REG_FILE));
        } else if ft.is_symlink() {
            let child_idx = nodes.len();
            let target_os = fs::read_link(&path)?;
            let target = os_str_to_bytes(target_os.as_os_str())?;
            nodes.push(BuildNode {
                mode: S_IFLNK | 0o777,
                uid,
                gid,
                nid: 0,
                ino: 0,
                raw_blkaddr: 0,
                kind: BuildNodeKind::Symlink { target },
            });
            children.push((name_bytes, child_idx, EROFS_FT_SYMLINK));
        } else {
            // Safely pack FIFOs/sockets as empty special inodes; skip device nodes
            // (consistent with OCI unpacker's fail-closed device policy).
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if ft.is_fifo() || ft.is_socket() {
                    let child_idx = nodes.len();
                    let perm = extract_unix_perm(&meta, 0o644);
                    let (mode_type, dirent_ft) = if ft.is_fifo() {
                        (S_IFIFO, EROFS_FT_FIFO)
                    } else {
                        (S_IFSOCK, EROFS_FT_SOCK)
                    };
                    nodes.push(BuildNode {
                        mode: mode_type | perm,
                        uid,
                        gid,
                        nid: 0,
                        ino: 0,
                        raw_blkaddr: 0,
                        kind: BuildNodeKind::Special,
                    });
                    children.push((name_bytes, child_idx, dirent_ft));
                }
            }
        }
    }

    if let BuildNodeKind::Dir {
        children: dst_children,
        subdir_count: dst_subdirs,
        ..
    } = &mut nodes[dir_idx].kind
    {
        *dst_children = children;
        *dst_subdirs = subdir_count;
    }
    Ok(())
}

fn encode_erofs_dir_blocks(entries: &[(Vec<u8>, u64, u8)]) -> Result<(Vec<u8>, u64), OciError> {
    if entries.is_empty() {
        return Err(OciError::ErofsPack(
            "directory must contain at least '.' and '..'".to_owned(),
        ));
    }

    let mut out = Vec::new();
    let mut start = 0_usize;
    let mut last_block_used = 0_usize;
    let mut block_count = 0_usize;

    while start < entries.len() {
        let mut count = 0_usize;
        let mut names_bytes = 0_usize;
        while start + count < entries.len() {
            let entry_name_len = entries[start + count].0.len();
            if entry_name_len == 0 || EROFS_DIRENT_SIZE + entry_name_len > EROFS_BLOCK_SIZE {
                return Err(OciError::ErofsPack(format!(
                    "filename length {entry_name_len} exceeds single EROFS block capacity"
                )));
            }
            let next_used = (count + 1) * EROFS_DIRENT_SIZE + names_bytes + entry_name_len;
            if next_used > EROFS_BLOCK_SIZE {
                break;
            }
            count += 1;
            names_bytes += entry_name_len;
        }
        let slice = &entries[start..start + count];
        let mut block = [0_u8; EROFS_BLOCK_SIZE];
        let mut name_cursor = count * EROFS_DIRENT_SIZE;
        for (i, (name, nid, ft)) in slice.iter().enumerate() {
            let hdr_off = i * EROFS_DIRENT_SIZE;
            let nameoff_u16 = u16::try_from(name_cursor)
                .map_err(|_| OciError::ErofsPack("dirent nameoff overflow".to_owned()))?;
            block[hdr_off..hdr_off + 8].copy_from_slice(&nid.to_le_bytes());
            block[hdr_off + 8..hdr_off + 10].copy_from_slice(&nameoff_u16.to_le_bytes());
            block[hdr_off + 10] = *ft;
            block[hdr_off + 11] = 0;
            block[name_cursor..name_cursor + name.len()].copy_from_slice(name);
            name_cursor += name.len();
        }
        out.extend_from_slice(&block);
        last_block_used = name_cursor;
        block_count += 1;
        start += count;
    }

    let exact_size = ((block_count - 1) as u64)
        .saturating_mul(EROFS_BLOCK_SIZE as u64)
        .saturating_add(last_block_used as u64);
    Ok((out, exact_size))
}

fn write_erofs_superblock(sb: &mut [u8], inos: u64, blocks: u32, uuid: &[u8; 16], label: &str) {
    sb.fill(0);
    sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC_V1.to_le_bytes());
    // bytes 4..8: checksum filled after block 0 is populated
    sb[8..12].copy_from_slice(&EROFS_FEATURE_COMPAT_SB_CHKSUM.to_le_bytes());
    sb[12] = EROFS_BLKSZBITS;
    sb[13] = 0; // sb_extslots
    sb[14..16].copy_from_slice(&EROFS_ROOT_NID.to_le_bytes());
    sb[16..24].copy_from_slice(&inos.to_le_bytes());
    // bytes 24..36: build_time / build_time_nsec = 0 (deterministic)
    sb[36..40].copy_from_slice(&blocks.to_le_bytes());
    sb[40..44].copy_from_slice(&0_u32.to_le_bytes()); // meta_blkaddr = 0
    sb[44..48].copy_from_slice(&0_u32.to_le_bytes()); // xattr_blkaddr = 0
    sb[48..64].copy_from_slice(uuid);
    let label_bytes = label.as_bytes();
    let copy_len = label_bytes.len().min(16);
    sb[64..64 + copy_len].copy_from_slice(&label_bytes[..copy_len]);
    // bytes 80..84: feature_incompat = 0 (maximum kernel & Sentry compatibility)
}

fn write_erofs_inode_extended(buf: &mut [u8], node: &BuildNode) {
    buf.fill(0);
    let i_format: u16 = EROFS_INODE_LAYOUT_EXTENDED | (EROFS_INODE_FLAT_PLAIN << 1);
    buf[0..2].copy_from_slice(&i_format.to_le_bytes());
    // 2..4: i_xattr_icount = 0
    buf[4..6].copy_from_slice(&node.mode.to_le_bytes());
    // 6..8: i_reserved = 0
    buf[8..16].copy_from_slice(&node.logical_size().to_le_bytes());
    buf[16..20].copy_from_slice(&node.raw_blkaddr.to_le_bytes());
    buf[20..24].copy_from_slice(&node.ino.to_le_bytes());
    buf[24..28].copy_from_slice(&node.uid.to_le_bytes());
    buf[28..32].copy_from_slice(&node.gid.to_le_bytes());
    // 32..44: i_mtime & i_mtime_nsec = 0 (deterministic)
    buf[44..48].copy_from_slice(&node.nlink().to_le_bytes());
    // 48..64: i_reserved2 = 0
}

fn compute_deterministic_uuid(
    label: &str,
    inos: u64,
    blocks: u32,
    nodes: &[BuildNode],
) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"mabox-erofs-v1-uuid\0");
    hasher.update(label.as_bytes());
    hasher.update(inos.to_le_bytes());
    hasher.update(blocks.to_le_bytes());
    for node in nodes {
        hasher.update(node.nid.to_le_bytes());
        hasher.update(node.mode.to_le_bytes());
        hasher.update(node.logical_size().to_le_bytes());
        hasher.update(node.raw_blkaddr.to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut uuid = [0_u8; 16];
    uuid.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 / variant bits for clean blkid / kernel formatting.
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

fn extract_unix_perm(meta: &fs::Metadata, default_perm: u16) -> u16 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = default_perm;
        u16::try_from(meta.permissions().mode() & 0o7777).unwrap_or(default_perm)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        default_perm
    }
}

fn extract_unix_ugid(meta: &fs::Metadata, deterministic: bool) -> (u32, u32) {
    if deterministic {
        return (0, 0);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.gid())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0)
    }
}

#[allow(clippy::unnecessary_wraps)]
fn os_str_to_bytes(s: &std::ffi::OsStr) -> Result<Vec<u8>, OciError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(s.as_bytes().to_vec())
    }
    #[cfg(not(unix))]
    {
        s.to_str().map(|v| v.as_bytes().to_vec()).ok_or_else(|| {
            OciError::ErofsPack("non-UTF-8 path component on non-Unix host".to_owned())
        })
    }
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish_sha256_hex(self) -> String {
        hex_encode(&self.hasher.finalize())
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn unique_erofs_temp_path(output_erofs: &Path) -> PathBuf {
    let seq = EROFS_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = output_erofs.file_name().map_or_else(
        || "rootfs".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    output_erofs.with_file_name(format!(
        ".{file_name}.{}.{seq}.erofs.tmp",
        std::process::id()
    ))
}

// ---------------------------------------------------------------------------
// Pure-Rust EROFS v1 Parser & Structural Verifier (LangSec: Parse, Don't Validate)
// ---------------------------------------------------------------------------

/// Parsed EROFS v1 on-disk superblock.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErofsSuperBlock {
    pub magic: u32,
    pub checksum: u32,
    pub feature_compat: u32,
    pub blkszbits: u8,
    pub root_nid: u16,
    pub inos: u64,
    pub build_time: u64,
    pub blocks: u32,
    pub meta_blkaddr: u32,
    pub uuid: [u8; 16],
    pub volume_name: String,
    pub feature_incompat: u32,
}

impl ErofsSuperBlock {
    /// Returns the filesystem block size in bytes (`1 << blkszbits`).
    #[must_use]
    pub const fn block_size(&self) -> usize {
        1_usize << self.blkszbits
    }
}

/// Parsed EROFS on-disk inode (supporting both compact 32-byte and extended 64-byte layouts).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErofsInode {
    pub nid: u64,
    pub is_extended: bool,
    pub data_layout: u16,
    pub xattr_icount: u16,
    pub mode: u16,
    pub size: u64,
    pub raw_blkaddr: u32,
    pub ino: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
}

impl ErofsInode {
    /// Returns `true` when this inode is a directory (`S_IFDIR`).
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    /// Returns `true` when this inode is a regular file (`S_IFREG`).
    #[must_use]
    pub const fn is_file(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    /// Returns `true` when this inode is a symbolic link (`S_IFLNK`).
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    /// Returns POSIX permission bits (`mode & 0o7777`).
    #[must_use]
    pub const fn permissions(&self) -> u16 {
        self.mode & 0o7777
    }
}

/// One parsed directory entry inside an EROFS directory block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErofsDirent {
    pub nid: u64,
    pub file_type: u8,
    pub name: Vec<u8>,
}

/// Summary report emitted by [`ErofsImageReader::verify_full_tree`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ErofsVerifyReport {
    pub directories: usize,
    pub regular_files: usize,
    pub symlinks: usize,
    pub special_files: usize,
    pub total_file_bytes: u64,
}

type ParsedDirSlot<'a> = (u64, u8, &'a [u8]);

/// Zero-copy, `unsafe`-free EROFS v1 image reader & verifier.
///
/// Mirrors gVisor Sentry's `pkg/erofs` direct in-memory lookup & read path so
/// callers can both structurally verify generated `.erofs` artifacts and
/// benchmark in-process EROFS traversal deterministically on every OS.
#[derive(Clone, Debug)]
pub struct ErofsImageReader<'a> {
    data: &'a [u8],
    sb: ErofsSuperBlock,
}

impl<'a> ErofsImageReader<'a> {
    /// Parses and validates an EROFS v1 image from raw bytes fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] if the image is truncated, magic/block
    /// size is invalid, CRC32C checksum mismatches, or root inode is invalid.
    pub fn from_bytes(data: &'a [u8]) -> Result<Self, OciError> {
        if data.len() < EROFS_BLOCK_SIZE {
            return Err(OciError::ErofsPack(format!(
                "EROFS image too small: {} bytes (minimum {EROFS_BLOCK_SIZE})",
                data.len()
            )));
        }
        let raw_sb = &data[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + EROFS_SUPER_BLOCK_SIZE];
        let magic = u32::from_le_bytes([raw_sb[0], raw_sb[1], raw_sb[2], raw_sb[3]]);
        if magic != EROFS_SUPER_MAGIC_V1 {
            return Err(OciError::ErofsPack(format!(
                "invalid EROFS superblock magic: 0x{magic:08x} (expected 0x{EROFS_SUPER_MAGIC_V1:08x})"
            )));
        }
        let checksum = u32::from_le_bytes([raw_sb[4], raw_sb[5], raw_sb[6], raw_sb[7]]);
        let feature_compat = u32::from_le_bytes([raw_sb[8], raw_sb[9], raw_sb[10], raw_sb[11]]);
        let blkszbits = raw_sb[12];
        if blkszbits != EROFS_BLKSZBITS {
            return Err(OciError::ErofsPack(format!(
                "unsupported EROFS blkszbits {blkszbits} (expected {EROFS_BLKSZBITS})"
            )));
        }
        if (feature_compat & EROFS_FEATURE_COMPAT_SB_CHKSUM) != 0 {
            let mut block0 = [0_u8; EROFS_BLOCK_SIZE];
            block0.copy_from_slice(&data[..EROFS_BLOCK_SIZE]);
            let expected = compute_erofs_superblock_checksum(&block0);
            if checksum != expected {
                return Err(OciError::ErofsPack(format!(
                    "EROFS superblock CRC32C mismatch: stored=0x{checksum:08x}, computed=0x{expected:08x}"
                )));
            }
        }
        let root_nid = u16::from_le_bytes([raw_sb[14], raw_sb[15]]);
        let inos = u64::from_le_bytes(raw_sb[16..24].try_into().unwrap_or([0; 8]));
        let build_time = u64::from_le_bytes(raw_sb[24..32].try_into().unwrap_or([0; 8]));
        let blocks = u32::from_le_bytes(raw_sb[36..40].try_into().unwrap_or([0; 4]));
        let meta_blkaddr = u32::from_le_bytes(raw_sb[40..44].try_into().unwrap_or([0; 4]));
        let mut uuid = [0_u8; 16];
        uuid.copy_from_slice(&raw_sb[48..64]);
        let name_end = raw_sb[64..80].iter().position(|&b| b == 0).unwrap_or(16);
        let volume_name = String::from_utf8_lossy(&raw_sb[64..64 + name_end]).into_owned();
        let feature_incompat = u32::from_le_bytes(raw_sb[80..84].try_into().unwrap_or([0; 4]));

        let declared_bytes = usize::try_from(blocks)
            .ok()
            .and_then(|b| b.checked_mul(EROFS_BLOCK_SIZE))
            .ok_or_else(|| {
                OciError::ErofsPack("EROFS superblock block count overflow".to_owned())
            })?;
        if declared_bytes == 0 || declared_bytes > data.len() {
            return Err(OciError::ErofsPack(format!(
                "EROFS declared size {declared_bytes} exceeds image bytes {}",
                data.len()
            )));
        }

        let sb = ErofsSuperBlock {
            magic,
            checksum,
            feature_compat,
            blkszbits,
            root_nid,
            inos,
            build_time,
            blocks,
            meta_blkaddr,
            uuid,
            volume_name,
            feature_incompat,
        };
        let reader = Self { data, sb };
        let root = reader.read_inode(u64::from(root_nid))?;
        if !root.is_dir() {
            return Err(OciError::ErofsPack(format!(
                "EROFS root_nid {root_nid} is not a directory (mode=0o{:o})",
                root.mode
            )));
        }
        Ok(reader)
    }

    /// Returns the parsed superblock.
    #[must_use]
    pub const fn superblock(&self) -> &ErofsSuperBlock {
        &self.sb
    }

    fn inode_byte_offset(&self, nid: u64) -> Result<usize, OciError> {
        let meta_off = u64::from(self.sb.meta_blkaddr)
            .checked_mul(EROFS_BLOCK_SIZE as u64)
            .ok_or_else(|| OciError::ErofsPack("meta_blkaddr overflow".to_owned()))?;
        let slot_off = nid
            .checked_shl(EROFS_ISLOTBITS)
            .ok_or_else(|| OciError::ErofsPack("nid offset overflow".to_owned()))?;
        let abs = meta_off
            .checked_add(slot_off)
            .ok_or_else(|| OciError::ErofsPack("inode byte offset overflow".to_owned()))?;
        usize::try_from(abs)
            .map_err(|_| OciError::ErofsPack("inode offset exceeds addressable memory".to_owned()))
    }

    /// Reads and decodes the compact or extended inode at `nid`.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] when `nid` is out of bounds.
    pub fn read_inode(&self, nid: u64) -> Result<ErofsInode, OciError> {
        let off = self.inode_byte_offset(nid)?;
        if off
            .checked_add(EROFS_INODE_COMPACT_SIZE)
            .is_none_or(|end| end > self.data.len())
        {
            return Err(OciError::ErofsPack(format!(
                "inode nid={nid} offset={off} out of image bounds"
            )));
        }
        let i_format = u16::from_le_bytes([self.data[off], self.data[off + 1]]);
        let version = i_format & 0x01;
        let data_layout = (i_format >> 1) & 0x07;
        let xattr_icount = u16::from_le_bytes([self.data[off + 2], self.data[off + 3]]);

        if version == EROFS_INODE_LAYOUT_EXTENDED {
            if off
                .checked_add(EROFS_INODE_EXTENDED_SIZE)
                .is_none_or(|end| end > self.data.len())
            {
                return Err(OciError::ErofsPack(format!(
                    "extended inode nid={nid} truncated at offset={off}"
                )));
            }
            let raw = &self.data[off..off + EROFS_INODE_EXTENDED_SIZE];
            let mode = u16::from_le_bytes([raw[4], raw[5]]);
            let size = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
            let raw_blkaddr = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
            let ino = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
            let uid = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
            let gid = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
            let nlink = u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]]);
            Ok(ErofsInode {
                nid,
                is_extended: true,
                data_layout,
                xattr_icount,
                mode,
                size,
                raw_blkaddr,
                ino,
                uid,
                gid,
                nlink,
            })
        } else {
            let raw = &self.data[off..off + EROFS_INODE_COMPACT_SIZE];
            let mode = u16::from_le_bytes([raw[4], raw[5]]);
            let nlink = u32::from(u16::from_le_bytes([raw[6], raw[7]]));
            let size = u64::from(u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]));
            let raw_blkaddr = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
            let ino = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
            let uid = u32::from(u16::from_le_bytes([raw[24], raw[25]]));
            let gid = u32::from(u16::from_le_bytes([raw[26], raw[27]]));
            Ok(ErofsInode {
                nid,
                is_extended: false,
                data_layout,
                xattr_icount,
                mode,
                size,
                raw_blkaddr,
                ino,
                uid,
                gid,
                nlink,
            })
        }
    }

    /// Returns the raw payload slice for a `FLAT_PLAIN` (or empty) inode.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] when the layout is unsupported or out of bounds.
    pub fn read_inode_data(&self, inode: &ErofsInode) -> Result<&'a [u8], OciError> {
        if inode.size == 0 {
            return Ok(&[]);
        }
        let size = usize::try_from(inode.size)
            .map_err(|_| OciError::ErofsPack("inode size exceeds host usize".to_owned()))?;
        match inode.data_layout {
            EROFS_INODE_FLAT_PLAIN => {
                let start = usize::try_from(inode.raw_blkaddr)
                    .ok()
                    .and_then(|b| b.checked_mul(EROFS_BLOCK_SIZE))
                    .ok_or_else(|| {
                        OciError::ErofsPack("raw_blkaddr byte offset overflow".to_owned())
                    })?;
                let end = start
                    .checked_add(size)
                    .ok_or_else(|| OciError::ErofsPack("inode data range overflow".to_owned()))?;
                if end > self.data.len() {
                    return Err(OciError::ErofsPack(format!(
                        "inode nid={} data range {start}..{end} exceeds image len {}",
                        inode.nid,
                        self.data.len()
                    )));
                }
                Ok(&self.data[start..end])
            }
            EROFS_INODE_FLAT_INLINE => {
                // Single inline tail (< 1 block) directly after inode header + xattrs.
                if size >= EROFS_BLOCK_SIZE {
                    return Err(OciError::ErofsPack(
                        "multi-block FLAT_INLINE requires paged read".to_owned(),
                    ));
                }
                let inode_size = if inode.is_extended {
                    EROFS_INODE_EXTENDED_SIZE
                } else {
                    EROFS_INODE_COMPACT_SIZE
                };
                let xattr_bytes = if inode.xattr_icount == 0 {
                    0
                } else {
                    12_usize.saturating_add(usize::from(inode.xattr_icount.saturating_sub(1)) * 4)
                };
                let start = self
                    .inode_byte_offset(inode.nid)?
                    .checked_add(inode_size)
                    .and_then(|v| v.checked_add(xattr_bytes))
                    .ok_or_else(|| OciError::ErofsPack("inline data offset overflow".to_owned()))?;
                let end = start
                    .checked_add(size)
                    .ok_or_else(|| OciError::ErofsPack("inline data end overflow".to_owned()))?;
                if end > self.data.len() {
                    return Err(OciError::ErofsPack(
                        "FLAT_INLINE data exceeds image bounds".to_owned(),
                    ));
                }
                Ok(&self.data[start..end])
            }
            other => Err(OciError::ErofsPack(format!(
                "unsupported EROFS inode data layout {other} for raw slice read"
            ))),
        }
    }

    fn parse_dir_block_header(block: &[u8]) -> Result<(usize, usize), OciError> {
        if block.len() < EROFS_DIRENT_SIZE {
            return Err(OciError::ErofsPack(
                "truncated EROFS directory block".to_owned(),
            ));
        }
        let nameoff0 = usize::from(u16::from_le_bytes([block[8], block[9]]));
        if nameoff0 < EROFS_DIRENT_SIZE
            || !nameoff0.is_multiple_of(EROFS_DIRENT_SIZE)
            || nameoff0 > block.len()
        {
            return Err(OciError::ErofsPack(format!(
                "invalid EROFS dirent nameoff0={nameoff0} in block len {}",
                block.len()
            )));
        }
        Ok((nameoff0, nameoff0 / EROFS_DIRENT_SIZE))
    }

    fn parse_dir_slot(
        block: &[u8],
        nameoff0: usize,
        nslots: usize,
        index: usize,
    ) -> Result<ParsedDirSlot<'_>, OciError> {
        let hdr = index * EROFS_DIRENT_SIZE;
        let nid = u64::from_le_bytes(block[hdr..hdr + 8].try_into().unwrap_or([0; 8]));
        let start = usize::from(u16::from_le_bytes([block[hdr + 8], block[hdr + 9]]));
        let file_type = block[hdr + 10];
        let end = if index + 1 < nslots {
            let next_hdr = (index + 1) * EROFS_DIRENT_SIZE;
            usize::from(u16::from_le_bytes([
                block[next_hdr + 8],
                block[next_hdr + 9],
            ]))
        } else {
            block.len()
        };
        if start < nameoff0 || end < start || end > block.len() {
            return Err(OciError::ErofsPack(format!(
                "corrupt EROFS dirent name range {start}..{end} (block len {})",
                block.len()
            )));
        }
        let raw_name = &block[start..end];
        let trimmed_len = raw_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_name.len());
        if trimmed_len == 0 {
            return Err(OciError::ErofsPack(
                "empty EROFS directory entry name".to_owned(),
            ));
        }
        Ok((nid, file_type, &raw_name[..trimmed_len]))
    }

    fn parse_dir_block(block: &[u8]) -> Result<Vec<ParsedDirSlot<'_>>, OciError> {
        let (nameoff0, nslots) = Self::parse_dir_block_header(block)?;
        let mut entries = Vec::with_capacity(nslots);
        for i in 0..nslots {
            entries.push(Self::parse_dir_slot(block, nameoff0, nslots, i)?);
        }
        Ok(entries)
    }

    /// Reads all directory entries in `dir_inode` and validates strict
    /// lexicographical ordering across blocks.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] when `dir_inode` is not a directory or
    /// any directory block is malformed or unsorted.
    pub fn read_dir_entries(&self, dir_inode: &ErofsInode) -> Result<Vec<ErofsDirent>, OciError> {
        if !dir_inode.is_dir() {
            return Err(OciError::ErofsPack(format!(
                "inode nid={} is not a directory",
                dir_inode.nid
            )));
        }
        let raw = self.read_inode_data(dir_inode)?;
        let mut all = Vec::new();
        let mut prev_name: Option<&[u8]> = None;
        for chunk in raw.chunks(EROFS_BLOCK_SIZE) {
            for (nid, file_type, name) in Self::parse_dir_block(chunk)? {
                if let Some(prev) = prev_name
                    && name <= prev
                {
                    return Err(OciError::ErofsPack(
                        "EROFS directory entries are not strictly sorted".to_owned(),
                    ));
                }
                prev_name = Some(name);
                all.push(ErofsDirent {
                    nid,
                    file_type,
                    name: name.to_vec(),
                });
            }
        }
        Ok(all)
    }

    /// Zero-allocation O(log B + log S) binary search inside `dir_inode` returning
    /// `(nid, file_type)` directly from raw EROFS directory blocks (mirroring Linux
    /// kernel `fs/erofs/namei.c` and gVisor `pkg/erofs` `Inode.Lookup`).
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] if directory metadata is malformed.
    pub fn lookup_nid_in_dir(
        &self,
        dir_inode: &ErofsInode,
        target: &[u8],
    ) -> Result<Option<(u64, u8)>, OciError> {
        if !dir_inode.is_dir() {
            return Err(OciError::ErofsPack(format!(
                "inode nid={} is not a directory",
                dir_inode.nid
            )));
        }
        let raw = self.read_inode_data(dir_inode)?;
        let num_blocks = raw.len().div_ceil(EROFS_BLOCK_SIZE);
        if num_blocks == 0 {
            return Ok(None);
        }

        // Binary search across directory blocks using only slot 0 of each block.
        let mut lo = 0_usize;
        let mut hi = num_blocks;
        let mut candidate_blk = 0_usize;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let blk_start = mid * EROFS_BLOCK_SIZE;
            let blk_end = (blk_start + EROFS_BLOCK_SIZE).min(raw.len());
            let block = &raw[blk_start..blk_end];
            let (nameoff0, nslots) = Self::parse_dir_block_header(block)?;
            let (nid, file_type, first_name) = Self::parse_dir_slot(block, nameoff0, nslots, 0)?;
            match target.cmp(first_name) {
                std::cmp::Ordering::Less => {
                    hi = mid;
                }
                std::cmp::Ordering::Equal => {
                    return Ok(Some((nid, file_type)));
                }
                std::cmp::Ordering::Greater => {
                    candidate_blk = mid;
                    lo = mid + 1;
                }
            }
        }

        // Zero-allocation binary search within `candidate_blk`.
        let blk_start = candidate_blk * EROFS_BLOCK_SIZE;
        let blk_end = (blk_start + EROFS_BLOCK_SIZE).min(raw.len());
        let block = &raw[blk_start..blk_end];
        let (nameoff0, nslots) = Self::parse_dir_block_header(block)?;
        let mut slot_lo = 0_usize;
        let mut slot_hi = nslots;
        while slot_lo < slot_hi {
            let mid = slot_lo + (slot_hi - slot_lo) / 2;
            let (nid, file_type, name) = Self::parse_dir_slot(block, nameoff0, nslots, mid)?;
            match name.cmp(target) {
                std::cmp::Ordering::Less => slot_lo = mid + 1,
                std::cmp::Ordering::Greater => slot_hi = mid,
                std::cmp::Ordering::Equal => return Ok(Some((nid, file_type))),
            }
        }
        Ok(None)
    }

    /// Binary-searches `dir_inode` for an exact filename match (mirroring Linux
    /// kernel `fs/erofs/namei.c` and gVisor `pkg/erofs` `Inode.Lookup`).
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] if directory metadata is malformed.
    pub fn lookup_in_dir(
        &self,
        dir_inode: &ErofsInode,
        target: &[u8],
    ) -> Result<Option<ErofsDirent>, OciError> {
        Ok(self
            .lookup_nid_in_dir(dir_inode, target)?
            .map(|(nid, file_type)| ErofsDirent {
                nid,
                file_type,
                name: target.to_vec(),
            }))
    }

    /// Resolves an absolute or relative POSIX path from the root directory
    /// without following symlinks on the final component.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] if filesystem metadata is corrupt.
    pub fn lookup_path(&self, path: &str) -> Result<Option<ErofsInode>, OciError> {
        let mut current = self.read_inode(u64::from(self.sb.root_nid))?;
        for component in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
            if !current.is_dir() {
                return Ok(None);
            }
            let Some((nid, _)) = self.lookup_nid_in_dir(&current, component.as_bytes())? else {
                return Ok(None);
            };
            current = self.read_inode(nid)?;
        }
        Ok(Some(current))
    }

    /// Walks the entire reachable filesystem tree verifying superblock, inodes,
    /// dirent sorting, binary-search lookups, and payload bounds.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::ErofsPack`] on any structural corruption.
    pub fn verify_full_tree(&self) -> Result<ErofsVerifyReport, OciError> {
        let mut report = ErofsVerifyReport::default();
        let mut visited_dirs = BTreeSet::new();
        let mut stack = vec![u64::from(self.sb.root_nid)];

        while let Some(dir_nid) = stack.pop() {
            if !visited_dirs.insert(dir_nid) {
                continue;
            }
            let dir_inode = self.read_inode(dir_nid)?;
            if !dir_inode.is_dir() {
                return Err(OciError::ErofsPack(format!(
                    "expected directory at nid={dir_nid}"
                )));
            }
            report.directories += 1;
            let entries = self.read_dir_entries(&dir_inode)?;
            let mut has_dot = false;
            let mut has_dotdot = false;
            for entry in &entries {
                if entry.name == b"." {
                    has_dot = true;
                } else if entry.name == b".." {
                    has_dotdot = true;
                }
                // Verify binary search resolves every dirent identically.
                let found = self.lookup_in_dir(&dir_inode, &entry.name)?;
                if found.as_ref().map(|d| d.nid) != Some(entry.nid) {
                    return Err(OciError::ErofsPack(format!(
                        "binary search mismatch for entry {:?}",
                        String::from_utf8_lossy(&entry.name)
                    )));
                }
                if entry.name == b"." || entry.name == b".." {
                    continue;
                }
                let child = self.read_inode(entry.nid)?;
                if child.is_dir() {
                    stack.push(entry.nid);
                } else if child.is_file() {
                    let bytes = self.read_inode_data(&child)?;
                    report.regular_files += 1;
                    report.total_file_bytes =
                        report.total_file_bytes.saturating_add(bytes.len() as u64);
                } else if child.is_symlink() {
                    let _ = self.read_inode_data(&child)?;
                    report.symlinks += 1;
                } else {
                    report.special_files += 1;
                }
            }
            if !has_dot || !has_dotdot {
                return Err(OciError::ErofsPack(format!(
                    "directory nid={dir_nid} missing '.' or '..'"
                )));
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-oci-erofs-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn linux_erofs_crc32c_matches_upstream_kernel_preseed() {
        // Linux kernel `fs/erofs/super.c` precomputes crc32c(~0, magic + 4 zero bytes)
        // as `0x5045B54A`. Proving exact equality guarantees kernel mount checksum parity.
        let magic_and_zero_csum = [0xE2, 0xE1, 0xF5, 0xE0, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(linux_erofs_crc32c(&magic_and_zero_csum), 0x5045_B54A);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pure_rust_erofs_round_trips_nested_files_symlinks_multiblock_dirs_and_is_deterministic() {
        let base = temp_dir("roundtrip");
        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("usr/local/lib/python3.12")).expect("mkdir");
        fs::create_dir_all(rootfs.join("bin")).expect("mkdir");
        fs::create_dir_all(rootfs.join("many")).expect("mkdir");

        // Include names sorting BEFORE '.' (e.g. "-leading", "!bang") to exercise EROFS binary search!
        fs::write(rootfs.join("-leading.txt"), b"before-dot\n").expect("write");
        fs::write(rootfs.join("!bang.txt"), b"bang-first\n").expect("write");
        fs::write(rootfs.join("empty.dat"), b"").expect("write empty");
        let large_payload: Vec<u8> = (0..13_579_u32).map(|i| (i % 251) as u8).collect();
        fs::write(
            rootfs.join("usr/local/lib/python3.12/torch.py"),
            &large_payload,
        )
        .expect("write large");
        fs::write(rootfs.join("bin/sh"), b"#!/bin/sh\necho ok\n").expect("write sh");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(rootfs.join("bin/sh"), fs::Permissions::from_mode(0o755))
                .expect("chmod");
            std::os::unix::fs::symlink("/bin/sh", rootfs.join("bin/ash")).expect("symlink");
        }

        // Create 260 files in `many/` to span multiple 4 KiB directory blocks AND
        // >46 inodes spanning multiple metadata blocks!
        for i in 0..260_u32 {
            fs::write(
                rootfs
                    .join("many")
                    .join(format!("module_{i:04}_payload.py")),
                format!("MODULE_ID = {i}\n"),
            )
            .expect("write many");
        }

        let out_a = base.join("a.erofs");
        let out_b = base.join("b.erofs");
        let res_a =
            pack_erofs_rootfs(&rootfs, &out_a, &ErofsPackOptions::default()).expect("pack a");
        let res_b =
            pack_erofs_rootfs(&rootfs, &out_b, &ErofsPackOptions::default()).expect("pack b");

        assert!(!res_a.used_mkfs_erofs);
        assert_eq!(
            res_a.sha256, res_b.sha256,
            "EROFS pack must be deterministic"
        );
        assert_eq!(
            fs::read(&out_a).expect("read a"),
            fs::read(&out_b).expect("read b"),
            "EROFS images must be bit-for-bit identical for CAS dedup"
        );
        assert!(is_erofs_image_file(&out_a).expect("magic check"));
        assert_eq!(res_a.size_bytes % (EROFS_BLOCK_SIZE as u64), 0);

        // Parse & structurally verify entire image.
        let bytes = fs::read(&out_a).expect("read erofs");
        let reader = ErofsImageReader::from_bytes(&bytes).expect("parse erofs");
        assert_eq!(reader.superblock().magic, EROFS_SUPER_MAGIC_V1);
        assert_eq!(reader.superblock().blkszbits, EROFS_BLKSZBITS);
        assert_eq!(reader.superblock().root_nid, EROFS_ROOT_NID);
        assert_eq!(reader.superblock().volume_name, "mabox-root");

        let report = reader.verify_full_tree().expect("verify full tree");
        assert!(report.directories >= 6);
        assert_eq!(report.regular_files, 265);
        #[cfg(unix)]
        assert_eq!(report.symlinks, 1);

        // Verify lookups & exact file contents.
        let lead = reader
            .lookup_path("/-leading.txt")
            .expect("lookup")
            .expect("exists");
        assert_eq!(
            reader.read_inode_data(&lead).expect("read"),
            b"before-dot\n"
        );
        let bang = reader
            .lookup_path("/!bang.txt")
            .expect("lookup")
            .expect("exists");
        assert_eq!(
            reader.read_inode_data(&bang).expect("read"),
            b"bang-first\n"
        );

        let empty = reader
            .lookup_path("/empty.dat")
            .expect("lookup")
            .expect("exists");
        assert_eq!(empty.size, 0);
        assert_eq!(reader.read_inode_data(&empty).expect("read"), b"");

        let torch = reader
            .lookup_path("/usr/local/lib/python3.12/torch.py")
            .expect("lookup")
            .expect("exists");
        assert_eq!(reader.read_inode_data(&torch).expect("read"), large_payload);

        let mod_259 = reader
            .lookup_path("/many/module_0259_payload.py")
            .expect("lookup")
            .expect("exists");
        assert_eq!(
            reader.read_inode_data(&mod_259).expect("read"),
            b"MODULE_ID = 259\n"
        );
        assert!(
            reader
                .lookup_path("/many/does_not_exist.py")
                .expect("lookup missing")
                .is_none()
        );

        #[cfg(unix)]
        {
            let sh = reader.lookup_path("/bin/sh").expect("lookup").expect("sh");
            assert_eq!(sh.permissions(), 0o755);
            let link = reader
                .lookup_path("/bin/ash")
                .expect("lookup")
                .expect("ash");
            assert!(link.is_symlink());
            assert_eq!(reader.read_inode_data(&link).expect("readlink"), b"/bin/sh");
        }

        // Flipping 1 bit in block 0 MUST fail CRC32C verification fail-closed.
        let mut corrupted = bytes;
        corrupted[EROFS_SUPER_OFFSET + 20] ^= 0x01;
        assert!(ErofsImageReader::from_bytes(&corrupted).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn mkfs_erofs_hook_runs_with_deterministic_flags() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let base = temp_dir("mkfs-mock");
            let rootfs = base.join("rootfs");
            fs::create_dir_all(&rootfs).expect("mkdir");
            fs::write(rootfs.join("hello.txt"), b"hi\n").expect("write");

            let args_log = base.join("mkfs-args.txt");
            let mock_mkfs = base.join("mock-mkfs.erofs");
            let script = format!(
                "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$@\" > '{}'\n# Second-to-last arg is output image\nout=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  out=\"$prev\"\n  prev=\"$a\"\ndone\ndd if=/dev/zero of=\"$out\" bs=4096 count=1 2>/dev/null\n",
                args_log.display()
            );
            fs::write(&mock_mkfs, script).expect("write mock");
            fs::set_permissions(&mock_mkfs, fs::Permissions::from_mode(0o755)).expect("chmod");

            let out = base.join("out.erofs");
            let opts = ErofsPackOptions {
                compression: ErofsCompression::Zstd,
                mkfs_erofs_bin: Some(mock_mkfs),
                ..ErofsPackOptions::default()
            };
            let res = pack_erofs_rootfs(&rootfs, &out, &opts).expect("pack via mock mkfs");
            assert!(res.used_mkfs_erofs);
            assert!(out.is_file());
            let args = fs::read_to_string(&args_log).expect("read args");
            assert!(args.contains("-zzstd"));
            assert!(args.contains("-T"));
            assert!(args.contains("--all-root"));
            let _ = fs::remove_dir_all(&base);
        }
    }
}
