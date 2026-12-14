//! Pure-Rust, zero-`unsafe`, read-only `ext4` filesystem reader for ADR-014
//! `Dormant` whole-rootfs access.
//!
//! Reads files, metadata, directory listings, and symlinks directly from a
//! host-side `.ext4` rootfs image file without calling `mount(2)`, without
//! root privileges, without FUSE, and without ever mutating the underlying
//! disk image.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::path::{Component, Path};

const SUPERBLOCK_OFFSET: u64 = 1024;
const SUPERBLOCK_LEN: usize = 1024;
const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_ROOT_INO: u32 = 2;

const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;

const S_IFMT: u16 = 0xF000;
const S_IFDIR: u16 = 0x4000;
const S_IFREG: u16 = 0x8000;
const S_IFLNK: u16 = 0xA000;

const MAX_EXTENT_DEPTH: u16 = 5;
const MAX_EXTENT_TREE_NODES: usize = 4096;
const MAX_SYMLINK_DEPTH: usize = 40;
const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;
const MAX_DIR_BYTES: usize = 32 * 1024 * 1024;
const MAX_EXT4_READ_BYTES: u64 = 64 * 1024 * 1024;

/// Errors returned while reading an `ext4` image.
#[derive(Debug)]
pub enum Ext4Error {
    Io(io::Error),
    InvalidImage(String),
    InvalidPath(String),
    NotFound(String),
    NotADirectory(String),
    NotAFile(String),
    SymlinkLoop(String),
    Unsupported(String),
}

impl fmt::Display for Ext4Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(formatter, "ext4 I/O error: {err}"),
            Self::InvalidImage(msg) => write!(formatter, "invalid ext4 image: {msg}"),
            Self::InvalidPath(msg) => write!(formatter, "invalid ext4 path: {msg}"),
            Self::NotFound(path) => write!(formatter, "ext4 path not found: {path}"),
            Self::NotADirectory(path) => write!(formatter, "ext4 path is not a directory: {path}"),
            Self::NotAFile(path) => write!(formatter, "ext4 path is not a regular file: {path}"),
            Self::SymlinkLoop(path) => write!(formatter, "ext4 symlink loop resolving {path}"),
            Self::Unsupported(msg) => write!(formatter, "unsupported ext4 feature: {msg}"),
        }
    }
}

impl std::error::Error for Ext4Error {}

impl From<io::Error> for Ext4Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Metadata for an inode inside an `ext4` filesystem image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ext4Stat {
    pub inode: u32,
    pub mode: u32,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub size_bytes: u64,
}

/// Directory entry inside an `ext4` filesystem image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ext4DirEntry {
    pub name: String,
    pub inode: u32,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
    pub size_bytes: u64,
    pub mode: u32,
}

/// File payload returned by [`Ext4Reader::read_file`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ext4FileData {
    pub data: Vec<u8>,
    pub truncated: bool,
}

/// Ranged file payload returned by [`Ext4Reader::read_file_range`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ext4RangeFileData {
    pub data: Vec<u8>,
    pub truncated: bool,
    pub total_size_bytes: u64,
}

#[derive(Clone, Debug)]
struct Superblock {
    inodes_count: u32,
    blocks_count: u64,
    block_size: u64,
    inodes_per_group: u32,
    inode_size: u16,
    desc_size: u16,
    is_64bit: bool,
}

#[derive(Clone, Debug)]
struct Inode {
    ino: u32,
    mode: u16,
    size: u64,
    blocks_lo: u32,
    flags: u32,
    block_data: [u8; 60],
}

impl Inode {
    fn file_type(&self) -> u16 {
        self.mode & S_IFMT
    }

    fn is_dir(&self) -> bool {
        self.file_type() == S_IFDIR
    }

    fn is_file(&self) -> bool {
        self.file_type() == S_IFREG
    }

    fn is_symlink(&self) -> bool {
        self.file_type() == S_IFLNK
    }

    fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    fn stat(&self) -> Ext4Stat {
        Ext4Stat {
            inode: self.ino,
            mode: u32::from(self.mode),
            is_dir: self.is_dir(),
            is_file: self.is_file(),
            is_symlink: self.is_symlink(),
            size_bytes: if self.is_file() || self.is_symlink() {
                self.size
            } else {
                0
            },
        }
    }
}

/// Statistics returned by [`Ext4Reader::export_to_tar`] and [`Ext4Reader::extract_to_dir`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ext4ExportStats {
    pub dirs: u64,
    pub files: u64,
    pub symlinks: u64,
    pub file_bytes: u64,
}

/// Returns `true` when `path` contains a valid `ext4` superblock magic (`0xEF53`)
/// at offset `1024 + 0x38`. Pure read-only check; never mounts the image.
///
/// # Errors
///
/// Returns an I/O error if `path` cannot be opened or read.
pub fn is_ext4_image_file(path: &Path) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len < SUPERBLOCK_OFFSET + 0x3A {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(SUPERBLOCK_OFFSET + 0x38))?;
    let mut magic_bytes = [0_u8; 2];
    file.read_exact(&mut magic_bytes)?;
    Ok(u16::from_le_bytes(magic_bytes) == EXT4_SUPER_MAGIC)
}

/// Streaming `Read` adapter over a single `ext4` regular-file inode in `256 KiB`
/// chunks so large files export into `tar` / `mkfs.erofs --tar=f` with constant RAM.
struct Ext4InodeChunkReader<'a> {
    reader: &'a mut Ext4Reader,
    inode: Inode,
    offset: u64,
    buf: std::collections::VecDeque<u8>,
}

impl<'a> Ext4InodeChunkReader<'a> {
    const CHUNK_BYTES: u64 = 256 * 1024;

    fn new(reader: &'a mut Ext4Reader, inode: Inode) -> Self {
        Self {
            reader,
            inode,
            offset: 0,
            buf: std::collections::VecDeque::new(),
        }
    }
}

impl Read for Ext4InodeChunkReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf.is_empty() {
            if self.offset >= self.inode.size {
                return Ok(0);
            }
            let remaining = self.inode.size.saturating_sub(self.offset);
            let to_read = remaining.min(Self::CHUNK_BYTES);
            let chunk = self
                .reader
                .read_inode_data_range(&self.inode, self.offset, to_read)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
            self.offset = self.offset.saturating_add(chunk.len() as u64);
            self.buf = chunk.into();
            if self.buf.is_empty() {
                return Ok(0);
            }
        }
        self.buf.read(out)
    }
}

fn should_skip_export_entry(depth: usize, name: &str) -> bool {
    depth == 0 && name == "lost+found"
}

const fn extract_perm_bits(mode: u16) -> u32 {
    (mode & 0o7777) as u32
}

fn validate_safe_export_name(name: &str) -> Result<(), Ext4Error> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.as_bytes().contains(&0)
    {
        return Err(Ext4Error::InvalidPath(format!(
            "unsafe ext4 directory entry name: {name:?}"
        )));
    }
    Ok(())
}

/// Pure-Rust read-only `ext4` image reader.
#[derive(Debug)]
pub struct Ext4Reader {
    file: File,
    file_len: u64,
    sb: Superblock,
    /// Memoized `group_idx -> inode_table_block` parsed from the Group
    /// Descriptor Table (GDT) so repeated inode lookups avoid re-reading GDT.
    group_inode_table_cache: HashMap<u32, u64>,
    /// Total positioned read operations issued against the underlying image file.
    read_ops: u64,
}

impl Ext4Reader {
    /// Opens an `ext4` filesystem image in strictly read-only mode and
    /// validates its superblock.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] when the file cannot be opened or does not
    /// contain a valid `ext4` superblock.
    pub fn open(path: &Path) -> Result<Self, Ext4Error> {
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < SUPERBLOCK_OFFSET + u64::try_from(SUPERBLOCK_LEN).unwrap_or(1024) {
            return Err(Ext4Error::InvalidImage(
                "file is smaller than ext4 superblock".to_owned(),
            ));
        }
        let mut raw = [0_u8; SUPERBLOCK_LEN];
        file.seek(SeekFrom::Start(SUPERBLOCK_OFFSET))?;
        file.read_exact(&mut raw)?;

        let magic = read_u16_le(&raw, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(Ext4Error::InvalidImage(format!(
                "bad superblock magic 0x{magic:04x} (expected 0x{EXT4_SUPER_MAGIC:04x})"
            )));
        }

        let inodes_count = read_u32_le(&raw, 0x00);
        let blocks_lo = read_u32_le(&raw, 0x04);
        let log_block_size = read_u32_le(&raw, 0x18);
        if log_block_size > 6 {
            return Err(Ext4Error::InvalidImage(format!(
                "unsupported log_block_size {log_block_size}"
            )));
        }
        let block_size = 1024_u64 << log_block_size;
        let blocks_per_group = read_u32_le(&raw, 0x20);
        let inodes_per_group = read_u32_le(&raw, 0x28);
        if inodes_count == 0 || blocks_per_group == 0 || inodes_per_group == 0 {
            return Err(Ext4Error::InvalidImage(
                "zero inode or block group geometry".to_owned(),
            ));
        }

        let rev_level = read_u32_le(&raw, 0x4C);
        let inode_size = if rev_level == 0 {
            128
        } else {
            let sz = read_u16_le(&raw, 0x58);
            if sz < 128 { 128 } else { sz }
        };
        let feature_incompat = read_u32_le(&raw, 0x60);
        let is_64bit = (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;
        let desc_size = if is_64bit {
            let sz = read_u16_le(&raw, 0xFE);
            if sz >= 64 { sz } else { 32 }
        } else {
            32
        };
        let blocks_hi = if is_64bit {
            read_u32_le(&raw, 0x150)
        } else {
            0
        };
        let blocks_count = (u64::from(blocks_hi) << 32) | u64::from(blocks_lo);

        Ok(Self {
            file,
            file_len,
            sb: Superblock {
                inodes_count,
                blocks_count,
                block_size,
                inodes_per_group,
                inode_size,
                desc_size,
                is_64bit,
            },
            group_inode_table_cache: HashMap::new(),
            read_ops: 0,
        })
    }

    /// Returns the filesystem block size in bytes.
    #[must_use]
    pub const fn block_size(&self) -> u64 {
        self.sb.block_size
    }

    /// Returns the total number of positioned reads issued against the image
    /// file since [`Self::open`] (useful for telemetry and tests).
    #[must_use]
    pub const fn read_op_count(&self) -> u64 {
        self.read_ops
    }

    /// Queries metadata for `path` (following symlinks confined inside the image).
    /// Returns `Ok(None)` when `path` does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] on malformed paths, symlink loops, or image corruption.
    pub fn stat(&mut self, path: &str) -> Result<Option<Ext4Stat>, Ext4Error> {
        match self.resolve_path(path, true) {
            Ok(inode) => Ok(Some(inode.stat())),
            Err(Ext4Error::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Queries metadata for `path` without following a trailing symlink.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] on malformed paths or image corruption.
    pub fn lstat(&mut self, path: &str) -> Result<Option<Ext4Stat>, Ext4Error> {
        match self.resolve_path(path, false) {
            Ok(inode) => Ok(Some(inode.stat())),
            Err(Ext4Error::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Reads the regular file at `path` (clamping to `max_bytes` when provided).
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] when `path` does not exist, is not a regular file,
    /// or cannot be read.
    pub fn read_file(
        &mut self,
        path: &str,
        max_bytes: Option<u64>,
    ) -> Result<Ext4FileData, Ext4Error> {
        let range = self.read_file_range(path, 0, max_bytes)?;
        Ok(Ext4FileData {
            data: range.data,
            truncated: range.truncated,
        })
    }

    /// Reads a byte range `[offset, offset + max_bytes)` from the regular file
    /// at `path` without loading preceding blocks into memory.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] when `path` does not exist, is not a regular file,
    /// or cannot be read.
    pub fn read_file_range(
        &mut self,
        path: &str,
        offset: u64,
        max_bytes: Option<u64>,
    ) -> Result<Ext4RangeFileData, Ext4Error> {
        let inode = self.resolve_path(path, true)?;
        if !inode.is_file() {
            return Err(Ext4Error::NotAFile(path.to_owned()));
        }
        let total_size_bytes = inode.size;
        if offset >= total_size_bytes {
            return Ok(Ext4RangeFileData {
                data: Vec::new(),
                truncated: false,
                total_size_bytes,
            });
        }
        let remaining = total_size_bytes - offset;
        let limit = max_bytes.unwrap_or(u64::MAX);
        let truncated = remaining > limit;
        let target_len = remaining.min(limit);
        let data = self.read_inode_data_range(&inode, offset, target_len)?;
        Ok(Ext4RangeFileData {
            data,
            truncated,
            total_size_bytes,
        })
    }

    /// Lists entries inside the directory at `path` sorted lexicographically by name.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] when `path` does not exist or is not a directory.
    pub fn list_dir(&mut self, path: &str) -> Result<Vec<Ext4DirEntry>, Ext4Error> {
        let dir_inode = self.resolve_path(path, true)?;
        if !dir_inode.is_dir() {
            return Err(Ext4Error::NotADirectory(path.to_owned()));
        }
        let raw_entries = self.read_dir_entries(&dir_inode)?;
        let mut out = Vec::with_capacity(raw_entries.len());
        for (name, child_ino) in raw_entries {
            let child = self.read_inode(child_ino)?;
            let stat = child.stat();
            out.push(Ext4DirEntry {
                name,
                inode: child_ino,
                is_dir: stat.is_dir,
                is_file: stat.is_file,
                is_symlink: stat.is_symlink,
                size_bytes: stat.size_bytes,
                mode: stat.mode,
            });
        }
        Ok(out)
    }

    /// Reads the link target string of a symlink at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] when `path` does not exist or is not a symlink.
    pub fn read_symlink(&mut self, path: &str) -> Result<String, Ext4Error> {
        let inode = self.resolve_path(path, false)?;
        if !inode.is_symlink() {
            return Err(Ext4Error::InvalidPath(format!(
                "path is not a symlink: {path}"
            )));
        }
        self.read_symlink_target(&inode)
    }

    /// Streams the entire `ext4` filesystem tree into a deterministic POSIX
    /// `tar` archive (zero `mount(2)`, zero KVM, constant RAM per file) suitable
    /// for direct piping into `mkfs.erofs --tar=f`.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] on corrupt inodes, directory cycles, unsafe entry
    /// names, or writer I/O failures.
    pub fn export_to_tar<W: Write>(&mut self, writer: W) -> Result<Ext4ExportStats, Ext4Error> {
        const MAX_EXPORT_DEPTH: usize = 128;
        let mut builder = tar::Builder::new(writer);
        builder.follow_symlinks(false);
        let mut visited_dirs = HashSet::new();
        let mut stats = Ext4ExportStats::default();
        let root_inode = self.read_inode(EXT4_ROOT_INO)?;
        self.export_dir_to_tar(
            &root_inode,
            "",
            0,
            MAX_EXPORT_DEPTH,
            &mut visited_dirs,
            &mut builder,
            &mut stats,
        )?;
        builder.finish()?;
        Ok(stats)
    }

    #[allow(clippy::too_many_arguments)]
    fn export_dir_to_tar<W: Write>(
        &mut self,
        dir_inode: &Inode,
        rel_prefix: &str,
        depth: usize,
        max_depth: usize,
        visited_dirs: &mut HashSet<u32>,
        builder: &mut tar::Builder<W>,
        stats: &mut Ext4ExportStats,
    ) -> Result<(), Ext4Error> {
        if depth > max_depth {
            return Err(Ext4Error::InvalidImage(format!(
                "ext4 directory depth exceeded limit {max_depth}"
            )));
        }
        if !visited_dirs.insert(dir_inode.ino) {
            return Err(Ext4Error::InvalidImage(format!(
                "ext4 directory cycle detected at inode {}",
                dir_inode.ino
            )));
        }

        let entries = self.read_dir_entries(dir_inode)?;
        for (name, child_ino) in entries {
            if should_skip_export_entry(depth, &name) {
                continue;
            }
            validate_safe_export_name(&name)?;
            let child_rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let child = self.read_inode(child_ino)?;
            let mode = extract_perm_bits(child.mode);

            if child.is_dir() {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Directory);
                header.set_mode(mode);
                header.set_uid(0);
                header.set_gid(0);
                header.set_size(0);
                header.set_mtime(0);
                header.set_cksum();
                builder.append_data(&mut header, &child_rel, io::empty())?;
                stats.dirs += 1;
                self.export_dir_to_tar(
                    &child,
                    &child_rel,
                    depth + 1,
                    max_depth,
                    visited_dirs,
                    builder,
                    stats,
                )?;
            } else if child.is_file() {
                let size = child.size;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(mode);
                header.set_uid(0);
                header.set_gid(0);
                header.set_size(size);
                header.set_mtime(0);
                header.set_cksum();
                let mut chunk_reader = Ext4InodeChunkReader::new(self, child).take(size);
                builder.append_data(&mut header, &child_rel, &mut chunk_reader)?;
                stats.files += 1;
                stats.file_bytes = stats.file_bytes.saturating_add(size);
            } else if child.is_symlink() {
                let target = self.read_symlink_target(&child)?;
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_mode(0o777);
                header.set_uid(0);
                header.set_gid(0);
                header.set_size(0);
                header.set_mtime(0);
                builder.append_link(&mut header, &child_rel, &target)?;
                stats.symlinks += 1;
            }
        }
        Ok(())
    }

    /// Extracts the `ext4` filesystem tree purely in userspace into `dest_dir`
    /// (zero `mount(2)`, zero KVM) for cross-platform pure-Rust EROFS packing
    /// on hosts where `mkfs.erofs --tar=f` is unavailable.
    ///
    /// # Errors
    ///
    /// Returns [`Ext4Error`] on corrupt images, unsafe entry names, or I/O errors.
    pub fn extract_to_dir(&mut self, dest_dir: &Path) -> Result<Ext4ExportStats, Ext4Error> {
        const MAX_EXPORT_DEPTH: usize = 128;
        fs::create_dir_all(dest_dir)?;
        let mut visited_dirs = HashSet::new();
        let mut stats = Ext4ExportStats::default();
        let root_inode = self.read_inode(EXT4_ROOT_INO)?;
        self.extract_dir_recursive(
            &root_inode,
            dest_dir,
            0,
            MAX_EXPORT_DEPTH,
            &mut visited_dirs,
            &mut stats,
        )?;
        Ok(stats)
    }

    fn extract_dir_recursive(
        &mut self,
        dir_inode: &Inode,
        dest_dir: &Path,
        depth: usize,
        max_depth: usize,
        visited_dirs: &mut HashSet<u32>,
        stats: &mut Ext4ExportStats,
    ) -> Result<(), Ext4Error> {
        if depth > max_depth {
            return Err(Ext4Error::InvalidImage(format!(
                "ext4 directory depth exceeded limit {max_depth}"
            )));
        }
        if !visited_dirs.insert(dir_inode.ino) {
            return Err(Ext4Error::InvalidImage(format!(
                "ext4 directory cycle detected at inode {}",
                dir_inode.ino
            )));
        }
        let entries = self.read_dir_entries(dir_inode)?;
        for (name, child_ino) in entries {
            if should_skip_export_entry(depth, &name) {
                continue;
            }
            validate_safe_export_name(&name)?;
            let target_path = dest_dir.join(&name);
            let child = self.read_inode(child_ino)?;
            let perm_bits = extract_perm_bits(child.mode);

            if child.is_dir() {
                fs::create_dir_all(&target_path)?;
                stats.dirs += 1;
                self.extract_dir_recursive(
                    &child,
                    &target_path,
                    depth + 1,
                    max_depth,
                    visited_dirs,
                    stats,
                )?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        fs::set_permissions(&target_path, fs::Permissions::from_mode(perm_bits));
                }
            } else if child.is_file() {
                let size = child.size;
                let mut out_file = File::create(&target_path)?;
                let mut chunk_reader = Ext4InodeChunkReader::new(self, child).take(size);
                io::copy(&mut chunk_reader, &mut out_file)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        fs::set_permissions(&target_path, fs::Permissions::from_mode(perm_bits));
                }
                stats.files += 1;
                stats.file_bytes = stats.file_bytes.saturating_add(size);
            } else if child.is_symlink() {
                let link_target = self.read_symlink_target(&child)?;
                let _ = fs::remove_file(&target_path);
                #[cfg(unix)]
                std::os::unix::fs::symlink(&link_target, &target_path)?;
                #[cfg(not(unix))]
                fs::write(&target_path, link_target.as_bytes())?;
                stats.symlinks += 1;
            }
        }
        Ok(())
    }

    fn resolve_path(&mut self, raw_path: &str, follow_final: bool) -> Result<Inode, Ext4Error> {
        if raw_path.is_empty() || !raw_path.starts_with('/') || raw_path.as_bytes().contains(&0) {
            return Err(Ext4Error::InvalidPath(format!(
                "ext4 path must be a clean absolute path: {raw_path:?}"
            )));
        }
        let mut queue: Vec<String> = split_clean_components(raw_path)?;
        let mut resolved_stack: Vec<(String, u32)> = Vec::new();
        let mut current = self.read_inode(EXT4_ROOT_INO)?;
        let mut symlink_hops = 0_usize;

        while !queue.is_empty() {
            let comp = queue.remove(0);
            if comp == "." || comp.is_empty() {
                continue;
            }
            if comp == ".." {
                resolved_stack.pop();
                let parent_ino = resolved_stack.last().map_or(EXT4_ROOT_INO, |(_, ino)| *ino);
                current = self.read_inode(parent_ino)?;
                continue;
            }
            if !current.is_dir() {
                return Err(Ext4Error::NotADirectory(raw_path.to_owned()));
            }
            let entries = self.read_dir_entries(&current)?;
            let Some(&child_ino) = entries.get(&comp) else {
                return Err(Ext4Error::NotFound(raw_path.to_owned()));
            };
            let child = self.read_inode(child_ino)?;
            let is_last = queue.is_empty();
            if child.is_symlink() && (follow_final || !is_last) {
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_DEPTH {
                    return Err(Ext4Error::SymlinkLoop(raw_path.to_owned()));
                }
                let target = self.read_symlink_target(&child)?;
                let mut target_parts = split_clean_components(&target)?;
                if target.starts_with('/') {
                    resolved_stack.clear();
                    current = self.read_inode(EXT4_ROOT_INO)?;
                }
                target_parts.extend(queue);
                queue = target_parts;
            } else {
                resolved_stack.push((comp, child_ino));
                current = child;
            }
        }
        Ok(current)
    }

    fn read_symlink_target(&mut self, inode: &Inode) -> Result<String, Ext4Error> {
        if inode.size > MAX_SYMLINK_TARGET_BYTES {
            return Err(Ext4Error::InvalidImage(format!(
                "symlink target size {} exceeds maximum {} bytes",
                inode.size, MAX_SYMLINK_TARGET_BYTES
            )));
        }
        let len = usize::try_from(inode.size).map_err(|_| {
            Ext4Error::InvalidImage("symlink target size exceeds addressable memory".to_owned())
        })?;
        let bytes = if len <= 60 && (inode.blocks_lo == 0 || !inode.uses_extents()) {
            inode.block_data[..len].to_vec()
        } else {
            self.read_inode_data(inode, inode.size)?
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_inode(&mut self, ino: u32) -> Result<Inode, Ext4Error> {
        if ino == 0 || ino > self.sb.inodes_count {
            return Err(Ext4Error::InvalidImage(format!(
                "inode {ino} out of bounds (count={})",
                self.sb.inodes_count
            )));
        }
        let group = (ino - 1) / self.sb.inodes_per_group;
        let index_in_group = (ino - 1) % self.sb.inodes_per_group;
        let inode_table_block = self.read_group_inode_table_block(group)?;
        let inode_offset = inode_table_block
            .checked_mul(self.sb.block_size)
            .and_then(|base| {
                base.checked_add(u64::from(index_in_group) * u64::from(self.sb.inode_size))
            })
            .ok_or_else(|| Ext4Error::InvalidImage("inode offset overflow".to_owned()))?;

        let mut buf = [0_u8; 128];
        self.read_exact_at(inode_offset, &mut buf)?;

        let mode = read_u16_le(&buf, 0x00);
        let size_lo = read_u32_le(&buf, 0x04);
        let blocks_lo = read_u32_le(&buf, 0x1C);
        let flags = read_u32_le(&buf, 0x20);
        let size_high = if (mode & S_IFMT) == S_IFREG {
            read_u32_le(&buf, 0x6C)
        } else {
            0
        };
        let size = (u64::from(size_high) << 32) | u64::from(size_lo);
        let mut block_data = [0_u8; 60];
        block_data.copy_from_slice(&buf[0x28..0x64]);

        Ok(Inode {
            ino,
            mode,
            size,
            blocks_lo,
            flags,
            block_data,
        })
    }

    fn read_group_inode_table_block(&mut self, group: u32) -> Result<u64, Ext4Error> {
        if let Some(&cached) = self.group_inode_table_cache.get(&group) {
            return Ok(cached);
        }
        let gdt_offset = if self.sb.block_size == 1024 {
            2048
        } else {
            self.sb.block_size
        };
        let desc_offset = gdt_offset
            .checked_add(u64::from(group) * u64::from(self.sb.desc_size))
            .ok_or_else(|| {
                Ext4Error::InvalidImage("group descriptor offset overflow".to_owned())
            })?;
        let desc_len = usize::from(self.sb.desc_size);
        let mut stack_buf = [0_u8; 64];
        let mut heap_buf;
        let raw: &mut [u8] = if desc_len <= stack_buf.len() {
            &mut stack_buf[..desc_len]
        } else {
            heap_buf = vec![0_u8; desc_len];
            &mut heap_buf
        };
        self.read_exact_at(desc_offset, raw)?;

        let lo = read_u32_le(raw, 0x08);
        let hi = if self.sb.is_64bit && raw.len() >= 0x2C {
            read_u32_le(raw, 0x28)
        } else {
            0
        };
        let inode_table_block = (u64::from(hi) << 32) | u64::from(lo);
        self.group_inode_table_cache
            .insert(group, inode_table_block);
        Ok(inode_table_block)
    }

    fn read_dir_entries(&mut self, inode: &Inode) -> Result<BTreeMap<String, u32>, Ext4Error> {
        let dir_size = inode
            .size
            .min(u64::try_from(MAX_DIR_BYTES).unwrap_or(u64::MAX));
        let data = self.read_inode_data(inode, dir_size)?;
        let mut entries = BTreeMap::new();
        let mut offset = 0_usize;
        while offset + 8 <= data.len() {
            let child_ino = read_u32_le(&data, offset);
            let rec_len = usize::from(read_u16_le(&data, offset + 4));
            let name_len = usize::from(data[offset + 6]);
            if rec_len < 8 || offset + rec_len > data.len() {
                break;
            }
            if child_ino != 0 && name_len > 0 && offset + 8 + name_len <= offset + rec_len {
                let name =
                    String::from_utf8_lossy(&data[offset + 8..offset + 8 + name_len]).into_owned();
                if name != "." && name != ".." {
                    entries.insert(name, child_ino);
                }
            }
            offset += rec_len;
        }
        Ok(entries)
    }

    fn read_inode_data(&mut self, inode: &Inode, length: u64) -> Result<Vec<u8>, Ext4Error> {
        self.read_inode_data_range(inode, 0, length)
    }

    fn read_inode_data_range(
        &mut self,
        inode: &Inode,
        range_offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, Ext4Error> {
        if length > MAX_EXT4_READ_BYTES {
            return Err(Ext4Error::InvalidImage(format!(
                "requested ext4 read length {length} exceeds hard limit {MAX_EXT4_READ_BYTES}"
            )));
        }
        let target_len = usize::try_from(length).map_err(|_| {
            Ext4Error::InvalidImage("requested read length exceeds addressable memory".to_owned())
        })?;
        if target_len == 0 {
            return Ok(Vec::new());
        }
        let mut out = vec![0_u8; target_len];
        if inode.uses_extents() {
            let mut visited_nodes = 0_usize;
            self.read_extent_node(
                &inode.block_data,
                None,
                &mut visited_nodes,
                range_offset,
                &mut out,
            )?;
        } else {
            self.read_legacy_blocks(&inode.block_data, range_offset, &mut out)?;
        }
        Ok(out)
    }

    fn read_extent_node(
        &mut self,
        node_bytes: &[u8],
        expected_depth: Option<u16>,
        visited_nodes: &mut usize,
        range_offset: u64,
        out: &mut [u8],
    ) -> Result<(), Ext4Error> {
        *visited_nodes = visited_nodes.saturating_add(1);
        if *visited_nodes > MAX_EXTENT_TREE_NODES {
            return Err(Ext4Error::InvalidImage(format!(
                "ext4 extent tree exceeded node budget ({MAX_EXTENT_TREE_NODES})"
            )));
        }
        if node_bytes.len() < 12 {
            return Err(Ext4Error::InvalidImage(
                "corrupted ext4 extent tree header".to_owned(),
            ));
        }
        let magic = read_u16_le(node_bytes, 0);
        if magic != EXT4_EXTENT_MAGIC {
            return Err(Ext4Error::InvalidImage(format!(
                "bad extent header magic 0x{magic:04x}"
            )));
        }
        let entries = usize::from(read_u16_le(node_bytes, 2));
        let depth = read_u16_le(node_bytes, 6);
        if depth > MAX_EXTENT_DEPTH {
            return Err(Ext4Error::InvalidImage(format!(
                "ext4 extent tree depth {depth} exceeds maximum {MAX_EXTENT_DEPTH}"
            )));
        }
        if let Some(exp) = expected_depth
            && depth != exp
        {
            return Err(Ext4Error::InvalidImage(format!(
                "ext4 extent tree non-decreasing depth: expected {exp}, got {depth}"
            )));
        }
        let max_entries = (node_bytes.len() - 12) / 12;
        if entries > max_entries {
            return Err(Ext4Error::InvalidImage(
                "extent entry count exceeds node buffer".to_owned(),
            ));
        }

        if depth == 0 {
            for idx in 0..entries {
                let off = 12 + idx * 12;
                let logical_block = u64::from(read_u32_le(node_bytes, off));
                let raw_len = read_u16_le(node_bytes, off + 4);
                // Unwritten / preallocated extents have high bit set -> read as zeros.
                if raw_len > 32_768 {
                    continue;
                }
                let block_count = u64::from(raw_len);
                let start_hi = u64::from(read_u16_le(node_bytes, off + 6));
                let start_lo = u64::from(read_u32_le(node_bytes, off + 8));
                let phys_start = (start_hi << 32) | start_lo;
                self.copy_extent_into_buffer(
                    logical_block,
                    phys_start,
                    block_count,
                    range_offset,
                    out,
                )?;
            }
        } else {
            let block_len = usize::try_from(self.sb.block_size).unwrap_or(4096);
            let mut child_buf = vec![0_u8; block_len];
            let out_len_u64 = u64::try_from(out.len()).unwrap_or(u64::MAX);
            let range_end = range_offset.saturating_add(out_len_u64);
            let range_start_block = range_offset / self.sb.block_size;
            let range_end_block = range_end.div_ceil(self.sb.block_size);
            for idx in 0..entries {
                let off = 12 + idx * 12;
                let entry_start_block = u64::from(read_u32_le(node_bytes, off));
                if entry_start_block >= range_end_block {
                    continue;
                }
                if idx + 1 < entries {
                    let next_start_block = u64::from(read_u32_le(node_bytes, off + 12));
                    if next_start_block > entry_start_block && next_start_block <= range_start_block
                    {
                        continue;
                    }
                }
                let leaf_lo = u64::from(read_u32_le(node_bytes, off + 4));
                let leaf_hi = u64::from(read_u16_le(node_bytes, off + 8));
                let child_block = (leaf_hi << 32) | leaf_lo;
                let child_offset = self.checked_block_offset(child_block)?;
                self.read_exact_at(child_offset, &mut child_buf)?;
                self.read_extent_node(
                    &child_buf,
                    Some(depth - 1),
                    visited_nodes,
                    range_offset,
                    out,
                )?;
            }
        }
        Ok(())
    }

    fn copy_extent_into_buffer(
        &mut self,
        logical_block: u64,
        phys_start: u64,
        block_count: u64,
        range_offset: u64,
        out: &mut [u8],
    ) -> Result<(), Ext4Error> {
        if block_count == 0 || out.is_empty() {
            return Ok(());
        }
        let out_len_u64 = u64::try_from(out.len()).unwrap_or(u64::MAX);
        let range_end = range_offset.saturating_add(out_len_u64);
        let extent_start_byte = logical_block.saturating_mul(self.sb.block_size);
        let extent_end_byte = logical_block
            .saturating_add(block_count)
            .saturating_mul(self.sb.block_size);
        if extent_end_byte <= range_offset || extent_start_byte >= range_end {
            return Ok(());
        }
        let overlap_start = extent_start_byte.max(range_offset);
        let overlap_end = extent_end_byte.min(range_end);
        if overlap_end <= overlap_start {
            return Ok(());
        }
        let dst_start = usize::try_from(overlap_start - range_offset).unwrap_or(out.len());
        let total_len = usize::try_from(overlap_end - overlap_start).unwrap_or(0);
        if total_len == 0 || dst_start.saturating_add(total_len) > out.len() {
            return Ok(());
        }
        let rel_start_bytes = overlap_start - extent_start_byte;
        let first_rel = rel_start_bytes / self.sb.block_size;
        let in_block_offset = rel_start_bytes % self.sb.block_size;
        let last_rel = (overlap_end - 1 - extent_start_byte) / self.sb.block_size;
        let first_phys = phys_start
            .checked_add(first_rel)
            .ok_or_else(|| Ext4Error::InvalidImage("extent physical block overflow".to_owned()))?;
        let last_phys = phys_start
            .checked_add(last_rel)
            .ok_or_else(|| Ext4Error::InvalidImage("extent physical block overflow".to_owned()))?;
        let first_block_offset = self.checked_block_offset(first_phys)?;
        if last_phys != first_phys {
            let _ = self.checked_block_offset(last_phys)?;
        }
        let disk_offset = first_block_offset.saturating_add(in_block_offset);
        self.read_exact_at(disk_offset, &mut out[dst_start..dst_start + total_len])?;
        Ok(())
    }

    fn read_legacy_blocks(
        &mut self,
        block_data: &[u8; 60],
        range_offset: u64,
        out: &mut [u8],
    ) -> Result<(), Ext4Error> {
        let mut pointers = [0_u32; 15];
        for (i, slot) in pointers.iter_mut().enumerate() {
            *slot = read_u32_le(block_data, i * 4);
        }
        let out_len_u64 = u64::try_from(out.len()).unwrap_or(u64::MAX);
        let range_end = range_offset.saturating_add(out_len_u64);
        let start_block = range_offset / self.sb.block_size;
        let end_block = range_end.div_ceil(self.sb.block_size);
        let ptrs_per_block = self.sb.block_size / 4;

        let mut pending_run: Option<(u64, usize, usize)> = None;
        let flush_run = |reader: &mut Self,
                         run: &mut Option<(u64, usize, usize)>,
                         out: &mut [u8]|
         -> Result<(), Ext4Error> {
            if let Some((disk_off, dst_start, len)) = run.take() {
                reader.read_exact_at(disk_off, &mut out[dst_start..dst_start + len])?;
            }
            Ok(())
        };

        for logical_idx in start_block..end_block {
            let phys = if logical_idx < 12 {
                u64::from(pointers[usize::try_from(logical_idx).unwrap_or(0)])
            } else if logical_idx < 12 + ptrs_per_block {
                let ind = u64::from(pointers[12]);
                if ind == 0 {
                    0
                } else {
                    self.read_u32_entry_in_block(ind, logical_idx - 12)?
                }
            } else if logical_idx < 12 + ptrs_per_block + ptrs_per_block * ptrs_per_block {
                let dind = u64::from(pointers[13]);
                if dind == 0 {
                    0
                } else {
                    let rem = logical_idx - 12 - ptrs_per_block;
                    let outer = self.read_u32_entry_in_block(dind, rem / ptrs_per_block)?;
                    if outer == 0 {
                        0
                    } else {
                        self.read_u32_entry_in_block(outer, rem % ptrs_per_block)?
                    }
                }
            } else {
                return Err(Ext4Error::Unsupported(
                    "triple-indirect non-extent ext4 files are not supported".to_owned(),
                ));
            };
            if phys == 0 {
                flush_run(self, &mut pending_run, out)?;
                continue;
            }
            let block_start = logical_idx.saturating_mul(self.sb.block_size);
            let block_end = block_start.saturating_add(self.sb.block_size);
            let overlap_start = block_start.max(range_offset);
            let overlap_end = block_end.min(range_end);
            let in_block_offset = overlap_start - block_start;
            let dst_start = usize::try_from(overlap_start - range_offset).unwrap_or(out.len());
            let chunk_len = usize::try_from(overlap_end - overlap_start).unwrap_or(0);
            if chunk_len == 0 || dst_start + chunk_len > out.len() {
                flush_run(self, &mut pending_run, out)?;
                continue;
            }
            let disk_offset = self
                .checked_block_offset(phys)?
                .saturating_add(in_block_offset);
            if let Some((run_disk, run_dst, run_len)) = pending_run
                && run_disk.saturating_add(run_len as u64) == disk_offset
                && run_dst.saturating_add(run_len) == dst_start
            {
                pending_run = Some((run_disk, run_dst, run_len + chunk_len));
            } else {
                flush_run(self, &mut pending_run, out)?;
                pending_run = Some((disk_offset, dst_start, chunk_len));
            }
        }
        flush_run(self, &mut pending_run, out)?;
        Ok(())
    }

    fn read_u32_entry_in_block(&mut self, block: u64, index: u64) -> Result<u64, Ext4Error> {
        let base = self.checked_block_offset(block)?;
        let mut raw = [0_u8; 4];
        self.read_exact_at(base + index * 4, &mut raw)?;
        Ok(u64::from(u32::from_le_bytes(raw)))
    }

    fn checked_block_offset(&self, block: u64) -> Result<u64, Ext4Error> {
        if self.sb.blocks_count > 0 && block >= self.sb.blocks_count {
            return Err(Ext4Error::InvalidImage(format!(
                "block {block} exceeds superblock blocks_count {}",
                self.sb.blocks_count
            )));
        }
        let offset = block
            .checked_mul(self.sb.block_size)
            .ok_or_else(|| Ext4Error::InvalidImage("block offset overflow".to_owned()))?;
        if offset.saturating_add(self.sb.block_size) > self.file_len {
            return Err(Ext4Error::InvalidImage(format!(
                "block {block} extends past end of image"
            )));
        }
        Ok(offset)
    }

    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Ext4Error> {
        self.read_ops = self.read_ops.saturating_add(1);
        #[cfg(unix)]
        {
            self.file.read_exact_at(buf, offset)?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(buf)?;
            Ok(())
        }
    }
}

fn split_clean_components(raw: &str) -> Result<Vec<String>, Ext4Error> {
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => parts.push("..".to_owned()),
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::Prefix(_) => {
                return Err(Ext4Error::InvalidPath(format!(
                    "unsupported path prefix in {raw:?}"
                )));
            }
        }
    }
    Ok(parts)
}

fn read_u16_le(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

fn read_u32_le(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ])
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use std::fs;
    use std::path::Path;

    /// Writes a minimal, spec-valid 4 KiB-block ext4 image containing:
    /// - `/` (inode 2): `etc/`, `workspace/`, `link_to_readme` -> `/workspace/README.md`
    /// - `/etc` (inode 12): `os-release` (inode 13, `"NAME=MaboxExt4\n"`)
    /// - `/workspace` (inode 14): `README.md` (inode 15, multi-block 6000-byte extent file)
    #[allow(clippy::too_many_lines)]
    pub(crate) fn write_sample_ext4_image(path: &Path) {
        const BLOCK_SIZE: usize = 4096;
        const TOTAL_BLOCKS: usize = 32;
        const INODE_SIZE: usize = 256;
        const INODE_TABLE_BLOCK: usize = 3;

        let mut img = vec![0_u8; TOTAL_BLOCKS * BLOCK_SIZE];

        // --- Superblock at byte offset 1024 ---
        let sb = &mut img[1024..2048];
        put_u32(sb, 0x00, 64); // s_inodes_count
        put_u32(sb, 0x04, u32::try_from(TOTAL_BLOCKS).unwrap_or(32)); // s_blocks_count_lo
        put_u32(sb, 0x18, 2); // s_log_block_size (1024 << 2 = 4096)
        put_u32(sb, 0x20, u32::try_from(TOTAL_BLOCKS).unwrap_or(32)); // s_blocks_per_group
        put_u32(sb, 0x28, 64); // s_inodes_per_group
        put_u16(sb, 0x38, 0xEF53); // s_magic
        put_u32(sb, 0x4C, 1); // s_rev_level = EXT2_DYNAMIC_REV
        put_u16(sb, 0x58, u16::try_from(INODE_SIZE).unwrap_or(256)); // s_inode_size
        put_u32(sb, 0x60, 0x0042 | 0x0080); // FILETYPE | EXTENTS | 64BIT
        put_u16(sb, 0xFE, 64); // s_desc_size

        // --- Group Descriptor 0 at block 1 (offset 4096) ---
        let gd = &mut img[BLOCK_SIZE..BLOCK_SIZE + 64];
        put_u32(gd, 0x08, u32::try_from(INODE_TABLE_BLOCK).unwrap_or(3)); // bg_inode_table_lo

        // Helper to write an inode with a single leaf extent.
        let write_extent_inode =
            |img: &mut [u8], ino: usize, mode: u16, size: u64, start_block: u32, block_len: u16| {
                let off = INODE_TABLE_BLOCK * BLOCK_SIZE + (ino - 1) * INODE_SIZE;
                let node = &mut img[off..off + INODE_SIZE];
                put_u16(node, 0x00, mode);
                put_u32(node, 0x04, u32::try_from(size & 0xFFFF_FFFF).unwrap_or(0));
                put_u32(node, 0x1C, u32::from(block_len) * 8); // i_blocks (512-byte sectors)
                put_u32(node, 0x20, 0x0008_0000); // EXT4_EXTENTS_FL
                put_u32(node, 0x6C, u32::try_from(size >> 32).unwrap_or(0));
                // Extent header at 0x28: magic=0xF30A, entries=1, max=4, depth=0
                put_u16(node, 0x28, 0xF30A);
                put_u16(node, 0x2A, 1);
                put_u16(node, 0x2C, 4);
                put_u16(node, 0x2E, 0);
                // Extent 0 at 0x34: ee_block=0, ee_len, ee_start_hi=0, ee_start_lo
                put_u32(node, 0x34, 0);
                put_u16(node, 0x38, block_len);
                put_u16(node, 0x3A, 0);
                put_u32(node, 0x3C, start_block);
            };

        let write_dir_block = |img: &mut [u8], block: usize, entries: &[(u32, u8, &str)]| {
            let blk = &mut img[block * BLOCK_SIZE..(block + 1) * BLOCK_SIZE];
            let mut pos = 0_usize;
            for (idx, &(ino, ftype, name)) in entries.iter().enumerate() {
                let name_bytes = name.as_bytes();
                let is_last = idx + 1 == entries.len();
                let raw_len = (8 + name_bytes.len()).next_multiple_of(4);
                let rec_len = if is_last { BLOCK_SIZE - pos } else { raw_len };
                put_u32(blk, pos, ino);
                put_u16(blk, pos + 4, u16::try_from(rec_len).unwrap_or(8));
                blk[pos + 6] = u8::try_from(name_bytes.len()).unwrap_or(0);
                blk[pos + 7] = ftype;
                blk[pos + 8..pos + 8 + name_bytes.len()].copy_from_slice(name_bytes);
                pos += rec_len;
            }
        };

        // Block 10: `/` directory (inodes 12=etc, 14=workspace, 16=link_to_readme)
        write_extent_inode(&mut img, 2, 0x41ED, 4096, 10, 1);
        write_dir_block(
            &mut img,
            10,
            &[
                (2, 2, "."),
                (2, 2, ".."),
                (12, 2, "etc"),
                (14, 2, "workspace"),
                (16, 7, "link_to_readme"),
            ],
        );

        // Block 11: `/etc` directory (inode 13=os-release)
        write_extent_inode(&mut img, 12, 0x41ED, 4096, 11, 1);
        write_dir_block(
            &mut img,
            11,
            &[(12, 2, "."), (2, 2, ".."), (13, 1, "os-release")],
        );

        // Block 12: `/etc/os-release`
        let os_release = b"NAME=MaboxExt4\n";
        write_extent_inode(
            &mut img,
            13,
            0x81A4,
            u64::try_from(os_release.len()).unwrap_or(0),
            12,
            1,
        );
        img[12 * BLOCK_SIZE..12 * BLOCK_SIZE + os_release.len()].copy_from_slice(os_release);

        // Block 13: `/workspace` directory (inode 15=README.md)
        write_extent_inode(&mut img, 14, 0x41ED, 4096, 13, 1);
        write_dir_block(
            &mut img,
            13,
            &[(14, 2, "."), (2, 2, ".."), (15, 1, "README.md")],
        );

        // Blocks 14..16: `/workspace/README.md` (6000 bytes spanning 2 blocks)
        let mut readme = vec![b'M'; 6000];
        readme[0..11].copy_from_slice(b"HELLO-EXT4\n");
        readme[5995..6000].copy_from_slice(b"-END\n");
        write_extent_inode(&mut img, 15, 0x81A4, 6000, 14, 2);
        img[14 * BLOCK_SIZE..14 * BLOCK_SIZE + 6000].copy_from_slice(&readme);

        // Inode 16: fast inline symlink `/link_to_readme` -> `/workspace/README.md`
        let target = b"/workspace/README.md";
        let sym_off = INODE_TABLE_BLOCK * BLOCK_SIZE + (16 - 1) * INODE_SIZE;
        let sym = &mut img[sym_off..sym_off + INODE_SIZE];
        put_u16(sym, 0x00, 0xA1FF); // S_IFLNK | 0777
        put_u32(sym, 0x04, u32::try_from(target.len()).unwrap_or(0));
        put_u32(sym, 0x1C, 0); // i_blocks = 0 -> fast inline symlink
        sym[0x28..0x28 + target.len()].copy_from_slice(target);

        fs::write(path, img).expect("write sample ext4 image");
    }

    fn put_u16(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn ext4_reader_reads_dirs_multiblock_files_and_symlinks_without_mount() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let img_path = std::env::temp_dir().join(format!(
            "mabox-ext4-reader-{}-{stamp}.ext4",
            std::process::id()
        ));
        test_helpers::write_sample_ext4_image(&img_path);

        let mut reader = Ext4Reader::open(&img_path).expect("open ext4");
        assert_eq!(reader.block_size(), 4096);

        let root_entries = reader.list_dir("/").expect("list /");
        let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["etc", "link_to_readme", "workspace"]);

        let os_rel = reader.read_file("/etc/os-release", None).expect("read");
        assert_eq!(os_rel.data, b"NAME=MaboxExt4\n");
        assert!(!os_rel.truncated);

        // Multi-block file read + truncation limit.
        let readme = reader
            .read_file("/workspace/README.md", None)
            .expect("read multiblock");
        assert_eq!(readme.data.len(), 6000);
        assert!(readme.data.starts_with(b"HELLO-EXT4\n"));
        assert!(readme.data.ends_with(b"-END\n"));

        let short = reader
            .read_file("/workspace/README.md", Some(11))
            .expect("truncated read");
        assert_eq!(short.data, b"HELLO-EXT4\n");
        assert!(short.truncated);

        // Symlink resolution & lstat.
        let via_link = reader
            .read_file("/link_to_readme", Some(11))
            .expect("read through symlink");
        assert_eq!(via_link.data, b"HELLO-EXT4\n");
        let lstat = reader
            .lstat("/link_to_readme")
            .expect("lstat")
            .expect("exists");
        assert!(lstat.is_symlink);
        assert_eq!(
            reader.read_symlink("/link_to_readme").expect("readlink"),
            "/workspace/README.md"
        );

        assert!(reader.stat("/does/not/exist").expect("stat").is_none());
        let _ = std::fs::remove_file(&img_path);
    }

    #[test]
    fn ext4_reader_rejects_oversized_symlink_sparse_oom_and_malformed_extent_depth() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let img_path = std::env::temp_dir().join(format!(
            "mabox-ext4-bughunt-{}-{stamp}.ext4",
            std::process::id()
        ));
        test_helpers::write_sample_ext4_image(&img_path);

        let mut img = std::fs::read(&img_path).expect("read sample");
        let block_size = 4096_usize;
        let inode_table_off = 3 * block_size;
        let inode_size = 256_usize;

        // Bug #15a: set inode 16 (`/link_to_readme`) to a 16 MiB sparse extent symlink!
        // POSIX PATH_MAX is 4096; unfixed code blindly allocated 16 MiB and returned Ok(16 MiB)!
        let sym_off = inode_table_off + (16 - 1) * inode_size;
        let sym_size: u32 = 16 * 1024 * 1024;
        img[sym_off + 0x04..sym_off + 0x08].copy_from_slice(&sym_size.to_le_bytes());
        img[sym_off + 0x1C..sym_off + 0x20].copy_from_slice(&8_u32.to_le_bytes()); // non-inline
        img[sym_off + 0x20..sym_off + 0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
        img[sym_off + 0x28..sym_off + 0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        img[sym_off + 0x2A..sym_off + 0x2C].copy_from_slice(&0_u16.to_le_bytes()); // 0 extents (sparse)
        img[sym_off + 0x2C..sym_off + 0x2E].copy_from_slice(&4_u16.to_le_bytes());
        img[sym_off + 0x2E..sym_off + 0x30].copy_from_slice(&0_u16.to_le_bytes());

        // Bug #15c: craft inode 13 (`/etc/os-release`) with depth=1 pointing to block 12 whose
        // extent header ALSO claims depth=1 (non-decreasing depth cycle!) with 2 entries back to block 12.
        let file_off = inode_table_off + (13 - 1) * inode_size;
        img[file_off + 0x2E..file_off + 0x30].copy_from_slice(&1_u16.to_le_bytes()); // depth=1
        img[file_off + 0x34..file_off + 0x38].copy_from_slice(&0_u32.to_le_bytes()); // ei_block=0
        img[file_off + 0x38..file_off + 0x3C].copy_from_slice(&12_u32.to_le_bytes()); // ei_leaf_lo=12
        img[file_off + 0x3C..file_off + 0x3E].copy_from_slice(&0_u16.to_le_bytes()); // ei_leaf_hi=0

        let blk12 = 12 * block_size;
        img[blk12..blk12 + 2].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        img[blk12 + 2..blk12 + 4].copy_from_slice(&2_u16.to_le_bytes()); // 2 entries
        img[blk12 + 4..blk12 + 6].copy_from_slice(&4_u16.to_le_bytes());
        img[blk12 + 6..blk12 + 8].copy_from_slice(&1_u16.to_le_bytes()); // INVALID: child depth == parent depth (1)!
        for idx in 0..2_usize {
            let eoff = blk12 + 12 + idx * 12;
            img[eoff..eoff + 4].copy_from_slice(&0_u32.to_le_bytes());
            img[eoff + 4..eoff + 8].copy_from_slice(&12_u32.to_le_bytes());
            img[eoff + 8..eoff + 10].copy_from_slice(&0_u16.to_le_bytes());
        }

        std::fs::write(&img_path, &img).expect("write mutated ext4");
        let mut reader = Ext4Reader::open(&img_path).expect("open ext4");

        let sym_res = reader.read_symlink("/link_to_readme");
        assert!(
            matches!(sym_res, Err(Ext4Error::InvalidImage(_))),
            "Bug #15a: 16 MiB ext4 symlink target must be rejected before allocating, got len={:?}",
            sym_res.as_ref().map(String::len)
        );

        let ext_res = reader.read_file("/etc/os-release", Some(16));
        match ext_res {
            Err(Ext4Error::InvalidImage(msg)) if msg.contains("depth") => {}
            other => panic!(
                "Bug #15c: non-decreasing extent tree depth must fail immediately with depth error, got {other:?}"
            ),
        }

        let _ = std::fs::remove_file(&img_path);
    }

    #[test]
    fn extent_coalescing_and_gdt_cache_minimize_read_ops_and_preserve_unaligned_ranges() {
        let stamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let img_path = std::env::temp_dir().join(format!(
            "mabox-ext4-coalesce-{}-{stamp}.ext4",
            std::process::id()
        ));
        test_helpers::write_sample_ext4_image(&img_path);

        // Extend sample image to 320 blocks (1.25 MiB) and wire inode 13 (`/etc/os-release`)
        // to a single 256-block (1 MiB) contiguous extent starting at physical block 32.
        let block_size = 4096_usize;
        let mut img = std::fs::read(&img_path).expect("read sample");
        img.resize(320 * block_size, 0);
        // Update superblock blocks_count_lo at 1024 + 0x04 = 320.
        img[1024 + 0x04..1024 + 0x08].copy_from_slice(&320_u32.to_le_bytes());

        let file_len = 256 * block_size;
        let mut expected = vec![0_u8; file_len];
        for (i, b) in expected.iter_mut().enumerate() {
            *b = u8::try_from((i * 31 + 17) & 0xFF).expect("byte");
        }
        let phys_start_block = 32_usize;
        img[phys_start_block * block_size..phys_start_block * block_size + file_len]
            .copy_from_slice(&expected);

        let inode_table_off = 3 * block_size;
        let inode_size = 256_usize;
        let file_off = inode_table_off + (13 - 1) * inode_size;
        img[file_off + 0x04..file_off + 0x08]
            .copy_from_slice(&u32::try_from(file_len).expect("len").to_le_bytes());
        img[file_off + 0x20..file_off + 0x24].copy_from_slice(&EXT4_EXTENTS_FL.to_le_bytes());
        img[file_off + 0x28..file_off + 0x2A].copy_from_slice(&EXT4_EXTENT_MAGIC.to_le_bytes());
        img[file_off + 0x2A..file_off + 0x2C].copy_from_slice(&1_u16.to_le_bytes()); // 1 extent
        img[file_off + 0x2C..file_off + 0x2E].copy_from_slice(&4_u16.to_le_bytes());
        img[file_off + 0x2E..file_off + 0x30].copy_from_slice(&0_u16.to_le_bytes()); // depth=0
        img[file_off + 0x34..file_off + 0x38].copy_from_slice(&0_u32.to_le_bytes()); // ee_block=0
        img[file_off + 0x38..file_off + 0x3A].copy_from_slice(&256_u16.to_le_bytes()); // ee_len=256
        img[file_off + 0x3A..file_off + 0x3C].copy_from_slice(&0_u16.to_le_bytes()); // ee_start_hi=0
        img[file_off + 0x3C..file_off + 0x40]
            .copy_from_slice(&u32::try_from(phys_start_block).expect("blk").to_le_bytes());

        std::fs::write(&img_path, &img).expect("write extended ext4");

        let mut reader = Ext4Reader::open(&img_path).expect("open ext4");
        // Warm path lookup & GDT cache.
        let _ = reader.stat("/etc/os-release").expect("warm stat");
        let ops_before_full = reader.read_op_count();
        let full = reader
            .read_file("/etc/os-release", None)
            .expect("read 1MiB");
        let ops_for_full = reader.read_op_count() - ops_before_full;
        assert_eq!(full.data, expected);
        // 3 inode reads + 2 dir reads + 1 coalesced 1MiB extent read (vs >260 without coalescing).
        assert!(
            ops_for_full <= 10,
            "256-block contiguous extent must coalesce into 1 read op (total <= 10), got {ops_for_full}"
        );

        // Verify unaligned partial slice crossing multiple block boundaries.
        let slice = reader
            .read_file_range("/etc/os-release", 5000, Some(20_000))
            .expect("unaligned slice");
        assert_eq!(slice.data, expected[5000..25_000]);
        assert!(slice.truncated);

        // Verify GDT cache is populated and reused across repeated stats.
        assert_eq!(reader.group_inode_table_cache.len(), 1);
        let ops_before_stat = reader.read_op_count();
        let _ = reader.stat("/etc/os-release").expect("cached gdt stat");
        let ops_for_stat = reader.read_op_count() - ops_before_stat;
        // 3 inode reads (root, etc, os-release) + 2 dir reads (root, etc) = 5 ops (0 GDT reads!).
        assert_eq!(
            ops_for_stat, 5,
            "cached GDT should eliminate all GDT reads during path stat, got {ops_for_stat}"
        );

        let _ = std::fs::remove_file(&img_path);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ext4_reader_detects_magic_exports_deterministic_tar_and_extracts_userspace() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let img_path = std::env::temp_dir().join(format!(
            "mabox-ext4-export-{}-{stamp}.ext4",
            std::process::id()
        ));
        let non_ext4 =
            std::env::temp_dir().join(format!("mabox-ext4-non-{}-{stamp}.bin", std::process::id()));
        test_helpers::write_sample_ext4_image(&img_path);
        std::fs::write(&non_ext4, b"not-an-ext4-image").expect("write non-ext4");

        assert!(is_ext4_image_file(&img_path).expect("detect ext4"));
        assert!(!is_ext4_image_file(&non_ext4).expect("detect non-ext4"));

        // Deterministic tar export: two exports must be byte-for-byte identical.
        let mut tar_a = Vec::new();
        let mut r1 = Ext4Reader::open(&img_path).expect("open r1");
        let stats_a = r1.export_to_tar(&mut tar_a).expect("export tar a");
        let mut tar_b = Vec::new();
        let mut r2 = Ext4Reader::open(&img_path).expect("open r2");
        let stats_b = r2.export_to_tar(&mut tar_b).expect("export tar b");
        assert_eq!(stats_a, stats_b);
        assert_eq!(tar_a, tar_b);
        assert!(stats_a.dirs >= 2);
        assert!(stats_a.files >= 2);
        assert!(stats_a.symlinks >= 1);

        // Verify tar entries parse back cleanly with exact POSIX modes AND exact bytes.
        let mut archive = tar::Archive::new(std::io::Cursor::new(&tar_a));
        let mut paths = BTreeMap::new();
        let mut tar_contents: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for entry in archive.entries().expect("entries") {
            let mut entry = entry.expect("entry");
            let mode = entry.header().mode().expect("mode");
            let path = entry.path().expect("path").to_string_lossy().into_owned();
            if entry.header().entry_type().is_file() {
                let mut data = Vec::new();
                entry.read_to_end(&mut data).expect("read tar entry data");
                tar_contents.insert(path.clone(), data);
            }
            paths.insert(path, mode);
        }
        assert_eq!(paths.get("etc/os-release"), Some(&0o644));
        assert_eq!(paths.get("workspace/README.md"), Some(&0o644));
        assert_eq!(paths.get("etc"), Some(&0o755));
        assert!(paths.contains_key("link_to_readme"));
        let expected_os_release = r1
            .read_file("/etc/os-release", None)
            .expect("read /etc/os-release")
            .data;
        assert_ne!(expected_os_release.len(), 0);
        assert_eq!(
            tar_contents.get("etc/os-release"),
            Some(&expected_os_release)
        );

        // Exact boundary checks for `is_ext4_image_file`, chunk constant, safe names,
        // `lost+found` filtering, permission bits, and `max_depth` enforcement.
        assert_eq!(Ext4InodeChunkReader::CHUNK_BYTES, 262_144);
        assert!(should_skip_export_entry(0, "lost+found"));
        assert!(!should_skip_export_entry(1, "lost+found"));
        assert!(!should_skip_export_entry(0, "etc"));
        assert_eq!(extract_perm_bits(0x81A4), 0o644);
        assert_eq!(extract_perm_bits(0x41ED), 0o755);

        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(validate_safe_export_name(bad).is_err(), "reject {bad:?}");
        }
        assert!(validate_safe_export_name("valid-file.txt").is_ok());

        let exact_magic_len = usize::try_from(SUPERBLOCK_OFFSET + 0x3A).expect("usize");
        let exact_magic_path = std::env::temp_dir().join(format!(
            "mabox-ext4-exact-{}-{stamp}.bin",
            std::process::id()
        ));
        let mut exact_buf = vec![0_u8; exact_magic_len];
        let magic_off = usize::try_from(SUPERBLOCK_OFFSET + 0x38).expect("usize");
        exact_buf[magic_off..magic_off + 2].copy_from_slice(&EXT4_SUPER_MAGIC.to_le_bytes());
        std::fs::write(&exact_magic_path, &exact_buf).expect("write exact");
        assert!(is_ext4_image_file(&exact_magic_path).expect("exact len must be true"));
        let short_path = std::env::temp_dir().join(format!(
            "mabox-ext4-short-{}-{stamp}.bin",
            std::process::id()
        ));
        std::fs::write(&short_path, &exact_buf[..exact_magic_len - 1]).expect("write short");
        assert!(!is_ext4_image_file(&short_path).expect("short len must be false"));
        let _ = std::fs::remove_file(&exact_magic_path);
        let _ = std::fs::remove_file(&short_path);

        // Userspace extraction preserves files, modes, and symlinks with zero mount(2).
        let out_dir =
            std::env::temp_dir().join(format!("mabox-ext4-extract-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        let mut r3 = Ext4Reader::open(&img_path).expect("open r3");
        let ext_stats = r3.extract_to_dir(&out_dir).expect("extract_to_dir");
        assert_eq!(ext_stats, stats_a);
        assert!(out_dir.join("etc/os-release").is_file());
        assert_eq!(
            std::fs::read(out_dir.join("etc/os-release")).expect("read extracted os-release"),
            expected_os_release
        );
        assert!(out_dir.join("workspace/README.md").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(out_dir.join("etc/os-release"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o644);
            let dir_mode = std::fs::metadata(out_dir.join("etc"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o755);
        }
        assert!(
            std::fs::symlink_metadata(out_dir.join("link_to_readme"))
                .expect("lstat symlink")
                .file_type()
                .is_symlink()
        );

        // Depth-limit boundary checks on both tar export and dir extraction:
        // max_depth=0 must reject `/etc` (at depth 1), while max_depth=1 succeeds!
        let mut r_depth = Ext4Reader::open(&img_path).expect("open r_depth");
        let root_ino = r_depth.read_inode(EXT4_ROOT_INO).expect("root");
        let mut tar_builder = tar::Builder::new(Vec::new());
        assert!(
            r_depth
                .export_dir_to_tar(
                    &root_ino,
                    "",
                    0,
                    0,
                    &mut HashSet::new(),
                    &mut tar_builder,
                    &mut Ext4ExportStats::default(),
                )
                .is_err()
        );
        let mut tar_builder_ok = tar::Builder::new(Vec::new());
        assert!(
            r_depth
                .export_dir_to_tar(
                    &root_ino,
                    "",
                    0,
                    1,
                    &mut HashSet::new(),
                    &mut tar_builder_ok,
                    &mut Ext4ExportStats::default(),
                )
                .is_ok()
        );
        let depth_dir =
            std::env::temp_dir().join(format!("mabox-ext4-depth-{}-{stamp}", std::process::id()));
        let _ = std::fs::create_dir_all(&depth_dir);
        assert!(
            r_depth
                .extract_dir_recursive(
                    &root_ino,
                    &depth_dir,
                    0,
                    0,
                    &mut HashSet::new(),
                    &mut Ext4ExportStats::default(),
                )
                .is_err()
        );
        assert!(
            r_depth
                .extract_dir_recursive(
                    &root_ino,
                    &depth_dir,
                    0,
                    1,
                    &mut HashSet::new(),
                    &mut Ext4ExportStats::default(),
                )
                .is_ok()
        );
        let _ = std::fs::remove_dir_all(&depth_dir);

        let _ = std::fs::remove_dir_all(&out_dir);
        let _ = std::fs::remove_file(&img_path);
        let _ = std::fs::remove_file(&non_ext4);
    }
}
