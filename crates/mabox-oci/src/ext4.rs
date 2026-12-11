//! Unprivileged `ext4` rootfs image packer (`mke2fs -t ext4 -d <dir>`).

use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::OciError;

static EXT4_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

const MIB: u64 = 1024 * 1024;
const DEFAULT_MIN_SIZE_MIB: u32 = 256;
const DEFAULT_HEADROOM_MIB: u32 = 256;
const DEFAULT_MAX_SIZE_MIB: u32 = 65_536;
/// Fixed RFC-4122 deterministic filesystem UUID used when
/// [`Ext4PackOptions::deterministic`] is enabled (ADR-024 Phase 2).
pub const DETERMINISTIC_EXT4_UUID: &str = "54656d70-6c61-4765-9000-6d61626f7830";
/// Fixed ext4 directory `HTree` `hash_seed` UUID paired with
/// [`DETERMINISTIC_EXT4_UUID`].
pub const DETERMINISTIC_EXT4_HASH_SEED: &str = "48617368-5365-4564-9000-6d61626f7830";

/// Sizing and tool options for [`pack_ext4_rootfs`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ext4PackOptions {
    /// Optional explicit filesystem size in MiB. When `None`, the packer
    /// computes `max(min_size_mib, ceil(content_bytes * 1.35) + headroom_mib)`.
    pub size_mib: Option<u32>,
    /// Minimum filesystem size in MiB (default `256`).
    pub min_size_mib: u32,
    /// Extra writable headroom in MiB added on top of unpacked image size
    /// (default `256`).
    pub headroom_mib: u32,
    /// Maximum allowed filesystem size in MiB (default `65536` = 64 GiB).
    pub max_size_mib: u32,
    /// Volume label written to the ext4 superblock (default `"mabox-root"`).
    pub label: String,
    /// When `true` (default), fixes superblock UUID, `HTree` `hash_seed`,
    /// `root_owner=0:0`, and `E2FSPROGS_FAKE_TIME=0` so identical rootfs trees
    /// pack to bit-for-bit identical `ext4` CAS blobs (ADR-024 Phase 2).
    pub deterministic: bool,
    /// When `true` (default), disables the ext4 `jbd2` journal (`^has_journal`)
    /// so `CoW` build steps and checkpoints avoid 128 MiB journal ring-buffer
    /// write amplification (ADR-024 Phase 2).
    pub disable_journal: bool,
    /// Optional explicit path to `mke2fs`.
    pub mke2fs_bin: Option<PathBuf>,
}

impl Default for Ext4PackOptions {
    fn default() -> Self {
        Self {
            size_mib: None,
            min_size_mib: DEFAULT_MIN_SIZE_MIB,
            headroom_mib: DEFAULT_HEADROOM_MIB,
            max_size_mib: DEFAULT_MAX_SIZE_MIB,
            label: "mabox-root".to_owned(),
            deterministic: true,
            disable_journal: true,
            mke2fs_bin: None,
        }
    }
}

/// Output summary of [`pack_ext4_rootfs`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ext4PackResult {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub content_bytes: u64,
}

/// Computes total apparent regular-file bytes inside `dir` recursively.
///
/// # Errors
///
/// Returns [`OciError::Io`] when `dir` cannot be traversed.
pub fn dir_disk_usage_bytes(dir: &Path) -> Result<u64, OciError> {
    let mut total = 0_u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        for entry in fs::read_dir(&current)? {
            let entry = entry?;
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_dir() {
                // Account for directory metadata overhead (~4 KiB per dir).
                total = total.saturating_add(4096);
                stack.push(entry.path());
            } else if meta.file_type().is_file() {
                total = total.saturating_add(meta.len().max(4096));
            }
        }
    }
    Ok(total)
}

/// Locates `mke2fs` across `MABOX_MKE2FS_BIN`, `PATH`, and common Homebrew /
/// Linux sbin directories.
#[must_use]
pub fn find_mke2fs_bin() -> Option<PathBuf> {
    if let Some(raw) = env::var_os("MABOX_MKE2FS_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Some(p);
        }
    }
    let candidates = [
        "/sbin/mke2fs",
        "/usr/sbin/mke2fs",
        "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs",
        "/usr/local/opt/e2fsprogs/sbin/mke2fs",
    ];
    for candidate in candidates {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            for name in ["mke2fs", "mkfs.ext4"] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Computes the target `ext4` image size in MiB for a directory containing
/// `content_bytes` of data.
#[must_use]
pub fn compute_ext4_size_mib(content_bytes: u64, options: &Ext4PackOptions) -> u32 {
    if let Some(explicit) = options.size_mib {
        return explicit.clamp(64, options.max_size_mib.max(64));
    }
    // Reserve ~35% ext4 inode/journal/block overhead plus writable headroom.
    let inflated = content_bytes
        .saturating_mul(135)
        .saturating_div(100)
        .div_ceil(MIB);
    let with_headroom = inflated.saturating_add(u64::from(options.headroom_mib));
    let target = with_headroom.max(u64::from(options.min_size_mib));
    let clamped = target.min(u64::from(options.max_size_mib.max(64)));
    u32::try_from(clamped).unwrap_or(options.max_size_mib)
}

/// Packs `rootfs_dir` into an unprivileged `ext4` filesystem image at
/// `output_ext4`.
///
/// Supports either `mke2fs -t ext4 -d <dir>` or an optional custom executable
/// configured via `MABOX_EXT4_PACKER` (invoked as `<packer> <rootfs_dir>
/// <output_ext4> <size_mib>`).
///
/// # Errors
///
/// Returns [`OciError::Ext4Pack`] when `mke2fs` is unavailable or exits with a
/// non-zero status.
#[allow(clippy::too_many_lines)]
pub fn pack_ext4_rootfs(
    rootfs_dir: &Path,
    output_ext4: &Path,
    options: &Ext4PackOptions,
) -> Result<Ext4PackResult, OciError> {
    if !rootfs_dir.is_dir() {
        return Err(OciError::Ext4Pack(format!(
            "rootfs directory {} does not exist",
            rootfs_dir.display()
        )));
    }
    let content_bytes = dir_disk_usage_bytes(rootfs_dir)?;
    let size_mib = compute_ext4_size_mib(content_bytes, options);
    let size_bytes = u64::from(size_mib).saturating_mul(MIB);

    if let Some(parent) = output_ext4.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp_path = unique_ext4_temp_path(output_ext4);
    let _ = fs::remove_file(&temp_path);

    if let Some(custom) = env::var_os("MABOX_EXT4_PACKER").filter(|v| !v.is_empty()) {
        let output = Command::new(&custom)
            .arg(rootfs_dir)
            .arg(&temp_path)
            .arg(size_mib.to_string())
            .output()
            .map_err(|err| {
                let _ = fs::remove_file(&temp_path);
                OciError::Ext4Pack(format!(
                    "failed to invoke MABOX_EXT4_PACKER {}: {err}",
                    Path::new(&custom).display()
                ))
            })?;
        if !output.status.success() {
            let _ = fs::remove_file(&temp_path);
            return Err(OciError::Ext4Pack(format!(
                "MABOX_EXT4_PACKER failed ({:?}): {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let actual_len = fs::metadata(&temp_path)?.len();
        fs::rename(&temp_path, output_ext4)?;
        return Ok(Ext4PackResult {
            path: output_ext4.to_path_buf(),
            size_bytes: actual_len,
            content_bytes,
        });
    }

    let mke2fs = options
        .mke2fs_bin
        .clone()
        .or_else(find_mke2fs_bin)
        .ok_or_else(|| {
            OciError::Ext4Pack(
                "mke2fs (e2fsprogs) not found; install e2fsprogs (`apt install e2fsprogs` on Linux, `brew install e2fsprogs` on macOS) or set MABOX_MKE2FS_BIN / MABOX_EXT4_PACKER"
                    .to_owned(),
            )
        })?;

    // Create sparse target file sized to `size_bytes`.
    {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temp_path)?;
        file.set_len(size_bytes)?;
    }

    let mut cmd = build_mke2fs_command(&mke2fs, rootfs_dir, &temp_path, options);
    let output = cmd.output().map_err(|err| {
        let _ = fs::remove_file(&temp_path);
        OciError::Ext4Pack(format!("failed to run {}: {err}", mke2fs.display()))
    })?;

    if !output.status.success() {
        let _ = fs::remove_file(&temp_path);
        return Err(OciError::Ext4Pack(format!(
            "{} exited with {:?}: {}",
            mke2fs.display(),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    fs::rename(&temp_path, output_ext4)?;
    Ok(Ext4PackResult {
        path: output_ext4.to_path_buf(),
        size_bytes,
        content_bytes,
    })
}

fn build_mke2fs_command(
    mke2fs: &Path,
    rootfs_dir: &Path,
    target_path: &Path,
    options: &Ext4PackOptions,
) -> Command {
    let mut cmd = Command::new(mke2fs);
    cmd.arg("-t")
        .arg("ext4")
        .arg("-b")
        .arg("4096")
        .arg("-d")
        .arg(rootfs_dir)
        .arg("-L")
        .arg(&options.label);
    let features = if options.disable_journal {
        "^metadata_csum_seed,^has_journal"
    } else {
        "^metadata_csum_seed"
    };
    cmd.arg("-O").arg(features);
    if options.deterministic {
        cmd.arg("-U")
            .arg(DETERMINISTIC_EXT4_UUID)
            .arg("-E")
            .arg(format!(
                "hash_seed={DETERMINISTIC_EXT4_HASH_SEED},root_owner=0:0"
            ))
            .env("E2FSPROGS_FAKE_TIME", "0")
            .env("TZ", "UTC");
    }
    cmd.arg("-F").arg("-q").arg(target_path);
    cmd
}

fn unique_ext4_temp_path(output_ext4: &Path) -> PathBuf {
    let seq = EXT4_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = output_ext4.file_name().map_or_else(
        || "rootfs".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    output_ext4.with_file_name(format!(
        ".{file_name}.{}.{seq}.ext4.tmp",
        std::process::id()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_sizes_ext4_with_headroom_and_bounds() {
        let opts = Ext4PackOptions::default();
        assert_eq!(compute_ext4_size_mib(10 * MIB, &opts), 270);
        assert_eq!(compute_ext4_size_mib(1024 * MIB, &opts), 1639);

        let explicit = Ext4PackOptions {
            size_mib: Some(2048),
            ..Ext4PackOptions::default()
        };
        assert_eq!(compute_ext4_size_mib(10 * MIB, &explicit), 2048);
    }

    #[test]
    fn unique_ext4_temp_paths_do_not_collide() {
        let target = Path::new("/tmp/mabox-rootfs/rootfs.ext4");
        let a = unique_ext4_temp_path(target);
        let b = unique_ext4_temp_path(target);
        assert_ne!(a, b);
        assert_eq!(a.parent(), target.parent());
        assert_eq!(b.parent(), target.parent());
    }

    #[test]
    fn deterministic_mke2fs_command_fixes_uuid_hash_seed_fake_time_and_disables_journal() {
        let opts = Ext4PackOptions::default();
        assert!(opts.deterministic);
        assert!(opts.disable_journal);
        let cmd = build_mke2fs_command(
            Path::new("/sbin/mke2fs"),
            Path::new("/tmp/rootfs"),
            Path::new("/tmp/out.ext4"),
            &opts,
        );
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"^metadata_csum_seed,^has_journal".to_owned()));
        assert!(args.contains(&DETERMINISTIC_EXT4_UUID.to_owned()));
        assert!(
            args.iter()
                .any(|a| a.contains(DETERMINISTIC_EXT4_HASH_SEED))
        );
        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&("E2FSPROGS_FAKE_TIME".to_owned(), Some("0".to_owned()))));
        assert!(envs.contains(&("TZ".to_owned(), Some("UTC".to_owned()))));
    }

    #[test]
    fn pack_ext4_rootfs_is_bit_for_bit_deterministic_when_mke2fs_is_installed() {
        let Some(mke2fs) = find_mke2fs_bin() else {
            return;
        };
        let base = std::env::temp_dir().join(format!(
            "mabox-oci-det-ext4-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let rootfs = base.join("rootfs");
        fs::create_dir_all(rootfs.join("app")).expect("mkdir rootfs");
        fs::write(rootfs.join("app/hello.txt"), b"deterministic-ext4-v2\n").expect("write file");

        let opts = Ext4PackOptions {
            size_mib: Some(64),
            mke2fs_bin: Some(mke2fs),
            ..Ext4PackOptions::default()
        };
        let img_a = base.join("a.ext4");
        let img_b = base.join("b.ext4");
        pack_ext4_rootfs(&rootfs, &img_a, &opts).expect("pack a");
        pack_ext4_rootfs(&rootfs, &img_b, &opts).expect("pack b");

        let bytes_a = fs::read(&img_a).expect("read a");
        let bytes_b = fs::read(&img_b).expect("read b");
        assert_eq!(bytes_a.len(), bytes_b.len());
        assert_eq!(
            bytes_a, bytes_b,
            "deterministic mke2fs packs of identical rootfs directories must be bit-for-bit identical"
        );
        let _ = fs::remove_dir_all(&base);
    }
}
