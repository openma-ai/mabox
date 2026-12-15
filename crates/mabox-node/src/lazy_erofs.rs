//! On-demand zero-KVM, zero-host-mount `L3 ext4 -> L1/L2 .erofs` lazy template
//! materializer with `singleflight` deduplication.
//!
//! When an L1 (`crun`) or L2 (`gVisor`) sandbox launches from an L3 template
//! whose `cas://<ext4_digest>` image has not yet materialized an `.erofs`
//! artifact (`policy.template_erofs_digest` is `None`):
//! 1. Checks in-memory + on-disk `ext4_digest -> erofs_digest` mapping cache.
//! 2. Deduplicates concurrent launches for the exact same `ext4_digest` via a
//!    `singleflight` barrier so N concurrent launches perform exactly ONE
//!    conversion and N-1 waiters reuse the resulting CAS `.erofs` digest.
//! 3. Converts the `ext4` image purely in userspace without calling `mount(2)`
//!    and without booting a KVM microVM:
//!    - Streaming fast path: pipes [`Ext4Reader::export_to_tar`] directly into
//!      `mkfs.erofs --tar=f` when `mkfs.erofs` supports `--tar=f` (zero
//!      intermediate disk unpack).
//!    - Cross-platform fallback: extracts via [`Ext4Reader::extract_to_dir`]
//!      into an RAII-cleaned scratch directory and builds a deterministic
//!      EROFS v1 image with [`mabox_oci::pack_erofs_rootfs`].
//! 4. Validates EROFS v1 magic, stores the `.erofs` blob in [`LayerStore`] CAS
//!    (local + remote OSS mirror), persists the local mapping, and invokes the
//!    optional backfill hook so the control plane records
//!    `TemplateRecord.artifacts_by_format["erofs"]`.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use mabox_oci::{
    ErofsCompression, ErofsPackOptions, find_mkfs_erofs_bin, is_erofs_image_file, pack_erofs_rootfs,
};
use mabox_storage::{Digest, Ext4ExportStats, Ext4Reader, LayerStore, is_ext4_image_file};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Result of lazily materializing an `.erofs` image from an L3 `.ext4` CAS blob.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LazyErofsResult {
    pub ext4_digest: Digest,
    pub erofs_digest: Digest,
    pub size_bytes: u64,
    pub cache_hit: bool,
    pub used_mkfs_tar_pipe: bool,
}

/// Callback invoked once a new `erofs_digest` is materialized so the control
/// plane can backfill `TemplateRecord.artifacts_by_format["erofs"]`.
pub type ErofsBackfillHook = Arc<dyn Fn(&Digest, &Digest) + Send + Sync>;

struct InFlightSlot {
    done: Mutex<Option<Result<LazyErofsResult, String>>>,
    cvar: Condvar,
}

impl InFlightSlot {
    fn new() -> Self {
        Self {
            done: Mutex::new(None),
            cvar: Condvar::new(),
        }
    }

    fn wait(&self) -> Result<LazyErofsResult, String> {
        let mut guard = self
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.is_none() {
            guard = self
                .cvar
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        guard
            .clone()
            .unwrap_or_else(|| Err("singleflight slot closed without result".to_owned()))
    }
}

/// Panic-safe RAII leader guard for an in-flight `singleflight` conversion.
/// Guarantees the `in_flight` map entry is cleared and waiting followers are
/// woken even if conversion panics or returns early.
struct InFlightLeader<'a> {
    in_flight: &'a Mutex<HashMap<String, Arc<InFlightSlot>>>,
    key: String,
    slot: Arc<InFlightSlot>,
}

impl InFlightLeader<'_> {
    fn complete(
        self,
        result: io::Result<LazyErofsResult>,
        backfill: Option<&ErofsBackfillHook>,
    ) -> io::Result<Option<LazyErofsResult>> {
        {
            let mut inflight = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inflight.remove(&self.key);
        }
        match result {
            Ok(converted) => {
                if let Some(hook) = backfill {
                    hook(&converted.ext4_digest, &converted.erofs_digest);
                }
                let mut guard = self
                    .slot
                    .done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(Ok(converted.clone()));
                self.slot.cvar.notify_all();
                Ok(Some(converted))
            }
            Err(err) => {
                let msg = err.to_string();
                let mut guard = self
                    .slot
                    .done
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *guard = Some(Err(msg));
                self.slot.cvar.notify_all();
                Err(err)
            }
        }
    }
}

impl Drop for InFlightLeader<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .slot
            .done
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            *guard = Some(Err("singleflight leader aborted".to_owned()));
            self.slot.cvar.notify_all();
            drop(guard);
            let mut inflight = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            inflight.remove(&self.key);
        }
    }
}

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Process-wide singleton `singleflight` coordinator shared across `crun` and
/// `gVisor` runtimes so concurrent L1/L2 cold starts of the same L3 `ext4`
/// template convert at most once per host.
#[derive(Default)]
pub struct LazyErofsCoordinator {
    mem_cache: Mutex<HashMap<String, Digest>>,
    in_flight: Mutex<HashMap<String, Arc<InFlightSlot>>>,
}

static GLOBAL_COORDINATOR: OnceLock<LazyErofsCoordinator> = OnceLock::new();

/// Returns the process-global [`LazyErofsCoordinator`].
#[must_use]
pub fn global_lazy_erofs_coordinator() -> &'static LazyErofsCoordinator {
    GLOBAL_COORDINATOR.get_or_init(LazyErofsCoordinator::default)
}

impl LazyErofsCoordinator {
    /// Creates an isolated coordinator (useful for deterministic concurrency tests).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ensures an EROFS v1 CAS artifact exists for `ext4_digest`, converting
    /// lazily on first demand with `singleflight` deduplication.
    ///
    /// Returns `Ok(None)` when the blob at `ext4_digest` is NOT an `ext4` image
    /// (for example, a legacy tar archive), letting callers continue their
    /// existing resolution path untouched.
    ///
    /// # Errors
    ///
    /// Returns an I/O or conversion error if `ext4_digest` is a valid `ext4`
    /// image that fails userspace conversion or CAS storage.
    pub fn ensure_erofs_for_cas_ext4(
        &self,
        storage: &LayerStore,
        work_dir: &Path,
        ext4_digest: &Digest,
        backfill: Option<&ErofsBackfillHook>,
    ) -> io::Result<Option<LazyErofsResult>> {
        let key = ext4_digest.as_str().to_owned();
        let map_dir = work_dir.join("lazy-erofs-map");

        // 1. Fast path: in-memory or persisted `ext4_digest -> erofs_digest` mapping.
        if let Some(cached_erofs) = self.lookup_cached_mapping(&key, &map_dir)
            && let Ok((blob_ref, blob_path)) = storage.ensure_blob_local(&cached_erofs)
            && is_erofs_image_file(&blob_path).unwrap_or(false)
        {
            return Ok(Some(LazyErofsResult {
                ext4_digest: ext4_digest.clone(),
                erofs_digest: cached_erofs,
                size_bytes: blob_ref.bytes,
                cache_hit: true,
                used_mkfs_tar_pipe: false,
            }));
        }

        // 2. Ensure source blob is local and probe `ext4` magic before entering singleflight.
        let (_src_ref, src_path) = storage
            .ensure_blob_local(ext4_digest)
            .map_err(|err| io::Error::other(format!("ensure ext4 blob local: {err}")))?;
        if !is_ext4_image_file(&src_path)? {
            return Ok(None);
        }

        // 3. Singleflight barrier per `ext4_digest`.
        let (slot, is_leader) = {
            let mut inflight = self
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = inflight.get(&key) {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(InFlightSlot::new());
                inflight.insert(key.clone(), Arc::clone(&created));
                (created, true)
            }
        };

        if !is_leader {
            let mut shared = slot.wait().map_err(io::Error::other)?;
            shared.cache_hit = true;
            return Ok(Some(shared));
        }

        // Leader executes conversion behind an RAII guard that ALWAYS clears
        // the singleflight slot and wakes followers even on unwind/panic.
        let leader = InFlightLeader {
            in_flight: &self.in_flight,
            key,
            slot,
        };
        let result = self.convert_and_persist(storage, work_dir, &map_dir, ext4_digest, &src_path);
        leader.complete(result, backfill)
    }

    fn lookup_cached_mapping(&self, key: &str, map_dir: &Path) -> Option<Digest> {
        if let Some(d) = self
            .mem_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .cloned()
        {
            return Some(d);
        }
        let disk_entry = map_dir.join(format!("{key}.erofs.digest"));
        let raw = fs::read_to_string(disk_entry).ok()?;
        let parsed = Digest::parse(raw.trim()).ok()?;
        self.mem_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), parsed.clone());
        Some(parsed)
    }

    fn store_cached_mapping(&self, key: &str, map_dir: &Path, erofs_digest: &Digest) {
        self.mem_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), erofs_digest.clone());
        if fs::create_dir_all(map_dir).is_ok() {
            let tmp = map_dir.join(format!(
                "{key}.tmp.{}",
                TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let final_path = map_dir.join(format!("{key}.erofs.digest"));
            if fs::write(&tmp, format!("{}\n", erofs_digest.as_str())).is_ok() {
                let _ = fs::rename(&tmp, &final_path);
            }
        }
    }

    fn convert_and_persist(
        &self,
        storage: &LayerStore,
        work_dir: &Path,
        map_dir: &Path,
        ext4_digest: &Digest,
        ext4_path: &Path,
    ) -> io::Result<LazyErofsResult> {
        let scratch_root = work_dir.join("lazy-erofs-tmp").join(format!(
            "conv-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&scratch_root)?;
        let _cleanup = ScopedTempDir(scratch_root.clone());
        let out_erofs = scratch_root.join("rootfs.erofs");

        let (used_mkfs_tar_pipe, _export_stats) =
            convert_ext4_file_to_erofs_userspace(ext4_path, &out_erofs, &scratch_root)?;

        if !is_erofs_image_file(&out_erofs).unwrap_or(false) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "converted lazy EROFS artifact failed EROFS v1 superblock verification",
            ));
        }

        let blob_ref = storage
            .put_file(&out_erofs)
            .map_err(|err| io::Error::other(format!("store lazy EROFS blob in CAS: {err}")))?;
        self.store_cached_mapping(ext4_digest.as_str(), map_dir, &blob_ref.digest);

        Ok(LazyErofsResult {
            ext4_digest: ext4_digest.clone(),
            erofs_digest: blob_ref.digest,
            size_bytes: blob_ref.bytes,
            cache_hit: false,
            used_mkfs_tar_pipe,
        })
    }
}

/// Converts `ext4_path` into a deterministic EROFS v1 image at `output_erofs`
/// purely in userspace (zero `mount(2)`, zero KVM).
///
/// Tries `mkfs.erofs --tar=f` streaming pipe first (zero intermediate disk
/// unpack) when `mkfs.erofs` is installed and supports `--tar=f`, otherwise
/// falls back transparently to pure-Rust `Ext4Reader::extract_to_dir` +
/// `mabox_oci::pack_erofs_rootfs`.
///
/// # Errors
///
/// Returns an I/O error if `ext4_path` cannot be parsed or EROFS packing fails.
pub fn convert_ext4_file_to_erofs_userspace(
    ext4_path: &Path,
    output_erofs: &Path,
    scratch_root: &Path,
) -> io::Result<(bool, Ext4ExportStats)> {
    // 1. Streaming zero-unpack fast path via `mkfs.erofs --tar=f` when available.
    if let Some(mkfs_bin) = find_mkfs_erofs_bin()
        && let Ok(stats) = try_stream_ext4_to_mkfs_erofs_tar(&mkfs_bin, ext4_path, output_erofs)
        && is_erofs_image_file(output_erofs).unwrap_or(false)
    {
        return Ok((true, stats));
    }

    // 2. Cross-platform pure-Rust fallback (zero external tools, zero mount(2)).
    let unpack_dir = scratch_root.join("rootfs");
    let mut reader = Ext4Reader::open(ext4_path)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let stats = reader
        .extract_to_dir(&unpack_dir)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let options = ErofsPackOptions {
        label: "mabox-root".to_owned(),
        compression: ErofsCompression::Uncompressed,
        prefer_mkfs_erofs: false,
        mkfs_erofs_bin: None,
        deterministic: true,
    };
    pack_erofs_rootfs(&unpack_dir, output_erofs, &options)
        .map_err(|err| io::Error::other(format!("pure-Rust EROFS pack failed: {err}")))?;
    Ok((false, stats))
}

fn try_stream_ext4_to_mkfs_erofs_tar(
    mkfs_bin: &Path,
    ext4_path: &Path,
    output_erofs: &Path,
) -> io::Result<Ext4ExportStats> {
    let _ = fs::remove_file(output_erofs);
    let mut child = Command::new(mkfs_bin)
        .arg("--tar=f")
        .arg("-b")
        .arg("4096")
        .arg("-T")
        .arg("0")
        .arg("-U")
        .arg("00000000-0000-0000-0000-000000000000")
        .arg("--all-root")
        .arg(output_erofs)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("mkfs.erofs stdin unavailable"))?;
    let mut reader = Ext4Reader::open(ext4_path)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let export_res = reader.export_to_tar(&mut stdin);
    drop(stdin);
    let exit_status = child.wait()?;
    let stats =
        export_res.map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    if !exit_status.success() {
        let _ = fs::remove_file(output_erofs);
        return Err(io::Error::other(format!(
            "mkfs.erofs --tar=f exited with {exit_status}"
        )));
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use mabox_oci::ErofsImageReader;

    /// Writes a minimal valid 4 KiB-block ext4 image containing `/etc/os-release`,
    /// `/workspace/README.md`, and symlink `/link_to_readme -> /workspace/README.md`.
    #[allow(clippy::cast_possible_truncation)]
    fn write_minimal_ext4_image(path: &Path) {
        const BS: usize = 4096;
        const INODE_SIZE: usize = 256;
        let mut img = vec![0_u8; 20 * BS];

        let sb = &mut img[1024..2048];
        sb[0x00..0x04].copy_from_slice(&64_u32.to_le_bytes()); // inodes_count
        sb[0x04..0x08].copy_from_slice(&20_u32.to_le_bytes()); // blocks_count
        sb[0x18..0x1C].copy_from_slice(&2_u32.to_le_bytes()); // log_block_size = 2 => 4096
        sb[0x20..0x24].copy_from_slice(&20_u32.to_le_bytes()); // blocks_per_group
        sb[0x28..0x2C].copy_from_slice(&64_u32.to_le_bytes()); // inodes_per_group
        sb[0x38..0x3A].copy_from_slice(&0xEF53_u16.to_le_bytes()); // magic
        sb[0x4C..0x50].copy_from_slice(&1_u32.to_le_bytes()); // rev_level
        sb[0x58..0x5A].copy_from_slice(&256_u16.to_le_bytes()); // inode_size

        // Group descriptor at block 1: inode table starts at block 3.
        img[BS + 0x08..BS + 0x0C].copy_from_slice(&3_u32.to_le_bytes());

        let write_inode = |buf: &mut [u8],
                           ino: usize,
                           mode: u16,
                           size: u32,
                           block: Option<u32>,
                           inline_symlink: Option<&[u8]>| {
            let off = 3 * BS + (ino - 1) * INODE_SIZE;
            buf[off..off + 2].copy_from_slice(&mode.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
            if let Some(target) = inline_symlink {
                buf[off + 0x28..off + 0x28 + target.len()].copy_from_slice(target);
            } else if let Some(blk) = block {
                // Single extent leaf pointing to `blk`, len=1
                buf[off + 0x20..off + 0x24].copy_from_slice(&0x0008_0000_u32.to_le_bytes());
                buf[off + 0x28..off + 0x2A].copy_from_slice(&0xF30A_u16.to_le_bytes());
                buf[off + 0x2A..off + 0x2C].copy_from_slice(&1_u16.to_le_bytes());
                buf[off + 0x2C..off + 0x2E].copy_from_slice(&4_u16.to_le_bytes());
                buf[off + 0x38..off + 0x3A].copy_from_slice(&1_u16.to_le_bytes());
                buf[off + 0x3C..off + 0x40].copy_from_slice(&blk.to_le_bytes());
            }
        };

        let write_dir_block = |buf: &mut [u8], blk: usize, entries: &[(u32, &str)]| {
            let mut pos = blk * BS;
            let end = (blk + 1) * BS;
            for (idx, &(ino, name)) in entries.iter().enumerate() {
                let is_last = idx + 1 == entries.len();
                let raw_len = (8 + name.len()).div_ceil(4) * 4;
                let rec_len = if is_last { end - pos } else { raw_len };
                buf[pos..pos + 4].copy_from_slice(&ino.to_le_bytes());
                buf[pos + 4..pos + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
                buf[pos + 6] = name.len() as u8;
                buf[pos + 8..pos + 8 + name.len()].copy_from_slice(name.as_bytes());
                pos += rec_len;
            }
        };

        let file_content = b"NAME=\"mabox-l3-template\"\n";
        let readme_content = b"hello from L3 ext4 converted lazily to L1/L2 erofs\n";
        let sym_target = b"/workspace/README.md";

        write_inode(&mut img, 2, 0x41ED, BS as u32, Some(8), None); // /
        write_inode(&mut img, 12, 0x41ED, BS as u32, Some(9), None); // /etc
        write_inode(
            &mut img,
            13,
            0x81A4,
            file_content.len() as u32,
            Some(10),
            None,
        ); // /etc/os-release
        write_inode(&mut img, 14, 0x41ED, BS as u32, Some(11), None); // /workspace
        write_inode(
            &mut img,
            15,
            0x81A4,
            readme_content.len() as u32,
            Some(12),
            None,
        ); // /workspace/README.md
        write_inode(
            &mut img,
            16,
            0xA1FF,
            sym_target.len() as u32,
            None,
            Some(sym_target),
        ); // /link_to_readme

        write_dir_block(
            &mut img,
            8,
            &[
                (2, "."),
                (2, ".."),
                (12, "etc"),
                (14, "workspace"),
                (16, "link_to_readme"),
            ],
        );
        write_dir_block(&mut img, 9, &[(12, "."), (2, ".."), (13, "os-release")]);
        write_dir_block(&mut img, 11, &[(14, "."), (2, ".."), (15, "README.md")]);
        img[10 * BS..10 * BS + file_content.len()].copy_from_slice(file_content);
        img[12 * BS..12 * BS + readme_content.len()].copy_from_slice(readme_content);

        fs::write(path, img).expect("write minimal ext4");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lazy_erofs_converts_l3_ext4_singleflight_dedups_and_backfills() {
        let base =
            std::env::temp_dir().join(format!("mabox-lazy-erofs-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("create base");

        let storage = Arc::new(LayerStore::new(base.join("cas")));
        let ext4_file = base.join("l3-template.ext4");
        write_minimal_ext4_image(&ext4_file);
        let ext4_blob = storage.put_file(&ext4_file).expect("put ext4 in CAS");

        let coord = Arc::new(LazyErofsCoordinator::new());
        let backfill_calls = Arc::new(AtomicUsize::new(0));
        let backfill_calls_clone = Arc::clone(&backfill_calls);
        let backfill: ErofsBackfillHook = Arc::new(move |_ext4_d, _erofs_d| {
            backfill_calls_clone.fetch_add(1, Ordering::Relaxed);
        });

        let work_dir = base.join("work");
        // Stampede 8 concurrent L1/L2 launches on the same L3 ext4 digest!
        let results: Vec<LazyErofsResult> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let c = Arc::clone(&coord);
                    let s = Arc::clone(&storage);
                    let wd = work_dir.clone();
                    let d = ext4_blob.digest.clone();
                    let bf = Arc::clone(&backfill);
                    scope.spawn(move || {
                        c.ensure_erofs_for_cas_ext4(&s, &wd, &d, Some(&bf))
                            .expect("ensure erofs")
                            .expect("must convert ext4")
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("join thread"))
                .collect()
        });

        // All 8 waiters must receive the exact same EROFS digest, and backfill fired EXACTLY ONCE.
        let erofs_digest = results[0].erofs_digest.clone();
        for r in &results {
            assert_eq!(r.erofs_digest, erofs_digest);
            assert!(r.size_bytes >= 4096);
        }
        assert_eq!(backfill_calls.load(Ordering::Relaxed), 1);

        // Verify the materialized CAS blob is a genuine, structurally valid EROFS v1 image
        // and that `/etc/os-release` and `/workspace/README.md` match byte-for-byte!
        let (_erofs_ref, erofs_path) = storage
            .ensure_blob_local(&erofs_digest)
            .expect("erofs blob in CAS");
        assert!(is_erofs_image_file(&erofs_path).expect("erofs magic"));
        let erofs_bytes = fs::read(&erofs_path).expect("read erofs");
        let erofs_reader = ErofsImageReader::from_bytes(&erofs_bytes).expect("parse EROFS v1");
        let verified = erofs_reader
            .verify_full_tree()
            .expect("verify EROFS v1 tree");
        assert!(verified.regular_files >= 2);
        assert!(verified.symlinks >= 1);
        let os_rel = erofs_reader
            .lookup_path("/etc/os-release")
            .expect("lookup")
            .expect("os-release exists");
        assert_eq!(
            erofs_reader.read_inode_data(&os_rel).expect("read"),
            b"NAME=\"mabox-l3-template\"\n"
        );
        let readme = erofs_reader
            .lookup_path("/workspace/README.md")
            .expect("lookup")
            .expect("README exists");
        assert_eq!(
            erofs_reader.read_inode_data(&readme).expect("read"),
            b"hello from L3 ext4 converted lazily to L1/L2 erofs\n"
        );

        // Fresh coordinator (simulating node restart) hits persisted disk map with 0 conversions.
        let fresh_coord = LazyErofsCoordinator::new();
        let hit = fresh_coord
            .ensure_erofs_for_cas_ext4(&storage, &work_dir, &ext4_blob.digest, Some(&backfill))
            .expect("disk cache hit")
            .expect("some");
        assert!(hit.cache_hit);
        assert_eq!(hit.erofs_digest, erofs_digest);
        assert_eq!(backfill_calls.load(Ordering::Relaxed), 1);

        // Non-ext4 blob returns Ok(None) cleanly without error.
        let plain_file = base.join("plain.tar");
        fs::write(&plain_file, b"plain-tar-placeholder").expect("write plain");
        let plain_blob = storage.put_file(&plain_file).expect("put plain");
        assert!(
            fresh_coord
                .ensure_erofs_for_cas_ext4(&storage, &work_dir, &plain_blob.digest, None)
                .expect("non-ext4 ok")
                .is_none()
        );

        // Verify RAII ScopedTempDir cleaned up all temporary conversion dirs under lazy-erofs-tmp.
        let leftover_tmp: Vec<_> = fs::read_dir(work_dir.join("lazy-erofs-tmp"))
            .expect("read lazy-erofs-tmp")
            .collect();
        assert_eq!(leftover_tmp.len(), 0);

        // Verify global singleton returns identical &'static pointer across calls.
        assert!(std::ptr::eq(
            global_lazy_erofs_coordinator(),
            global_lazy_erofs_coordinator()
        ));

        // Verify mkfs.erofs tar-pipe helper fails closed when binary does not exist.
        assert!(
            try_stream_ext4_to_mkfs_erofs_tar(
                Path::new("/nonexistent/mkfs.erofs"),
                &ext4_file,
                &base.join("nope.erofs"),
            )
            .is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ok_bin = base.join("fake-mkfs-ok.sh");
            fs::write(&ok_bin, "#!/bin/sh\ncat >/dev/null\nexit 0\n").expect("write ok bin");
            fs::set_permissions(&ok_bin, fs::Permissions::from_mode(0o755)).expect("chmod ok");
            let ok_stats = {
                let mut last_err = None;
                let mut res = None;
                for _ in 0..5 {
                    match try_stream_ext4_to_mkfs_erofs_tar(
                        &ok_bin,
                        &ext4_file,
                        &base.join("ok.erofs"),
                    ) {
                        Ok(stats) => {
                            res = Some(stats);
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::ExecutableFileBusy => {
                            last_err = Some(err);
                            std::thread::sleep(std::time::Duration::from_millis(20));
                        }
                        Err(err) => {
                            last_err = Some(err);
                            break;
                        }
                    }
                }
                res.unwrap_or_else(|| panic!("exit 0 must succeed: {last_err:?}"))
            };
            assert!(ok_stats.files >= 2);

            let fail_bin = base.join("fake-mkfs-fail.sh");
            fs::write(&fail_bin, "#!/bin/sh\ncat >/dev/null\nexit 1\n").expect("write fail bin");
            fs::set_permissions(&fail_bin, fs::Permissions::from_mode(0o755)).expect("chmod fail");
            assert!(
                try_stream_ext4_to_mkfs_erofs_tar(&fail_bin, &ext4_file, &base.join("fail.erofs"))
                    .is_err()
            );
        }

        // Verify RAII InFlightLeader::drop wakes waiters with an error and clears in_flight
        // if a leader drops without calling `complete` (e.g. unwind/panic).
        {
            let map: Mutex<HashMap<String, Arc<InFlightSlot>>> = Mutex::new(HashMap::new());
            let slot = Arc::new(InFlightSlot::new());
            map.lock()
                .unwrap()
                .insert("aborted-key".to_owned(), Arc::clone(&slot));
            let leader = InFlightLeader {
                in_flight: &map,
                key: "aborted-key".to_owned(),
                slot: Arc::clone(&slot),
            };
            drop(leader);
            assert!(
                slot.done
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(Result::is_err)
            );
            assert!(!map.lock().unwrap().contains_key("aborted-key"));
        }

        let _ = fs::remove_dir_all(&base);
    }
}
