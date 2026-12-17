//! Unified OCI rootfs materialization, `overlayfs` `CoW` layering, lazy
//! `mabox-vfs` OCI `lowerdir` integration (PR #66), static `mabox-pause`
//! discovery with ELF `PT_INTERP` safety checks, and portable `upperdir`
//! disk-only snapshots.
//!
//! Shared across `crun`, `gVisor`, and every future OCI container engine so
//! fixes and optimizations (such as static musl `mabox-pause` validation and
//! lazy OCI VFS lowerdirs) apply automatically everywhere.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_control::{MountKind, MountSpec, MountWriteMode, OciImageMountConfig};
use mabox_storage::{BlobRef, Digest, clone_file_cow};
use mabox_vfs::{PreparedHostVfsBind, SandboxVfsManager};
use serde::{Deserialize, Serialize};

use super::async_cas::AsyncCasWriteback;
use super::erofs_fscache::{ErofsBackingSource, SharedErofsLease, SharedErofsMountManager};

/// Returns `true` when `path` is a dynamically-linked Linux ELF64 executable
/// (contains a `PT_INTERP` program header such as `/lib64/ld-linux-x86-64.so.2`).
///
/// Dynamically-linked host binaries fail with `ENOENT` when bind-mounted into
/// musl (`alpine`), `distroless`, or `scratch` containers; static musl ELF
/// binaries (`statically linked` / `static-pie`) omit `PT_INTERP` and return `false`.
#[must_use]
pub fn is_dynamically_linked_linux_elf(path: &Path) -> bool {
    const PT_INTERP: u32 = 3;
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = vec![0_u8; 4096];
    let Ok(n) = io::Read::read(&mut file, &mut buf) else {
        return false;
    };
    let bytes = &buf[..n];
    // ELF64 little-endian magic check (`\x7fELF`, class=2 ELF64, data=1 LSB).
    if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return false;
    }
    let e_phoff = usize::try_from(u64::from_le_bytes(
        bytes[32..40].try_into().unwrap_or([0; 8]),
    ))
    .unwrap_or(usize::MAX);
    let e_phentsize = usize::from(u16::from_le_bytes([bytes[54], bytes[55]]));
    let e_phnum = usize::from(u16::from_le_bytes([bytes[56], bytes[57]]));
    if e_phentsize < 4 || e_phnum == 0 {
        return false;
    }
    for idx in 0..e_phnum {
        let Some(off) = e_phoff.checked_add(idx.saturating_mul(e_phentsize)) else {
            break;
        };
        if off + 4 > bytes.len() {
            break;
        }
        let p_type =
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        if p_type == PT_INTERP {
            return true;
        }
    }
    false
}

/// Discovers a usable static `mabox-pause` binary from `configured`,
/// `MABOX_PAUSE_BIN`, sibling binary directory, or standard install paths.
///
/// Any Linux binary containing `PT_INTERP` (dynamic glibc) is skipped unless
/// explicitly safe on the host, preventing container `ENOENT` failures inside
/// `alpine`/`scratch`/`distroless` rootfs trees.
#[must_use]
pub fn discover_static_pause_bin(configured: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(p) = configured {
        candidates.push(p.to_path_buf());
    }
    if let Some(raw) = env::var_os("MABOX_PAUSE_BIN").filter(|v| !v.is_empty()) {
        candidates.push(PathBuf::from(raw));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(name) = exe.file_name().and_then(|s| s.to_str())
        && matches!(name, "mabox-node-agent" | "mabox-daemon" | "mabox")
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("mabox-pause"));
    }
    for standard in [
        "/opt/mabox/artifacts/mabox-pause",
        "/usr/local/bin/mabox-pause",
        "/usr/bin/mabox-pause",
    ] {
        candidates.push(PathBuf::from(standard));
    }

    candidates
        .into_iter()
        .find(|candidate| candidate.is_file() && !is_dynamically_linked_linux_elf(candidate))
}

/// Materializes an isolated per-sandbox rootfs from `lower_dir` into
/// `merged_dir`, preferring Linux `overlayfs` (O(1) `CoW` mount) with automatic
/// fallback to a recursive `CoW` reflink copy (`clone_tree_cow`).
///
/// When `preseeded_upper_dir` is `Some(path)`, its contents are staged into the
/// overlay `upperdir` before mounting (used for portable disk-only snapshot
/// restores). Returns `Ok(true)` when `overlayfs` was mounted, or `Ok(false)`
/// when a direct `CoW` copy was used.
///
/// # Errors
///
/// Returns [`io::Error`] if creating directories or copying files fails.
pub fn materialize_overlay_or_cow(
    lower_dir: &Path,
    bundle_dir: &Path,
    merged_dir: &Path,
    prefer_overlayfs: bool,
    preseeded_upper_dir: Option<&Path>,
) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    if prefer_overlayfs {
        let upper_dir = bundle_dir.join("upper");
        let work_dir = bundle_dir.join("work");
        fs::create_dir_all(&upper_dir)?;
        fs::create_dir_all(&work_dir)?;
        if let Some(seed) = preseeded_upper_dir
            && seed.is_dir()
            && seed != upper_dir
        {
            clone_tree_cow(seed, &upper_dir)?;
        }
        let opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            lower_dir.display(),
            upper_dir.display(),
            work_dir.display()
        );
        if nix::mount::mount(
            Some("overlay"),
            merged_dir,
            Some("overlay"),
            nix::mount::MsFlags::empty(),
            Some(opts.as_str()),
        )
        .is_ok()
        {
            return Ok(true);
        }
        let _ = fs::remove_dir_all(&upper_dir);
        let _ = fs::remove_dir_all(&work_dir);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (bundle_dir, prefer_overlayfs);

    clone_tree_cow(lower_dir, merged_dir)?;
    if let Some(seed) = preseeded_upper_dir
        && seed.is_dir()
    {
        clone_tree_cow(seed, merged_dir)?;
    }
    Ok(false)
}

/// Lazily unmounts a Linux `overlayfs` mount at `merged_dir` (no-op on non-Linux
/// or when not mounted).
pub fn unmount_overlay_if_mounted(merged_dir: &Path) {
    #[cfg(target_os = "linux")]
    {
        if merged_dir.exists() {
            let _ = nix::mount::umount2(merged_dir, nix::mount::MntFlags::MNT_DETACH);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = merged_dir;
}

/// Streaming 64 KiB chunked writer for `tar::Builder` that enforces a hard
/// `max_bytes` limit incrementally and forwards chunks directly to `on_chunk`
/// without buffering the entire archive in memory.
pub(crate) struct ChunkedTarWriter<'a> {
    limit: u64,
    total_bytes: u64,
    exceeded_limit: bool,
    buf: Vec<u8>,
    on_chunk: &'a mut dyn FnMut(&[u8]) -> io::Result<()>,
}

impl<'a> ChunkedTarWriter<'a> {
    const CHUNK_BYTES: usize = 64 * 1024;

    pub(crate) fn new(limit: u64, on_chunk: &'a mut dyn FnMut(&[u8]) -> io::Result<()>) -> Self {
        Self {
            limit,
            total_bytes: 0,
            exceeded_limit: false,
            buf: Vec::with_capacity(Self::CHUNK_BYTES),
            on_chunk,
        }
    }

    pub(crate) fn exceeded_limit(&self) -> bool {
        self.exceeded_limit
    }

    pub(crate) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub(crate) fn finish(mut self) -> io::Result<u64> {
        if !self.buf.is_empty() {
            (self.on_chunk)(&self.buf)?;
            self.buf.clear();
        }
        Ok(self.total_bytes)
    }
}

impl io::Write for ChunkedTarWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next_total = self.total_bytes.saturating_add(data.len() as u64);
        if next_total > self.limit {
            self.total_bytes = next_total;
            self.exceeded_limit = true;
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!(
                    "archive exceeds max_bytes limit ({next_total} > {})",
                    self.limit
                ),
            ));
        }
        self.total_bytes = next_total;

        let mut remaining = data;
        while !remaining.is_empty() {
            if self.buf.is_empty() && remaining.len() >= Self::CHUNK_BYTES {
                let (chunk, rest) = remaining.split_at(Self::CHUNK_BYTES);
                (self.on_chunk)(chunk)?;
                remaining = rest;
                continue;
            }
            let space = Self::CHUNK_BYTES - self.buf.len();
            let take = remaining.len().min(space);
            self.buf.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            if self.buf.len() == Self::CHUNK_BYTES {
                (self.on_chunk)(&self.buf)?;
                self.buf.clear();
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            (self.on_chunk)(&self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }
}

/// Recursively copies `src` to `dst` using O(1) filesystem `CoW` reflinks where
/// supported, preserving symlinks and Unix file permissions.
///
/// # Errors
///
/// Returns [`io::Error`] if reading, creating, or copying entries fails.
pub fn clone_tree_cow(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    let src_dir_meta = fs::symlink_metadata(src)?;
    for item in fs::read_dir(src)? {
        let item = item?;
        let src_path = item.path();
        let dst_path = dst.join(item.file_name());
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            clone_tree_cow(&src_path, &dst_path)?;
        } else if ft.is_file() {
            clone_file_cow(&src_path, &dst_path)
                .map_err(|err| io::Error::other(err.to_string()))?;
            // `clone_file_cow` normalizes single-disk images to `0o600`; restore
            // original permissions so executables stay runnable.
            let _ = fs::set_permissions(&dst_path, meta.permissions());
        } else if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                let _ = fs::remove_file(&dst_path);
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
        }
    }
    let _ = fs::set_permissions(dst, src_dir_meta.permissions());
    Ok(())
}

/// Recursively copies `src` to `dst` using `CoW` reflinks while skipping any
/// relative path matching `hide_paths`.
///
/// # Errors
///
/// Returns [`io::Error`] on filesystem read/write errors.
pub fn copy_tree_cow_with_hides(src: &Path, dst: &Path, hide_paths: &[String]) -> io::Result<()> {
    let hides: Vec<String> = hide_paths
        .iter()
        .map(|h| {
            h.trim()
                .trim_start_matches("./")
                .trim_matches('/')
                .to_owned()
        })
        .filter(|h| !h.is_empty())
        .collect();
    copy_tree_cow_with_hides_inner(src, dst, Path::new(""), &hides)
}

fn copy_tree_cow_with_hides_inner(
    src: &Path,
    dst: &Path,
    rel_prefix: &Path,
    hides: &[String],
) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for item in fs::read_dir(src)? {
        let item = item?;
        let name = item.file_name();
        let rel = rel_prefix.join(&name);
        let rel_slash = rel.to_string_lossy().replace('\\', "/");
        if hides
            .iter()
            .any(|h| rel_slash == *h || rel_slash.starts_with(&format!("{h}/")))
        {
            continue;
        }
        let src_path = item.path();
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            copy_tree_cow_with_hides_inner(&src_path, &dst_path, &rel, hides)?;
        } else if ft.is_file() {
            clone_file_cow(&src_path, &dst_path)
                .map_err(|err| io::Error::other(err.to_string()))?;
            let _ = fs::set_permissions(&dst_path, meta.permissions());
        } else if ft.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&src_path)?;
                let _ = fs::remove_file(&dst_path);
                std::os::unix::fs::symlink(target, &dst_path)?;
            }
        }
    }
    Ok(())
}

/// Attempts to attach (or reuse) a shared read-only kernel `EROFS over fscache`
/// lowerdir via [`SharedErofsMountManager`] so multiple co-located `crun`
/// containers share a single host kernel Page Cache beneath their private
/// `OverlayFS` `upperdir`/`workdir` with zero FUSE context switches on cache hits.
///
/// # Errors
///
/// Returns a descriptive error string if acquiring or mounting the EROFS domain
/// fails (callers fall back transparently to [`attach_lazy_oci_vfs_lowerdir`]).
pub fn attach_erofs_fscache_lowerdir(
    manager: &SharedErofsMountManager,
    erofs_digest: &str,
    backing: &ErofsBackingSource,
) -> Result<SharedErofsLease, String> {
    manager.acquire(erofs_digest, backing)
}

/// Attempts to attach a read-only lazy `MountKind::OciImage` mount via
/// `mabox-vfs` (`SandboxVfsManager`, PR #66) so an OCI engine can use the
/// host-FUSE directory directly as an `overlayfs` `lowerdir` without eagerly
/// downloading and unpacking multi-GiB container layers upfront.
///
/// Returns `Ok(Some(bind))` when the host FUSE lowerdir is mounted and ready,
/// or `Ok(None)` when host FUSE is unavailable (e.g., non-Linux or `/dev/fuse`
/// unavailable), allowing callers to fall back transparently to eager
/// `mabox-oci` materialization.
///
/// # Errors
///
/// Returns an error string if the OCI image reference fails SSRF or registry
/// policy validation.
#[allow(clippy::implicit_hasher)]
pub fn attach_lazy_oci_vfs_lowerdir(
    vfs_manager: &SandboxVfsManager,
    sandbox_id: &str,
    tenant_id: &str,
    image_ref: &str,
    registry_auth_ref: Option<&str>,
    max_unpacked_bytes: Option<u64>,
    secret_overrides: &HashMap<String, String>,
) -> Result<Option<PreparedHostVfsBind>, String> {
    if !cfg!(target_os = "linux") {
        return Ok(None);
    }
    let mount_spec = MountSpec {
        name: "__mabox_lazy_oci_rootfs".to_owned(),
        kind: MountKind::OciImage,
        source: String::new(),
        mount_path: "/.mabox-oci-lower".to_owned(),
        read_only: true,
        write_mode: MountWriteMode::ReadOnly,
        hide_paths: Vec::new(),
        object_store: None,
        oci_image: Some(OciImageMountConfig {
            image_ref: image_ref.to_owned(),
            sub_path: None,
            ephemeral_cow: false,
            registry_auth_ref: registry_auth_ref.map(str::to_owned),
            max_unpacked_bytes: max_unpacked_bytes
                .unwrap_or_else(|| OciImageMountConfig::default().max_unpacked_bytes),
        }),
        virtual_fs: None,
        volume: None,
    };

    match vfs_manager.attach_mount_spec(
        sandbox_id,
        tenant_id,
        1,
        &mount_spec,
        secret_overrides,
        true,
    ) {
        Ok(Some(bind)) if bind.host_dir.is_dir() => Ok(Some(bind)),
        Ok(_) => Ok(None),
        Err(err) => Err(format!(
            "lazy OCI VFS lowerdir attach failed for {image_ref:?}: {err}"
        )),
    }
}

/// Portable disk-only snapshot manifest capturing an OCI container's mutable
/// `overlayfs` `upperdir` (or rootfs delta) as a content-addressed CAS blob.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpperdirSnapshotManifest {
    pub sandbox_id: String,
    pub checkpoint_id: String,
    pub engine: String,
    pub image_ref: String,
    pub upperdir_digest: String,
    /// `true` when `upperdir_digest` contains an overlayfs delta `upperdir`;
    /// `false` when it contains a full fallback `rootfs` snapshot.
    pub is_overlay_delta: bool,
    pub created_unix_ms: u64,
    /// Arbitrary caller-supplied key-value metadata tags persisted alongside
    /// the disk-only snapshot (backward-compatible default empty).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

fn upperdir_manifest_path(state_dir: &Path, sandbox_id: &str, checkpoint_id: &str) -> PathBuf {
    state_dir
        .join("disk-snapshots")
        .join(sanitize_fragment(sandbox_id))
        .join(format!("{}.json", sanitize_fragment(checkpoint_id)))
}

/// Captures an OCI container's mutable `overlayfs` `upperdir` (or fallback
/// `rootfs_dir`) into CAS via [`AsyncCasWriteback`], enabling fast, portable
/// **Disk-Only Snapshot** across hosts for engines without CRIU memory
/// checkpointing (such as L1 `crun`).
///
/// # Errors
///
/// Returns a descriptive error string if archiving, local CAS commit, or
/// manifest persistence fails.
#[allow(clippy::too_many_arguments)]
pub fn snapshot_overlay_upperdir(
    async_cas: &AsyncCasWriteback,
    state_dir: &Path,
    sandbox_id: &str,
    checkpoint_id: &str,
    engine: &str,
    image_ref: &str,
    bundle_dir: &Path,
    rootfs_dir: &Path,
    overlay_mounted: bool,
) -> Result<UpperdirSnapshotManifest, String> {
    snapshot_overlay_upperdir_with_metadata(
        async_cas,
        state_dir,
        sandbox_id,
        checkpoint_id,
        engine,
        image_ref,
        bundle_dir,
        rootfs_dir,
        overlay_mounted,
        &BTreeMap::new(),
        false,
    )
}

/// Captures an OCI container's mutable `overlayfs` `upperdir` (or fallback
/// `rootfs_dir`) into CAS with caller-supplied `metadata`, publishing both an
/// [`UpperdirSnapshotManifest`] and a `CheckpointKind::DiskOnly`
/// `CheckpointManifest` in `async_cas.storage()` without pausing or fencing the
/// running container.
///
/// # Errors
///
/// Returns a descriptive error string if archiving, local CAS commit, or
/// manifest persistence fails.
#[allow(clippy::too_many_arguments)]
pub fn snapshot_overlay_upperdir_with_metadata(
    async_cas: &AsyncCasWriteback,
    state_dir: &Path,
    sandbox_id: &str,
    checkpoint_id: &str,
    engine: &str,
    image_ref: &str,
    bundle_dir: &Path,
    rootfs_dir: &Path,
    overlay_mounted: bool,
    metadata: &BTreeMap<String, String>,
    local_only: bool,
) -> Result<UpperdirSnapshotManifest, String> {
    let upper_dir = bundle_dir.join("upper");
    let (source_dir, is_overlay_delta) = if overlay_mounted && upper_dir.is_dir() {
        (upper_dir, true)
    } else {
        (rootfs_dir.to_path_buf(), false)
    };
    let staging = state_dir.join("disk-snapshots").join(".staging");
    let staged_copy = staging.join(format!(
        "cow-{}-{}-{}",
        sanitize_fragment(sandbox_id),
        sanitize_fragment(checkpoint_id),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map_or(0, |d| d.as_nanos())
    ));
    copy_dir_cow_live(&source_dir, &staged_copy).map_err(|err| {
        let _ = fs::remove_dir_all(&staged_copy);
        format!(
            "point-in-time CoW stage of {} failed: {err}",
            source_dir.display()
        )
    })?;
    let label = format!("{engine}-disk-snap-{sandbox_id}-{checkpoint_id}");
    let publish_res = async_cas.publish_dir_async(&label, &staged_copy, &staging);
    let _ = fs::remove_dir_all(&staged_copy);
    let digest = publish_res?;
    let blob_bytes = async_cas
        .storage()
        .resolve(&digest)
        .ok()
        .and_then(|p| fs::metadata(p).ok())
        .map_or(0, |m| m.len());
    let blob_ref = BlobRef {
        digest: digest.clone(),
        bytes: blob_bytes,
    };
    let _ = async_cas.storage().commit_disk_only_checkpoint_from_blob(
        sandbox_id,
        checkpoint_id,
        &blob_ref,
        metadata.clone(),
        local_only,
    );

    let manifest = UpperdirSnapshotManifest {
        sandbox_id: sandbox_id.to_owned(),
        checkpoint_id: checkpoint_id.to_owned(),
        engine: engine.to_owned(),
        image_ref: image_ref.to_owned(),
        upperdir_digest: digest.as_str().to_owned(),
        is_overlay_delta,
        created_unix_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0),
        metadata: metadata.clone(),
    };

    let manifest_path = upperdir_manifest_path(state_dir, sandbox_id, checkpoint_id);
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("create disk snapshot dir {}: {err}", parent.display()))?;
    }
    let encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| format!("serialize upperdir snapshot manifest: {err}"))?;
    fs::write(&manifest_path, &encoded)
        .map_err(|err| format!("write snapshot manifest {}: {err}", manifest_path.display()))?;
    Ok(manifest)
}

/// Loads a persisted [`UpperdirSnapshotManifest`] and hydrates its `upperdir`
/// CAS blob into `dest_dir` (fetching from remote object storage automatically
/// on cold peer nodes).
///
/// # Errors
///
/// Returns a descriptive error string when the manifest or CAS blob cannot be
/// loaded or unpacked safely.
pub fn restore_overlay_upperdir(
    async_cas: &AsyncCasWriteback,
    state_dir: &Path,
    source_sandbox_id: &str,
    checkpoint_id: &str,
    dest_dir: &Path,
) -> Result<UpperdirSnapshotManifest, String> {
    let manifest_path = upperdir_manifest_path(state_dir, source_sandbox_id, checkpoint_id);
    let manifest = if let Ok(raw) = fs::read(&manifest_path) {
        serde_json::from_slice::<UpperdirSnapshotManifest>(&raw)
            .map_err(|err| format!("parse disk snapshot manifest: {err}"))?
    } else {
        // Cold peer fallback: load the portable DiskOnly CheckpointManifest from
        // shared/peer CAS when the local sidecar JSON is not on this worker.
        let cp_manifest = async_cas
            .storage()
            .load_checkpoint(source_sandbox_id, checkpoint_id)
            .map_err(|err| {
                format!(
                    "disk snapshot manifest not found at {} and CAS load failed: {err}",
                    manifest_path.display()
                )
            })?;
        UpperdirSnapshotManifest {
            sandbox_id: source_sandbox_id.to_owned(),
            checkpoint_id: checkpoint_id.to_owned(),
            engine: "oci".to_owned(),
            image_ref: String::new(),
            upperdir_digest: cp_manifest.writable_layer.digest.as_str().to_owned(),
            is_overlay_delta: true,
            created_unix_ms: 0,
            metadata: cp_manifest.metadata,
        }
    };
    let digest = Digest::parse(&manifest.upperdir_digest)
        .map_err(|err| format!("invalid upperdir digest in manifest: {err}"))?;
    async_cas.hydrate_dir_from_cas(&digest, dest_dir)?;
    Ok(manifest)
}

/// Recursively stages a running container's directory tree into `dst` using
/// per-file `CoW` clones (`clone_file_cow`), tolerating transient `NotFound`
/// errors on concurrently unlinked temporary files so live containers never
/// need to be paused or fenced.
///
/// # Errors
///
/// Returns an [`io::Error`] if directory creation or cloning a live file fails.
pub fn copy_dir_cow_live(src: &Path, dst: &Path) -> io::Result<()> {
    copy_dir_cow_live_filtered(src, dst, &|_| false)
}

/// Variant of [`copy_dir_cow_live`] that skips any entry whose filename matches
/// `skip_entry` (for example `.gvisor.filestore.*` when `runsc checkpoint` has
/// already persisted the Sentry filestore in `runsc-image/pages.img`).
///
/// # Errors
///
/// Returns an [`io::Error`] if directory creation or cloning a live file fails.
pub fn copy_dir_cow_live_filtered<F>(src: &Path, dst: &Path, skip_entry: &F) -> io::Result<()>
where
    F: Fn(&std::ffi::OsStr) -> bool,
{
    fs::create_dir_all(dst)?;
    let entries = match fs::read_dir(src) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let file_name = entry.file_name();
        if skip_entry(&file_name) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&file_name);
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if file_type.is_dir() {
            copy_dir_cow_live_filtered(&src_path, &dst_path, skip_entry)?;
        } else if file_type.is_symlink() {
            #[cfg(unix)]
            match fs::read_link(&src_path) {
                Ok(target) => {
                    let _ = std::os::unix::fs::symlink(target, &dst_path);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        } else if file_type.is_file() {
            match clone_file_cow(&src_path, &dst_path) {
                Ok(_) => {}
                Err(mabox_storage::StorageError::Io(err))
                    if err.kind() == io::ErrorKind::NotFound => {}
                Err(mabox_storage::StorageError::Io(err)) => return Err(err),
                Err(err) => return Err(io::Error::other(err.to_string())),
            }
        }
    }
    Ok(())
}

fn sanitize_fragment(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_storage::{
        ArtifactBackend, FilesystemObjectStore, LayerStore, LayerStoreConfig, ObjectArtifactBackend,
    };
    use std::sync::Arc;
    use std::time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-oci-rootfs-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn elf_pt_interp_detector_distinguishes_static_and_dynamic_elf64() {
        let dir = temp_dir("elf-check");
        // Synthetic static ELF64 (1 PT_LOAD header, no PT_INTERP).
        let mut static_elf = vec![0_u8; 128];
        static_elf[0..4].copy_from_slice(b"\x7fELF");
        static_elf[4] = 2; // ELF64
        static_elf[5] = 1; // LSB
        static_elf[32..40].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff = 64
        static_elf[54..56].copy_from_slice(&56_u16.to_le_bytes()); // e_phentsize = 56
        static_elf[56..58].copy_from_slice(&1_u16.to_le_bytes()); // e_phnum = 1
        static_elf[64..68].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD = 1
        let static_path = dir.join("pause-static");
        fs::write(&static_path, &static_elf).expect("write static");
        assert!(!is_dynamically_linked_linux_elf(&static_path));

        // Synthetic dynamic ELF64 (PT_INTERP = 3).
        let mut dyn_elf = static_elf;
        dyn_elf[64..68].copy_from_slice(&3_u32.to_le_bytes()); // PT_INTERP = 3
        let dyn_path = dir.join("pause-dynamic");
        fs::write(&dyn_path, &dyn_elf).expect("write dyn");
        assert!(is_dynamically_linked_linux_elf(&dyn_path));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upperdir_disk_snapshot_round_trips_via_async_cas_across_nodes() {
        let dir = temp_dir("upperdir-snap");
        let remote: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(
            FilesystemObjectStore::new(dir.join("remote")),
        ));
        let store1 = LayerStore::with_backend(
            dir.join("node1-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let store2 = LayerStore::with_backend(
            dir.join("node2-cas"),
            LayerStoreConfig::default(),
            Arc::clone(&remote),
        );
        let wb1 = AsyncCasWriteback::new(store1);
        let wb2 = AsyncCasWriteback::new(store2);

        let bundle = dir.join("bundle");
        let upper = bundle.join("upper");
        let rootfs = bundle.join("rootfs");
        fs::create_dir_all(upper.join("workspace")).expect("mkdir upper");
        fs::create_dir_all(&rootfs).expect("mkdir rootfs");
        fs::write(upper.join("workspace/result.json"), b"{\"ok\":true}").expect("write upper");

        let state_dir = dir.join("state");
        let manifest = snapshot_overlay_upperdir(
            &wb1,
            &state_dir,
            "sb-1",
            "cp-disk-1",
            "crun",
            "alpine:3.20",
            &bundle,
            &rootfs,
            true,
        )
        .expect("snapshot upperdir");
        assert!(manifest.is_overlay_delta);
        assert!(wb1.flush_all(Duration::from_secs(5)));

        let restored = dir.join("restored-upper");
        let loaded = restore_overlay_upperdir(&wb2, &state_dir, "sb-1", "cp-disk-1", &restored)
            .expect("restore upperdir on peer");
        assert_eq!(loaded.upperdir_digest, manifest.upperdir_digest);
        assert_eq!(
            fs::read(restored.join("workspace/result.json")).expect("read restored"),
            b"{\"ok\":true}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_tar_writer_streams_64k_chunks_and_enforces_limit_incrementally() {
        use std::io::Write as _;

        let mut received = Vec::new();
        let mut chunk_sizes = Vec::new();
        {
            let mut on_chunk = |slice: &[u8]| {
                chunk_sizes.push(slice.len());
                received.extend_from_slice(slice);
                Ok(())
            };
            let mut writer = ChunkedTarWriter::new(256 * 1024, &mut on_chunk);
            writer.write_all(&vec![0xAB_u8; 150 * 1024]).expect("write");
            let total = writer.finish().expect("finish");
            assert_eq!(total, 150 * 1024);
        }
        assert_eq!(received.len(), 150 * 1024);
        assert_eq!(chunk_sizes, vec![64 * 1024, 64 * 1024, 22 * 1024]);

        let mut over_on_chunk = |_slice: &[u8]| Ok(());
        let mut limited = ChunkedTarWriter::new(100 * 1024, &mut over_on_chunk);
        let err = limited
            .write_all(&vec![0xCD_u8; 128 * 1024])
            .expect_err("must reject exceeding limit");
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge);
        assert!(limited.exceeded_limit());
    }
}
