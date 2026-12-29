//! Host-side read-only package-manager cache layer materialization and
//! per-sandbox private writable overlay management across L1 `crun`, L2
//! `gVisor`, and L3 `Firecracker` (Issue #106, `INV-SEC10` / `INV-L32`).
//!
//! Security & isolation guarantees:
//! - Every layer is authorized fail-closed via
//!   [`mabox_control::authorize_package_cache_for_sandbox`] before touching
//!   host storage (`INV-SEC10`).
//! - `PublicImmutable` layers ALWAYS pass cryptographic SHA-256 verification
//!   (via `LayerStore` / Peer CAS for `cas://`, `compute_file_sha256` for
//!   archives/images, or deterministic sorted-tree SHA-256 for local
//!   directories) strictly before atomic publication into the shared host
//!   lowerdir cache.
//! - `TenantPrivate` layers live strictly under
//!   `<cache_root>/tenants/<sha256(owner_tenant)>/...` so separate tenants
//!   never share host cache paths.
//! - On L1 `crun` and L2 `gVisor`, each sandbox mounts its own private
//!   `overlayfs` (`lowerdir=<immutable shared>, upperdir=<sandbox private>,
//!   workdir=<sandbox private>`, with `CoW` reflink fallback) so uncached
//!   installs write solely to the sandbox's private upperdir and never mutate
//!   the shared lowerdir or leak to sibling sandboxes.
//! - On L3 `Firecracker`, each layer attaches as a read-only `virtio-pmem` DAX
//!   (`ephemeral = true`) or read-only `virtio-blk` (`BlkGuestMountMode::Ephemeral`)
//!   ext4 drive mounted beneath a guest-private `overlayfs` upperdir by
//!   `mabox-guest-agent` PID 1.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mabox_control::{
    MIN_DISK_SIZE_MIB, PackageCacheScope, ResolvedPackageCacheLayer,
    authorize_package_cache_for_sandbox, validate_package_cache_mount_set,
};
use mabox_oci::{Ext4PackOptions, pack_ext4_rootfs};
use mabox_storage::{Digest, LayerStore, compute_file_sha256};

use crate::engine_kit::{materialize_overlay_or_cow, unmount_overlay_if_mounted};

const EXT4_SUPERBLOCK_MAGIC_OFFSET: u64 = 1080;
const EXT4_SUPERBLOCK_MAGIC: [u8; 2] = [0x53, 0xEF];
static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Prepared per-sandbox package cache overlay ready to bind-mount into an L1
/// `crun` or L2 `gVisor` OCI container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedPackageCacheOverlay {
    pub cache_ref: String,
    pub mount_path: String,
    pub lower_dir: PathBuf,
    pub merged_dir: PathBuf,
    pub overlay_mounted: bool,
}

/// Returns the host root directory storing materialized read-only package cache
/// lowerdirs and cached ext4 images under `storage`.
#[must_use]
pub fn package_cache_root(storage: &LayerStore) -> PathBuf {
    storage.root().join("package-caches")
}

/// Computes a deterministic SHA-256 hex digest over all files and relative
/// paths inside `dir` (sorted lexicographically), used to verify
/// `PublicImmutable` local directory cache layers fail-closed (`INV-SEC10`).
///
/// # Errors
///
/// Returns an error string when `dir` cannot be read or contains unsafe
/// non-file/non-directory entries.
pub fn compute_dir_sha256(dir: &Path) -> Result<String, String> {
    if !dir.is_dir() {
        return Err(format!(
            "package cache directory {} does not exist",
            dir.display()
        ));
    }
    let mut rel_files = Vec::new();
    collect_sorted_files(dir, dir, &mut rel_files)?;
    rel_files.sort();

    let mut manifest = Vec::new();
    for (rel, abs) in rel_files {
        let file_sha = compute_file_sha256(&abs)
            .map_err(|err| format!("failed to hash package cache file {}: {err}", abs.display()))?;
        manifest.extend_from_slice(rel.as_bytes());
        manifest.push(b'\0');
        manifest.extend_from_slice(file_sha.as_str().as_bytes());
        manifest.push(b'\n');
    }
    Ok(Digest::from_bytes(&manifest).as_str().to_owned())
}

fn collect_sorted_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur)
        .map_err(|err| format!("failed to read package cache dir {}: {err}", cur.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to stat {}: {err}", path.display()))?;
        if meta.file_type().is_dir() {
            collect_sorted_files(root, &path, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| err.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

/// Returns `true` when `path` is a regular file carrying the Linux ext4
/// superblock magic (`0xEF53` little-endian at byte offset `1080`).
#[must_use]
pub fn is_ext4_image_file(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    if file
        .seek(SeekFrom::Start(EXT4_SUPERBLOCK_MAGIC_OFFSET))
        .is_err()
    {
        return false;
    }
    let mut magic = [0_u8; 2];
    file.read_exact(&mut magic).is_ok() && magic == EXT4_SUPERBLOCK_MAGIC
}

fn scope_cache_dir(cache_root: &Path, scope: &PackageCacheScope) -> PathBuf {
    match scope {
        PackageCacheScope::PublicImmutable => cache_root.join("public"),
        PackageCacheScope::TenantPrivate { owner_tenant } => {
            let tenant_hash = Digest::from_bytes(owner_tenant.trim().as_bytes());
            cache_root.join("tenants").join(&tenant_hash.as_str()[..32])
        }
    }
}

fn next_stage_path(parent: &Path, prefix: &str) -> PathBuf {
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{prefix}-{}-{seq}", std::process::id()))
}

fn verify_expected_file_sha256(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<String, String> {
    let actual = compute_file_sha256(path).map_err(|err| {
        format!(
            "failed to compute SHA-256 for package cache artifact {}: {err}",
            path.display()
        )
    })?;
    if let Some(expected) = expected_sha256
        && actual.as_str() != expected
    {
        return Err(format!(
            "package cache SHA-256 mismatch for {}: expected {expected}, got {}",
            path.display(),
            actual.as_str()
        ));
    }
    Ok(actual.as_str().to_owned())
}

fn validate_tar_rel_path(rel: &Path) -> Result<PathBuf, String> {
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "package cache tar entry {} escapes target directory",
                    rel.display()
                ));
            }
        }
    }
    Ok(clean)
}

fn validate_relative_symlink_within_root(
    entry_clean: &Path,
    link_name: &Path,
) -> Result<(), String> {
    if link_name.as_os_str().is_empty() {
        return Err(format!(
            "package cache tar symlink {} has empty target",
            entry_clean.display()
        ));
    }
    let mut depth: usize = entry_clean
        .parent()
        .map_or(0, |parent| parent.components().count());
    for comp in link_name.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => {
                depth = depth.saturating_add(1);
            }
            Component::ParentDir => {
                if depth == 0 {
                    return Err(format!(
                        "package cache tar symlink {} -> {} escapes layer boundary",
                        entry_clean.display(),
                        link_name.display()
                    ));
                }
                depth -= 1;
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "package cache tar symlink {} -> {} escapes layer boundary",
                    entry_clean.display(),
                    link_name.display()
                ));
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_ancestors(dest_dir: &Path, clean_rel: &Path) -> Result<(), String> {
    let mut cur = dest_dir.to_path_buf();
    for comp in clean_rel.parent().into_iter().flat_map(Path::components) {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "package cache tar entry {} traverses symlink ancestor {}",
                clean_rel.display(),
                cur.display()
            ));
        }
    }
    Ok(())
}

fn extract_tar_hard_link(
    dest_dir: &Path,
    clean: &Path,
    target: &Path,
    link_name: &Path,
) -> Result<(), String> {
    let clean_link = validate_tar_rel_path(link_name)?;
    let link_src = dest_dir.join(&clean_link);
    let src_meta = fs::symlink_metadata(&link_src).map_err(|err| {
        format!(
            "package cache tar hard link {} -> {} target missing: {err}",
            clean.display(),
            clean_link.display()
        )
    })?;
    if !src_meta.file_type().is_file() {
        return Err(format!(
            "package cache tar hard link {} -> {} target must be a regular file",
            clean.display(),
            clean_link.display()
        ));
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    fs::hard_link(&link_src, target).map_err(|err| {
        format!(
            "failed to create hard link {} -> {}: {err}",
            clean.display(),
            clean_link.display()
        )
    })
}

fn extract_tar_safely(tar_path: &Path, dest_dir: &Path) -> Result<(), String> {
    let file = File::open(tar_path).map_err(|err| {
        format!(
            "failed to open package cache tar {}: {err}",
            tar_path.display()
        )
    })?;
    let mut archive = tar::Archive::new(file);
    let entries = archive.entries().map_err(|err| {
        format!(
            "failed to read package cache tar {}: {err}",
            tar_path.display()
        )
    })?;
    let mut deferred_symlinks: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::new();
    for entry in entries {
        let mut entry = entry.map_err(|err| {
            format!(
                "corrupt entry in package cache tar {}: {err}",
                tar_path.display()
            )
        })?;
        let entry_type = entry.header().entry_type();
        let rel = entry
            .path()
            .map_err(|err| format!("invalid path in package cache tar: {err}"))?
            .into_owned();
        let clean = validate_tar_rel_path(&rel)?;
        if clean.as_os_str().is_empty() {
            continue;
        }
        let target = dest_dir.join(&clean);
        if entry_type.is_dir() {
            fs::create_dir_all(&target).map_err(|err| err.to_string())?;
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
            let mut out = File::create(&target).map_err(|err| err.to_string())?;
            io::copy(&mut entry, &mut out).map_err(|err| err.to_string())?;
            #[cfg(unix)]
            if let Ok(mode) = entry.header().mode() {
                use std::os::unix::fs::PermissionsExt;
                // Strip setuid/setgid/sticky bits for defense in depth.
                let safe_mode = (mode & 0o0777) | 0o0400;
                let _ = fs::set_permissions(&target, fs::Permissions::from_mode(safe_mode));
            }
        } else if entry_type.is_hard_link() {
            let link_name = entry
                .link_name()
                .map_err(|err| format!("invalid hard link in package cache tar: {err}"))?
                .ok_or_else(|| "package cache tar hard link missing target".to_owned())?
                .into_owned();
            extract_tar_hard_link(dest_dir, &clean, &target, &link_name)?;
        } else if entry_type.is_symlink() {
            let link_name = entry
                .link_name()
                .map_err(|err| format!("invalid symlink in package cache tar: {err}"))?
                .ok_or_else(|| "package cache tar symlink missing target".to_owned())?
                .into_owned();
            validate_relative_symlink_within_root(&clean, &link_name)?;
            deferred_symlinks.push((clean, target, link_name));
        } else {
            return Err(format!(
                "package cache tar entry {} has forbidden entry type {:?}",
                clean.display(),
                entry_type
            ));
        }
    }
    for (clean, target, link_name) in deferred_symlinks {
        ensure_no_symlink_ancestors(dest_dir, &clean)?;
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&link_name, &target).map_err(|err| err.to_string())?;
        #[cfg(not(unix))]
        let _ = (&target, &link_name);
    }
    Ok(())
}

fn publish_staged_dir(stage: &Path, target_dir: &Path) -> Result<PathBuf, String> {
    match fs::rename(stage, target_dir) {
        Ok(()) => Ok(target_dir.to_path_buf()),
        Err(_) if target_dir.is_dir() => {
            let _ = fs::remove_dir_all(stage);
            Ok(target_dir.to_path_buf())
        }
        Err(err) => {
            let _ = fs::remove_dir_all(stage);
            Err(format!(
                "failed to publish extracted package cache {}: {err}",
                target_dir.display()
            ))
        }
    }
}

fn ensure_tar_extracted_cached(
    tar_path: &Path,
    scope_dir: &Path,
    cache_key: &str,
) -> Result<PathBuf, String> {
    let target_dir = scope_dir.join(format!("{cache_key}.dir"));
    if target_dir.is_dir() {
        return Ok(target_dir);
    }
    fs::create_dir_all(scope_dir).map_err(|err| err.to_string())?;
    let stage = next_stage_path(scope_dir, "pkg-stage");
    fs::create_dir_all(&stage).map_err(|err| err.to_string())?;
    if let Err(err) = extract_tar_safely(tar_path, &stage) {
        let _ = fs::remove_dir_all(&stage);
        return Err(err);
    }
    publish_staged_dir(&stage, &target_dir)
}

/// Materializes and cryptographically verifies the shared read-only host
/// lowerdir for `layer`, enforcing `INV-SEC10` tenant isolation and SHA-256
/// verification fail-closed.
///
/// Supports `cas://<sha256>` tar archives (fetched via `LayerStore` + `#85`
/// same-AZ Tier-2 Peer CAS), local `.tar` archives, and local directories.
///
/// # Errors
///
/// Returns an error string on tenant violation, missing/mismatched SHA-256
/// digest, unsupported `oci://` scheme on this path, or I/O/extraction error.
pub fn materialize_package_cache_lowerdir(
    storage: &LayerStore,
    layer: &ResolvedPackageCacheLayer,
    sandbox_tenant: Option<&str>,
) -> Result<PathBuf, String> {
    layer
        .validate(sandbox_tenant)
        .map_err(|err| format!("invalid package cache {}: {err}", layer.cache_ref))?;
    authorize_package_cache_for_sandbox(&layer.scope, sandbox_tenant, layer.sha256.as_deref())
        .map_err(|err| format!("package cache {} unauthorized: {err}", layer.cache_ref))?;

    let cache_root = package_cache_root(storage);
    let sdir = scope_cache_dir(&cache_root, &layer.scope);

    if let Some(cas_hex) = layer.artifact_ref.strip_prefix("cas://") {
        let hex = cas_hex.strip_prefix("sha256:").unwrap_or(cas_hex);
        let digest = Digest::parse(hex).map_err(|err| {
            format!(
                "invalid package cache {} CAS digest {}: {err}",
                layer.cache_ref, layer.artifact_ref
            )
        })?;
        let (_blob, blob_path) = storage.ensure_blob_local(&digest).map_err(|err| {
            format!(
                "failed to fetch package cache {} blob {}: {err}",
                layer.cache_ref, layer.artifact_ref
            )
        })?;
        let verified_sha = verify_expected_file_sha256(&blob_path, Some(digest.as_str()))?;
        return ensure_tar_extracted_cached(&blob_path, &sdir, &verified_sha);
    }

    if layer.artifact_ref.starts_with("oci://") {
        return Err(format!(
            "package cache {} uses oci:// artifact {}; attach via VFS or materialize as cas:// tar/ext4",
            layer.cache_ref, layer.artifact_ref
        ));
    }

    let src = Path::new(&layer.artifact_ref);
    if src.is_dir() {
        if let Some(expected_sha) = layer.sha256.as_deref() {
            let actual_sha = compute_dir_sha256(src)?;
            if actual_sha != expected_sha {
                return Err(format!(
                    "package cache {} directory SHA-256 mismatch: expected {expected_sha}, got {actual_sha}",
                    layer.cache_ref
                ));
            }
        }
        return Ok(src.to_path_buf());
    }
    if src.is_file() {
        let verified_sha = verify_expected_file_sha256(src, layer.sha256.as_deref())?;
        return ensure_tar_extracted_cached(src, &sdir, &verified_sha);
    }
    Err(format!(
        "package cache {} artifact {} does not exist",
        layer.cache_ref, layer.artifact_ref
    ))
}

/// Prepares isolated per-sandbox private writable overlays (`overlayfs` on
/// Linux with automatic `CoW` fallback) over verified read-only package cache
/// lowerdirs for L1 `crun` and L2 `gVisor` containers (`INV-SEC10`).
///
/// On any error midway through attaching multiple layers, all previously
/// mounted overlays under `bundle_dir` are unmounted and cleaned up.
///
/// # Errors
///
/// Returns an error string when any layer fails authorization, verification,
/// mount-set validation, or overlay materialization.
pub fn prepare_sandbox_package_cache_overlays(
    storage: &LayerStore,
    bundle_dir: &Path,
    layers: &[ResolvedPackageCacheLayer],
    sandbox_tenant: Option<&str>,
    prefer_overlayfs: bool,
) -> Result<Vec<PreparedPackageCacheOverlay>, String> {
    if layers.is_empty() {
        return Ok(Vec::new());
    }
    let mount_paths: Vec<&str> = layers.iter().map(|l| l.mount_path.as_str()).collect();
    validate_package_cache_mount_set(&mount_paths)
        .map_err(|err| format!("invalid package cache mount set: {err}"))?;

    let mut prepared = Vec::with_capacity(layers.len());
    for (idx, layer) in layers.iter().enumerate() {
        let lower_dir = match materialize_package_cache_lowerdir(storage, layer, sandbox_tenant) {
            Ok(dir) => dir,
            Err(err) => {
                cleanup_sandbox_package_cache_overlays(bundle_dir);
                return Err(err);
            }
        };
        let pkg_dir = bundle_dir.join("pkg-cache").join(idx.to_string());
        let merged_dir = pkg_dir.join("merged");
        if let Err(err) = fs::create_dir_all(&merged_dir) {
            cleanup_sandbox_package_cache_overlays(bundle_dir);
            return Err(format!(
                "failed to create package cache merged dir {}: {err}",
                merged_dir.display()
            ));
        }
        let overlay_mounted = match materialize_overlay_or_cow(
            &lower_dir,
            &pkg_dir,
            &merged_dir,
            prefer_overlayfs,
            None,
        ) {
            Ok(mounted) => mounted,
            Err(err) => {
                cleanup_sandbox_package_cache_overlays(bundle_dir);
                return Err(format!(
                    "failed to mount private overlay for package cache {}: {err}",
                    layer.cache_ref
                ));
            }
        };
        prepared.push(PreparedPackageCacheOverlay {
            cache_ref: layer.cache_ref.clone(),
            mount_path: layer.mount_path.clone(),
            lower_dir,
            merged_dir,
            overlay_mounted,
        });
    }
    Ok(prepared)
}

/// Unmounts and removes every per-sandbox package cache overlay under
/// `<bundle_dir>/pkg-cache/` without ever mutating shared lowerdirs
/// (`INV-L32`). Safe to call unconditionally on stop/destroy/error paths.
pub fn cleanup_sandbox_package_cache_overlays(bundle_dir: &Path) {
    let pkg_root = bundle_dir.join("pkg-cache");
    if let Ok(entries) = fs::read_dir(&pkg_root) {
        for entry in entries.flatten() {
            let merged = entry.path().join("merged");
            unmount_overlay_if_mounted(&merged);
        }
    }
    let _ = fs::remove_dir_all(&pkg_root);
}

/// Materializes and verifies a cached immutable `ext4` disk image backing a
/// Firecracker L3 read-only package cache layer (mounted beneath a guest
/// private overlay via `BlkGuestMountMode::Ephemeral` or `Pmem { ephemeral: true }`).
///
/// If the artifact is already a verified `ext4` image (`cas://` or local
/// `.ext4`), returns it directly without re-packing. Otherwise extracts/verifies
/// the lowerdir and packs a cached `.ext4` once atomically per `(scope, key)`.
///
/// # Errors
///
/// Returns an error string on authorization, SHA-256 verification, or ext4
/// packing failure.
pub fn materialize_package_cache_ext4(
    storage: &LayerStore,
    layer: &ResolvedPackageCacheLayer,
    sandbox_tenant: Option<&str>,
    mke2fs_bin: Option<&Path>,
) -> Result<(PathBuf, String), String> {
    layer
        .validate(sandbox_tenant)
        .map_err(|err| format!("invalid package cache {}: {err}", layer.cache_ref))?;
    authorize_package_cache_for_sandbox(&layer.scope, sandbox_tenant, layer.sha256.as_deref())
        .map_err(|err| format!("package cache {} unauthorized: {err}", layer.cache_ref))?;

    let cache_root = package_cache_root(storage);
    let sdir = scope_cache_dir(&cache_root, &layer.scope);

    if let Some(cas_hex) = layer.artifact_ref.strip_prefix("cas://") {
        let hex = cas_hex.strip_prefix("sha256:").unwrap_or(cas_hex);
        let digest = Digest::parse(hex).map_err(|err| {
            format!(
                "invalid package cache {} CAS digest {}: {err}",
                layer.cache_ref, layer.artifact_ref
            )
        })?;
        let (_blob, blob_path) = storage.ensure_blob_local(&digest).map_err(|err| {
            format!(
                "failed to fetch package cache {} blob {}: {err}",
                layer.cache_ref, layer.artifact_ref
            )
        })?;
        let verified_sha = verify_expected_file_sha256(&blob_path, Some(digest.as_str()))?;
        if is_ext4_image_file(&blob_path) {
            return Ok((blob_path, verified_sha));
        }
        let lower_dir = ensure_tar_extracted_cached(&blob_path, &sdir, &verified_sha)?;
        let ext4_path = ensure_ext4_packed_cached(&lower_dir, &sdir, &verified_sha, mke2fs_bin)?;
        return Ok((ext4_path, verified_sha));
    }

    let src = Path::new(&layer.artifact_ref);
    if src.is_file() {
        let verified_sha = verify_expected_file_sha256(src, layer.sha256.as_deref())?;
        if is_ext4_image_file(src) {
            return Ok((src.to_path_buf(), verified_sha));
        }
        let lower_dir = ensure_tar_extracted_cached(src, &sdir, &verified_sha)?;
        let ext4_path = ensure_ext4_packed_cached(&lower_dir, &sdir, &verified_sha, mke2fs_bin)?;
        return Ok((ext4_path, verified_sha));
    }
    if src.is_dir() {
        let dir_sha = compute_dir_sha256(src)?;
        if let Some(expected_sha) = layer.sha256.as_deref()
            && dir_sha != expected_sha
        {
            return Err(format!(
                "package cache {} directory SHA-256 mismatch: expected {expected_sha}, got {dir_sha}",
                layer.cache_ref
            ));
        }
        let ext4_path = ensure_ext4_packed_cached(src, &sdir, &dir_sha, mke2fs_bin)?;
        return Ok((ext4_path, dir_sha));
    }
    Err(format!(
        "package cache {} artifact {} does not exist",
        layer.cache_ref, layer.artifact_ref
    ))
}

fn publish_staged_file(stage_file: &Path, target_file: &Path) -> Result<PathBuf, String> {
    match fs::rename(stage_file, target_file) {
        Ok(()) => Ok(target_file.to_path_buf()),
        Err(_) if target_file.is_file() => {
            let _ = fs::remove_file(stage_file);
            Ok(target_file.to_path_buf())
        }
        Err(err) => {
            let _ = fs::remove_file(stage_file);
            Err(format!(
                "failed to publish package cache ext4 {}: {err}",
                target_file.display()
            ))
        }
    }
}

fn ensure_ext4_packed_cached(
    lower_dir: &Path,
    scope_dir: &Path,
    cache_key: &str,
    mke2fs_bin: Option<&Path>,
) -> Result<PathBuf, String> {
    let target_ext4 = scope_dir.join(format!("{cache_key}.ext4"));
    if target_ext4.is_file() && is_ext4_image_file(&target_ext4) {
        return Ok(target_ext4);
    }
    fs::create_dir_all(scope_dir).map_err(|err| err.to_string())?;
    let stage_ext4 = next_stage_path(scope_dir, "pkg-ext4");
    let pack_res = pack_ext4_rootfs(
        lower_dir,
        &stage_ext4,
        &Ext4PackOptions {
            min_size_mib: MIN_DISK_SIZE_MIB,
            headroom_mib: 16,
            label: "mabox-pkgcache".to_owned(),
            mke2fs_bin: mke2fs_bin.map(Path::to_path_buf),
            ..Ext4PackOptions::default()
        },
    );
    if let Err(err) = pack_res {
        let _ = fs::remove_file(&stage_ext4);
        return Err(format!(
            "failed to pack package cache ext4 from {}: {err}",
            lower_dir.display()
        ));
    }
    publish_staged_file(&stage_ext4, &target_ext4)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use mabox_control::{PackageCacheEcosystem, build_package_cache_env};
    use mabox_storage::format_cas_ref;

    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mabox-pkg-cache-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn build_tar_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, bytes) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, name, *bytes)
                .expect("append tar entry");
        }
        builder.into_inner().expect("finish tar")
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    fn cross_tenant_private_overlay_isolation_and_zero_lowerdir_mutation() {
        let root = temp_dir("isolation");
        let storage = LayerStore::open_local_fs(root.join("storage"));

        // Publish a PublicImmutable CAS tar cache containing pre-warmed uv wheel metadata.
        let tar_bytes = build_tar_bytes(&[("wheels/demo-1.0.whl", b"immutable-wheel-bytes")]);
        let blob = storage.put_bytes(&tar_bytes).expect("put cas tar");
        let pub_layer = ResolvedPackageCacheLayer {
            cache_ref: "python-uv@1.0.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: format_cas_ref(&blob.digest),
            sha256: Some(blob.digest.as_str().to_owned()),
            mount_path: "/.mabox/pkg-cache/uv".to_owned(),
            env_defaults: build_package_cache_env(
                PackageCacheEcosystem::Uv,
                "/.mabox/pkg-cache/uv",
                &BTreeMap::new(),
            ),
        };

        // Publish a TenantPrivate cache owned strictly by tenant-a.
        let priv_src = root.join("priv-t1-cargo");
        fs::create_dir_all(priv_src.join("registry")).expect("mkdir");
        fs::write(
            priv_src.join("registry/internal.crate"),
            b"tenant-a-secret-crate",
        )
        .expect("write priv crate");
        let priv_layer = ResolvedPackageCacheLayer {
            cache_ref: "acme-cargo@1.0.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Cargo,
            scope: PackageCacheScope::TenantPrivate {
                owner_tenant: "tenant-a".to_owned(),
            },
            artifact_ref: priv_src.display().to_string(),
            sha256: None,
            mount_path: "/.mabox/pkg-cache/cargo".to_owned(),
            env_defaults: build_package_cache_env(
                PackageCacheEcosystem::Cargo,
                "/.mabox/pkg-cache/cargo",
                &BTreeMap::new(),
            ),
        };

        // Tenant-b trying to attach tenant-a's private cache fails closed AND leaves zero mounts!
        let sb_b_bundle = root.join("bundles/sb-b");
        let err = prepare_sandbox_package_cache_overlays(
            &storage,
            &sb_b_bundle,
            &[pub_layer.clone(), priv_layer.clone()],
            Some("tenant-b"),
            false,
        )
        .expect_err("tenant-b must be denied tenant-a private cache");
        assert!(
            err.contains("cross-tenant") || err.contains("unauthorized"),
            "{err}"
        );
        assert!(!sb_b_bundle.join("pkg-cache").exists());

        // Tenant-a attaches both public + its own private cache; Tenant-b attaches public only.
        let sb_a_bundle = root.join("bundles/sb-a");
        let overlays_a = prepare_sandbox_package_cache_overlays(
            &storage,
            &sb_a_bundle,
            &[pub_layer.clone(), priv_layer.clone()],
            Some("tenant-a"),
            false,
        )
        .expect("tenant-a overlays");
        assert_eq!(overlays_a.len(), 2);
        assert_eq!(overlays_a[0].mount_path, "/.mabox/pkg-cache/uv");
        assert_eq!(overlays_a[1].mount_path, "/.mabox/pkg-cache/cargo");

        let overlays_b = prepare_sandbox_package_cache_overlays(
            &storage,
            &sb_b_bundle,
            std::slice::from_ref(&pub_layer),
            Some("tenant-b"),
            false,
        )
        .expect("tenant-b public overlay");
        assert_eq!(overlays_b.len(), 1);

        // Both sandboxes share the exact same immutable lower_dir under `<cache_root>/public/`.
        assert_eq!(overlays_a[0].lower_dir, overlays_b[0].lower_dir);
        assert!(
            overlays_a[0]
                .lower_dir
                .starts_with(package_cache_root(&storage).join("public"))
        );
        // Distinct tenant scopes map to distinct tenant-segregated host directories.
        let root_dir = package_cache_root(&storage);
        let pub_scope_dir = scope_cache_dir(&root_dir, &PackageCacheScope::PublicImmutable);
        let t1_scope_dir = scope_cache_dir(
            &root_dir,
            &PackageCacheScope::TenantPrivate {
                owner_tenant: "tenant-a".to_owned(),
            },
        );
        let t2_scope_dir = scope_cache_dir(
            &root_dir,
            &PackageCacheScope::TenantPrivate {
                owner_tenant: "tenant-b".to_owned(),
            },
        );
        assert_eq!(pub_scope_dir, root_dir.join("public"));
        assert!(t1_scope_dir.starts_with(root_dir.join("tenants")));
        assert!(t2_scope_dir.starts_with(root_dir.join("tenants")));
        assert_ne!(t1_scope_dir, t2_scope_dir);
        assert_ne!(pub_scope_dir, t1_scope_dir);
        let stg1 = next_stage_path(&root_dir, "pkg-stage");
        let stg2 = next_stage_path(&root_dir, "pkg-stage");
        assert!(stg1.starts_with(&root_dir));
        assert_ne!(stg1, stg2);
        let lower_sha_before = compute_dir_sha256(&overlays_a[0].lower_dir).expect("lower sha");

        // Sandbox A mutates an existing cached file AND installs a new uncached wheel into its overlay.
        fs::write(
            overlays_a[0].merged_dir.join("wheels/demo-1.0.whl"),
            b"sandbox-a-poisoned",
        )
        .expect("mutate sb-a overlay");
        fs::write(
            overlays_a[0].merged_dir.join("wheels/uncached-2.0.whl"),
            b"sandbox-a-new-wheel",
        )
        .expect("write uncached wheel in sb-a");

        // Shared host lowerdir AND Sandbox B's view remain byte-for-byte pristine!
        let lower_sha_after =
            compute_dir_sha256(&overlays_a[0].lower_dir).expect("lower sha after");
        assert_eq!(lower_sha_before, lower_sha_after);
        assert_eq!(
            fs::read(overlays_b[0].merged_dir.join("wheels/demo-1.0.whl")).expect("read sb-b"),
            b"immutable-wheel-bytes"
        );
        assert!(
            !overlays_b[0]
                .merged_dir
                .join("wheels/uncached-2.0.whl")
                .exists()
        );

        // Cleanup removes sandbox overlay directories while preserving the shared host lowerdir.
        cleanup_sandbox_package_cache_overlays(&sb_a_bundle);
        cleanup_sandbox_package_cache_overlays(&sb_b_bundle);
        assert!(!sb_a_bundle.join("pkg-cache").exists());
        assert!(!sb_b_bundle.join("pkg-cache").exists());
        assert!(overlays_a[0].lower_dir.is_dir());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sha256_tampering_and_tar_traversal_fail_closed() {
        let root = temp_dir("tamper");
        let storage = LayerStore::open_local_fs(root.join("storage"));

        // 1. Local directory PublicImmutable fails closed if directory contents are tampered.
        let dir_src = root.join("pub-dir");
        fs::create_dir_all(&dir_src).expect("mkdir");
        fs::write(dir_src.join("a.txt"), b"original").expect("write");
        let valid_dir_sha = compute_dir_sha256(&dir_src).expect("hash dir");
        let pub_dir_layer = ResolvedPackageCacheLayer {
            cache_ref: "dir-cache@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Pip,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: dir_src.display().to_string(),
            sha256: Some(valid_dir_sha),
            mount_path: "/.mabox/pkg-cache/pip".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        assert!(materialize_package_cache_lowerdir(&storage, &pub_dir_layer, Some("t1")).is_ok());
        fs::write(dir_src.join("a.txt"), b"tampered").expect("tamper");
        let err = materialize_package_cache_lowerdir(&storage, &pub_dir_layer, Some("t1"))
            .expect_err("tampered dir must fail closed");
        assert!(err.contains("SHA-256 mismatch"), "{err}");

        // 2. Local tar PublicImmutable fails closed on digest mismatch.
        let tar_path = root.join("cache.tar");
        fs::write(&tar_path, build_tar_bytes(&[("pkg.bin", b"ok")])).expect("write tar");
        let wrong_sha = "0".repeat(64);
        let bad_tar_layer = ResolvedPackageCacheLayer {
            cache_ref: "tar-cache@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Go,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: tar_path.display().to_string(),
            sha256: Some(wrong_sha),
            mount_path: "/.mabox/pkg-cache/go".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        let err = materialize_package_cache_lowerdir(&storage, &bad_tar_layer, Some("t1"))
            .expect_err("wrong tar sha must fail closed");
        assert!(err.contains("SHA-256 mismatch"), "{err}");

        // 3. Tar symlink escaping layer boundary fails closed.
        let evil_tar = root.join("evil.tar");
        {
            let mut builder = tar::Builder::new(File::create(&evil_tar).expect("create evil tar"));
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder
                .append_link(&mut header, "escape", "../../etc/passwd")
                .expect("append symlink");
            builder.finish().expect("finish evil tar");
        }
        let evil_sha = compute_file_sha256(&evil_tar).expect("hash evil tar");
        let evil_layer = ResolvedPackageCacheLayer {
            cache_ref: "evil-cache@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Npm,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: evil_tar.display().to_string(),
            sha256: Some(evil_sha.as_str().to_owned()),
            mount_path: "/.mabox/pkg-cache/npm".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        let err = materialize_package_cache_lowerdir(&storage, &evil_layer, Some("t1"))
            .expect_err("escaping symlink must fail closed");
        assert!(err.contains("escapes layer boundary"), "{err}");

        // 4. Synthetic ext4 magic check passes on 0xEF53 at offset 1080 and rejects random bytes.
        let fake_ext4 = root.join("cache.ext4");
        let mut buf = vec![0_u8; 2048];
        buf[1080] = 0x53;
        buf[1081] = 0xEF;
        fs::write(&fake_ext4, &buf).expect("write fake ext4");
        assert!(is_ext4_image_file(&fake_ext4));
        assert!(!is_ext4_image_file(&tar_path));

        let ext4_sha = compute_file_sha256(&fake_ext4).expect("hash ext4");
        let ext4_layer = ResolvedPackageCacheLayer {
            cache_ref: "ext4-cache@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: fake_ext4.display().to_string(),
            sha256: Some(ext4_sha.as_str().to_owned()),
            mount_path: "/.mabox/pkg-cache/uv".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        let (resolved_ext4, resolved_sha) =
            materialize_package_cache_ext4(&storage, &ext4_layer, Some("t1"), None)
                .expect("direct ext4 returns without repacking");
        assert_eq!(resolved_ext4, fake_ext4);
        assert_eq!(resolved_sha, ext4_sha.as_str());

        // 5. Additional boundary checks: empty overlays, oci:// lowerdir rejection,
        // missing local artifact, missing/short/wrong-magic ext4, dir sha error + nested files,
        // tar path traversal, absolute symlink, FIFO rejection, setuid stripping, and ext4 packing.
        assert_eq!(
            prepare_sandbox_package_cache_overlays(&storage, &root, &[], Some("t1"), false)
                .expect("empty slice"),
            Vec::new()
        );
        assert!(compute_dir_sha256(&root.join("no-such-dir")).is_err());
        let nested_a = root.join("nested-a");
        fs::create_dir_all(nested_a.join("sub")).expect("mkdir nested");
        fs::write(nested_a.join("sub/file.txt"), b"v1").expect("nested v1");
        let sha_n1 = compute_dir_sha256(&nested_a).expect("nested sha 1");
        fs::write(nested_a.join("sub/file.txt"), b"v2").expect("nested v2");
        let sha_n2 = compute_dir_sha256(&nested_a).expect("nested sha 2");
        assert_ne!(sha_n1, sha_n2);

        assert!(validate_tar_rel_path(Path::new("../escape")).is_err());
        assert!(validate_tar_rel_path(Path::new("/abs/path")).is_err());
        assert_eq!(
            validate_tar_rel_path(Path::new("./sub/a.whl")).expect("clean rel"),
            PathBuf::from("sub/a.whl")
        );

        assert!(!is_ext4_image_file(&root.join("does-not-exist.ext4")));
        let tiny = root.join("tiny.bin");
        fs::write(&tiny, b"short").expect("tiny");
        assert!(!is_ext4_image_file(&tiny));
        let wrong_magic = root.join("wrong-magic.bin");
        let mut wrong_buf = vec![0_u8; 2048];
        wrong_buf[1080] = 0x53;
        wrong_buf[1081] = 0x00;
        fs::write(&wrong_magic, &wrong_buf).expect("wrong magic");
        assert!(!is_ext4_image_file(&wrong_magic));

        // Absolute symlink and forbidden FIFO tar entry fail closed.
        let abs_sym_tar = root.join("abs-sym.tar");
        {
            let mut builder = tar::Builder::new(File::create(&abs_sym_tar).expect("abs sym"));
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            builder
                .append_link(&mut hdr, "abs", "/etc/passwd")
                .expect("append abs sym");
            builder.finish().expect("finish abs sym");
        }
        assert!(extract_tar_safely(&abs_sym_tar, &root.join("out-abs")).is_err());

        let rel_escape_sym_tar = root.join("rel-escape-sym.tar");
        {
            let mut builder =
                tar::Builder::new(File::create(&rel_escape_sym_tar).expect("rel sym"));
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            builder
                .append_link(&mut hdr, "sub/escape", "../../etc/passwd")
                .expect("append rel escape sym");
            builder.finish().expect("finish rel escape sym");
        }
        assert!(extract_tar_safely(&rel_escape_sym_tar, &root.join("out-rel-sym")).is_err());

        let fifo_tar = root.join("fifo.tar");
        {
            let mut builder = tar::Builder::new(File::create(&fifo_tar).expect("fifo tar"));
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Fifo);
            hdr.set_size(0);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "bad-pipe", &[][..])
                .expect("append fifo");
            builder.finish().expect("finish fifo");
        }
        assert!(extract_tar_safely(&fifo_tar, &root.join("out-fifo")).is_err());

        let oci_layer = ResolvedPackageCacheLayer {
            cache_ref: "oci-cache@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: "oci://ghcr.io/org/uv:v1".to_owned(),
            sha256: Some(ext4_sha.as_str().to_owned()),
            mount_path: "/.mabox/pkg-cache/uv".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        assert!(materialize_package_cache_lowerdir(&storage, &oci_layer, Some("t1")).is_err());

        let missing_layer = ResolvedPackageCacheLayer {
            cache_ref: "missing@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Go,
            scope: PackageCacheScope::TenantPrivate {
                owner_tenant: "t1".to_owned(),
            },
            artifact_ref: root.join("nonexistent-path").display().to_string(),
            sha256: None,
            mount_path: "/.mabox/pkg-cache/go".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        assert!(materialize_package_cache_lowerdir(&storage, &missing_layer, Some("t1")).is_err());
        assert!(
            materialize_package_cache_ext4(&storage, &missing_layer, Some("t1"), None).is_err()
        );

        // Local directory with wrong sha256 fails closed in materialize_package_cache_ext4 too.
        let bad_dir_ext4_layer = ResolvedPackageCacheLayer {
            cache_ref: "bad-dir-ext4@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: nested_a.display().to_string(),
            sha256: Some("0".repeat(64)),
            mount_path: "/.mabox/pkg-cache/uv".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        assert!(
            materialize_package_cache_ext4(&storage, &bad_dir_ext4_layer, Some("t1"), None)
                .is_err()
        );

        // Overlapping mount paths fail closed.
        let dup_layers = vec![ext4_layer.clone(), ext4_layer];
        assert!(
            prepare_sandbox_package_cache_overlays(&storage, &root, &dup_layers, Some("t1"), false)
                .is_err()
        );

        // Failure on layer 1 rolls back and removes layer 0's overlay directory cleanly.
        let rollback_bundle = root.join("rollback-bundle");
        let rollback_layers = vec![
            ResolvedPackageCacheLayer {
                cache_ref: "ok-dir@1.0".to_owned(),
                ecosystem: PackageCacheEcosystem::Uv,
                scope: PackageCacheScope::PublicImmutable,
                artifact_ref: nested_a.display().to_string(),
                sha256: Some(sha_n2.clone()),
                mount_path: "/.mabox/pkg-cache/uv".to_owned(),
                env_defaults: BTreeMap::new(),
            },
            missing_layer,
        ];
        assert!(
            prepare_sandbox_package_cache_overlays(
                &storage,
                &rollback_bundle,
                &rollback_layers,
                Some("t1"),
                false,
            )
            .is_err()
        );
        assert!(
            !rollback_bundle.join("pkg-cache").exists(),
            "midway layer failure must roll back earlier overlays"
        );

        // Tar with directory + setuid file + safe relative symlink extracts cleanly, strips setuid,
        // and caches on 2nd call.
        let good_tar = root.join("good-link.tar");
        {
            let mut builder = tar::Builder::new(File::create(&good_tar).expect("create good tar"));
            let mut dot_hdr = tar::Header::new_gnu();
            dot_hdr.set_entry_type(tar::EntryType::Directory);
            dot_hdr.set_size(0);
            dot_hdr.set_mode(0o755);
            dot_hdr.set_cksum();
            builder
                .append_data(&mut dot_hdr, ".", &[][..])
                .expect("cur dir");
            let mut dir_hdr = tar::Header::new_gnu();
            dir_hdr.set_entry_type(tar::EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_mode(0o755);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "sub", &[][..])
                .expect("dir");
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(2);
            file_hdr.set_mode(0o4755);
            file_hdr.set_cksum();
            builder
                .append_data(&mut file_hdr, "sub/a.whl", &b"ok"[..])
                .expect("file");
            let mut wo_hdr = tar::Header::new_gnu();
            wo_hdr.set_size(2);
            wo_hdr.set_mode(0o0200);
            wo_hdr.set_cksum();
            builder
                .append_data(&mut wo_hdr, "sub/b.whl", &b"ro"[..])
                .expect("write-only file");
            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o777);
            builder
                .append_link(&mut link_hdr, "sub/latest.whl", "a.whl")
                .expect("safe relative symlink");
            builder.finish().expect("finish good tar");
        }
        let good_sha = compute_file_sha256(&good_tar).expect("good sha");
        let good_layer = ResolvedPackageCacheLayer {
            cache_ref: "good-tar@1.0".to_owned(),
            ecosystem: PackageCacheEcosystem::Uv,
            scope: PackageCacheScope::PublicImmutable,
            artifact_ref: good_tar.display().to_string(),
            sha256: Some(good_sha.as_str().to_owned()),
            mount_path: "/.mabox/pkg-cache/uv".to_owned(),
            env_defaults: BTreeMap::new(),
        };
        let dir1 = materialize_package_cache_lowerdir(&storage, &good_layer, Some("t1"))
            .expect("first extract");
        let dir2 = materialize_package_cache_lowerdir(&storage, &good_layer, Some("t1"))
            .expect("cached hit");
        assert_eq!(dir1, dir2);
        assert_eq!(
            fs::read(dir1.join("sub/latest.whl")).expect("symlink read"),
            b"ok"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir1.join("sub/a.whl"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o7777,
                0o0755,
                "setuid/setgid/sticky bits must be stripped while preserving normal rwx bits"
            );
            let mode_b = fs::metadata(dir1.join("sub/b.whl"))
                .expect("meta b")
                .permissions()
                .mode();
            assert_eq!(
                mode_b & 0o7777,
                0o0600,
                "owner read bit must be ORed in without clearing existing mode bits"
            );
        }

        // Concurrent publish race and hard-error paths for staged dir & file helpers.
        let race_dir_stage = root.join("race-dir-stage");
        let race_dir_target = root.join("race-dir-target");
        fs::create_dir_all(&race_dir_stage).expect("mkdir race stage");
        fs::create_dir_all(&race_dir_target).expect("mkdir race target");
        fs::write(race_dir_target.join("winner.txt"), b"win").expect("write winner");
        assert_eq!(
            publish_staged_dir(&race_dir_stage, &race_dir_target)
                .expect("dir race winner accepted"),
            race_dir_target
        );
        assert!(!race_dir_stage.exists());
        assert!(
            publish_staged_dir(
                &root.join("missing-stage-dir"),
                &root.join("missing-target-dir")
            )
            .is_err()
        );

        let race_file_target = root.join("race-file-target.ext4");
        fs::write(&race_file_target, b"winner").expect("write race file");
        assert_eq!(
            publish_staged_file(&root.join("missing-stage.ext4"), &race_file_target)
                .expect("file race winner accepted"),
            race_file_target
        );
        assert!(
            publish_staged_file(
                &root.join("missing-stage-2.ext4"),
                &root.join("missing-target-2.ext4"),
            )
            .is_err()
        );

        // Mock mke2fs exercises local-tar, cas-tar, and local-dir -> cached ext4 packing + 2nd hit,
        // verifying explicit mke2fs_bin, label, min_size_mib/headroom_mib sizing, and corrupt cache repack.
        #[cfg(unix)]
        {
            let mock_mke2fs = root.join("mock-mke2fs.sh");
            let mke2fs_log = root.join("mock-mke2fs.log");
            crate::test_script_util::write_executable_test_script(
                &mock_mke2fs,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nfor last; do :; done\nprintf '\\123\\357' | dd of=\"$last\" bs=1 seek=1080 conv=notrunc 2>/dev/null\n",
                    mke2fs_log.display()
                ),
            );
            let (packed_tar_ext4, p_sha1) = materialize_package_cache_ext4(
                &storage,
                &good_layer,
                Some("t1"),
                Some(&mock_mke2fs),
            )
            .expect("pack local tar to ext4");
            assert!(is_ext4_image_file(&packed_tar_ext4));
            assert_eq!(p_sha1, good_sha.as_str());
            assert_eq!(
                fs::metadata(&packed_tar_ext4).expect("packed meta").len(),
                u64::from(MIN_DISK_SIZE_MIB) * 1024 * 1024,
                "packed package cache ext4 must respect MIN_DISK_SIZE_MIB + 16 MiB headroom"
            );
            let log_after_1 = fs::read_to_string(&mke2fs_log).expect("read mke2fs log 1");
            assert_eq!(log_after_1.lines().count(), 1);
            assert!(
                log_after_1.contains("-L mabox-pkgcache"),
                "expected -L mabox-pkgcache in {log_after_1}"
            );
            let (packed_tar_ext4_cached, _) = materialize_package_cache_ext4(
                &storage,
                &good_layer,
                Some("t1"),
                Some(&mock_mke2fs),
            )
            .expect("cached ext4 hit");
            assert_eq!(packed_tar_ext4, packed_tar_ext4_cached);
            assert_eq!(
                fs::read_to_string(&mke2fs_log)
                    .expect("read mke2fs log 2")
                    .lines()
                    .count(),
                1,
                "cached ext4 hit must skip mke2fs"
            );

            // Corrupt cached ext4 file must be detected and repacked (kills `&& -> ||`).
            fs::write(&packed_tar_ext4, b"corrupt-ext4").expect("corrupt cached ext4");
            let (repacked_ext4, _) = materialize_package_cache_ext4(
                &storage,
                &good_layer,
                Some("t1"),
                Some(&mock_mke2fs),
            )
            .expect("repack corrupt ext4");
            assert_eq!(repacked_ext4, packed_tar_ext4);
            assert!(is_ext4_image_file(&repacked_ext4));
            assert_eq!(
                fs::read_to_string(&mke2fs_log)
                    .expect("read mke2fs log 3")
                    .lines()
                    .count(),
                2,
                "corrupt cached ext4 must invoke mke2fs to repack"
            );

            let cas_tar_blob = storage
                .put_bytes(&fs::read(&good_tar).expect("read good tar"))
                .expect("put cas tar");
            let cas_tar_layer = ResolvedPackageCacheLayer {
                cache_ref: "cas-tar@1.0".to_owned(),
                ecosystem: PackageCacheEcosystem::Uv,
                scope: PackageCacheScope::TenantPrivate {
                    owner_tenant: "t1".to_owned(),
                },
                artifact_ref: format_cas_ref(&cas_tar_blob.digest),
                sha256: Some(cas_tar_blob.digest.as_str().to_owned()),
                mount_path: "/.mabox/pkg-cache/uv".to_owned(),
                env_defaults: BTreeMap::new(),
            };
            let (cas_ext4, cas_sha) = materialize_package_cache_ext4(
                &storage,
                &cas_tar_layer,
                Some("t1"),
                Some(&mock_mke2fs),
            )
            .expect("pack cas tar to ext4");
            assert!(is_ext4_image_file(&cas_ext4));
            assert_eq!(
                package_cache_root(&storage),
                storage.root().join("package-caches")
            );
            assert!(cas_ext4.starts_with(storage.root().join("package-caches").join("tenants")));
            assert_eq!(cas_sha, cas_tar_blob.digest.as_str());

            let dir_ext4_layer = ResolvedPackageCacheLayer {
                cache_ref: "dir-ext4@1.0".to_owned(),
                ecosystem: PackageCacheEcosystem::Cargo,
                scope: PackageCacheScope::PublicImmutable,
                artifact_ref: nested_a.display().to_string(),
                sha256: Some(sha_n2.clone()),
                mount_path: "/.mabox/pkg-cache/cargo".to_owned(),
                env_defaults: BTreeMap::new(),
            };
            let (dir_ext4, dir_sha) = materialize_package_cache_ext4(
                &storage,
                &dir_ext4_layer,
                Some("t1"),
                Some(&mock_mke2fs),
            )
            .expect("pack dir to ext4");
            assert!(is_ext4_image_file(&dir_ext4));
            assert_eq!(dir_sha, sha_n2);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tar_hardlinks_and_in_root_relative_symlinks_succeed_while_escapes_fail_closed() {
        let root = temp_dir("uv-links");

        // Direct lexical boundary tests for validate_relative_symlink_within_root.
        assert!(validate_relative_symlink_within_root(Path::new("a"), Path::new("")).is_err());
        assert!(
            validate_relative_symlink_within_root(Path::new("top"), Path::new("sibling")).is_ok()
        );
        assert!(
            validate_relative_symlink_within_root(Path::new("top"), Path::new("../outside"))
                .is_err()
        );
        assert!(
            validate_relative_symlink_within_root(
                Path::new("wheels-v8/pypi/rich/13.9.4-py3-none-any"),
                Path::new("../../../archive-v0/66cq9k9k46aq5387cq9e87jz"),
            )
            .is_ok()
        );
        assert!(
            validate_relative_symlink_within_root(
                Path::new("wheels-v8/pypi/rich/13.9.4-py3-none-any"),
                Path::new("../../../../etc/passwd"),
            )
            .is_err()
        );
        assert!(
            validate_relative_symlink_within_root(Path::new("a/b"), Path::new("./c/../../d"))
                .is_ok()
        );
        assert!(
            validate_relative_symlink_within_root(Path::new("a/b"), Path::new("./c/../../../d"))
                .is_err()
        );
        assert!(
            validate_relative_symlink_within_root(Path::new("a/b"), Path::new("/etc/passwd"))
                .is_err()
        );

        // Real uv-style archive:
        // 1. Symlink appears BEFORE target dir/file (`wheels-v8/pypi/rich/13.9.4 -> ../../../archive-v0/pkg`)
        // 2. Content-addressed file (`files-v0/18/blob`)
        // 3. Hardlink (`archive-v0/pkg/core.py -> ./files-v0/18/blob`)
        let uv_tar = root.join("uv-layout.tar");
        {
            let mut builder = tar::Builder::new(File::create(&uv_tar).expect("create uv tar"));
            let mut sym_hdr = tar::Header::new_gnu();
            sym_hdr.set_entry_type(tar::EntryType::Symlink);
            sym_hdr.set_size(0);
            sym_hdr.set_mode(0o777);
            builder
                .append_link(
                    &mut sym_hdr,
                    "./wheels-v8/pypi/rich/13.9.4-py3-none-any",
                    "../../../archive-v0/pkg1",
                )
                .expect("append uv symlink");

            let payload = b"def rich_ok(): return True\n";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_size(payload.len() as u64);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            builder
                .append_data(&mut file_hdr, "./files-v0/18/blob1", &payload[..])
                .expect("append files-v0 blob");

            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Link);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o644);
            builder
                .append_link(
                    &mut link_hdr,
                    "./archive-v0/pkg1/core.py",
                    "./files-v0/18/blob1",
                )
                .expect("append uv hardlink");

            builder.finish().expect("finish uv tar");
        }
        let uv_dest = root.join("uv-out");
        fs::create_dir_all(&uv_dest).expect("mkdir uv-out");
        extract_tar_safely(&uv_tar, &uv_dest).expect("uv-style tar must extract cleanly");
        assert_eq!(
            fs::read(uv_dest.join("archive-v0/pkg1/core.py")).expect("read hardlinked file"),
            b"def rich_ok(): return True\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let src_ino = fs::metadata(uv_dest.join("files-v0/18/blob1"))
                .expect("blob meta")
                .ino();
            let dst_ino = fs::metadata(uv_dest.join("archive-v0/pkg1/core.py"))
                .expect("hardlink meta")
                .ino();
            assert_eq!(
                src_ino, dst_ino,
                "hard link must share inode with files-v0 blob"
            );
            assert_eq!(
                fs::read(uv_dest.join("wheels-v8/pypi/rich/13.9.4-py3-none-any/core.py"))
                    .expect("read through in-root relative symlink"),
                b"def rich_ok(): return True\n"
            );
        }

        // Hardlink failure modes: escaping path, missing target, and directory target all fail closed.
        let bad_hl_escape = root.join("bad-hl-escape.tar");
        {
            let mut builder = tar::Builder::new(File::create(&bad_hl_escape).expect("create"));
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Link);
            hdr.set_size(0);
            hdr.set_mode(0o644);
            builder
                .append_link(&mut hdr, "a.py", "../outside")
                .expect("append escaping hardlink");
            builder.finish().expect("finish");
        }
        let out_hl1 = root.join("out-hl1");
        fs::create_dir_all(&out_hl1).expect("mkdir");
        assert!(extract_tar_safely(&bad_hl_escape, &out_hl1).is_err());

        let bad_hl_missing = root.join("bad-hl-missing.tar");
        {
            let mut builder = tar::Builder::new(File::create(&bad_hl_missing).expect("create"));
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Link);
            hdr.set_size(0);
            hdr.set_mode(0o644);
            builder
                .append_link(&mut hdr, "a.py", "missing.py")
                .expect("append missing hardlink");
            builder.finish().expect("finish");
        }
        let out_hl2 = root.join("out-hl2");
        fs::create_dir_all(&out_hl2).expect("mkdir");
        let err = extract_tar_safely(&bad_hl_missing, &out_hl2)
            .expect_err("hardlink to missing target must fail");
        assert!(err.contains("target missing"), "{err}");

        let bad_hl_dir = root.join("bad-hl-dir.tar");
        {
            let mut builder = tar::Builder::new(File::create(&bad_hl_dir).expect("create"));
            let mut dhdr = tar::Header::new_gnu();
            dhdr.set_entry_type(tar::EntryType::Directory);
            dhdr.set_size(0);
            dhdr.set_mode(0o755);
            dhdr.set_cksum();
            builder
                .append_data(&mut dhdr, "adir", &[][..])
                .expect("append dir");
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Link);
            hdr.set_size(0);
            hdr.set_mode(0o644);
            builder
                .append_link(&mut hdr, "link-to-dir", "adir")
                .expect("append dir hardlink");
            builder.finish().expect("finish");
        }
        let out_hl3 = root.join("out-hl3");
        fs::create_dir_all(&out_hl3).expect("mkdir");
        let err =
            extract_tar_safely(&bad_hl_dir, &out_hl3).expect_err("hardlink to directory must fail");
        assert!(err.contains("regular file"), "{err}");

        // Symlink-on-symlink escape chain (`sub/up -> ..` then `sub/up/escape -> ../outside`)
        // must fail closed via ensure_no_symlink_ancestors.
        #[cfg(unix)]
        {
            let chain_tar = root.join("symlink-chain.tar");
            {
                let mut builder = tar::Builder::new(File::create(&chain_tar).expect("create"));
                let mut h1 = tar::Header::new_gnu();
                h1.set_entry_type(tar::EntryType::Symlink);
                h1.set_size(0);
                h1.set_mode(0o777);
                builder
                    .append_link(&mut h1, "sub/up", "..")
                    .expect("append sub/up");
                let mut h2 = tar::Header::new_gnu();
                h2.set_entry_type(tar::EntryType::Symlink);
                h2.set_size(0);
                h2.set_mode(0o777);
                builder
                    .append_link(&mut h2, "sub/up/escape", "../outside")
                    .expect("append chained symlink");
                builder.finish().expect("finish");
            }
            let out_chain = root.join("out-chain");
            fs::create_dir_all(&out_chain).expect("mkdir");
            let err = extract_tar_safely(&chain_tar, &out_chain)
                .expect_err("symlink ancestor traversal must fail closed");
            assert!(err.contains("traverses symlink ancestor"), "{err}");
        }

        let _ = fs::remove_dir_all(&root);
    }
}
