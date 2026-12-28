//! Spec-compliant OCI layer unpacker (gzip, zstd, raw tar) with whiteout
//! processing, `ZipSlip` / symlink escape defense, and `mabox-guest-agent`
//! runtime injection.

use std::collections::{HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::workspace::{
    OciContainmentEffect, OciContainmentError, OciContainmentEvent, OciContainmentState,
    OciPathContainmentFsm, OciPathStep,
};
use tar::{Archive, EntryType};

use crate::{OciError, OciImageConfig, PulledLayer};

/// Path inside the guest rootfs where `mabox-guest-agent` is injected when
/// building from an OCI image (leaving the image's own `/sbin/init` intact).
pub const GUEST_INIT_PATH: &str = "/sbin/mabox-init";

/// Path inside the guest rootfs where OCI default runtime metadata (`env`,
/// `working_dir`, `user`, `entrypoint`, `cmd`) is persisted.
pub const GUEST_IMAGE_CONFIG_PATH: &str = "/etc/mabox/image-config.json";

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";
const MAX_SYMLINK_DEPTH: usize = 40;
const UNPACK_IO_BUFFER_BYTES: usize = 256 * 1024;

/// Supported OCI layer archive compression formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayerCompression {
    None,
    Gzip,
    Zstd,
}

impl LayerCompression {
    /// Detects compression from media type first, then inspects leading magic
    /// bytes (`1f 8b` for gzip, `28 b5 2f fd` for zstd).
    ///
    /// # Errors
    ///
    /// Returns [`OciError::Io`] if the layer file cannot be opened.
    pub fn detect(media_type: &str, path: &Path) -> Result<Self, OciError> {
        let lower = media_type.to_ascii_lowercase();
        if lower.ends_with("+gzip") || lower.ends_with("tar.gzip") {
            return Ok(Self::Gzip);
        }
        if lower.ends_with("+zstd") || lower.ends_with("tar.zstd") {
            return Ok(Self::Zstd);
        }
        let mut file = File::open(path)?;
        let mut magic = [0_u8; 4];
        let n = file.read(&mut magic)?;
        if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
            return Ok(Self::Gzip);
        }
        if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
            return Ok(Self::Zstd);
        }
        Ok(Self::None)
    }
}

/// Summary statistics returned by [`unpack_oci_layers`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UnpackReport {
    pub layers_applied: usize,
    pub files_extracted: u64,
    pub whiteouts_applied: u64,
}

/// Opens a single pulled OCI layer as a streaming uncompressed `tar` byte
/// reader (transparently decompressing `gzip` or `zstd`), allowing callers to
/// stream suffix layers directly into an isolated build VM over `AF_VSOCK`
/// without unpacking untrusted tarballs or mounting `ext4` on the host (#97).
///
/// # Errors
///
/// Returns [`OciError`] if opening the layer file or initializing the stream
/// decompressor fails.
pub fn open_layer_tar_reader(layer: &PulledLayer) -> Result<Box<dyn Read + Send>, OciError> {
    let compression = LayerCompression::detect(&layer.media_type, &layer.path)?;
    let file = BufReader::with_capacity(UNPACK_IO_BUFFER_BYTES, File::open(&layer.path)?);
    match compression {
        LayerCompression::None => Ok(Box::new(file)),
        LayerCompression::Gzip => Ok(Box::new(GzDecoder::new(file))),
        LayerCompression::Zstd => Ok(Box::new(zstd::stream::read::Decoder::with_buffer(file)?)),
    }
}

/// Applies an ordered list of OCI layers into `dest_dir`, honoring OCI
/// `.wh.<name>` and `.wh..wh..opq` whiteouts while enforcing strict path
/// containment.
///
/// # Errors
///
/// Returns [`OciError::UnsafeLayerEntry`] on path traversal attempts, or
/// [`OciError::Io`] on extraction errors.
pub fn unpack_oci_layers(
    layers: &[PulledLayer],
    dest_dir: &Path,
) -> Result<UnpackReport, OciError> {
    fs::create_dir_all(dest_dir)?;
    let mut report = UnpackReport::default();

    for layer in layers {
        let compression = LayerCompression::detect(&layer.media_type, &layer.path)?;
        let file = BufReader::with_capacity(UNPACK_IO_BUFFER_BYTES, File::open(&layer.path)?);
        match compression {
            LayerCompression::None => {
                apply_tar_layer(file, dest_dir, &mut report)?;
            }
            LayerCompression::Gzip => {
                let decoder = GzDecoder::new(file);
                apply_tar_layer(decoder, dest_dir, &mut report)?;
            }
            LayerCompression::Zstd => {
                let decoder = zstd::stream::read::Decoder::with_buffer(file)?;
                apply_tar_layer(decoder, dest_dir, &mut report)?;
            }
        }
        report.layers_applied += 1;
    }

    Ok(report)
}

#[allow(clippy::too_many_lines)]
fn apply_tar_layer<R: Read>(
    reader: R,
    dest_dir: &Path,
    report: &mut UnpackReport,
) -> Result<(), OciError> {
    let mut archive = Archive::new(reader);
    let mut created_in_layer: HashSet<PathBuf> = HashSet::new();
    // Per-layer cache of relative directory paths whose entire prefix chain
    // inside `dest_dir` has been verified symlink-free, real, and writable.
    // Invalidated conservatively on any symlink extraction, whiteout, or
    // path replacement so containment invariants remain strictly identical.
    let mut verified_safe_dirs: HashSet<PathBuf> = HashSet::new();
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    let mut copy_buf = vec![0_u8; UNPACK_IO_BUFFER_BYTES];
    make_dir_writable(dest_dir);

    for entry_result in archive.entries()? {
        let mut entry = entry_result?;
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();
        let raw_path = entry.path()?.into_owned();
        let Some(rel_path) = sanitize_relative_path(&raw_path)? else {
            continue;
        };

        let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
        let parent_cached =
            !parent_rel.as_os_str().is_empty() && verified_safe_dirs.contains(parent_rel);

        // Ensure no ancestor inside `dest_dir` is an absolute or escaping symlink
        // BEFORE processing whiteouts or extracting entries.
        if !parent_cached {
            verify_no_symlink_escape(dest_dir, &rel_path)?;
        }

        let file_name = rel_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();

        // Handle OCI opaque whiteout: remove all lower-layer entries in this
        // directory while preserving entries already created in this layer.
        if file_name == OPAQUE_WHITEOUT {
            let parent_abs = dest_dir.join(parent_rel);
            if parent_abs.is_dir() {
                make_dir_writable(&parent_abs);
                for child in fs::read_dir(&parent_abs)? {
                    let child = child?;
                    let child_rel = parent_rel.join(child.file_name());
                    if !created_in_layer.contains(&child_rel) {
                        remove_any(&child.path())?;
                        invalidate_verified_dir_subtree(&mut verified_safe_dirs, &child_rel);
                        report.whiteouts_applied += 1;
                    }
                }
            }
            continue;
        }

        // Handle single-entry whiteout `.wh.<target>`.
        if let Some(target_name) = file_name.strip_prefix(WHITEOUT_PREFIX) {
            if !target_name.is_empty() && target_name != "." && target_name != ".." {
                let target_rel = rel_path
                    .parent()
                    .map_or_else(|| PathBuf::from(target_name), |p| p.join(target_name));
                let target_abs = dest_dir.join(&target_rel);
                if target_abs.symlink_metadata().is_ok() {
                    if let Some(parent) = target_abs.parent() {
                        make_dir_writable(parent);
                    }
                    remove_any(&target_abs)?;
                    invalidate_verified_dir_subtree(&mut verified_safe_dirs, &target_rel);
                    report.whiteouts_applied += 1;
                }
            }
            continue;
        }

        let target_abs = dest_dir.join(&rel_path);
        if !parent_cached && !parent_rel.as_os_str().is_empty() {
            let parent_abs = dest_dir.join(parent_rel);
            fs::create_dir_all(&parent_abs)?;
            make_dir_writable(&parent_abs);
            record_verified_safe_dir_chain(dest_dir, parent_rel, &mut verified_safe_dirs);
        }

        match entry_type {
            EntryType::Directory => {
                // Use `symlink_metadata()` (never `Path::is_dir()`, which follows symlinks!)
                // so a prior symlink pointing to an outside host directory is unlinked and
                // replaced with a real directory instead of chmodding the outside target.
                let mut already_real_dir = false;
                if let Ok(meta) = target_abs.symlink_metadata() {
                    if meta.file_type().is_dir() {
                        already_real_dir = true;
                    } else {
                        remove_any(&target_abs)?;
                        invalidate_verified_dir_subtree(&mut verified_safe_dirs, &rel_path);
                    }
                }
                if !already_real_dir {
                    fs::create_dir_all(&target_abs)?;
                }
                make_dir_writable(&target_abs);
                if parent_rel.as_os_str().is_empty() || verified_safe_dirs.contains(parent_rel) {
                    verified_safe_dirs.insert(rel_path.clone());
                }
                if let Some(m) = mode {
                    deferred_dir_modes.push((rel_path.clone(), m));
                }
                record_created_with_ancestors(&mut created_in_layer, &rel_path);
            }
            EntryType::Regular | EntryType::Continuous => {
                // O_CREAT | O_EXCL (`create_new(true)`) never follows a leaf symlink
                // and saves an `lstat(2)` syscall on the common new-file path.
                let mut out = match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&target_abs)
                {
                    Ok(file) => file,
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        remove_any(&target_abs)?;
                        invalidate_verified_dir_subtree(&mut verified_safe_dirs, &rel_path);
                        OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .open(&target_abs)?
                    }
                    Err(err) => return Err(err.into()),
                };
                copy_with_buf(&mut entry, &mut out, &mut copy_buf)?;
                if let Some(m) = mode {
                    set_unix_mode_file(&out, m);
                }
                drop(out);
                record_created_with_ancestors(&mut created_in_layer, &rel_path);
                report.files_extracted += 1;
            }
            EntryType::Symlink => {
                let link_target = entry.link_name()?.ok_or_else(|| {
                    OciError::UnsafeLayerEntry(format!(
                        "symlink entry {} missing target",
                        rel_path.display()
                    ))
                })?;
                if target_abs.symlink_metadata().is_ok() {
                    remove_any(&target_abs)?;
                }
                invalidate_verified_dir_subtree(&mut verified_safe_dirs, &rel_path);
                create_symlink(&link_target, &target_abs)?;
                record_created_with_ancestors(&mut created_in_layer, &rel_path);
                report.files_extracted += 1;
            }
            EntryType::Link => {
                let link_target = entry.link_name()?.ok_or_else(|| {
                    OciError::UnsafeLayerEntry(format!(
                        "hardlink entry {} missing target",
                        rel_path.display()
                    ))
                })?;
                let Some(clean_link) = sanitize_relative_path(&link_target)? else {
                    return Err(OciError::UnsafeLayerEntry(format!(
                        "hardlink {} has empty target",
                        rel_path.display()
                    )));
                };
                verify_path_no_symlink_escape(dest_dir, &clean_link)?;
                let src_abs = dest_dir.join(&clean_link);
                if target_abs.symlink_metadata().is_ok() {
                    remove_any(&target_abs)?;
                    invalidate_verified_dir_subtree(&mut verified_safe_dirs, &rel_path);
                }
                if src_abs.symlink_metadata().is_ok() {
                    fs::hard_link(&src_abs, &target_abs)?;
                }
                record_created_with_ancestors(&mut created_in_layer, &rel_path);
                report.files_extracted += 1;
            }
            // Device nodes, FIFOs, PAX headers, GNU longname headers:
            // Device/FIFO nodes are skipped cleanly for unprivileged extraction.
            _ => {}
        }
    }

    // Apply directory modes bottom-up so read-only dirs don't block child writes.
    // Any directory invalidated from `verified_safe_dirs` (e.g. replaced by a
    // symlink later in the same layer) is re-verified via `OciPathContainmentFsm`.
    for (dir_rel, mode) in deferred_dir_modes.into_iter().rev() {
        let dir_abs = dest_dir.join(&dir_rel);
        if verified_safe_dirs.contains(&dir_rel) {
            set_unix_mode(&dir_abs, mode);
            continue;
        }
        if verify_path_no_symlink_escape(dest_dir, &dir_rel).is_err() {
            continue;
        }
        if fs::symlink_metadata(&dir_abs).is_ok_and(|meta| meta.file_type().is_dir()) {
            set_unix_mode(&dir_abs, mode);
        }
    }
    Ok(())
}

fn copy_with_buf<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
) -> io::Result<()> {
    loop {
        let n = reader.read(buf)?;
        if n == 0 {
            return Ok(());
        }
        writer.write_all(&buf[..n])?;
    }
}

fn invalidate_verified_dir_subtree(cache: &mut HashSet<PathBuf>, rel_path: &Path) {
    cache.retain(|dir| !dir.starts_with(rel_path));
}

fn record_verified_safe_dir_chain(dest_dir: &Path, rel_dir: &Path, cache: &mut HashSet<PathBuf>) {
    let mut cur = PathBuf::new();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            return;
        };
        cur.push(part);
        if cache.contains(&cur) {
            continue;
        }
        let abs = dest_dir.join(&cur);
        match fs::symlink_metadata(&abs) {
            Ok(meta) if meta.file_type().is_dir() => {
                make_dir_writable(&abs);
                cache.insert(cur.clone());
            }
            _ => {
                // Stop caching at the first non-directory (e.g. an internal
                // relative symlink like `bin -> usr/bin`).
                return;
            }
        }
    }
}

/// Injects `mabox-guest-agent` (at `/sbin/mabox-init`), standard Linux
/// mountpoints, `/etc/resolv.conf`, and `/etc/mabox/image-config.json` into an
/// unpacked OCI rootfs directory without clobbering the image's own `/sbin/init`.
///
/// # Errors
///
/// Returns [`OciError::Io`] or [`OciError::Json`] if directories or files cannot
/// be written.
pub fn inject_mabox_guest_runtime(
    rootfs_dir: &Path,
    guest_agent_bin: Option<&Path>,
    config: &OciImageConfig,
) -> Result<(), OciError> {
    for rel in [
        "proc",
        "sys",
        "dev",
        "dev/pts",
        "tmp",
        "run",
        "etc",
        "etc/mabox",
        "sbin",
    ] {
        verify_path_no_symlink_escape(rootfs_dir, Path::new(rel))?;
        let dir = rootfs_dir.join(rel);
        if dir.symlink_metadata().is_err() {
            fs::create_dir_all(&dir)?;
        }
    }
    let tmp_dir = rootfs_dir.join("tmp");
    if tmp_dir
        .symlink_metadata()
        .is_ok_and(|meta| !meta.file_type().is_symlink())
    {
        set_unix_mode(&tmp_dir, 0o1777);
    }

    let cfg_rel = Path::new(GUEST_IMAGE_CONFIG_PATH.trim_start_matches('/'));
    verify_no_symlink_escape(rootfs_dir, cfg_rel)?;
    let cfg_path = rootfs_dir.join(cfg_rel);
    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if cfg_path.symlink_metadata().is_ok() {
        remove_any(&cfg_path)?;
    }
    let encoded = serde_json::to_vec_pretty(config)?;
    fs::write(&cfg_path, encoded)?;
    set_unix_mode(&cfg_path, 0o644);

    if let Some(agent_src) = guest_agent_bin {
        let init_rel = Path::new(GUEST_INIT_PATH.trim_start_matches('/'));
        verify_no_symlink_escape(rootfs_dir, init_rel)?;
        let dest = rootfs_dir.join(init_rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
            make_dir_writable(parent);
        }
        if dest.symlink_metadata().is_ok() {
            remove_any(&dest)?;
        }
        fs::copy(agent_src, &dest)?;
        set_unix_mode(&dest, 0o755);
    }

    let resolv_rel = Path::new("etc/resolv.conf");
    verify_no_symlink_escape(rootfs_dir, resolv_rel)?;
    let resolv = rootfs_dir.join(resolv_rel);
    if resolv.symlink_metadata().is_err() {
        fs::write(&resolv, b"nameserver 1.1.1.1\nnameserver 8.8.8.8\n")?;
        set_unix_mode(&resolv, 0o644);
    }

    Ok(())
}

fn sanitize_relative_path(raw: &Path) -> Result<Option<PathBuf>, OciError> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(OciError::UnsafeLayerEntry(format!(
                    "disallowed path component in OCI tar entry: {}",
                    raw.display()
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn record_created_with_ancestors(created_in_layer: &mut HashSet<PathBuf>, rel_path: &Path) {
    let mut cur = Some(rel_path);
    while let Some(path) = cur {
        if path.as_os_str().is_empty() {
            break;
        }
        if !created_in_layer.insert(path.to_path_buf()) {
            break;
        }
        cur = path.parent();
    }
}

fn verify_no_symlink_escape(dest_dir: &Path, rel_path: &Path) -> Result<(), OciError> {
    verify_symlink_containment(dest_dir, rel_path, false)
}

fn verify_path_no_symlink_escape(dest_dir: &Path, rel_path: &Path) -> Result<(), OciError> {
    verify_symlink_containment(dest_dir, rel_path, true)
}

fn verify_symlink_containment(
    dest_dir: &Path,
    rel_path: &Path,
    check_leaf: bool,
) -> Result<(), OciError> {
    let components: Vec<_> = rel_path.components().collect();
    let end = if check_leaf {
        components.len()
    } else {
        components.len().saturating_sub(1)
    };
    if end == 0 {
        return Ok(());
    }

    let mut initial_steps: VecDeque<OciPathStep<OsString>> = VecDeque::with_capacity(end);
    for comp in &components[..end] {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => {
                initial_steps.push_back(OciPathStep::Normal((*part).to_os_string()));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(OciError::UnsafeLayerEntry(format!(
                    "disallowed path component in {}",
                    rel_path.display()
                )));
            }
        }
    }

    let mut fsm = OciContainmentState::new(initial_steps, MAX_SYMLINK_DEPTH);
    while !fsm.finished {
        let outcome = OciPathContainmentFsm::step(&fsm, &OciContainmentEvent::Advance)
            .map_err(|err| map_containment_err(err, rel_path, None, None))?;
        fsm = outcome.state;
        if outcome
            .effects
            .contains(&OciContainmentEffect::ProbeCurrentPath)
        {
            let mut candidate = dest_dir.to_path_buf();
            for seg in &fsm.current {
                candidate.push(seg);
            }
            if let Ok(meta) = fs::symlink_metadata(&candidate)
                && meta.file_type().is_symlink()
            {
                let target = fs::read_link(&candidate)?;
                let mut is_absolute = target.is_absolute();
                let mut target_steps = Vec::new();
                for comp in target.components() {
                    match comp {
                        Component::CurDir => {}
                        Component::ParentDir => target_steps.push(OciPathStep::Parent),
                        Component::Normal(p) => {
                            target_steps.push(OciPathStep::Normal(p.to_os_string()));
                        }
                        Component::RootDir | Component::Prefix(_) => {
                            is_absolute = true;
                        }
                    }
                }
                let probe_outcome = OciPathContainmentFsm::step(
                    &fsm,
                    &OciContainmentEvent::ProbeSymlink {
                        is_absolute,
                        target_steps,
                    },
                )
                .map_err(|err| {
                    map_containment_err(err, rel_path, Some(&candidate), Some(&target))
                })?;
                fsm = probe_outcome.state;
            } else {
                let probe_outcome =
                    OciPathContainmentFsm::step(&fsm, &OciContainmentEvent::ProbeNotSymlink)
                        .map_err(|err| map_containment_err(err, rel_path, None, None))?;
                fsm = probe_outcome.state;
            }
        }
    }
    Ok(())
}

fn map_containment_err(
    err: OciContainmentError,
    rel_path: &Path,
    candidate: Option<&Path>,
    target: Option<&Path>,
) -> OciError {
    match err {
        OciContainmentError::EscapesRootfs => OciError::UnsafeLayerEntry(format!(
            "symlink ancestor for {} escapes rootfs",
            rel_path.display()
        )),
        OciContainmentError::SymlinkDepthExceeded => OciError::UnsafeLayerEntry(format!(
            "symlink chain depth exceeded for {}",
            rel_path.display()
        )),
        OciContainmentError::AbsoluteSymlinkEscape => OciError::UnsafeLayerEntry(format!(
            "absolute symlink ancestor {} -> {} escapes rootfs",
            candidate.unwrap_or(rel_path).display(),
            target.unwrap_or_else(|| Path::new("")).display()
        )),
        OciContainmentError::PendingProbeRequired
        | OciContainmentError::UnexpectedProbeResponse => OciError::UnsafeLayerEntry(format!(
            "internal symlink containment violation for {}: {err:?}",
            rel_path.display()
        )),
    }
}

fn remove_any(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_dir() {
        make_tree_writable(path);
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    // Never follow a symlink when applying POSIX permissions.
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return;
    }
    let masked = mode & 0o7777;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(masked));
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) {}

#[cfg(unix)]
fn set_unix_mode_file(file: &File, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let masked = mode & 0o7777;
    let _ = file.set_permissions(fs::Permissions::from_mode(masked));
}

#[cfg(not(unix))]
fn set_unix_mode_file(_file: &File, _mode: u32) {}

#[cfg(unix)]
fn make_dir_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_dir()
    {
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700));
        }
    }
}

#[cfg(not(unix))]
fn make_dir_writable(_path: &Path) {}

#[cfg(unix)]
fn make_tree_writable(root: &Path) {
    make_dir_writable(root);
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                make_tree_writable(&p);
            }
        }
    }
}

#[cfg(not(unix))]
fn make_tree_writable(_root: &Path) {}

#[cfg(unix)]
fn create_symlink(original: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(original, link)
}

#[cfg(not(unix))]
fn create_symlink(_original: &Path, _link: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn make_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for (path, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                builder.append_data(&mut hdr, path, *data).expect("append");
            }
            builder.finish().expect("finish");
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        io::Write::write_all(&mut gz, &tar_bytes).expect("gz write");
        gz.finish().expect("gz finish")
    }

    #[test]
    fn unpacks_layers_with_whiteouts_and_opaque_whiteout_and_guest_injection() {
        let base = std::env::temp_dir().join(format!("mabox-oci-unpack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");

        let l1_path = base.join("l1.tar.gz");
        let l2_path = base.join("l2.tar.gz");
        fs::write(
            &l1_path,
            make_tar_gz(&[
                ("app/keep.txt", b"v1"),
                ("app/delete-me.txt", b"gone"),
                ("etc/conf/old1.conf", b"old1"),
                ("etc/conf/old2.conf", b"old2"),
            ]),
        )
        .expect("write l1");
        fs::write(
            &l2_path,
            make_tar_gz(&[
                ("app/.wh.delete-me.txt", b""),
                ("app/added.txt", b"v2"),
                ("etc/conf/.wh..wh..opq", b""),
                ("etc/conf/new.conf", b"fresh"),
            ]),
        )
        .expect("write l2");

        let rootfs = base.join("rootfs");
        let report = unpack_oci_layers(
            &[
                PulledLayer {
                    digest: "sha256:00".to_owned(),
                    media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                    path: l1_path,
                    size_bytes: 0,
                    cache_hit: false,
                },
                PulledLayer {
                    digest: "sha256:01".to_owned(),
                    media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                    path: l2_path,
                    size_bytes: 0,
                    cache_hit: false,
                },
            ],
            &rootfs,
        )
        .expect("unpack");

        assert_eq!(report.layers_applied, 2);
        assert!(report.whiteouts_applied >= 3);
        assert_eq!(
            fs::read_to_string(rootfs.join("app/keep.txt")).unwrap(),
            "v1"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("app/added.txt")).unwrap(),
            "v2"
        );
        assert!(!rootfs.join("app/delete-me.txt").exists());
        assert!(!rootfs.join("etc/conf/old1.conf").exists());
        assert!(!rootfs.join("etc/conf/old2.conf").exists());
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/conf/new.conf")).unwrap(),
            "fresh"
        );

        let fake_agent = base.join("mabox-guest-agent");
        fs::write(&fake_agent, b"#!/bin/sh\n").expect("write fake agent");
        let mut cfg = OciImageConfig::default();
        cfg.env
            .insert("NODE_ENV".to_owned(), "production".to_owned());
        cfg.working_dir = Some("/app".to_owned());
        inject_mabox_guest_runtime(&rootfs, Some(&fake_agent), &cfg).expect("inject");

        assert!(rootfs.join("sbin/mabox-init").is_file());
        let saved: OciImageConfig = serde_json::from_slice(
            &fs::read(rootfs.join("etc/mabox/image-config.json")).expect("read cfg"),
        )
        .expect("parse cfg");
        assert_eq!(saved.working_dir.as_deref(), Some("/app"));
        assert_eq!(
            saved.env.get("NODE_ENV").map(String::as_str),
            Some("production")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn rejects_absolute_symlink_escape_in_unpack_whiteout_hardlink_and_guest_injection() {
        let base =
            std::env::temp_dir().join(format!("mabox-oci-symlink-escape-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");
        let outside = base.join("outside");
        fs::create_dir_all(&outside).expect("mkdir outside");
        let victim = outside.join("victim.txt");
        fs::write(&victim, b"precious").expect("write victim");

        // 1. Absolute symlink ancestor followed by regular file write.
        let mut tar_abs = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_abs);
            let mut h1 = tar::Header::new_gnu();
            h1.set_entry_type(EntryType::Symlink);
            h1.set_size(0);
            h1.set_mode(0o777);
            h1.set_cksum();
            b.append_link(&mut h1, "escape", &outside).expect("symlink");

            let data = b"pwned";
            let mut h2 = tar::Header::new_gnu();
            h2.set_size(data.len() as u64);
            h2.set_mode(0o644);
            h2.set_cksum();
            b.append_data(&mut h2, "escape/pwn.txt", &data[..])
                .expect("file");
            b.finish().expect("finish");
        }
        let l_abs = base.join("abs.tar");
        fs::write(&l_abs, &tar_abs).expect("write");
        let rootfs1 = base.join("rootfs1");
        let err = unpack_oci_layers(
            &[PulledLayer {
                digest: "sha256:aa".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                path: l_abs,
                size_bytes: 0,
                cache_hit: false,
            }],
            &rootfs1,
        )
        .expect_err("absolute symlink ancestor must be rejected");
        assert!(matches!(err, OciError::UnsafeLayerEntry(_)));
        assert!(!outside.join("pwn.txt").exists());

        // 2. Whiteout through absolute symlink ancestor must NOT delete host files.
        let mut tar_wh = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_wh);
            let mut h1 = tar::Header::new_gnu();
            h1.set_entry_type(EntryType::Symlink);
            h1.set_size(0);
            h1.set_mode(0o777);
            h1.set_cksum();
            b.append_link(&mut h1, "escape", &outside).expect("symlink");

            let mut h2 = tar::Header::new_gnu();
            h2.set_size(0);
            h2.set_mode(0o644);
            h2.set_cksum();
            b.append_data(&mut h2, "escape/.wh.victim.txt", &[][..])
                .expect("whiteout");
            b.finish().expect("finish");
        }
        let l_wh = base.join("wh.tar");
        fs::write(&l_wh, &tar_wh).expect("write");
        let rootfs2 = base.join("rootfs2");
        let err = unpack_oci_layers(
            &[PulledLayer {
                digest: "sha256:bb".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                path: l_wh,
                size_bytes: 0,
                cache_hit: false,
            }],
            &rootfs2,
        )
        .expect_err("whiteout through escaping symlink must be rejected");
        assert!(matches!(err, OciError::UnsafeLayerEntry(_)));
        assert!(victim.exists());

        // 3. Hardlink targeting a path through an absolute symlink must be rejected.
        let mut tar_hl = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_hl);
            let mut h1 = tar::Header::new_gnu();
            h1.set_entry_type(EntryType::Symlink);
            h1.set_size(0);
            h1.set_mode(0o777);
            h1.set_cksum();
            b.append_link(&mut h1, "escape", &outside).expect("symlink");

            let mut h2 = tar::Header::new_gnu();
            h2.set_entry_type(EntryType::Link);
            h2.set_size(0);
            h2.set_mode(0o644);
            h2.set_cksum();
            b.append_link(&mut h2, "stolen.txt", "escape/victim.txt")
                .expect("hardlink");
            b.finish().expect("finish");
        }
        let l_hl = base.join("hl.tar");
        fs::write(&l_hl, &tar_hl).expect("write");
        let rootfs3 = base.join("rootfs3");
        let err = unpack_oci_layers(
            &[PulledLayer {
                digest: "sha256:cc".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                path: l_hl,
                size_bytes: 0,
                cache_hit: false,
            }],
            &rootfs3,
        )
        .expect_err("hardlink through escaping symlink must be rejected");
        assert!(matches!(err, OciError::UnsafeLayerEntry(_)));

        // 4. Guest runtime injection must reject escaping `etc` / `sbin` symlinks.
        let rootfs4 = base.join("rootfs4");
        fs::create_dir_all(&rootfs4).expect("mkdir rootfs4");
        std::os::unix::fs::symlink(&outside, rootfs4.join("etc")).expect("symlink etc");
        let err = inject_mabox_guest_runtime(&rootfs4, None, &OciImageConfig::default())
            .expect_err("guest injection through escaping etc symlink must fail");
        assert!(matches!(err, OciError::UnsafeLayerEntry(_)));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn same_layer_opaque_whiteout_preserves_implicitly_created_parent_dirs() {
        let base =
            std::env::temp_dir().join(format!("mabox-oci-opaque-implicit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("mkdir");

        let l1 = base.join("l1.tar.gz");
        let l2 = base.join("l2.tar.gz");
        fs::write(&l1, make_tar_gz(&[("etc/conf/old.conf", b"old")])).expect("l1");
        // Notice: `etc/conf/sub/new.conf` appears BEFORE `etc/conf/.wh..wh..opq`
        // without an explicit `etc/conf/sub/` directory entry.
        fs::write(
            &l2,
            make_tar_gz(&[
                ("etc/conf/sub/new.conf", b"fresh"),
                ("etc/conf/.wh..wh..opq", b""),
            ]),
        )
        .expect("l2");

        let rootfs = base.join("rootfs");
        unpack_oci_layers(
            &[
                PulledLayer {
                    digest: "sha256:01".to_owned(),
                    media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                    path: l1,
                    size_bytes: 0,
                    cache_hit: false,
                },
                PulledLayer {
                    digest: "sha256:02".to_owned(),
                    media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                    path: l2,
                    size_bytes: 0,
                    cache_hit: false,
                },
            ],
            &rootfs,
        )
        .expect("unpack");

        assert!(!rootfs.join("etc/conf/old.conf").exists());
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/conf/sub/new.conf")).unwrap(),
            "fresh"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn directory_entry_and_deferred_modes_never_chmod_outside_host_directory_via_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "mabox-oci-symlink-chmod-escape-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let outside_a = base.join("outside-a");
        let outside_b = base.join("outside-b");
        let outside_c = base.join("outside-c");
        let outside_c_inner = outside_c.join("inner");
        fs::create_dir_all(&outside_a).unwrap();
        fs::create_dir_all(&outside_b).unwrap();
        fs::create_dir_all(&outside_c_inner).unwrap();
        fs::set_permissions(&outside_a, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&outside_b, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&outside_c_inner, fs::Permissions::from_mode(0o700)).unwrap();

        // Vector 9a: Symlink `escape -> outside_a` followed by Directory `escape` (mode 0o777).
        // Unfixed code checked `!target_abs.is_dir()` (which follows symlinks -> false!),
        // skipped remove_any, and chmodded `outside_a` to 0o777!
        let mut tar_a = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_a);
            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(EntryType::Symlink);
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_cksum();
            b.append_link(&mut sh, "escape", &outside_a).unwrap();

            let mut dh = tar::Header::new_gnu();
            dh.set_entry_type(EntryType::Directory);
            dh.set_size(0);
            dh.set_mode(0o777);
            dh.set_cksum();
            b.append_data(&mut dh, "escape", io::empty()).unwrap();
            b.finish().unwrap();
        }
        let l_a = base.join("a.tar");
        fs::write(&l_a, &tar_a).unwrap();
        let rootfs_a = base.join("rootfs-a");
        unpack_oci_layers(
            &[PulledLayer {
                digest: "sha256:9a".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                path: l_a,
                size_bytes: 0,
                cache_hit: false,
            }],
            &rootfs_a,
        )
        .unwrap();
        let mode_a = fs::metadata(&outside_a).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_a, 0o700,
            "Bug #9a: Symlink->Directory chmodded outside host dir from 0700 to {mode_a:04o}!"
        );
        assert!(
            fs::symlink_metadata(rootfs_a.join("escape"))
                .unwrap()
                .file_type()
                .is_dir(),
            "Directory entry must replace prior symlink with a real directory"
        );

        // Vector 9b: Directory `dir` (mode 0o777) followed by Symlink `dir -> outside_b` in same layer.
        // Deferred dir mode pass at end of layer followed symlink and chmodded `outside_b` to 0o777!
        let mut tar_b = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_b);
            let mut dh = tar::Header::new_gnu();
            dh.set_entry_type(EntryType::Directory);
            dh.set_size(0);
            dh.set_mode(0o777);
            dh.set_cksum();
            b.append_data(&mut dh, "dir", io::empty()).unwrap();

            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(EntryType::Symlink);
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_cksum();
            b.append_link(&mut sh, "dir", &outside_b).unwrap();
            b.finish().unwrap();
        }
        let l_b = base.join("b.tar");
        fs::write(&l_b, &tar_b).unwrap();
        let rootfs_b = base.join("rootfs-b");
        unpack_oci_layers(
            &[PulledLayer {
                digest: "sha256:9b".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                path: l_b,
                size_bytes: 0,
                cache_hit: false,
            }],
            &rootfs_b,
        )
        .unwrap();
        let mode_b = fs::metadata(&outside_b).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_b, 0o700,
            "Bug #9b: Directory->Symlink deferred mode chmodded outside host dir from 0700 to {mode_b:04o}!"
        );

        // Vector 9c: Directory `sub/inner` (mode 0o777) followed by Symlink `sub -> outside_c`.
        // Deferred dir mode pass for `sub/inner` traversed symlink `sub` and chmodded `outside_c/inner`!
        let mut tar_c = Vec::new();
        {
            let mut b = tar::Builder::new(&mut tar_c);
            let mut dh1 = tar::Header::new_gnu();
            dh1.set_entry_type(EntryType::Directory);
            dh1.set_size(0);
            dh1.set_mode(0o755);
            dh1.set_cksum();
            b.append_data(&mut dh1, "sub", io::empty()).unwrap();

            let mut dh2 = tar::Header::new_gnu();
            dh2.set_entry_type(EntryType::Directory);
            dh2.set_size(0);
            dh2.set_mode(0o777);
            dh2.set_cksum();
            b.append_data(&mut dh2, "sub/inner", io::empty()).unwrap();

            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(EntryType::Symlink);
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_cksum();
            b.append_link(&mut sh, "sub", &outside_c).unwrap();
            b.finish().unwrap();
        }
        let l_c = base.join("c.tar");
        fs::write(&l_c, &tar_c).unwrap();
        let rootfs_c = base.join("rootfs-c");
        unpack_oci_layers(
            &[PulledLayer {
                digest: "sha256:9c".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                path: l_c,
                size_bytes: 0,
                cache_hit: false,
            }],
            &rootfs_c,
        )
        .unwrap();
        let mode_c = fs::metadata(&outside_c_inner).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode_c, 0o700,
            "Bug #9c: nested Directory->parent Symlink deferred mode chmodded outside host dir from 0700 to {mode_c:04o}!"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_cache_invalidates_on_whiteout_symlink_swap_and_readonly_layers() {
        let base = std::env::temp_dir().join(format!(
            "mabox-oci-ancestor-cache-inval-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();

        // Layer 1 creates a read-only directory `ro/sub` containing `a.txt`.
        let mut l1_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut l1_tar);
            let mut dh = tar::Header::new_gnu();
            dh.set_entry_type(EntryType::Directory);
            dh.set_size(0);
            dh.set_mode(0o555);
            dh.set_cksum();
            b.append_data(&mut dh, "ro/sub", io::empty()).unwrap();

            let mut fh = tar::Header::new_gnu();
            fh.set_size(1);
            fh.set_mode(0o644);
            fh.set_cksum();
            b.append_data(&mut fh, "ro/sub/a.txt", &b"1"[..]).unwrap();
            b.finish().unwrap();
        }
        // Layer 2 writes into `ro/sub/b.txt` (must re-chmod read-only dir from layer 1).
        let mut l2_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut l2_tar);
            let mut fh = tar::Header::new_gnu();
            fh.set_size(1);
            fh.set_mode(0o644);
            fh.set_cksum();
            b.append_data(&mut fh, "ro/sub/b.txt", &b"2"[..]).unwrap();
            b.finish().unwrap();
        }
        let l1_path = base.join("l1.tar");
        let l2_path = base.join("l2.tar");
        fs::write(&l1_path, &l1_tar).unwrap();
        fs::write(&l2_path, &l2_tar).unwrap();
        let rootfs = base.join("rootfs");
        unpack_oci_layers(
            &[
                PulledLayer {
                    digest: "sha256:11".to_owned(),
                    media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                    path: l1_path,
                    size_bytes: 0,
                    cache_hit: false,
                },
                PulledLayer {
                    digest: "sha256:22".to_owned(),
                    media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                    path: l2_path,
                    size_bytes: 0,
                    cache_hit: false,
                },
            ],
            &rootfs,
        )
        .expect("layer 2 must write into read-only layer 1 dir");
        assert_eq!(fs::read(rootfs.join("ro/sub/b.txt")).unwrap(), b"2");

        // Now verify mid-layer cache invalidation: `a/b/ok.txt` caches `a/b`,
        // then `a` is replaced by an escaping symlink `a -> outside`, and
        // `a/b/pwn.txt` MUST be rejected rather than hitting stale cache!
        let mut poison_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut poison_tar);
            let mut fh1 = tar::Header::new_gnu();
            fh1.set_size(2);
            fh1.set_mode(0o644);
            fh1.set_cksum();
            b.append_data(&mut fh1, "a/b/ok.txt", &b"ok"[..]).unwrap();

            let mut sh = tar::Header::new_gnu();
            sh.set_entry_type(EntryType::Symlink);
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_cksum();
            b.append_link(&mut sh, "a", &outside).unwrap();

            let mut fh2 = tar::Header::new_gnu();
            fh2.set_size(3);
            fh2.set_mode(0o644);
            fh2.set_cksum();
            b.append_data(&mut fh2, "a/b/pwn.txt", &b"pwn"[..]).unwrap();
            b.finish().unwrap();
        }
        let poison_path = base.join("poison.tar");
        fs::write(&poison_path, &poison_tar).unwrap();
        let rootfs_poison = base.join("rootfs-poison");
        let err = unpack_oci_layers(
            &[PulledLayer {
                digest: "sha256:33".to_owned(),
                media_type: "application/vnd.oci.image.layer.v1.tar".to_owned(),
                path: poison_path,
                size_bytes: 0,
                cache_hit: false,
            }],
            &rootfs_poison,
        )
        .expect_err("ancestor cache must invalidate when parent replaced by escaping symlink");
        assert!(matches!(err, OciError::UnsafeLayerEntry(_)));
        assert!(!outside.join("b/pwn.txt").exists());

        make_tree_writable(&rootfs);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn open_layer_tar_reader_decompresses_raw_gzip_and_zstd_streams() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let base = std::env::temp_dir().join(format!(
            "mabox-oci-tar-stream-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&base).expect("mkdir");
        let raw_tar = {
            let mut buf = Vec::new();
            let mut b = tar::Builder::new(&mut buf);
            let mut h = tar::Header::new_gnu();
            h.set_size(5);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "hello.txt", &b"world"[..]).unwrap();
            b.finish().unwrap();
            drop(b);
            buf
        };
        let gz_tar = {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(&raw_tar).unwrap();
            enc.finish().unwrap()
        };
        let zst_tar = zstd::bulk::compress(&raw_tar, 1).unwrap();

        for (name, mt, bytes) in [
            (
                "raw.tar",
                "application/vnd.oci.image.layer.v1.tar",
                &raw_tar,
            ),
            (
                "gz.tar.gz",
                "application/vnd.oci.image.layer.v1.tar+gzip",
                &gz_tar,
            ),
            (
                "zst.tar.zst",
                "application/vnd.oci.image.layer.v1.tar+zstd",
                &zst_tar,
            ),
        ] {
            let path = base.join(name);
            fs::write(&path, bytes).unwrap();
            let layer = PulledLayer {
                digest: "sha256:00".to_owned(),
                media_type: mt.to_owned(),
                path,
                size_bytes: bytes.len() as u64,
                cache_hit: true,
            };
            let mut reader = super::open_layer_tar_reader(&layer).expect("open tar stream");
            let mut decoded = Vec::new();
            reader.read_to_end(&mut decoded).expect("read tar stream");
            assert_eq!(decoded, raw_tar, "stream mismatch for {name}");
        }
        let _ = fs::remove_dir_all(&base);
    }
}
