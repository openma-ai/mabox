//! Spec-compliant OCI layer unpacker (gzip, zstd, raw tar) with whiteout
//! processing, `ZipSlip` / symlink escape defense, and `mabox-guest-agent`
//! runtime injection.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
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
        let file = File::open(&layer.path)?;
        match compression {
            LayerCompression::None => {
                apply_tar_layer(file, dest_dir, &mut report)?;
            }
            LayerCompression::Gzip => {
                let decoder = GzDecoder::new(file);
                apply_tar_layer(decoder, dest_dir, &mut report)?;
            }
            LayerCompression::Zstd => {
                let decoder = zstd::stream::read::Decoder::new(file)?;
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
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    for entry_result in archive.entries()? {
        let mut entry = entry_result?;
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();
        let raw_path = entry.path()?.into_owned();
        let Some(rel_path) = sanitize_relative_path(&raw_path)? else {
            continue;
        };

        let file_name = rel_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();

        // Handle OCI opaque whiteout: remove all lower-layer entries in this
        // directory while preserving entries already created in this layer.
        if file_name == OPAQUE_WHITEOUT {
            let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
            let parent_abs = dest_dir.join(parent_rel);
            if parent_abs.is_dir() {
                make_dir_writable(&parent_abs);
                for child in fs::read_dir(&parent_abs)? {
                    let child = child?;
                    let child_rel = parent_rel.join(child.file_name());
                    if !created_in_layer.contains(&child_rel) {
                        remove_any(&child.path())?;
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
                    report.whiteouts_applied += 1;
                }
            }
            continue;
        }

        // Ensure no ancestor inside `dest_dir` is a symlink that escapes `dest_dir`.
        verify_no_symlink_escape(dest_dir, &rel_path)?;
        let target_abs = dest_dir.join(&rel_path);
        if let Some(parent) = target_abs.parent() {
            fs::create_dir_all(parent)?;
            make_dir_writable(parent);
        }

        match entry_type {
            EntryType::Directory => {
                if target_abs.symlink_metadata().is_ok() && !target_abs.is_dir() {
                    remove_any(&target_abs)?;
                }
                fs::create_dir_all(&target_abs)?;
                make_dir_writable(&target_abs);
                if let Some(m) = mode {
                    deferred_dir_modes.push((target_abs, m));
                }
                created_in_layer.insert(rel_path);
            }
            EntryType::Regular | EntryType::Continuous => {
                if target_abs.symlink_metadata().is_ok() {
                    remove_any(&target_abs)?;
                }
                let mut out = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&target_abs)?;
                io::copy(&mut entry, &mut out)?;
                drop(out);
                if let Some(m) = mode {
                    set_unix_mode(&target_abs, m);
                }
                created_in_layer.insert(rel_path);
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
                create_symlink(&link_target, &target_abs)?;
                created_in_layer.insert(rel_path);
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
                let src_abs = dest_dir.join(&clean_link);
                if target_abs.symlink_metadata().is_ok() {
                    remove_any(&target_abs)?;
                }
                if src_abs.symlink_metadata().is_ok() {
                    fs::hard_link(&src_abs, &target_abs)?;
                }
                created_in_layer.insert(rel_path);
                report.files_extracted += 1;
            }
            // Device nodes, FIFOs, PAX headers, GNU longname headers:
            // Device/FIFO nodes are skipped cleanly for unprivileged extraction.
            _ => {}
        }
    }

    // Apply directory modes bottom-up so read-only dirs don't block child writes.
    for (dir, mode) in deferred_dir_modes.into_iter().rev() {
        set_unix_mode(&dir, mode);
    }
    Ok(())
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
        let dir = rootfs_dir.join(rel);
        if dir.symlink_metadata().is_err() {
            fs::create_dir_all(&dir)?;
        }
    }
    set_unix_mode(&rootfs_dir.join("tmp"), 0o1777);

    let cfg_path = rootfs_dir.join(GUEST_IMAGE_CONFIG_PATH.trim_start_matches('/'));
    if let Some(parent) = cfg_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let encoded = serde_json::to_vec_pretty(config)?;
    fs::write(&cfg_path, encoded)?;
    set_unix_mode(&cfg_path, 0o644);

    if let Some(agent_src) = guest_agent_bin {
        let dest = rootfs_dir.join(GUEST_INIT_PATH.trim_start_matches('/'));
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
            make_dir_writable(parent);
        }
        if dest.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&dest);
        }
        fs::copy(agent_src, &dest)?;
        set_unix_mode(&dest, 0o755);
    }

    let resolv = rootfs_dir.join("etc/resolv.conf");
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

fn verify_no_symlink_escape(dest_dir: &Path, rel_path: &Path) -> Result<(), OciError> {
    let mut current = dest_dir.to_path_buf();
    let components: Vec<_> = rel_path.components().collect();
    if components.len() <= 1 {
        return Ok(());
    }
    for comp in &components[..components.len() - 1] {
        current.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&current)
            && meta.file_type().is_symlink()
        {
            let target = fs::read_link(&current)?;
            let resolved = if target.is_absolute() {
                dest_dir.join(target.strip_prefix("/").unwrap_or(&target))
            } else {
                current.parent().unwrap_or(dest_dir).join(&target)
            };
            // Ensure normalized path stays within `dest_dir`.
            let normalized = normalize_lexical(&resolved);
            let norm_root = normalize_lexical(dest_dir);
            if !normalized.starts_with(&norm_root) {
                return Err(OciError::UnsafeLayerEntry(format!(
                    "symlink ancestor {} escapes rootfs via {}",
                    current.display(),
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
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
    let masked = mode & 0o7777;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(masked));
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) {}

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
}
