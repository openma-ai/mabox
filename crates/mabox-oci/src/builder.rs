//! High-level orchestrator turning an OCI image reference into a guest-ready
//! rootfs directory and/or `ext4` filesystem image.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::PathBuf;

use sha2::{Digest as ShaDigest, Sha256};

use crate::{
    ErofsPackOptions, Ext4PackOptions, OciError, OciImageConfig, OciPlatform, OciRegistryClient,
    OciSource, RegistryAuth, UnpackReport, default_oci_cache_dir, hex_encode,
    inject_mabox_guest_runtime, pack_erofs_rootfs, pack_ext4_rootfs, unpack_oci_layers,
};

/// Input parameters for [`build_rootfs_from_oci`].
#[derive(Clone, Debug)]
pub struct OciBuildRequest {
    /// OCI image reference (`python:3.12-slim`, `ghcr.io/org/img:tag`, `oci-layout:///path`).
    pub image_ref: String,
    /// Target Linux platform (`amd64` / `arm64`).
    pub platform: OciPlatform,
    /// Registry authentication (anonymous, basic, bearer, or resolved secret ref).
    pub auth: RegistryAuth,
    /// Optional local OCI blob cache directory (defaults to `~/.mabox/cache/oci`).
    pub cache_dir: Option<PathBuf>,
    /// Output staging directory where `rootfs/` (and optionally `rootfs.ext4`) are written.
    pub output_dir: PathBuf,
    /// Optional static `mabox-guest-agent` binary injected at `/sbin/mabox-init`.
    pub guest_agent_bin: Option<PathBuf>,
    /// Whether to pack an `ext4` image at `<output_dir>/rootfs.ext4` (disable
    /// when targeting directory-only runtimes such as `linux-ns`).
    pub pack_ext4: bool,
    /// Sizing and `mke2fs` options when `pack_ext4` is enabled.
    pub ext4_options: Ext4PackOptions,
    /// Whether to pack a deterministic read-only EROFS v1 image at
    /// `<output_dir>/rootfs.erofs` (for L2 gVisor Sentry-native EROFS and
    /// L1 crun kernel EROFS+fscache).
    pub pack_erofs: bool,
    /// Packing options when `pack_erofs` is enabled.
    pub erofs_options: ErofsPackOptions,
}

/// Output produced by [`build_rootfs_from_oci`].
#[derive(Clone, Debug)]
pub struct BuiltOciRootfs {
    pub source_ref: String,
    pub resolved_manifest_digest: String,
    pub config_digest: String,
    pub config: OciImageConfig,
    pub layer_digests: Vec<String>,
    pub unpack_report: UnpackReport,
    pub rootfs_dir: PathBuf,
    pub ext4_path: Option<PathBuf>,
    pub ext4_bytes: Option<u64>,
    pub ext4_sha256: Option<String>,
    pub erofs_path: Option<PathBuf>,
    pub erofs_bytes: Option<u64>,
    pub erofs_sha256: Option<String>,
    pub all_layers_cached: bool,
}

/// Pulls an OCI image, unpacks all layers with OCI whiteout semantics, injects
/// `mabox-guest-agent` and `/etc/mabox/image-config.json`, and optionally packs
/// an `ext4` image ready for Firecracker or Apple VZ.
///
/// # Errors
///
/// Returns an [`OciError`] if pulling, unpacking, runtime injection, or `ext4`
/// packing fails.
pub async fn build_rootfs_from_oci(request: &OciBuildRequest) -> Result<BuiltOciRootfs, OciError> {
    let source = OciSource::parse(&request.image_ref)?;
    let cache_dir = request
        .cache_dir
        .clone()
        .unwrap_or_else(default_oci_cache_dir);
    let client = OciRegistryClient::new(cache_dir)?;

    let effective_auth = if request.auth == RegistryAuth::Anonymous {
        match &source {
            OciSource::Registry(img) => {
                RegistryAuth::from_docker_config(&img.registry).unwrap_or(RegistryAuth::Anonymous)
            }
            OciSource::LocalLayout { .. } => RegistryAuth::Anonymous,
        }
    } else {
        request.auth.clone()
    };

    let pulled = client
        .pull_image(&source, &request.platform, &effective_auth)
        .await?;

    let output_dir = request.output_dir.clone();
    let guest_agent_bin = request.guest_agent_bin.clone();
    let pack_ext4 = request.pack_ext4;
    let ext4_options = request.ext4_options.clone();
    let pack_erofs = request.pack_erofs;
    let erofs_options = request.erofs_options.clone();

    tokio::task::spawn_blocking(move || -> Result<BuiltOciRootfs, OciError> {
        let rootfs_dir = output_dir.join("rootfs");
        if rootfs_dir.exists() {
            fs::remove_dir_all(&rootfs_dir)?;
        }
        fs::create_dir_all(&rootfs_dir)?;

        let unpack_report = unpack_oci_layers(&pulled.layers, &rootfs_dir)?;
        inject_mabox_guest_runtime(&rootfs_dir, guest_agent_bin.as_deref(), &pulled.config)?;

        let (ext4_path, ext4_bytes, ext4_sha256) = if pack_ext4 {
            let out_ext4 = output_dir.join("rootfs.ext4");
            let packed = pack_ext4_rootfs(&rootfs_dir, &out_ext4, &ext4_options)?;
            let digest = sha256_file(&packed.path)?;
            (Some(packed.path), Some(packed.size_bytes), Some(digest))
        } else {
            (None, None, None)
        };

        let (erofs_path, erofs_bytes, erofs_sha256) = if pack_erofs {
            let out_erofs = output_dir.join("rootfs.erofs");
            let packed = pack_erofs_rootfs(&rootfs_dir, &out_erofs, &erofs_options)?;
            (
                Some(packed.path),
                Some(packed.size_bytes),
                Some(packed.sha256),
            )
        } else {
            (None, None, None)
        };

        let all_layers_cached = pulled.layers.iter().all(|l| l.cache_hit);
        let layer_digests = pulled.layers.into_iter().map(|l| l.digest).collect();

        Ok(BuiltOciRootfs {
            source_ref: pulled.source_ref,
            resolved_manifest_digest: pulled.resolved_manifest_digest,
            config_digest: pulled.config_digest,
            config: pulled.config,
            layer_digests,
            unpack_report,
            rootfs_dir,
            ext4_path,
            ext4_bytes,
            ext4_sha256,
            erofs_path,
            erofs_bytes,
            erofs_sha256,
            all_layers_cached,
        })
    })
    .await
    .map_err(|err| OciError::Io(io::Error::other(format!("oci build join: {err}"))))?
}

fn sha256_file(path: &PathBuf) -> Result<String, OciError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest as ShaDigest, Sha256};

    use super::{OciBuildRequest, build_rootfs_from_oci};
    use crate::{
        ErofsImageReader, ErofsPackOptions, Ext4PackOptions, OciPlatform, RegistryAuth, hex_encode,
    };

    fn make_gzip_layer(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut tar_buf);
            for (path, data) in entries {
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                tar.append_data(&mut hdr, path, *data).expect("append tar");
            }
            tar.finish().expect("finish tar");
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).expect("gzip write");
        gz.finish().expect("gzip finish")
    }

    fn sha256_prefixed(data: &[u8]) -> String {
        format!("sha256:{}", hex_encode(&Sha256::digest(data)))
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn builds_rootfs_and_packs_ext4_from_local_oci_layout() {
        let base = std::env::temp_dir().join(format!(
            "mabox-oci-e2e-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let layout_dir = base.join("layout");
        let blobs_dir = layout_dir.join("blobs").join("sha256");
        let out_dir = base.join("out");
        let cache_dir = base.join("cache");
        fs::create_dir_all(&blobs_dir).expect("mkdir blobs");
        fs::create_dir_all(&out_dir).expect("mkdir out");

        let layer_bytes = make_gzip_layer(&[
            ("app/hello.py", b"print('from-oci')\n"),
            ("sbin/init", b"#!/bin/sh\necho orig-init\n"),
        ]);
        let layer_digest = sha256_prefixed(&layer_bytes);
        let layer_hex = layer_digest.strip_prefix("sha256:").expect("hex");
        fs::write(blobs_dir.join(layer_hex), &layer_bytes).expect("write layer blob");

        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "APP_ENV=prod"],
                "WorkingDir": "/app",
                "Entrypoint": ["python3"]
            }
        }))
        .expect("config json");
        let config_digest = sha256_prefixed(&config_bytes);
        let config_hex = config_digest.strip_prefix("sha256:").expect("hex");
        fs::write(blobs_dir.join(config_hex), &config_bytes).expect("write config blob");

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "size": config_bytes.len(),
                "digest": config_digest
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "size": layer_bytes.len(),
                "digest": layer_digest
            }]
        }))
        .expect("manifest json");
        let manifest_digest = sha256_prefixed(&manifest_bytes);
        let manifest_hex = manifest_digest.strip_prefix("sha256:").expect("hex");
        fs::write(blobs_dir.join(manifest_hex), &manifest_bytes).expect("write manifest blob");

        let index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": manifest_bytes.len(),
                "digest": manifest_digest,
                "platform": { "os": "linux", "architecture": "amd64" }
            }]
        }))
        .expect("index json");
        fs::write(layout_dir.join("index.json"), &index_bytes).expect("write index.json");

        let fake_agent = base.join("mabox-guest-agent");
        fs::write(&fake_agent, b"\x7fELFfake-guest-agent").expect("write fake agent");

        // Mock mke2fs script so the full ext4 packing contract runs identically on macOS & Linux.
        let mock_mke2fs = base.join("mock-mke2fs.sh");
        fs::write(
            &mock_mke2fs,
            "#!/bin/sh\nset -eu\n# Last positional argument is the target image path\nfor last; do :; done\nprintf 'MOCK_EXT4_HEADER' > \"$last\"\n",
        )
        .expect("write mock mke2fs");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&mock_mke2fs, fs::Permissions::from_mode(0o755))
                .expect("chmod mock mke2fs");
        }

        let built = build_rootfs_from_oci(&OciBuildRequest {
            image_ref: format!("oci-layout://{}", layout_dir.display()),
            platform: OciPlatform::linux_for_arch("amd64").expect("arch"),
            auth: RegistryAuth::Anonymous,
            cache_dir: Some(cache_dir),
            output_dir: out_dir,
            guest_agent_bin: Some(fake_agent),
            pack_ext4: cfg!(unix),
            ext4_options: Ext4PackOptions {
                size_mib: Some(64),
                mke2fs_bin: Some(mock_mke2fs),
                ..Ext4PackOptions::default()
            },
            pack_erofs: true,
            erofs_options: ErofsPackOptions::default(),
        })
        .await
        .expect("build_rootfs_from_oci");

        assert_eq!(built.resolved_manifest_digest, manifest_digest);
        assert_eq!(built.config.working_dir.as_deref(), Some("/app"));
        assert_eq!(
            built.config.env.get("APP_ENV").map(String::as_str),
            Some("prod")
        );
        assert!(built.rootfs_dir.join("app/hello.py").is_file());
        // Original /sbin/init preserved AND mabox-guest-agent injected at /sbin/mabox-init.
        assert!(built.rootfs_dir.join("sbin/init").is_file());
        assert_eq!(
            fs::read(built.rootfs_dir.join("sbin/mabox-init")).expect("mabox-init"),
            b"\x7fELFfake-guest-agent"
        );
        assert!(
            built
                .rootfs_dir
                .join("etc/mabox/image-config.json")
                .is_file()
        );
        #[cfg(unix)]
        {
            assert!(built.ext4_path.as_ref().is_some_and(|p| p.is_file()));
            assert_eq!(built.ext4_sha256.as_ref().map(String::len), Some(64));
        }
        let erofs_path = built.erofs_path.as_ref().expect("erofs packed");
        assert!(erofs_path.is_file());
        assert_eq!(built.erofs_sha256.as_ref().map(String::len), Some(64));
        let erofs_bytes = fs::read(erofs_path).expect("read erofs");
        let erofs_reader = ErofsImageReader::from_bytes(&erofs_bytes).expect("parse built erofs");
        erofs_reader.verify_full_tree().expect("verify built erofs");
        let hello = erofs_reader
            .lookup_path("/app/hello.py")
            .expect("lookup")
            .expect("hello.py exists");
        assert_eq!(
            erofs_reader.read_inode_data(&hello).expect("read hello.py"),
            b"print('from-oci')\n"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
