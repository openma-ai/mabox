//! Automatic OCI `rootfs.diff_ids` Longest Common Prefix (LCP) cache planning,
//! 2-competitive online sibling prefix discovery, and pure-disk `Base ext4`
//! prefix packing (ADR-024 / Issue #97).

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use sha2::{Digest as ShaDigest, Sha256};

use crate::{
    Ext4PackOptions, Ext4PackResult, OciError, OciImageConfig, PulledLayer, UnpackReport,
    compute_step_cache_key, hex_encode, inject_mabox_guest_runtime, pack_ext4_rootfs,
    unpack_oci_layers,
};

/// Default minimum cumulative compressed layer bytes (`16 MiB`, typically
/// `~50+ MiB` unpacked) required before a shared OCI `diff_ids` prefix is
/// materialized as a cached pure-disk `Base ext4` node.
///
/// Automatically covers standard OS/language bases (`ubuntu:24.04`,
/// `python:3.12-slim`, `node:22-slim`, PyTorch/CUDA bases) while skipping tiny
/// scratch/busybox layers whose full pack already completes in milliseconds.
pub const DEFAULT_OCI_PREFIX_MIN_BYTES: u64 = 16_777_216;

/// Pure parser for the `MABOX_OCI_PREFIX_SHARING_DISABLE` ablation switch.
#[must_use]
pub fn parse_oci_prefix_sharing_disable_env(raw: Option<&str>) -> bool {
    raw.is_some_and(|val| {
        matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Pure parser for the optional `MABOX_OCI_PREFIX_MIN_BYTES` threshold override.
#[must_use]
pub fn parse_oci_prefix_min_bytes_env(raw: Option<&str>) -> u64 {
    raw.and_then(|val| val.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_OCI_PREFIX_MIN_BYTES)
}

/// Computes the canonical content-addressed cache key for an OCI `diff_ids`
/// prefix `diff_ids_prefix[0..k]` (ADR-024 / Issue #97).
///
/// - Public anonymous images (`is_private_auth == false`) share a `"global"`
///   namespace across tenants.
/// - Private authenticated images (`is_private_auth == true`) are strictly
///   isolated under `"tenant:<tenant>"`.
#[must_use]
pub fn compute_oci_prefix_cache_key(
    tenant: &str,
    diff_ids_prefix: &[String],
    arch: &str,
    disk_size_mib: Option<u32>,
    guest_agent_sha256: &str,
    is_private_auth: bool,
) -> String {
    let scope = if is_private_auth {
        format!("tenant:{tenant}")
    } else {
        "global".to_owned()
    };
    let disk = disk_size_mib.map_or_else(|| "auto".to_owned(), |d| d.to_string());
    let mut acc = compute_step_cache_key(
        "oci-diff-prefix-v1",
        format!("{scope}|arch={arch}|disk={disk}|ga={guest_agent_sha256}").as_bytes(),
    );
    for diff_id in diff_ids_prefix {
        acc = compute_step_cache_key(&acc, diff_id.trim().as_bytes());
    }
    acc
}

/// Returns the length of the longest common prefix between two OCI
/// `rootfs.diff_ids` sequences.
#[must_use]
pub fn longest_common_diff_id_prefix(lhs: &[String], rhs: &[String]) -> usize {
    lhs.iter()
        .zip(rhs.iter())
        .take_while(|(a, b)| !a.is_empty() && a == b)
        .count()
}

/// Computes the saturating sum of layer sizes for `layer_sizes[..prefix_len]`.
#[must_use]
pub fn cumulative_prefix_bytes(layer_sizes: &[u64], prefix_len: usize) -> u64 {
    layer_sizes
        .iter()
        .take(prefix_len)
        .fold(0_u64, |acc, &sz| acc.saturating_add(sz))
}

/// Pure planning decision produced by [`plan_oci_prefix_match`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OciPrefixMatch {
    /// Exact full `diff_ids` sequence (`0..n`) is already cached (`0` downloads,
    /// `0` unpacks, `0` build VM boots).
    FullHit { prefix_len: usize },
    /// A cached pure-disk `Base ext4` exists for `diff_ids[0..prefix_len]`
    /// (`1 <= prefix_len < n`); download and apply only suffix layers
    /// `[prefix_len..n]` inside an isolated build VM.
    CachedPrefixHit { prefix_len: usize },
    /// No prefix is cached yet, but a previously observed sibling image shared
    /// `diff_ids[0..prefix_len]` above `min_prefix_bytes` (2-competitive
    /// online Ski-Rental materialization): pack & cache pure-disk `Base ext4`
    /// for `[0..prefix_len]`, then derive suffix `[prefix_len..n]` on top.
    MaterializeSharedPrefix { prefix_len: usize },
    /// Cold full build: unpack all layers `[0..n]`, pack `Base ext4`, and
    /// register `[0..n]` in both the prefix cache and observed sibling history.
    ColdFullBuild,
}

/// Pure Sans-I/O planner matching an external OCI image's `rootfs.diff_ids`
/// against cached pure-disk prefixes and previously observed sibling sequences
/// (ADR-024 / Issue #97).
///
/// `is_prefix_cached(prefix_len)` is queried longest-first (`n, n-1, ..., 1`).
#[must_use]
pub fn plan_oci_prefix_match<F>(
    diff_ids: &[String],
    layer_sizes: &[u64],
    observed_sequences: &[Vec<String>],
    min_prefix_bytes: u64,
    mut is_prefix_cached: F,
) -> OciPrefixMatch
where
    F: FnMut(usize) -> bool,
{
    let n = diff_ids.len();
    if n == 0 || layer_sizes.len() != n || diff_ids.iter().any(String::is_empty) {
        return OciPrefixMatch::ColdFullBuild;
    }

    if is_prefix_cached(n) {
        return OciPrefixMatch::FullHit { prefix_len: n };
    }

    // Longest-first lookup of proper cached prefixes `1 <= prefix_len < n`.
    for prefix_len in (1..n).rev() {
        if cumulative_prefix_bytes(layer_sizes, prefix_len) >= min_prefix_bytes
            && is_prefix_cached(prefix_len)
        {
            return OciPrefixMatch::CachedPrefixHit { prefix_len };
        }
    }

    // 2-competitive online sibling discovery: materialize a shared proper
    // prefix only once a second distinct image confirms it is actually shared.
    if n >= 2 {
        let mut best_lcp = 0_usize;
        for seen in observed_sequences {
            let lcp = longest_common_diff_id_prefix(diff_ids, seen).min(n - 1);
            best_lcp = best_lcp.max(lcp);
        }
        if best_lcp >= 1 && cumulative_prefix_bytes(layer_sizes, best_lcp) >= min_prefix_bytes {
            return OciPrefixMatch::MaterializeSharedPrefix {
                prefix_len: best_lcp,
            };
        }
    }

    OciPrefixMatch::ColdFullBuild
}

/// Packs a deterministic pure-disk `Base ext4` image from an OCI layer prefix
/// `prefix_layers` (`0..k`) with `mabox-guest-agent` runtime injection so
/// derived suffix builds can boot an isolated build VM directly over it.
///
/// # Errors
///
/// Returns [`OciError`] if unpacking, guest runtime injection, `ext4` packing,
/// or SHA-256 hashing fails.
pub fn pack_oci_prefix_base_ext4(
    prefix_layers: &[PulledLayer],
    config: &OciImageConfig,
    guest_agent_bin: Option<&Path>,
    output_dir: &Path,
    ext4_options: &Ext4PackOptions,
) -> Result<(UnpackReport, Ext4PackResult, String), OciError> {
    let rootfs_dir = output_dir.join("prefix-rootfs");
    if rootfs_dir.exists() {
        fs::remove_dir_all(&rootfs_dir)?;
    }
    fs::create_dir_all(&rootfs_dir)?;

    let unpack_report = unpack_oci_layers(prefix_layers, &rootfs_dir)?;
    inject_mabox_guest_runtime(&rootfs_dir, guest_agent_bin, config)?;
    let out_ext4 = output_dir.join("prefix-base.ext4");
    let packed = pack_ext4_rootfs(&rootfs_dir, &out_ext4, ext4_options)?;
    let digest = sha256_file_hex(&packed.path)?;
    Ok((unpack_report, packed, digest))
}

fn sha256_file_hex(path: &Path) -> Result<String, OciError> {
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

    use super::{
        DEFAULT_OCI_PREFIX_MIN_BYTES, OciPrefixMatch, compute_oci_prefix_cache_key,
        cumulative_prefix_bytes, longest_common_diff_id_prefix, pack_oci_prefix_base_ext4,
        parse_oci_prefix_min_bytes_env, parse_oci_prefix_sharing_disable_env,
        plan_oci_prefix_match,
    };
    use crate::{Ext4PackOptions, OciImageConfig, PulledLayer};

    fn ids(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn env_parsers_and_prefix_key_scoping_cover_all_boundaries() {
        assert!(!parse_oci_prefix_sharing_disable_env(None));
        assert!(!parse_oci_prefix_sharing_disable_env(Some("0")));
        assert!(!parse_oci_prefix_sharing_disable_env(Some("false")));
        assert!(parse_oci_prefix_sharing_disable_env(Some("1")));
        assert!(parse_oci_prefix_sharing_disable_env(Some("TRUE")));
        assert!(parse_oci_prefix_sharing_disable_env(Some(" yes ")));

        assert_eq!(DEFAULT_OCI_PREFIX_MIN_BYTES, 16_777_216);
        assert_eq!(
            parse_oci_prefix_min_bytes_env(None),
            DEFAULT_OCI_PREFIX_MIN_BYTES
        );
        assert_eq!(
            parse_oci_prefix_min_bytes_env(Some("bad")),
            DEFAULT_OCI_PREFIX_MIN_BYTES
        );
        assert_eq!(parse_oci_prefix_min_bytes_env(Some("0")), 0);
        assert_eq!(parse_oci_prefix_min_bytes_env(Some(" 4096 ")), 4096);

        let p2 = ids(&["sha256:l0", "sha256:l1"]);
        let p3 = ids(&["sha256:l0", "sha256:l1", "sha256:l2"]);
        let pub_a = compute_oci_prefix_cache_key("tenant-a", &p2, "amd64", None, "ga1", false);
        let pub_b = compute_oci_prefix_cache_key("tenant-b", &p2, "amd64", None, "ga1", false);
        let priv_a = compute_oci_prefix_cache_key("tenant-a", &p2, "amd64", None, "ga1", true);
        let priv_b = compute_oci_prefix_cache_key("tenant-b", &p2, "amd64", None, "ga1", true);
        let diff_arch = compute_oci_prefix_cache_key("tenant-a", &p2, "arm64", None, "ga1", false);
        let diff_disk =
            compute_oci_prefix_cache_key("tenant-a", &p2, "amd64", Some(1024), "ga1", false);
        let diff_ga = compute_oci_prefix_cache_key("tenant-a", &p2, "amd64", None, "ga2", false);
        let diff_layers =
            compute_oci_prefix_cache_key("tenant-a", &p3, "amd64", None, "ga1", false);

        assert_eq!(pub_a, pub_b, "public anonymous prefixes share globally");
        assert_ne!(priv_a, priv_b, "private prefixes stay tenant-scoped");
        assert_ne!(pub_a, priv_a);
        assert_ne!(pub_a, diff_arch);
        assert_ne!(pub_a, diff_disk);
        assert_ne!(pub_a, diff_ga);
        assert_ne!(pub_a, diff_layers);
    }

    #[test]
    fn lcp_and_prefix_planner_handle_full_cached_sibling_and_threshold_edges() {
        assert_eq!(
            longest_common_diff_id_prefix(&ids(&["a", "b", "c"]), &ids(&["a", "b", "d"])),
            2
        );
        assert_eq!(
            longest_common_diff_id_prefix(&ids(&["", "b"]), &ids(&["", "b"])),
            0
        );
        assert_eq!(cumulative_prefix_bytes(&[10, 20, 30], 2), 30);
        assert_eq!(cumulative_prefix_bytes(&[u64::MAX, 5], 2), u64::MAX);

        let d = ids(&["sha256:base", "sha256:py", "sha256:app1"]);
        let sizes = [100_u64, 50, 5];

        // Invalid / empty / mismatched inputs fall back to ColdFullBuild.
        assert_eq!(
            plan_oci_prefix_match(&[], &[], &[], 0, |_| true),
            OciPrefixMatch::ColdFullBuild
        );
        assert_eq!(
            plan_oci_prefix_match(&d, &[100, 50], &[], 0, |_| true),
            OciPrefixMatch::ColdFullBuild
        );
        assert_eq!(
            plan_oci_prefix_match(&ids(&["sha256:base", ""]), &[100, 50], &[], 0, |_| true),
            OciPrefixMatch::ColdFullBuild
        );

        // Exact full match short-circuits regardless of min_prefix_bytes.
        assert_eq!(
            plan_oci_prefix_match(&d, &sizes, &[], 1_000, |len| len == 3),
            OciPrefixMatch::FullHit { prefix_len: 3 }
        );

        // Longest cached prefix wins when both prefix 1 and 2 are cached.
        assert_eq!(
            plan_oci_prefix_match(&d, &sizes, &[], 150, |len| len == 1 || len == 2),
            OciPrefixMatch::CachedPrefixHit { prefix_len: 2 }
        );

        // Prefix below threshold is skipped -> falls through to ColdFullBuild.
        assert_eq!(
            plan_oci_prefix_match(&d, &sizes, &[], 151, |len| len == 2),
            OciPrefixMatch::ColdFullBuild
        );

        // 2-competitive online sibling discovery: pick longest shared proper prefix >= threshold.
        let observed = vec![
            ids(&["sha256:base", "sha256:other"]),
            ids(&["sha256:base", "sha256:py", "sha256:app0"]),
            ids(&["sha256:base", "sha256:py", "sha256:app1"]), // exact same seq capped to n-1=2
        ];
        assert_eq!(
            plan_oci_prefix_match(&d, &sizes, &observed, 150, |_| false),
            OciPrefixMatch::MaterializeSharedPrefix { prefix_len: 2 }
        );
        // Sibling prefix below threshold stays ColdFullBuild.
        assert_eq!(
            plan_oci_prefix_match(&d, &sizes, &observed, 151, |_| false),
            OciPrefixMatch::ColdFullBuild
        );
        // Single-layer image cannot materialize a proper prefix.
        assert_eq!(
            plan_oci_prefix_match(
                &ids(&["sha256:only"]),
                &[500],
                &[ids(&["sha256:only"])],
                100,
                |_| false
            ),
            OciPrefixMatch::ColdFullBuild
        );
    }

    #[test]
    fn pack_oci_prefix_base_ext4_packs_prefix_layers_with_guest_runtime() {
        let base = std::env::temp_dir().join(format!(
            "mabox-oci-prefix-pack-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&base).expect("mkdir");

        let mut tar_buf = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            let data = b"prefix-content\n";
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, "etc/prefix.txt", &data[..])
                .expect("append");
            tar.finish().expect("finish");
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_buf).expect("gz");
        let layer_path = base.join("layer0.tar.gz");
        let gz_bytes = gz.finish().expect("gz finish");
        fs::write(&layer_path, &gz_bytes).expect("write layer");

        let fake_agent = base.join("mabox-guest-agent");
        fs::write(&fake_agent, b"\x7fELFprefix-agent").expect("write agent");

        let mock_mke2fs = base.join("mock-mke2fs.sh");
        fs::write(
            &mock_mke2fs,
            "#!/bin/sh\nset -eu\nfor last; do :; done\nprintf 'MOCK_PREFIX_EXT4' > \"$last\"\n",
        )
        .expect("write mock");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&mock_mke2fs, fs::Permissions::from_mode(0o755)).expect("chmod");
        }

        let layer = PulledLayer {
            digest: "sha256:0000".to_owned(),
            media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
            path: layer_path,
            size_bytes: gz_bytes.len() as u64,
            cache_hit: true,
        };
        let out_dir = base.join("out");
        let cfg = OciImageConfig {
            working_dir: Some("/app".to_owned()),
            ..OciImageConfig::default()
        };
        #[cfg(unix)]
        {
            let (report, packed, sha) = pack_oci_prefix_base_ext4(
                &[layer],
                &cfg,
                Some(&fake_agent),
                &out_dir,
                &Ext4PackOptions {
                    size_mib: Some(64),
                    mke2fs_bin: Some(mock_mke2fs),
                    ..Ext4PackOptions::default()
                },
            )
            .expect("pack prefix");
            assert_eq!(report.layers_applied, 1);
            assert!(packed.path.is_file());
            let expected_sha = {
                use sha2::Digest as _;
                crate::hex_encode(&sha2::Sha256::digest(
                    fs::read(&packed.path).expect("read ext4"),
                ))
            };
            assert_eq!(sha, expected_sha);
            assert_ne!(
                sha,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
            assert!(out_dir.join("prefix-rootfs/etc/prefix.txt").is_file());
            assert!(out_dir.join("prefix-rootfs/sbin/mabox-init").is_file());
            assert!(
                out_dir
                    .join("prefix-rootfs/etc/mabox/image-config.json")
                    .is_file()
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}
