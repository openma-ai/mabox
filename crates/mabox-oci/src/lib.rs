//! Zero-Docker, zero-BuildKit OCI registry puller, spec-compliant layer
//! unpacker, guest-agent injector, and `ext4` rootfs builder for `mabox`.
//!
//! This crate enables `mabox` templates to ingest arbitrary public or private
//! OCI images (`python:3.12-slim`, `node:22`, `ghcr.io/org/img:tag`,
//! `oci-layout:///path`) and materialize deterministic, content-addressed
//! microVM rootfs artifacts without requiring Docker or `BuildKit` daemons.

mod builder;
mod erofs;
mod ext4;
mod overlaybd;
mod prefix;
mod reference;
mod registry;
mod unpack;

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest as ShaDigest, Sha256};

pub use builder::{BuiltOciRootfs, OciBuildRequest, build_rootfs_from_oci};
pub use erofs::{
    EROFS_BLKSZBITS, EROFS_BLOCK_SIZE, EROFS_DIRENT_SIZE, EROFS_FEATURE_COMPAT_SB_CHKSUM,
    EROFS_FT_BLKDEV, EROFS_FT_CHRDEV, EROFS_FT_DIR, EROFS_FT_FIFO, EROFS_FT_REG_FILE,
    EROFS_FT_SOCK, EROFS_FT_SYMLINK, EROFS_FT_UNKNOWN, EROFS_INODE_COMPACT_SIZE,
    EROFS_INODE_EXTENDED_SIZE, EROFS_INODE_FLAT_INLINE, EROFS_INODE_FLAT_PLAIN,
    EROFS_INODE_LAYOUT_COMPACT, EROFS_INODE_LAYOUT_EXTENDED, EROFS_ISLOTBITS, EROFS_ROOT_NID,
    EROFS_SUPER_BLOCK_SIZE, EROFS_SUPER_MAGIC_V1, EROFS_SUPER_OFFSET, ErofsCompression,
    ErofsDirent, ErofsImageReader, ErofsInode, ErofsPackOptions, ErofsPackResult, ErofsSuperBlock,
    ErofsVerifyReport, compute_erofs_superblock_checksum, find_mkfs_erofs_bin,
    has_erofs_superblock_magic, is_erofs_image_file, linux_erofs_crc32c, pack_erofs_rootfs,
};
pub use ext4::{
    Ext4PackOptions, Ext4PackResult, dir_disk_usage_bytes, find_mke2fs_bin, pack_ext4_rootfs,
};
pub use overlaybd::{
    OVERLAYBD_BLOB_DIGEST_ANNOTATION, OVERLAYBD_BLOB_SIZE_ANNOTATION, OVERLAYBD_LAYER_MEDIA_TYPE,
    OVERLAYBD_ZFILE_MEDIA_TYPE, OverlayBdLayerDescriptor, detect_overlaybd_layers_from_manifest,
    is_overlaybd_layer,
};
pub use prefix::{
    DEFAULT_OCI_PREFIX_MIN_BYTES, OciPrefixMatch, compute_oci_prefix_cache_key,
    cumulative_prefix_bytes, longest_common_diff_id_prefix, pack_oci_prefix_base_ext4,
    parse_oci_prefix_min_bytes_env, parse_oci_prefix_sharing_disable_env, plan_oci_prefix_match,
};
pub use reference::{OciImageRef, OciReferenceKind, OciSource};
pub use registry::{
    OciLayerDescriptor, OciRegistryClient, PulledLayer, PulledOciImage, PulledOciManifestPlan,
    RegistryAuth,
};
pub use unpack::{
    GUEST_IMAGE_CONFIG_PATH, GUEST_INIT_PATH, LayerCompression, UnpackReport,
    inject_mabox_guest_runtime, open_layer_tar_reader, unpack_oci_layers,
};

/// Errors produced by OCI reference parsing, registry pulls, unpacking, or
/// `ext4` packing.
#[derive(Debug)]
pub enum OciError {
    /// Invalid OCI image reference or platform specification.
    InvalidReference(String),
    /// Invalid registry authentication configuration or secret reference.
    InvalidAuth(String),
    /// Registry HTTP / protocol error.
    Registry {
        status: Option<u16>,
        message: String,
    },
    /// Requested platform was not found in a multi-arch image index.
    PlatformNotFound {
        image: String,
        os: String,
        arch: String,
    },
    /// Downloaded or cached blob did not match its expected SHA-256 digest.
    DigestMismatch { expected: String, actual: String },
    /// Unsafe or malformed tar entry (path traversal, symlink escape, etc.).
    UnsafeLayerEntry(String),
    /// Unsupported media type or compression format.
    UnsupportedMediaType(String),
    /// External `mke2fs` / `ext4` packing failed or tool is unavailable.
    Ext4Pack(String),
    /// EROFS image packing or structural parsing failed.
    ErofsPack(String),
    /// Filesystem or stream I/O error.
    Io(io::Error),
    /// JSON serialization/deserialization error.
    Json(serde_json::Error),
}

impl fmt::Display for OciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference(msg) => write!(f, "invalid OCI image reference: {msg}"),
            Self::InvalidAuth(msg) => write!(f, "invalid registry auth: {msg}"),
            Self::Registry {
                status: Some(code),
                message,
            } => write!(f, "OCI registry error (HTTP {code}): {message}"),
            Self::Registry {
                status: None,
                message,
            } => write!(f, "OCI registry error: {message}"),
            Self::PlatformNotFound { image, os, arch } => {
                write!(f, "OCI image {image} has no manifest for {os}/{arch}")
            }
            Self::DigestMismatch { expected, actual } => {
                write!(f, "OCI digest mismatch: expected {expected}, got {actual}")
            }
            Self::UnsafeLayerEntry(msg) => write!(f, "unsafe OCI layer entry: {msg}"),
            Self::UnsupportedMediaType(media) => {
                write!(f, "unsupported OCI media type: {media}")
            }
            Self::Ext4Pack(msg) => write!(f, "ext4 rootfs pack failed: {msg}"),
            Self::ErofsPack(msg) => write!(f, "EROFS rootfs pack/parse failed: {msg}"),
            Self::Io(err) => write!(f, "OCI I/O error: {err}"),
            Self::Json(err) => write!(f, "OCI JSON error: {err}"),
        }
    }
}

impl std::error::Error for OciError {}

impl From<io::Error> for OciError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for OciError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

/// Target OCI platform used when resolving multi-arch Image Indexes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciPlatform {
    pub os: String,
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl OciPlatform {
    /// Returns the Linux platform matching the current host CPU architecture.
    #[must_use]
    pub fn host_linux() -> Self {
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        Self {
            os: "linux".to_owned(),
            architecture: architecture.to_owned(),
            variant: None,
        }
    }

    /// Parses an OCI architecture string (`amd64`/`x86_64`, `arm64`/`aarch64`).
    ///
    /// # Errors
    ///
    /// Returns [`OciError::InvalidReference`] for unsupported architecture names.
    pub fn linux_for_arch(arch: &str) -> Result<Self, OciError> {
        let normalized = match arch.trim().to_ascii_lowercase().as_str() {
            "amd64" | "x86_64" => "amd64",
            "arm64" | "aarch64" => "arm64",
            other => {
                return Err(OciError::InvalidReference(format!(
                    "unsupported Linux architecture: {other:?}"
                )));
            }
        };
        Ok(Self {
            os: "linux".to_owned(),
            architecture: normalized.to_owned(),
            variant: None,
        })
    }
}

/// Normalized runtime configuration extracted from an OCI Image Config blob.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OciImageConfig {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoint: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exposed_ports: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Ordered uncompressed layer digests from OCI Image Config `rootfs.diff_ids`,
    /// used for automatic Longest Common Prefix (LCP) `Base ext4` sharing (#97).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rootfs_diff_ids: Vec<String>,
}

/// Computes a deterministic SHA-256 cache key for chained template build steps.
///
/// Mirrors content-addressed build-layer caching (such as E2B Build System 2.0):
/// any change to the upstream `parent_key` or canonical `step_payload` produces
/// a distinct digest.
#[must_use]
pub fn compute_step_cache_key(parent_key: &str, step_payload: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(parent_key.as_bytes());
    hasher.update(b"\0mabox-template-step-v1\0");
    hasher.update(step_payload);
    hex_encode(&hasher.finalize())
}

/// Encodes raw bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes bytes as standard RFC 4648 base64 (with `=` padding).
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard RFC 4648 base64 (ignoring ASCII whitespace).
///
/// # Errors
///
/// Returns [`OciError::InvalidAuth`] when the input contains invalid characters
/// or malformed padding.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, OciError> {
    let mut vals = Vec::with_capacity(input.len());
    let mut padding = 0_usize;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            padding += 1;
            vals.push(0_u8);
            continue;
        }
        if padding > 0 {
            return Err(OciError::InvalidAuth(
                "unexpected data after base64 padding".to_owned(),
            ));
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(OciError::InvalidAuth(format!(
                    "invalid base64 byte 0x{b:02x}"
                )));
            }
        };
        vals.push(v);
    }
    if vals.len() % 4 != 0 || padding > 2 {
        return Err(OciError::InvalidAuth("invalid base64 length".to_owned()));
    }
    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    let total_chunks = vals.len() / 4;
    for (idx, chunk) in vals.as_chunks::<4>().0.iter().enumerate() {
        let n = (u32::from(chunk[0]) << 18)
            | (u32::from(chunk[1]) << 12)
            | (u32::from(chunk[2]) << 6)
            | u32::from(chunk[3]);
        let is_last = idx + 1 == total_chunks;
        out.push(((n >> 16) & 0xff) as u8);
        if !is_last || padding < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !is_last || padding == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Returns the default local OCI blob cache directory (`~/.mabox/cache/oci`).
#[must_use]
pub fn default_oci_cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("MABOX_OCI_CACHE_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
    {
        return PathBuf::from(home).join(".mabox").join("cache").join("oci");
    }
    std::env::temp_dir().join("mabox-oci-cache")
}
