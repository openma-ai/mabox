//! OCI Distribution Specification v2 HTTP pull client with Bearer challenge
//! exchange, multi-arch Image Index resolution, SHA-256 verified blob caching,
//! and local OCI Image Layout support.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use mabox_core::fsm::workspace::{
    OciDigestError, validate_oci_sha256_digest, verify_oci_digest_match,
};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, WWW_AUTHENTICATE};
use reqwest::{Client, Response, StatusCode};
use serde::Deserialize;
use sha2::{Digest as ShaDigest, Sha256};
use tokio::sync::{RwLock, Semaphore, mpsc};
use tokio::task::JoinSet;

use crate::{
    OciError, OciImageConfig, OciImageRef, OciPlatform, OciSource, base64_decode, base64_encode,
    default_oci_cache_dir, hex_encode,
};

const ACCEPT_MANIFEST_HEADERS: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

const MEDIA_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const MEDIA_DOCKER_MANIFEST_LIST: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
const MAX_CONCURRENT_LAYER_PULLS: usize = 6;
const BLOB_IO_BUFFER_BYTES: usize = 256 * 1024;
const BLOB_STREAM_CHANNEL_CAPACITY: usize = 16;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Registry authentication strategy.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum RegistryAuth {
    /// Anonymous pull (still performs public Bearer token exchange when challenged).
    #[default]
    Anonymous,
    /// HTTP Basic credentials (sent directly or exchanged at Bearer auth realm).
    Basic { username: String, password: String },
    /// Static Bearer token.
    BearerToken(String),
}

impl RegistryAuth {
    /// Resolves credentials from an `env://VAR` or `file:///abs/path` reference.
    ///
    /// Supported secret payload formats:
    /// - `bearer:<token>` -> [`RegistryAuth::BearerToken`]
    /// - `<username>:<password>` -> [`RegistryAuth::Basic`]
    ///
    /// # Errors
    ///
    /// Returns [`OciError::InvalidAuth`] when the reference format is invalid
    /// or the target env var/file cannot be read.
    pub fn from_secret_ref(secret_ref: &str) -> Result<Self, OciError> {
        let raw = if let Some(var) = secret_ref.strip_prefix("env://") {
            if var.is_empty()
                || var
                    .bytes()
                    .any(|b| b == b'=' || b == 0 || b.is_ascii_control())
            {
                return Err(OciError::InvalidAuth(format!(
                    "invalid env registry_auth_ref: {secret_ref:?}"
                )));
            }
            std::env::var(var).map_err(|_| {
                OciError::InvalidAuth(format!(
                    "registry auth environment variable {var:?} is not set"
                ))
            })?
        } else if let Some(path_str) = secret_ref.strip_prefix("file://") {
            let path = Path::new(path_str);
            if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(OciError::InvalidAuth(format!(
                    "file registry_auth_ref must be a clean absolute path: {secret_ref:?}"
                )));
            }
            fs::read_to_string(path).map_err(|err| {
                OciError::InvalidAuth(format!(
                    "failed to read registry auth file {path_str}: {err}"
                ))
            })?
        } else {
            return Err(OciError::InvalidAuth(format!(
                "unsupported registry_auth_ref scheme (expected env:// or file://): {secret_ref:?}"
            )));
        };

        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(OciError::InvalidAuth(
                "registry auth secret payload is empty".to_owned(),
            ));
        }
        if let Some(token) = trimmed.strip_prefix("bearer:") {
            let token = token.trim();
            if token.is_empty() {
                return Err(OciError::InvalidAuth(
                    "empty bearer token in registry auth secret".to_owned(),
                ));
            }
            return Ok(Self::BearerToken(token.to_owned()));
        }
        if let Some((user, pass)) = trimmed.split_once(':') {
            return Ok(Self::Basic {
                username: user.to_owned(),
                password: pass.to_owned(),
            });
        }
        Ok(Self::BearerToken(trimmed.to_owned()))
    }

    /// Attempts to look up credentials for `registry` from `~/.docker/config.json`.
    #[must_use]
    pub fn from_docker_config(registry: &str) -> Option<Self> {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .filter(|v| !v.is_empty())?;
        let path = PathBuf::from(home).join(".docker").join("config.json");
        let bytes = fs::read(path).ok()?;
        let doc: DockerConfigJson = serde_json::from_slice(&bytes).ok()?;
        let keys = docker_config_lookup_keys(registry);
        for key in keys {
            if let Some(entry) = doc.auths.get(&key)
                && let Some(encoded) = entry.auth.as_deref()
                && !encoded.trim().is_empty()
                && let Ok(decoded) = base64_decode(encoded)
                && let Ok(text) = String::from_utf8(decoded)
                && let Some((user, pass)) = text.split_once(':')
            {
                return Some(Self::Basic {
                    username: user.to_owned(),
                    password: pass.to_owned(),
                });
            }
        }
        None
    }

    fn authorization_header(&self) -> Option<String> {
        match self {
            Self::Anonymous => None,
            Self::Basic { username, password } => {
                let raw = format!("{username}:{password}");
                Some(format!("Basic {}", base64_encode(raw.as_bytes())))
            }
            Self::BearerToken(token) => Some(format!("Bearer {token}")),
        }
    }
}

fn docker_config_lookup_keys(registry: &str) -> Vec<String> {
    if registry == "registry-1.docker.io" {
        vec![
            "https://index.docker.io/v1/".to_owned(),
            "registry-1.docker.io".to_owned(),
            "docker.io".to_owned(),
            "index.docker.io".to_owned(),
        ]
    } else {
        vec![registry.to_owned(), format!("https://{registry}")]
    }
}

#[derive(Deserialize)]
struct DockerConfigJson {
    #[serde(default)]
    auths: BTreeMap<String, DockerAuthEntry>,
}

#[derive(Deserialize)]
struct DockerAuthEntry {
    #[serde(default)]
    auth: Option<String>,
}

/// Lightweight layer descriptor resolved from an OCI manifest without
/// downloading or hashing the layer tarball yet (#97).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OciLayerDescriptor {
    pub digest: String,
    pub media_type: String,
    pub size_bytes: Option<u64>,
}

/// Resolved OCI manifest + `config.json` (including `rootfs.diff_ids`) fetched
/// BEFORE downloading any layer blobs so LCP prefix hits skip prefix layer
/// downloads completely (#97).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PulledOciManifestPlan {
    pub source_ref: String,
    pub resolved_manifest_digest: String,
    pub config_digest: String,
    pub config: OciImageConfig,
    pub layers: Vec<OciLayerDescriptor>,
}

/// One downloaded and SHA-256 verified OCI layer blob on disk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PulledLayer {
    pub digest: String,
    pub media_type: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub cache_hit: bool,
}

/// Complete pulled OCI image metadata and locally cached layer blobs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PulledOciImage {
    pub source_ref: String,
    pub resolved_manifest_digest: String,
    pub config_digest: String,
    pub config: OciImageConfig,
    pub layers: Vec<PulledLayer>,
}

/// Distribution v2 HTTP client with content-addressed local blob caching.
#[derive(Clone, Debug)]
pub struct OciRegistryClient {
    client: Client,
    cache_dir: PathBuf,
}

impl OciRegistryClient {
    /// Creates a client using `cache_dir` for SHA-256 verified OCI layer caching.
    ///
    /// # Errors
    ///
    /// Returns [`OciError::Registry`] if the TLS HTTP client cannot be constructed.
    pub fn new(cache_dir: impl Into<PathBuf>) -> Result<Self, OciError> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(300))
            .redirect(reqwest::redirect::Policy::custom(validate_oci_redirect))
            .user_agent("mabox-oci/0.1")
            .build()
            .map_err(|err| OciError::Registry {
                status: None,
                message: format!("failed to construct HTTP client: {err}"),
            })?;
        Ok(Self {
            client,
            cache_dir: cache_dir.into(),
        })
    }

    /// Creates a client using the default cache directory (`~/.mabox/cache/oci`).
    ///
    /// # Errors
    ///
    /// Returns [`OciError::Registry`] if the HTTP client cannot be initialized.
    pub fn with_default_cache() -> Result<Self, OciError> {
        Self::new(default_oci_cache_dir())
    }

    /// Returns the local blob cache root directory.
    #[must_use]
    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Resolves the canonical platform-specific OCI manifest digest
    /// (`sha256:...`) without downloading or hashing config/layer blobs.
    ///
    /// Used by template build caching (ADR-024 Phase 2) to check base/full
    /// cache keys in sub-millisecond time before unpacking layers or running
    /// `mke2fs`.
    ///
    /// # Errors
    ///
    /// Returns an [`OciError`] on reference, auth, registry, platform, or
    /// digest-verification failure.
    pub async fn resolve_manifest_digest(
        &self,
        source: &OciSource,
        platform: &OciPlatform,
        auth: &RegistryAuth,
    ) -> Result<String, OciError> {
        match source {
            OciSource::LocalLayout { path, selector } => {
                let layout_dir = path.clone();
                let selector = selector.clone();
                let platform = platform.clone();
                tokio::task::spawn_blocking(move || {
                    Self::resolve_local_layout_manifest_digest(
                        &layout_dir,
                        selector.as_deref(),
                        &platform,
                    )
                })
                .await
                .map_err(|err| {
                    OciError::Io(io::Error::other(format!("layout resolve join: {err}")))
                })?
            }
            OciSource::Registry(image_ref) => {
                self.resolve_remote_manifest_digest(image_ref, platform, auth)
                    .await
            }
        }
    }

    fn resolve_local_layout_manifest_digest(
        layout_dir: &Path,
        selector: Option<&str>,
        platform: &OciPlatform,
    ) -> Result<String, OciError> {
        let index_path = layout_dir.join("index.json");
        let index_bytes = fs::read(&index_path)?;
        let index: OciIndex = serde_json::from_slice(&index_bytes)?;
        if index.manifests.is_empty() {
            return Err(OciError::InvalidReference(format!(
                "local OCI layout {} has empty index.json",
                layout_dir.display()
            )));
        }

        let selected =
            select_layout_manifest(&index.manifests, selector, platform).ok_or_else(|| {
                OciError::PlatformNotFound {
                    image: layout_dir.display().to_string(),
                    os: platform.os.clone(),
                    arch: platform.architecture.clone(),
                }
            })?;

        if is_index_media_type(selected.media_type.as_deref()) {
            let manifest_bytes = read_layout_blob(layout_dir, &selected.digest)?;
            let nested: OciIndex = serde_json::from_slice(&manifest_bytes)?;
            let nested_desc =
                select_platform_descriptor(&nested.manifests, platform).ok_or_else(|| {
                    OciError::PlatformNotFound {
                        image: layout_dir.display().to_string(),
                        os: platform.os.clone(),
                        arch: platform.architecture.clone(),
                    }
                })?;
            return Ok(nested_desc.digest.clone());
        }

        Ok(selected.digest.clone())
    }

    async fn resolve_remote_manifest_digest(
        &self,
        image_ref: &OciImageRef,
        platform: &OciPlatform,
        auth: &RegistryAuth,
    ) -> Result<String, OciError> {
        let bearer_token: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
        let manifest_url = format!(
            "{}://{}/v2/{}/manifests/{}",
            image_ref.scheme(),
            image_ref.registry,
            image_ref.repository,
            image_ref.reference.as_str()
        );
        let (manifest_bytes, content_type, manifest_digest) = self
            .fetch_manifest_bytes(&manifest_url, auth, &bearer_token)
            .await?;
        if let crate::OciReferenceKind::Digest(pinned) = &image_ref.reference {
            verify_bytes_sha256(&manifest_bytes, pinned)?;
        }

        if is_index_media_type(content_type.as_deref()) || looks_like_index(&manifest_bytes) {
            let index: OciIndex = serde_json::from_slice(&manifest_bytes)?;
            let selected =
                select_platform_descriptor(&index.manifests, platform).ok_or_else(|| {
                    OciError::PlatformNotFound {
                        image: image_ref.canonical_ref(),
                        os: platform.os.clone(),
                        arch: platform.architecture.clone(),
                    }
                })?;
            return Ok(selected.digest.clone());
        }

        Ok(manifest_digest)
    }

    /// Resolves an OCI image's platform manifest and `config.json` (including
    /// `rootfs.diff_ids` and layer descriptors) WITHOUT downloading any layer
    /// blobs yet, enabling Longest Common Prefix (LCP) cache hits to download
    /// only uncached suffix layers (#97).
    ///
    /// # Errors
    ///
    /// Returns an [`OciError`] on reference, auth, registry, platform, or
    /// digest-verification failure.
    pub async fn resolve_image_plan(
        &self,
        source: &OciSource,
        platform: &OciPlatform,
        auth: &RegistryAuth,
    ) -> Result<PulledOciManifestPlan, OciError> {
        match source {
            OciSource::LocalLayout { path, selector } => {
                let layout_dir = path.clone();
                let selector = selector.clone();
                let platform = platform.clone();
                tokio::task::spawn_blocking(move || {
                    Self::resolve_local_layout_plan(&layout_dir, selector.as_deref(), &platform)
                })
                .await
                .map_err(|err| OciError::Io(io::Error::other(format!("layout plan join: {err}"))))?
            }
            OciSource::Registry(image_ref) => {
                let (plan, _) = self
                    .resolve_remote_registry_plan_with_token(image_ref, platform, auth)
                    .await?;
                Ok(plan)
            }
        }
    }

    /// Downloads (or resolves from local cache / layout) ONLY the requested
    /// slice of [`OciLayerDescriptor`]s, verifying every blob's SHA-256 (#97).
    ///
    /// # Errors
    ///
    /// Returns an [`OciError`] on download, cache, or SHA-256 verification failure.
    pub async fn pull_layer_descriptors(
        &self,
        source: &OciSource,
        auth: &RegistryAuth,
        descriptors: &[OciLayerDescriptor],
    ) -> Result<Vec<PulledLayer>, OciError> {
        if descriptors.is_empty() {
            return Ok(Vec::new());
        }
        match source {
            OciSource::LocalLayout { path, .. } => {
                let layout_dir = path.clone();
                let descs = descriptors.to_vec();
                tokio::task::spawn_blocking(move || -> Result<Vec<PulledLayer>, OciError> {
                    let mut layers = Vec::with_capacity(descs.len());
                    for desc in &descs {
                        let hex = parse_sha256_hex(&desc.digest)?;
                        let src = layout_dir.join("blobs").join("sha256").join(hex);
                        let verified_size = verify_file_sha256(&src, &desc.digest)?;
                        layers.push(PulledLayer {
                            digest: desc.digest.clone(),
                            media_type: desc.media_type.clone(),
                            path: src,
                            size_bytes: verified_size,
                            cache_hit: true,
                        });
                    }
                    Ok(layers)
                })
                .await
                .map_err(|err| {
                    OciError::Io(io::Error::other(format!("layout layers join: {err}")))
                })?
            }
            OciSource::Registry(image_ref) => {
                let bearer_token: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
                self.pull_remote_layer_descriptors(image_ref, auth, &bearer_token, descriptors)
                    .await
            }
        }
    }

    fn resolve_local_layout_plan(
        layout_dir: &Path,
        selector: Option<&str>,
        platform: &OciPlatform,
    ) -> Result<PulledOciManifestPlan, OciError> {
        let index_path = layout_dir.join("index.json");
        let index_bytes = fs::read(&index_path)?;
        let index: OciIndex = serde_json::from_slice(&index_bytes)?;
        if index.manifests.is_empty() {
            return Err(OciError::InvalidReference(format!(
                "local OCI layout {} has empty index.json",
                layout_dir.display()
            )));
        }

        let selected =
            select_layout_manifest(&index.manifests, selector, platform).ok_or_else(|| {
                OciError::PlatformNotFound {
                    image: layout_dir.display().to_string(),
                    os: platform.os.clone(),
                    arch: platform.architecture.clone(),
                }
            })?;

        let mut manifest_bytes = read_layout_blob(layout_dir, &selected.digest)?;
        let mut resolved_digest = selected.digest.clone();

        if is_index_media_type(selected.media_type.as_deref()) {
            let nested: OciIndex = serde_json::from_slice(&manifest_bytes)?;
            let nested_desc =
                select_platform_descriptor(&nested.manifests, platform).ok_or_else(|| {
                    OciError::PlatformNotFound {
                        image: layout_dir.display().to_string(),
                        os: platform.os.clone(),
                        arch: platform.architecture.clone(),
                    }
                })?;
            resolved_digest.clone_from(&nested_desc.digest);
            manifest_bytes = read_layout_blob(layout_dir, &resolved_digest)?;
        }

        let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)?;
        let config_bytes = read_layout_blob(layout_dir, &manifest.config.digest)?;
        let config = parse_oci_config_json(&config_bytes)?;

        let mut layers = Vec::with_capacity(manifest.layers.len());
        for desc in &manifest.layers {
            let hex = parse_sha256_hex(&desc.digest)?;
            let src = layout_dir.join("blobs").join("sha256").join(hex);
            let size_bytes = desc
                .size
                .or_else(|| fs::metadata(&src).ok().map(|m| m.len()));
            layers.push(OciLayerDescriptor {
                digest: desc.digest.clone(),
                media_type: desc
                    .media_type
                    .clone()
                    .unwrap_or_else(|| "application/vnd.oci.image.layer.v1.tar".to_owned()),
                size_bytes,
            });
        }

        Ok(PulledOciManifestPlan {
            source_ref: format!("oci-layout://{}", layout_dir.display()),
            resolved_manifest_digest: resolved_digest,
            config_digest: manifest.config.digest,
            config,
            layers,
        })
    }

    async fn resolve_remote_registry_plan_with_token(
        &self,
        image_ref: &OciImageRef,
        platform: &OciPlatform,
        auth: &RegistryAuth,
    ) -> Result<(PulledOciManifestPlan, Arc<RwLock<Option<String>>>), OciError> {
        let bearer_token: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
        let manifest_url = format!(
            "{}://{}/v2/{}/manifests/{}",
            image_ref.scheme(),
            image_ref.registry,
            image_ref.repository,
            image_ref.reference.as_str()
        );
        let (mut manifest_bytes, mut content_type, mut manifest_digest) = self
            .fetch_manifest_bytes(&manifest_url, auth, &bearer_token)
            .await?;
        if let crate::OciReferenceKind::Digest(pinned) = &image_ref.reference {
            verify_bytes_sha256(&manifest_bytes, pinned)?;
        }

        if is_index_media_type(content_type.as_deref()) || looks_like_index(&manifest_bytes) {
            let index: OciIndex = serde_json::from_slice(&manifest_bytes)?;
            let selected =
                select_platform_descriptor(&index.manifests, platform).ok_or_else(|| {
                    OciError::PlatformNotFound {
                        image: image_ref.canonical_ref(),
                        os: platform.os.clone(),
                        arch: platform.architecture.clone(),
                    }
                })?;
            let platform_url = format!(
                "{}://{}/v2/{}/manifests/{}",
                image_ref.scheme(),
                image_ref.registry,
                image_ref.repository,
                selected.digest
            );
            let (bytes, ct, _) = self
                .fetch_manifest_bytes(&platform_url, auth, &bearer_token)
                .await?;
            verify_bytes_sha256(&bytes, &selected.digest)?;
            manifest_bytes = bytes;
            content_type = ct;
            manifest_digest = selected.digest.clone();
        }
        let _ = content_type;

        let manifest: OciManifest = serde_json::from_slice(&manifest_bytes)?;
        let config_path = self
            .ensure_remote_blob(
                image_ref,
                &manifest.config.digest,
                manifest.config.size,
                auth,
                &bearer_token,
            )
            .await?;
        let config_file_path = config_path.0;
        let config_bytes = tokio::task::spawn_blocking(move || fs::read(&config_file_path))
            .await
            .map_err(|err| OciError::Io(io::Error::other(format!("config read join: {err}"))))??;
        let config = parse_oci_config_json(&config_bytes)?;
        let layers = manifest
            .layers
            .into_iter()
            .map(|desc| OciLayerDescriptor {
                digest: desc.digest,
                media_type: desc
                    .media_type
                    .unwrap_or_else(|| "application/vnd.oci.image.layer.v1.tar+gzip".to_owned()),
                size_bytes: desc.size,
            })
            .collect();

        Ok((
            PulledOciManifestPlan {
                source_ref: image_ref.canonical_ref(),
                resolved_manifest_digest: manifest_digest,
                config_digest: manifest.config.digest,
                config,
                layers,
            },
            bearer_token,
        ))
    }

    async fn pull_remote_layer_descriptors(
        &self,
        image_ref: &OciImageRef,
        auth: &RegistryAuth,
        bearer_token: &Arc<RwLock<Option<String>>>,
        descriptors: &[OciLayerDescriptor],
    ) -> Result<Vec<PulledLayer>, OciError> {
        let layer_count = descriptors.len();
        if layer_count <= 1 {
            let mut single = Vec::with_capacity(layer_count);
            for desc in descriptors {
                let (path, size_bytes, cache_hit) = self
                    .ensure_remote_blob(
                        image_ref,
                        &desc.digest,
                        desc.size_bytes,
                        auth,
                        bearer_token,
                    )
                    .await?;
                single.push(PulledLayer {
                    digest: desc.digest.clone(),
                    media_type: desc.media_type.clone(),
                    path,
                    size_bytes,
                    cache_hit,
                });
            }
            return Ok(single);
        }

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_LAYER_PULLS));
        let mut join_set = JoinSet::new();
        for (idx, desc) in descriptors.iter().cloned().enumerate() {
            let client = self.clone();
            let img = image_ref.clone();
            let auth_cloned = auth.clone();
            let token = Arc::clone(bearer_token);
            let sem_cloned = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = sem_cloned.acquire_owned().await.map_err(|err| {
                    OciError::Io(io::Error::other(format!("layer pull semaphore: {err}")))
                })?;
                let (path, size_bytes, cache_hit) = client
                    .ensure_remote_blob(&img, &desc.digest, desc.size_bytes, &auth_cloned, &token)
                    .await?;
                Ok::<(usize, PulledLayer), OciError>((
                    idx,
                    PulledLayer {
                        digest: desc.digest,
                        media_type: desc.media_type,
                        path,
                        size_bytes,
                        cache_hit,
                    },
                ))
            });
        }

        let mut ordered: Vec<Option<PulledLayer>> = vec![None; layer_count];
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok((idx, layer))) => {
                    ordered[idx] = Some(layer);
                }
                Ok(Err(err)) => {
                    join_set.abort_all();
                    return Err(err);
                }
                Err(err) => {
                    join_set.abort_all();
                    return Err(OciError::Io(io::Error::other(format!(
                        "concurrent layer pull task failed: {err}"
                    ))));
                }
            }
        }
        Ok(ordered.into_iter().flatten().collect())
    }

    /// Pulls an OCI image (from a remote registry or local `oci-layout://`
    /// directory) for `platform`, verifying SHA-256 digests of every blob.
    ///
    /// # Errors
    ///
    /// Returns an [`OciError`] on reference, auth, registry, platform, or
    /// digest-verification failure.
    pub async fn pull_image(
        &self,
        source: &OciSource,
        platform: &OciPlatform,
        auth: &RegistryAuth,
    ) -> Result<PulledOciImage, OciError> {
        match source {
            OciSource::LocalLayout { .. } => {
                let plan = self.resolve_image_plan(source, platform, auth).await?;
                let layers = self
                    .pull_layer_descriptors(source, auth, &plan.layers)
                    .await?;
                Ok(PulledOciImage {
                    source_ref: plan.source_ref,
                    resolved_manifest_digest: plan.resolved_manifest_digest,
                    config_digest: plan.config_digest,
                    config: plan.config,
                    layers,
                })
            }
            OciSource::Registry(image_ref) => {
                let (plan, bearer_token) = self
                    .resolve_remote_registry_plan_with_token(image_ref, platform, auth)
                    .await?;
                let layers = self
                    .pull_remote_layer_descriptors(image_ref, auth, &bearer_token, &plan.layers)
                    .await?;
                Ok(PulledOciImage {
                    source_ref: plan.source_ref,
                    resolved_manifest_digest: plan.resolved_manifest_digest,
                    config_digest: plan.config_digest,
                    config: plan.config,
                    layers,
                })
            }
        }
    }

    async fn fetch_manifest_bytes(
        &self,
        url: &str,
        auth: &RegistryAuth,
        bearer_token: &Arc<RwLock<Option<String>>>,
    ) -> Result<(Vec<u8>, Option<String>, String), OciError> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(ACCEPT_MANIFEST_HEADERS));
        let resp = self
            .send_authed_get(url, headers, auth, bearer_token)
            .await?;
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let header_digest = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let bytes = resp.bytes().await.map_err(|err| OciError::Registry {
            status: None,
            message: format!("failed to read manifest body from {url}: {err}"),
        })?;
        let computed = format!("sha256:{}", hex_encode(&Sha256::digest(&bytes)));
        if let Some(expected) = header_digest.as_deref()
            && verify_oci_digest_match(expected, &computed).is_err()
        {
            return Err(OciError::DigestMismatch {
                expected: expected.to_owned(),
                actual: computed,
            });
        }
        Ok((bytes.to_vec(), content_type, computed))
    }

    async fn ensure_remote_blob(
        &self,
        image_ref: &OciImageRef,
        digest: &str,
        expected_size: Option<u64>,
        auth: &RegistryAuth,
        bearer_token: &Arc<RwLock<Option<String>>>,
    ) -> Result<(PathBuf, u64, bool), OciError> {
        let hex = parse_sha256_hex(digest)?.to_owned();
        let blob_dir = self.cache_dir.join("blobs").join("sha256");
        let final_path = blob_dir.join(&hex);

        // Offload cache directory creation and warm CAS hit check to the
        // blocking pool so Tokio async workers are never stalled.
        let warm_check_dir = blob_dir.clone();
        let warm_check_path = final_path.clone();
        let warm_digest = digest.to_owned();
        if let Some(size) = tokio::task::spawn_blocking(move || -> Result<Option<u64>, OciError> {
            fs::create_dir_all(&warm_check_dir)?;
            let Ok(meta) = fs::metadata(&warm_check_path) else {
                return Ok(None);
            };
            if !meta.is_file() {
                return Ok(None);
            }
            // Every blob inside `<cache_dir>/blobs/sha256/<hex>` is published
            // exclusively via streaming SHA-256 verification + atomic rename.
            // When the OCI descriptor carries an explicit positive byte length
            // and the cached file matches it, trust the immutable CAS entry in
            // O(1) stat(2) instead of re-hashing multi-GB layers every pull.
            if let Some(exp) = expected_size
                && exp > 0
            {
                if meta.len() == exp {
                    return Ok(Some(meta.len()));
                }
                let _ = fs::remove_file(&warm_check_path);
                return Ok(None);
            }
            if let Ok(verified_size) = verify_file_sha256(&warm_check_path, &warm_digest) {
                return Ok(Some(verified_size));
            }
            let _ = fs::remove_file(&warm_check_path);
            Ok(None)
        })
        .await
        .map_err(|err| OciError::Io(io::Error::other(format!("cache probe join: {err}"))))??
        {
            return Ok((final_path, size, true));
        }

        let blob_url = format!(
            "{}://{}/v2/{}/blobs/{digest}",
            image_ref.scheme(),
            image_ref.registry,
            image_ref.repository
        );
        let mut resp = self
            .send_authed_get(&blob_url, HeaderMap::new(), auth, bearer_token)
            .await?;

        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_path = blob_dir.join(format!(".{hex}.{}.{seq}.tmp", std::process::id()));
        let (tx, rx) = mpsc::channel(BLOB_STREAM_CHANNEL_CAPACITY);
        let writer_handle = spawn_blob_writer(temp_path, final_path.clone(), digest.to_owned(), rx);

        let mut stream_err: Option<OciError> = None;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if tx.send(Some(chunk)).await.is_err() {
                        // Writer exited early (e.g. disk error); retrieve its exact error below.
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(None).await;
                    break;
                }
                Err(err) => {
                    stream_err = Some(OciError::Registry {
                        status: None,
                        message: format!("blob stream interrupted for {digest}: {err}"),
                    });
                    break;
                }
            }
        }
        drop(tx);

        let writer_res = writer_handle
            .await
            .map_err(|err| OciError::Io(io::Error::other(format!("blob writer join: {err}"))))?;
        if let Some(err) = stream_err {
            return Err(err);
        }
        let total_bytes = writer_res?;
        Ok((final_path, total_bytes, false))
    }

    /// Performs a lightweight authenticated `HEAD /v2/{repo}/manifests/{ref}`
    /// check against a remote OCI registry to authorize the caller BEFORE
    /// serving any shared cached layers (ADR-015 §4.2).
    ///
    /// Returns the registry's `Docker-Content-Digest` when present (or the
    /// pinned digest reference if the registry omits the header on a digest ref).
    ///
    /// # Errors
    ///
    /// Returns [`OciError::Registry`] on HTTP 401/403/404 or network failure.
    pub async fn head_manifest_digest(
        &self,
        image_ref: &OciImageRef,
        auth: &RegistryAuth,
    ) -> Result<String, OciError> {
        let url = format!(
            "{}://{}/v2/{}/manifests/{}",
            image_ref.scheme(),
            image_ref.registry,
            image_ref.repository,
            image_ref.reference.as_str()
        );
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(ACCEPT_MANIFEST_HEADERS));
        let bearer_token = Arc::new(RwLock::new(None));
        let resp = self
            .send_authed_request(reqwest::Method::HEAD, &url, headers, auth, &bearer_token)
            .await?;
        if let Some(digest) = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let crate::OciReferenceKind::Digest(pinned) = &image_ref.reference
                && verify_oci_digest_match(pinned, digest).is_err()
            {
                return Err(OciError::DigestMismatch {
                    expected: pinned.clone(),
                    actual: digest.to_ascii_lowercase(),
                });
            }
            return Ok(digest.to_ascii_lowercase());
        }
        if let crate::OciReferenceKind::Digest(digest) = &image_ref.reference {
            return Ok(digest.clone());
        }
        Err(OciError::Registry {
            status: Some(resp.status().as_u16()),
            message: format!("HEAD {url} succeeded without Docker-Content-Digest header"),
        })
    }

    async fn send_authed_get(
        &self,
        url: &str,
        extra_headers: HeaderMap,
        auth: &RegistryAuth,
        bearer_token: &Arc<RwLock<Option<String>>>,
    ) -> Result<Response, OciError> {
        self.send_authed_request(reqwest::Method::GET, url, extra_headers, auth, bearer_token)
            .await
    }

    async fn send_authed_request(
        &self,
        method: reqwest::Method,
        url: &str,
        extra_headers: HeaderMap,
        auth: &RegistryAuth,
        bearer_token: &Arc<RwLock<Option<String>>>,
    ) -> Result<Response, OciError> {
        let initial_token = bearer_token.read().await.clone();
        let mut req = self
            .client
            .request(method.clone(), url)
            .headers(extra_headers.clone());
        if let Some(tok) = initial_token.as_deref() {
            req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
        } else if let Some(auth_hdr) = auth.authorization_header() {
            req = req.header(AUTHORIZATION, auth_hdr);
        }
        let resp = req.send().await.map_err(|err| OciError::Registry {
            status: None,
            message: format!("{method} {url} failed: {}", format_reqwest_error(&err)),
        })?;

        if resp.status() == StatusCode::UNAUTHORIZED {
            let challenge = resp
                .headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            if let Some(hdr) = challenge {
                let latest = bearer_token.read().await.clone();
                let refreshed = if latest.is_some() && latest != initial_token {
                    latest
                } else if let Some(token) = self.exchange_bearer_token(url, &hdr, auth).await? {
                    *bearer_token.write().await = Some(token.clone());
                    Some(token)
                } else {
                    None
                };
                if let Some(token) = refreshed {
                    let retry = self
                        .client
                        .request(method.clone(), url)
                        .headers(extra_headers)
                        .header(AUTHORIZATION, format!("Bearer {token}"))
                        .send()
                        .await
                        .map_err(|err| OciError::Registry {
                            status: None,
                            message: format!(
                                "{method} {url} retry failed: {}",
                                format_reqwest_error(&err)
                            ),
                        })?;
                    return check_response_status(url, retry).await;
                }
            }
        }
        check_response_status(url, resp).await
    }

    async fn exchange_bearer_token(
        &self,
        request_url: &str,
        www_authenticate: &str,
        auth: &RegistryAuth,
    ) -> Result<Option<String>, OciError> {
        let Some(params) = parse_bearer_challenge(www_authenticate) else {
            return Ok(None);
        };
        let Some(realm) = params.get("realm") else {
            return Ok(None);
        };
        let (mut token_url, send_credentials) = validate_bearer_realm(request_url, realm)?;
        {
            let mut pairs = token_url.query_pairs_mut();
            if let Some(service) = params.get("service") {
                pairs.append_pair("service", service);
            }
            if let Some(scope) = params.get("scope") {
                pairs.append_pair("scope", scope);
            }
        }
        let mut req = self.client.get(token_url.clone());
        if send_credentials && let Some(hdr) = auth.authorization_header() {
            req = req.header(AUTHORIZATION, hdr);
        }
        let resp = req.send().await.map_err(|err| OciError::Registry {
            status: None,
            message: format!(
                "Bearer token request to {token_url} failed: {}",
                format_reqwest_error(&err)
            ),
        })?;
        let resp = check_response_status(token_url.as_str(), resp).await?;
        let raw_body = resp.bytes().await.map_err(|err| OciError::Registry {
            status: None,
            message: format!("failed to read Bearer token response from {token_url}: {err}"),
        })?;
        let body: TokenResponse = serde_json::from_slice(&raw_body)?;
        Ok(body.token.or(body.access_token))
    }
}

const MAX_OCI_REDIRECT_HOPS: usize = 5;

fn format_reqwest_error(err: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut out = err.to_string();
    let mut cur = err.source();
    while let Some(src) = cur {
        out.push_str(": ");
        out.push_str(&src.to_string());
        cur = src.source();
    }
    out
}

fn validate_oci_redirect(attempt: reqwest::redirect::Attempt) -> reqwest::redirect::Action {
    if attempt.previous().len() >= MAX_OCI_REDIRECT_HOPS {
        return attempt.error(format!(
            "refusing OCI redirect chain exceeding {MAX_OCI_REDIRECT_HOPS} hops"
        ));
    }
    let Some(origin) = attempt.previous().first() else {
        return attempt.error("refusing OCI redirect with missing origin URL");
    };
    match validate_redirect_url(origin, attempt.url()) {
        Ok(()) => attempt.follow(),
        Err(reason) => attempt.error(reason),
    }
}

fn validate_redirect_url(origin: &reqwest::Url, target: &reqwest::Url) -> Result<(), String> {
    match target.scheme() {
        "https" => {}
        "http" => {
            if origin.scheme() == "https" {
                return Err(format!(
                    "refusing HTTPS-to-HTTP redirect downgrade to {:?}",
                    target.as_str()
                ));
            }
        }
        scheme => {
            return Err(format!(
                "refusing unsupported redirect scheme {scheme:?} in {:?}",
                target.as_str()
            ));
        }
    }
    let Some(origin_host) = origin.host_str() else {
        return Err("refusing redirect from origin without host".to_owned());
    };
    let Some(target_host) = target.host_str() else {
        return Err(format!(
            "refusing redirect URL missing host: {:?}",
            target.as_str()
        ));
    };
    if is_link_local_or_metadata_host(target_host) {
        return Err(format!(
            "refusing link-local/metadata redirect host {target_host:?}"
        ));
    }
    if !is_local_or_private_host(origin_host) && is_local_or_private_host(target_host) {
        return Err(format!(
            "refusing loopback/private redirect host {target_host:?} from remote registry {origin_host:?}"
        ));
    }
    Ok(())
}

fn validate_bearer_realm(request_url: &str, realm: &str) -> Result<(reqwest::Url, bool), OciError> {
    let registry_url = reqwest::Url::parse(request_url).map_err(|err| OciError::Registry {
        status: None,
        message: format!("invalid registry URL {request_url:?}: {err}"),
    })?;
    let token_url = reqwest::Url::parse(realm).map_err(|err| OciError::Registry {
        status: None,
        message: format!("invalid Bearer realm URL {realm:?}: {err}"),
    })?;
    let Some(registry_host) = registry_url.host_str() else {
        return Err(OciError::Registry {
            status: None,
            message: format!("registry URL missing host: {request_url:?}"),
        });
    };
    let Some(token_host) = token_url.host_str() else {
        return Err(OciError::Registry {
            status: None,
            message: format!("Bearer realm URL missing host: {realm:?}"),
        });
    };

    match token_url.scheme() {
        "https" => {}
        "http" => {
            let allow_http = registry_url.scheme() == "http"
                && (is_loopback_host(token_host) || token_host.eq_ignore_ascii_case(registry_host));
            if !allow_http {
                return Err(OciError::Registry {
                    status: None,
                    message: format!(
                        "refusing non-HTTPS Bearer realm URL {realm:?} for registry {registry_host:?}"
                    ),
                });
            }
        }
        scheme => {
            return Err(OciError::Registry {
                status: None,
                message: format!("unsupported Bearer realm scheme {scheme:?} in {realm:?}"),
            });
        }
    }

    if is_link_local_or_metadata_host(token_host) && !token_host.eq_ignore_ascii_case(registry_host)
    {
        return Err(OciError::Registry {
            status: None,
            message: format!(
                "refusing link-local/metadata Bearer realm host {token_host:?} for registry {registry_host:?}"
            ),
        });
    }

    if !is_local_or_private_host(registry_host) && is_local_or_private_host(token_host) {
        return Err(OciError::Registry {
            status: None,
            message: format!(
                "refusing loopback/private Bearer realm host {token_host:?} for remote registry {registry_host:?}"
            ),
        });
    }

    let send_credentials = is_trusted_credential_realm(registry_host, token_host);
    Ok((token_url, send_credentials))
}

fn parse_host_ip(host: &str) -> Option<IpAddr> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().ok()
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    match parse_host_ip(&lower) {
        Some(IpAddr::V4(v4)) => v4.is_loopback(),
        Some(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        None => false,
    }
}

fn is_link_local_or_metadata_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "metadata.google.internal" || lower == "metadata" {
        return true;
    }
    match parse_host_ip(&lower) {
        Some(IpAddr::V4(v4)) => v4.is_link_local(),
        Some(IpAddr::V6(v6)) => {
            (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local())
        }
        None => false,
    }
}

fn is_local_or_private_host(host: &str) -> bool {
    if is_loopback_host(host) || is_link_local_or_metadata_host(host) {
        return true;
    }
    match parse_host_ip(host) {
        Some(IpAddr::V4(v4)) => is_non_global_v4(v4),
        Some(IpAddr::V6(v6)) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || v6.to_ipv4_mapped().is_some_and(is_non_global_v4)
        }
        None => false,
    }
}

fn is_non_global_v4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
}

fn is_trusted_credential_realm(registry_host: &str, realm_host: &str) -> bool {
    let reg = registry_host.trim_end_matches('.').to_ascii_lowercase();
    let rlm = realm_host.trim_end_matches('.').to_ascii_lowercase();
    if reg == rlm {
        return true;
    }
    if parse_host_ip(&reg).is_some() || parse_host_ip(&rlm).is_some() {
        return false;
    }
    if reg.contains('.') && rlm.ends_with(&format!(".{reg}")) {
        return true;
    }
    if rlm.contains('.') && reg.ends_with(&format!(".{rlm}")) {
        return true;
    }
    if let (Some((_, reg_parent)), Some((_, rlm_parent))) =
        (reg.split_once('.'), rlm.split_once('.'))
        && reg_parent == rlm_parent
        && reg_parent.contains('.')
        && !is_shared_multi_tenant_suffix(reg_parent)
    {
        return true;
    }
    false
}

fn is_shared_multi_tenant_suffix(domain: &str) -> bool {
    matches!(
        domain,
        "co.uk"
            | "org.uk"
            | "gov.uk"
            | "ac.uk"
            | "com.au"
            | "net.au"
            | "org.au"
            | "co.jp"
            | "ne.jp"
            | "or.jp"
            | "com.cn"
            | "net.cn"
            | "org.cn"
            | "com.br"
            | "co.nz"
            | "co.in"
            | "amazonaws.com"
            | "azurecr.io"
            | "pkg.dev"
            | "gcr.io"
            | "googleusercontent.com"
            | "github.io"
            | "cloudfront.net"
            | "herokuapp.com"
            | "pages.dev"
            | "workers.dev"
    )
}

async fn check_response_status(url: &str, resp: Response) -> Result<Response, OciError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let code = status.as_u16();
    let snippet = resp
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(512)
        .collect::<String>();
    Err(OciError::Registry {
        status: Some(code),
        message: format!("{url} returned HTTP {code}: {}", snippet.trim()),
    })
}

fn parse_bearer_challenge(header: &str) -> Option<BTreeMap<String, String>> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))?;
    let mut out = BTreeMap::new();
    let mut cursor = rest.trim();
    while !cursor.is_empty() {
        let eq = cursor.find('=')?;
        let key = cursor[..eq].trim().to_ascii_lowercase();
        cursor = cursor[eq + 1..].trim_start();
        let value = if let Some(after_quote) = cursor.strip_prefix('"') {
            let mut buf = String::new();
            let mut chars = after_quote.chars();
            let mut escaped = false;
            let mut consumed = 0_usize;
            for ch in chars.by_ref() {
                consumed += ch.len_utf8();
                if escaped {
                    buf.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                } else {
                    buf.push(ch);
                }
            }
            cursor = after_quote[consumed..].trim_start();
            if let Some(next) = cursor.strip_prefix(',') {
                cursor = next.trim_start();
            }
            buf
        } else if let Some(comma) = cursor.find(',') {
            let v = cursor[..comma].trim().to_owned();
            cursor = cursor[comma + 1..].trim_start();
            v
        } else {
            let v = cursor.trim().to_owned();
            cursor = "";
            v
        };
        out.insert(key, value);
    }
    Some(out)
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct OciIndex {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

#[derive(Deserialize)]
struct OciManifest {
    config: OciDescriptor,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Clone, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: Option<String>,
    digest: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    platform: Option<OciDescriptorPlatform>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize)]
struct OciDescriptorPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    variant: Option<String>,
}

#[derive(Deserialize)]
struct RawOciImageConfigDoc {
    #[serde(default)]
    architecture: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    config: Option<RawOciRuntimeConfig>,
    #[serde(default)]
    rootfs: Option<RawOciRootfsDoc>,
}

#[derive(Deserialize)]
struct RawOciRootfsDoc {
    #[serde(default)]
    diff_ids: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawOciRuntimeConfig {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
    #[serde(rename = "User", default)]
    user: Option<String>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "ExposedPorts", default)]
    exposed_ports: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(rename = "Labels", default)]
    labels: Option<BTreeMap<String, String>>,
}

fn parse_oci_config_json(bytes: &[u8]) -> Result<OciImageConfig, OciError> {
    let raw: RawOciImageConfigDoc = serde_json::from_slice(bytes)?;
    let mut cfg = OciImageConfig {
        architecture: raw.architecture.filter(|s| !s.is_empty()),
        os: raw.os.filter(|s| !s.is_empty()),
        rootfs_diff_ids: raw
            .rootfs
            .and_then(|r| r.diff_ids)
            .unwrap_or_default()
            .into_iter()
            .map(|d| d.trim().to_owned())
            .filter(|d| !d.is_empty())
            .collect(),
        ..OciImageConfig::default()
    };
    if let Some(rc) = raw.config {
        if let Some(env_list) = rc.env {
            for entry in env_list {
                if let Some((k, v)) = entry.split_once('=')
                    && !k.is_empty()
                {
                    cfg.env.insert(k.to_owned(), v.to_owned());
                }
            }
        }
        cfg.working_dir = rc.working_dir.filter(|s| !s.trim().is_empty());
        cfg.user = rc.user.filter(|s| !s.trim().is_empty());
        cfg.entrypoint = rc.entrypoint.unwrap_or_default();
        cfg.cmd = rc.cmd.unwrap_or_default();
        if let Some(ports) = rc.exposed_ports {
            cfg.exposed_ports = ports.into_keys().collect();
        }
        if let Some(labels) = rc.labels {
            cfg.labels = labels;
        }
    }
    Ok(cfg)
}

fn is_index_media_type(media_type: Option<&str>) -> bool {
    let Some(mt) = media_type else {
        return false;
    };
    let bare = mt.split(';').next().unwrap_or(mt).trim();
    bare == MEDIA_OCI_INDEX || bare == MEDIA_DOCKER_MANIFEST_LIST
}

fn looks_like_index(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.get("manifests").and_then(|m| m.as_array()).map(|_| true))
        .unwrap_or(false)
}

fn select_platform_descriptor<'a>(
    manifests: &'a [OciDescriptor],
    target: &OciPlatform,
) -> Option<&'a OciDescriptor> {
    // Filter out attestation manifests (`os == "unknown"` / `architecture == "unknown"`).
    let matching: Vec<&OciDescriptor> = manifests
        .iter()
        .filter(|desc| {
            desc.platform.as_ref().is_some_and(|p| {
                p.os.eq_ignore_ascii_case(&target.os)
                    && p.architecture.eq_ignore_ascii_case(&target.architecture)
            })
        })
        .collect();
    if let Some(want_variant) = &target.variant
        && let Some(exact) = matching.iter().find(|desc| {
            desc.platform
                .as_ref()
                .and_then(|p| p.variant.as_deref())
                .is_some_and(|v| v.eq_ignore_ascii_case(want_variant))
        })
    {
        return Some(*exact);
    }
    matching.first().copied()
}

fn select_layout_manifest<'a>(
    manifests: &'a [OciDescriptor],
    selector: Option<&str>,
    platform: &OciPlatform,
) -> Option<&'a OciDescriptor> {
    if let Some(sel) = selector
        && let Some(found) = manifests.iter().find(|desc| {
            desc.digest == sel
                || desc
                    .annotations
                    .get("org.opencontainers.image.ref.name")
                    .is_some_and(|name| name == sel)
        })
    {
        return Some(found);
    }
    if let Some(by_platform) = select_platform_descriptor(manifests, platform) {
        return Some(by_platform);
    }
    manifests.first()
}

fn read_layout_blob(layout_dir: &Path, digest: &str) -> Result<Vec<u8>, OciError> {
    let hex = parse_sha256_hex(digest)?;
    let path = layout_dir.join("blobs").join("sha256").join(hex);
    let bytes = fs::read(&path)?;
    verify_bytes_sha256(&bytes, digest)?;
    Ok(bytes)
}

fn parse_sha256_hex(digest: &str) -> Result<&str, OciError> {
    validate_oci_sha256_digest(digest).map_err(|err| match err {
        OciDigestError::MissingSha256Prefix => {
            OciError::InvalidReference(format!("expected sha256 digest, got {digest:?}"))
        }
        OciDigestError::InvalidSha256Hex | OciDigestError::DigestMismatch => {
            OciError::InvalidReference(format!("invalid sha256 digest {digest:?}"))
        }
    })
}

fn verify_bytes_sha256(bytes: &[u8], expected: &str) -> Result<(), OciError> {
    let actual = format!("sha256:{}", hex_encode(&Sha256::digest(bytes)));
    if verify_oci_digest_match(expected, &actual).is_err() {
        return Err(OciError::DigestMismatch {
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(())
}

fn spawn_blob_writer<B: AsRef<[u8]> + Send + 'static>(
    temp_path: PathBuf,
    final_path: PathBuf,
    expected_digest: String,
    mut rx: mpsc::Receiver<Option<B>>,
) -> tokio::task::JoinHandle<Result<u64, OciError>> {
    tokio::task::spawn_blocking(move || {
        let file = File::create(&temp_path)?;
        let mut writer = BufWriter::with_capacity(BLOB_IO_BUFFER_BYTES, file);
        let mut hasher = Sha256::new();
        let mut total_bytes = 0_u64;
        let mut completed = false;

        let write_res: Result<(), OciError> = (|| {
            while let Some(msg) = rx.blocking_recv() {
                if let Some(chunk) = msg {
                    let bytes = chunk.as_ref();
                    hasher.update(bytes);
                    writer.write_all(bytes)?;
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                } else {
                    completed = true;
                    break;
                }
            }
            if completed {
                writer.flush()?;
            }
            Ok(())
        })();

        drop(writer);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        if !completed {
            let _ = fs::remove_file(&temp_path);
            return Err(OciError::Registry {
                status: None,
                message: format!("blob stream ended before EOF for {expected_digest}"),
            });
        }

        let actual = format!("sha256:{}", hex_encode(&hasher.finalize()));
        if verify_oci_digest_match(&expected_digest, &actual).is_err() {
            let _ = fs::remove_file(&temp_path);
            return Err(OciError::DigestMismatch {
                expected: expected_digest,
                actual,
            });
        }
        if let Err(err) = fs::rename(&temp_path, &final_path) {
            // Concurrent identical blob publication on Windows may race on rename.
            if fs::metadata(&final_path)
                .is_ok_and(|meta| meta.is_file() && meta.len() == total_bytes)
            {
                let _ = fs::remove_file(&temp_path);
            } else {
                let _ = fs::remove_file(&temp_path);
                return Err(err.into());
            }
        }
        Ok(total_bytes)
    })
}

fn verify_file_sha256(path: &Path, expected: &str) -> Result<u64, OciError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; BLOB_IO_BUFFER_BYTES];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    let actual = format!("sha256:{}", hex_encode(&hasher.finalize()));
    if verify_oci_digest_match(expected, &actual).is_err() {
        return Err(OciError::DigestMismatch {
            expected: expected.to_owned(),
            actual,
        });
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_www_authenticate_bearer_header() {
        let hdr = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/python:pull""#;
        let parsed = parse_bearer_challenge(hdr).expect("parse bearer");
        assert_eq!(
            parsed.get("realm").map(String::as_str),
            Some("https://auth.docker.io/token")
        );
        assert_eq!(
            parsed.get("service").map(String::as_str),
            Some("registry.docker.io")
        );
        assert_eq!(
            parsed.get("scope").map(String::as_str),
            Some("repository:library/python:pull")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn pulls_multi_arch_image_with_bearer_challenge_and_cache() {
        // Construct a minimal tar layer + OCI config + manifest + index.
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let data = b"hello from oci\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, "etc/hello.txt", &data[..])
                .expect("append tar");
            builder.finish().expect("finish tar");
        }
        let layer_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&tar_buf)));
        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["PATH=/usr/local/bin:/usr/bin:/bin", "PYTHONUNBUFFERED=1"],
                "WorkingDir": "/app",
                "User": "1000:1000",
                "Cmd": ["/bin/sh"]
            }
        }))
        .expect("config json");
        let config_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&config_bytes)));
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_bytes.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest,
                "size": tar_buf.len()
            }]
        }))
        .expect("manifest json");
        let manifest_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&manifest_bytes)));
        let index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_OCI_INDEX,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": manifest_bytes.len(),
                "platform": { "os": "linux", "architecture": "amd64" }
            }]
        }))
        .expect("index json");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_index = index_bytes.clone();
        let server_manifest = manifest_bytes.clone();
        let server_config = config_bytes.clone();
        let server_layer = tar_buf.clone();
        let server_manifest_digest = manifest_digest.clone();
        let server_config_digest = config_digest.clone();
        let server_layer_digest = layer_digest.clone();

        let server_task = tokio::spawn(async move {
            for _ in 0..16 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0_u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let has_bearer = req_text.lines().any(|l| {
                    l.to_ascii_lowercase()
                        .starts_with("authorization: bearer tok-123")
                });

                if path.starts_with("/token") {
                    let body = br#"{"token":"tok-123"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    continue;
                }

                if !has_bearer {
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"test\",scope=\"repo:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    continue;
                }

                let (ct, body): (&str, &[u8]) = if path == "/v2/demo/py/manifests/latest" {
                    (MEDIA_OCI_INDEX, &server_index)
                } else if path == format!("/v2/demo/py/manifests/{server_manifest_digest}") {
                    (
                        "application/vnd.oci.image.manifest.v1+json",
                        &server_manifest,
                    )
                } else if path == format!("/v2/demo/py/blobs/{server_config_digest}") {
                    ("application/octet-stream", &server_config)
                } else if path == format!("/v2/demo/py/blobs/{server_layer_digest}") {
                    ("application/octet-stream", &server_layer)
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    continue;
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(body).await;
            }
        });

        let cache =
            std::env::temp_dir().join(format!("mabox-oci-test-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&cache);
        let client = OciRegistryClient::new(&cache).expect("client");
        let source = OciSource::parse(&format!("{addr}/demo/py:latest")).expect("parse");
        let platform = OciPlatform::linux_for_arch("amd64").expect("arch");

        let pulled1 = client
            .pull_image(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect("first pull");
        assert_eq!(pulled1.resolved_manifest_digest, manifest_digest);
        assert_eq!(pulled1.config.working_dir.as_deref(), Some("/app"));
        assert_eq!(
            pulled1
                .config
                .env
                .get("PYTHONUNBUFFERED")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(pulled1.layers.len(), 1);
        assert!(!pulled1.layers[0].cache_hit);

        // Second pull should hit the verified blob cache.
        let pulled2 = client
            .pull_image(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect("second pull");
        assert!(pulled2.layers[0].cache_hit);

        server_task.abort();
        let _ = fs::remove_dir_all(&cache);
    }

    #[test]
    fn validates_bearer_realm_scheme_ssrf_and_credential_origin() {
        // Docker Hub sibling realm over HTTPS is trusted for credentials.
        let (_, send_creds) = validate_bearer_realm(
            "https://registry-1.docker.io/v2/library/alpine/manifests/latest",
            "https://auth.docker.io/token",
        )
        .expect("docker hub realm");
        assert!(send_creds);

        // Cleartext HTTP realm for an HTTPS registry is rejected.
        assert!(
            validate_bearer_realm(
                "https://registry-1.docker.io/v2/library/alpine/manifests/latest",
                "http://auth.docker.io/token",
            )
            .is_err()
        );

        // Metadata / loopback realms for a remote registry are rejected (SSRF).
        assert!(
            validate_bearer_realm(
                "https://ghcr.io/v2/org/app/manifests/latest",
                "https://169.254.169.254/latest/meta-data/",
            )
            .is_err()
        );
        assert!(
            validate_bearer_realm(
                "https://ghcr.io/v2/org/app/manifests/latest",
                "https://127.0.0.1:8080/token",
            )
            .is_err()
        );

        // Unrelated external HTTPS realm does NOT receive Basic/Bearer credentials.
        let (_, send_creds) = validate_bearer_realm(
            "https://registry.example.com/v2/app/manifests/latest",
            "https://attacker.evil.test/token",
        )
        .expect("external public https realm allowed anonymously");
        assert!(!send_creds);

        // Explicit loopback HTTP registry allows loopback HTTP realm.
        let (_, send_creds) = validate_bearer_realm(
            "http://127.0.0.1:5000/v2/demo/manifests/latest",
            "http://127.0.0.1:5000/token",
        )
        .expect("loopback http realm");
        assert!(send_creds);
    }

    #[tokio::test]
    async fn rejects_tampered_manifest_for_pinned_digest_without_header() {
        let tampered_manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "size": 2
            },
            "layers": []
        }))
        .expect("manifest");
        let pinned = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let body = tampered_manifest.clone();
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = vec![0_u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                // Deliberately omit Docker-Content-Digest header.
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });

        let cache = std::env::temp_dir().join(format!(
            "mabox-oci-pinned-digest-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&cache);
        let client = OciRegistryClient::new(&cache).expect("client");
        let source = OciSource::parse(&format!("{addr}/demo/app@{pinned}")).expect("parse");
        let platform = OciPlatform::linux_for_arch("amd64").expect("arch");

        let err = client
            .pull_image(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect_err("tampered pinned manifest must fail digest verification");
        assert!(matches!(err, OciError::DigestMismatch { .. }));

        server_task.abort();
        let _ = fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    async fn rejects_ssrf_http_redirect_to_metadata_before_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = vec![0_u8; 2048];
                let _ = stream.read(&mut req_buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://metadata.google.internal/computeMetadata/v1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let cache = std::env::temp_dir().join(format!(
            "mabox-oci-ssrf-redirect-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&cache);
        let client = OciRegistryClient::new(&cache).expect("client");
        let source = OciSource::parse(&format!("{addr}/demo/app:latest")).expect("parse");
        let platform = OciPlatform::linux_for_arch("amd64").expect("arch");

        let err = client
            .pull_image(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect_err("302 redirect to metadata.google.internal must be blocked");
        let msg = err.to_string();
        assert!(
            msg.contains("refusing") && msg.contains("redirect"),
            "Bug #12: OciRegistryClient followed SSRF 302 redirect instead of refusing it! err={msg}"
        );

        // Verify full redirect policy matrix directly.
        let remote =
            reqwest::Url::parse("https://evil-registry.example.com/v2/app/manifests/v1").unwrap();
        assert!(
            validate_redirect_url(
                &remote,
                &reqwest::Url::parse("http://169.254.169.254/latest/meta-data/").unwrap()
            )
            .is_err()
        );
        assert!(
            validate_redirect_url(
                &remote,
                &reqwest::Url::parse("https://169.254.169.254/latest/meta-data/").unwrap()
            )
            .is_err()
        );
        assert!(
            validate_redirect_url(
                &remote,
                &reqwest::Url::parse("https://127.0.0.1:8080/v1/keys").unwrap()
            )
            .is_err()
        );
        assert!(
            validate_redirect_url(
                &remote,
                &reqwest::Url::parse("https://10.0.0.5/internal").unwrap()
            )
            .is_err()
        );
        assert!(
            validate_redirect_url(
                &remote,
                &reqwest::Url::parse("http://cdn.example.com/blob").unwrap()
            )
            .is_err(),
            "HTTPS->HTTP redirect downgrade must be refused"
        );
        assert!(
            validate_redirect_url(
                &remote,
                &reqwest::Url::parse("https://cdn.example.com/blob").unwrap()
            )
            .is_ok(),
            "HTTPS->HTTPS public CDN redirect must remain allowed"
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn pulls_six_layers_concurrently_preserving_order_and_revalidates_truncated_cache() {
        use std::sync::atomic::AtomicUsize;

        let mut layer_blobs = Vec::new();
        let mut layer_descriptors = Vec::new();
        for idx in 0..6_u8 {
            let payload = vec![b'A' + idx; 32 * 1024];
            let digest = format!("sha256:{}", hex_encode(&Sha256::digest(&payload)));
            layer_descriptors.push(serde_json::json!({
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": digest,
                "size": payload.len()
            }));
            layer_blobs.push((digest, payload));
        }

        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "config": { "Cmd": ["/bin/true"] }
        }))
        .expect("config");
        let config_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&config_bytes)));
        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config_bytes.len()
            },
            "layers": layer_descriptors
        }))
        .expect("manifest");
        let manifest_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&manifest_bytes)));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        let blobs_map: Arc<BTreeMap<String, Vec<u8>>> = Arc::new(
            std::iter::once((config_digest.clone(), config_bytes.clone()))
                .chain(layer_blobs.iter().cloned())
                .collect(),
        );
        let srv_manifest = Arc::new(manifest_bytes);
        let srv_manifest_digest = Arc::new(manifest_digest);
        let srv_in_flight = Arc::clone(&in_flight);
        let srv_max = Arc::clone(&max_in_flight);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let blobs = Arc::clone(&blobs_map);
                let manifest = Arc::clone(&srv_manifest);
                let m_digest = Arc::clone(&srv_manifest_digest);
                let cur = Arc::clone(&srv_in_flight);
                let max = Arc::clone(&srv_max);
                tokio::spawn(async move {
                    let mut req_buf = vec![0_u8; 4096];
                    let n = stream.read(&mut req_buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req_text = String::from_utf8_lossy(&req_buf[..n]);
                    let path = req_text
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/");
                    if path.contains("/manifests/") {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nDocker-Content-Digest: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            m_digest,
                            manifest.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(&manifest).await;
                    } else if let Some((_, digest)) = path.rsplit_once("/blobs/")
                        && let Some(body) = blobs.get(digest)
                    {
                        if body.len() >= 32 * 1024 {
                            let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                            max.fetch_max(active, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            cur.fetch_sub(1, Ordering::SeqCst);
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(body).await;
                    }
                });
            }
        });

        let cache = std::env::temp_dir().join(format!(
            "mabox-oci-concurrent-test-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let client = OciRegistryClient::new(&cache).expect("client");
        let source = OciSource::parse(&format!("{addr}/org/multi:v1")).expect("source");
        let platform = OciPlatform::linux_for_arch("amd64").expect("platform");

        let pulled = client
            .pull_image(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect("concurrent pull");
        assert_eq!(pulled.layers.len(), 6);
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 3,
            "expected concurrent layer downloads, observed max_in_flight={}",
            max_in_flight.load(Ordering::SeqCst)
        );
        for (idx, (expected_digest, _)) in layer_blobs.iter().enumerate() {
            assert_eq!(&pulled.layers[idx].digest, expected_digest);
            assert!(!pulled.layers[idx].cache_hit);
        }

        // Truncate layer 2 on disk: size check must detect corruption, evict, and re-pull it
        // while keeping the remaining 5 layers as warm O(1) stat cache hits.
        fs::write(&pulled.layers[2].path, b"corrupt-short").expect("truncate layer 2");
        let second = client
            .pull_image(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect("warm + self-heal pull");
        for (idx, layer) in second.layers.iter().enumerate() {
            assert_eq!(&layer.digest, &layer_blobs[idx].0);
            assert_eq!(layer.cache_hit, idx != 2);
            assert_eq!(layer.size_bytes, 32 * 1024);
        }

        server_task.abort();
        let _ = fs::remove_dir_all(&cache);
    }

    #[tokio::test]
    async fn resolve_manifest_digest_reads_local_layout_without_layer_blobs() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-oci-resolve-digest-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let expected_digest = format!("sha256:{}", "ab".repeat(32));
        let index_json = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": expected_digest,
                "size": 123,
                "platform": { "os": "linux", "architecture": "amd64" }
            }]
        });
        fs::write(
            dir.join("index.json"),
            serde_json::to_vec(&index_json).expect("json"),
        )
        .expect("write index");

        let client = OciRegistryClient::new(dir.join("cache")).expect("client");
        let source = OciSource::parse(&format!("oci-layout://{}", dir.display())).expect("source");
        let platform = OciPlatform::linux_for_arch("amd64").expect("platform");
        let resolved = client
            .resolve_manifest_digest(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect("resolve digest");
        assert_eq!(resolved, expected_digest);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn resolve_image_plan_extracts_rootfs_diff_ids_and_pulls_only_suffix_layers() {
        let dir = std::env::temp_dir().join(format!(
            "mabox-oci-plan-diff-ids-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let blobs = dir.join("blobs").join("sha256");
        fs::create_dir_all(&blobs).expect("mkdir");

        // Layer 0 intentionally absent from disk to prove suffix-only pull never touches it!
        let missing_l0_digest = format!("sha256:{}", "11".repeat(32));
        let l1_bytes = b"suffix-layer-payload-bytes".to_vec();
        let l1_hex = hex_encode(&Sha256::digest(&l1_bytes));
        let l1_digest = format!("sha256:{l1_hex}");
        fs::write(blobs.join(&l1_hex), &l1_bytes).expect("write l1");

        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    " ",
                    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                ]
            }
        }))
        .expect("config");
        let cfg_hex = hex_encode(&Sha256::digest(&config_bytes));
        let cfg_digest = format!("sha256:{cfg_hex}");
        fs::write(blobs.join(&cfg_hex), &config_bytes).expect("write cfg");

        let manifest_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "size": config_bytes.len(),
                "digest": cfg_digest
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "size": 100_000_000_u64,
                    "digest": missing_l0_digest
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": l1_digest
                }
            ]
        }))
        .expect("manifest");
        let man_hex = hex_encode(&Sha256::digest(&manifest_bytes));
        let man_digest = format!("sha256:{man_hex}");
        fs::write(blobs.join(&man_hex), &manifest_bytes).expect("write man");

        let index_bytes = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": man_digest,
                "size": manifest_bytes.len(),
                "platform": { "os": "linux", "architecture": "amd64" }
            }]
        }))
        .expect("index");
        fs::write(dir.join("index.json"), &index_bytes).expect("write index");

        let client = OciRegistryClient::new(dir.join("cache")).expect("client");
        let source = OciSource::parse(&format!("oci-layout://{}", dir.display())).expect("source");
        let platform = OciPlatform::linux_for_arch("amd64").expect("platform");

        let plan = client
            .resolve_image_plan(&source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect("resolve plan without layer 0 on disk");
        assert_eq!(plan.resolved_manifest_digest, man_digest);
        assert_eq!(plan.config.rootfs_diff_ids.len(), 2);
        assert_eq!(plan.layers.len(), 2);
        assert_eq!(plan.layers[0].size_bytes, Some(100_000_000));
        assert_eq!(plan.layers[1].size_bytes, Some(l1_bytes.len() as u64));

        // Empty slice returns empty vec immediately.
        let empty = client
            .pull_layer_descriptors(&source, &RegistryAuth::Anonymous, &[])
            .await
            .expect("empty pull");
        assert_eq!(empty.len(), 0);

        // Pull ONLY suffix layer 1 (layer 0 is never touched).
        let suffix = client
            .pull_layer_descriptors(&source, &RegistryAuth::Anonymous, &plan.layers[1..])
            .await
            .expect("pull suffix only");
        assert_eq!(suffix.len(), 1);
        assert_eq!(suffix[0].digest, l1_digest);
        assert_eq!(suffix[0].size_bytes, l1_bytes.len() as u64);

        // Remote HTTP registry returning an OCI index with a generic Content-Type
        // (`application/octet-stream`) must still trigger `looks_like_index` in
        // `resolve_image_plan` without downloading layer blobs.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let idx_body = index_bytes.clone();
        let man_body = manifest_bytes.clone();
        let cfg_body = config_bytes.clone();
        let man_dig_srv = man_digest.clone();
        let cfg_dig_srv = cfg_digest.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0_u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (ct, body): (&str, &[u8]) = if first_line.contains("/manifests/latest") {
                    ("application/octet-stream", &idx_body)
                } else if first_line.contains(&format!("/manifests/{man_dig_srv}")) {
                    ("application/vnd.oci.image.manifest.v1+json", &man_body)
                } else if first_line.contains(&format!("/blobs/{cfg_dig_srv}")) {
                    ("application/vnd.oci.image.config.v1+json", &cfg_body)
                } else {
                    ("text/plain", b"not found")
                };
                let status = if body == b"not found" {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let hdr = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(body).await;
            }
        });
        let remote_source = OciSource::parse(&format!("{addr}/demo/app:latest")).expect("parse");
        let remote_plan = client
            .resolve_image_plan(&remote_source, &platform, &RegistryAuth::Anonymous)
            .await
            .expect("resolve remote plan via looks_like_index fallback");
        assert_eq!(remote_plan.resolved_manifest_digest, man_digest);
        assert_eq!(remote_plan.config.rootfs_diff_ids.len(), 2);
        srv.abort();

        let _ = fs::remove_dir_all(&dir);
    }
}
