//! `object_store` compatibility adapter translating `PutMode::Create`
//! (`If-None-Match: *`) into `x-oss-forbid-overwrite: true` for Alibaba Cloud OSS
//! while preserving native `If-None-Match: *` for AWS S3, GCS, R2, and `MinIO`.
//!
//! Because `object_store`'s AWS `SigV4` signer signs `ClientOptions::default_headers`
//! *before* computing the `Authorization` header, [`OssCompatObjectStore`] holds
//! a paired `forbid_overwrite` client configured with
//! `x-oss-forbid-overwrite: true` in `default_headers` when targeting Alibaba
//! Cloud OSS. Conditional `PutMode::Create` (and `CopyMode::Create`) requests
//! are routed through that signed client with overwrite mode so:
//! 1. `If-None-Match: *` is omitted (avoiding Alibaba Cloud OSS incompatibilities),
//! 2. `x-oss-forbid-overwrite: true` is properly included in AWS `SigV4`
//!    `SignedHeaders`, and
//! 3. `409 Conflict` (`FileAlreadyExists`), `412 Precondition Failed`, and
//!    `304 Not Modified` all normalize deterministically to
//!    [`object_store::Error::AlreadyExists`].

use std::fmt;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::stream::BoxStream;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use object_store::aws::{AmazonS3Builder, S3ConditionalPut};
use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use object_store::path::Path;
use object_store::{
    ClientOptions, CopyMode, CopyOptions, Error as ObjectStoreError, GetOptions, GetResult,
    ListResult, MultipartUpload, ObjectMeta, ObjectStore, PutMode, PutMultipartOptions, PutOptions,
    PutPayload, PutResult, RenameOptions, Result as ObjectStoreResult,
};
use serde::{Deserialize, Serialize};
use url::Url;

/// Header used by Alibaba Cloud OSS to enforce atomic create-if-not-exists.
pub const OSS_FORBID_OVERWRITE_HEADER: &str = "x-oss-forbid-overwrite";

/// Conditional-put negotiation mode for S3-compatible object stores.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalPutMode {
    /// Automatically detect Alibaba Cloud OSS (`*.aliyuncs.com` / `*.oss-*`)
    /// and use `x-oss-forbid-overwrite: true`; otherwise use standard
    /// `If-None-Match: *` (AWS S3, GCS, R2, `MinIO`).
    #[default]
    Auto,
    /// Force native S3 `If-None-Match: *`.
    StandardIfNoneMatch,
    /// Force Alibaba Cloud OSS `x-oss-forbid-overwrite: true` (for custom-domain
    /// OSS gateways / VPC proxies).
    AlibabaOssForbidOverwrite,
}

/// Concrete conditional-put wire strategy after [`ConditionalPutMode::Auto`] resolution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolvedConditionalPutMode {
    StandardIfNoneMatch,
    AlibabaOssForbidOverwrite,
}

/// Resolves the conditional-put strategy from an endpoint URL and optional override.
#[must_use]
pub fn resolve_conditional_put_mode(
    endpoint: &str,
    requested: ConditionalPutMode,
) -> ResolvedConditionalPutMode {
    match requested {
        ConditionalPutMode::StandardIfNoneMatch => ResolvedConditionalPutMode::StandardIfNoneMatch,
        ConditionalPutMode::AlibabaOssForbidOverwrite => {
            ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
        }
        ConditionalPutMode::Auto => {
            let host = Url::parse(endpoint)
                .ok()
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                .unwrap_or_else(|| endpoint.to_ascii_lowercase());
            if is_alibaba_oss_host(&host) {
                ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
            } else {
                ResolvedConditionalPutMode::StandardIfNoneMatch
            }
        }
    }
}

fn is_alibaba_oss_host(host: &str) -> bool {
    host.ends_with(".aliyuncs.com")
        || host == "aliyuncs.com"
        || host.starts_with("oss-")
        || host.contains(".oss-")
}

/// Minimal S3 / OSS backend configuration (zero-config by default; optional
/// overrides only for deployment-dependent gateway/VPC boundaries).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct S3BackendConfig {
    /// Object store endpoint URL (e.g. `https://oss-cn-hangzhou.aliyuncs.com`
    /// or `https://s3.us-east-1.amazonaws.com` or `http://127.0.0.1:9000`).
    pub endpoint: String,
    /// Bucket name backing both leader-epoch lease objects and `SlateDB` data.
    pub bucket: String,
    /// Optional explicit region override (auto-derived from endpoint or `us-east-1`).
    #[serde(default)]
    pub region: Option<String>,
    /// Optional explicit access key ID (otherwise resolved from environment/IMDS).
    #[serde(default)]
    pub access_key_id: Option<String>,
    /// Optional explicit secret access key (otherwise resolved from environment/IMDS).
    #[serde(default)]
    pub secret_access_key: Option<String>,
    /// Optional STS session token.
    #[serde(default)]
    pub session_token: Option<String>,
    /// Optional override for virtual-hosted-style addressing (auto-detected:
    /// `true` for Alibaba Cloud OSS endpoints, `false` for IP/custom path-style
    /// endpoints like `MinIO`).
    #[serde(default)]
    pub virtual_hosted_style: Option<bool>,
    /// Allow plain HTTP endpoints (automatically enabled only when `endpoint`
    /// begins with `http://`).
    #[serde(default)]
    pub allow_http: Option<bool>,
    /// Conditional-put negotiation override (defaults to `Auto`).
    #[serde(default)]
    pub conditional_put_mode: ConditionalPutMode,
}

impl S3BackendConfig {
    /// Derives the effective region from explicit config, Alibaba/AWS endpoint
    /// hostnames, or `us-east-1`.
    #[must_use]
    pub fn effective_region(&self) -> String {
        if let Some(region) = &self.region
            && !region.trim().is_empty()
        {
            return region.trim().to_string();
        }
        if let Ok(url) = Url::parse(&self.endpoint)
            && let Some(host) = url.host_str()
        {
            let lower = host.to_ascii_lowercase();
            // Alibaba Cloud OSS: `oss-cn-hangzhou.aliyuncs.com` -> `oss-cn-hangzhou`
            if let Some(prefix) = lower.strip_suffix(".aliyuncs.com") {
                let candidate = prefix
                    .rsplit('.')
                    .next()
                    .unwrap_or(prefix)
                    .trim_end_matches("-internal");
                if !candidate.is_empty() {
                    return candidate.to_string();
                }
            }
            // AWS S3: `s3.us-west-2.amazonaws.com` -> `us-west-2`
            if let Some(prefix) = lower.strip_suffix(".amazonaws.com") {
                let parts: Vec<&str> = prefix.split('.').collect();
                if parts.len() >= 2 && parts[0] == "s3" {
                    return parts[1].to_string();
                }
            }
        }
        "us-east-1".to_string()
    }

    /// Derives whether virtual-hosted-style addressing should be used.
    #[must_use]
    pub fn effective_virtual_hosted_style(&self) -> bool {
        if let Some(explicit) = self.virtual_hosted_style {
            return explicit;
        }
        let host = Url::parse(&self.endpoint)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        is_alibaba_oss_host(&host)
    }

    /// Derives whether plain HTTP is permitted.
    #[must_use]
    pub fn effective_allow_http(&self) -> bool {
        self.allow_http
            .unwrap_or_else(|| self.endpoint.starts_with("http://"))
    }
}

/// Top-level object store backend selection for `mabox-dcs`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObjectStoreBackendConfig {
    /// Ephemeral in-memory object store (tests & local simulations).
    Memory,
    /// Local filesystem directory store (single-node dev or shared POSIX).
    Local { root: PathBuf },
    /// S3-compatible object store (AWS S3, Alibaba Cloud OSS, GCS S3-interop, R2, `MinIO`).
    S3(S3BackendConfig),
}

/// `object_store` adapter transparently handling Alibaba Cloud OSS
/// `x-oss-forbid-overwrite: true` vs standard S3 `If-None-Match: *`.
pub struct OssCompatObjectStore {
    inner: Arc<dyn ObjectStore>,
    forbid_overwrite_inner: Option<Arc<dyn ObjectStore>>,
    mode: ResolvedConditionalPutMode,
}

impl fmt::Debug for OssCompatObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OssCompatObjectStore")
            .field("mode", &self.mode)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for OssCompatObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OssCompatObjectStore({:?}, {})", self.mode, self.inner)
    }
}

impl OssCompatObjectStore {
    /// Wraps an `ObjectStore` pair directly (primarily for unit tests and
    /// custom mock/instrumented stores).
    #[must_use]
    pub fn wrap_pair(
        inner: Arc<dyn ObjectStore>,
        forbid_overwrite_inner: Option<Arc<dyn ObjectStore>>,
        mode: ResolvedConditionalPutMode,
    ) -> Self {
        Self {
            inner,
            forbid_overwrite_inner,
            mode,
        }
    }

    /// Builds an `OssCompatObjectStore` configured for an S3 or Alibaba Cloud OSS
    /// endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`object_store::Error`] if the underlying `AmazonS3` builder
    /// rejects the endpoint, credentials, or header configuration.
    pub fn from_s3_config(cfg: &S3BackendConfig) -> ObjectStoreResult<Self> {
        let mode = resolve_conditional_put_mode(&cfg.endpoint, cfg.conditional_put_mode);
        let base_client = build_s3_client(cfg, None)?;
        let forbid_overwrite_client = match mode {
            ResolvedConditionalPutMode::StandardIfNoneMatch => None,
            ResolvedConditionalPutMode::AlibabaOssForbidOverwrite => {
                let mut headers = HeaderMap::new();
                headers.insert(
                    HeaderName::from_static(OSS_FORBID_OVERWRITE_HEADER),
                    HeaderValue::from_static("true"),
                );
                Some(build_s3_client(cfg, Some(headers))?)
            }
        };
        Ok(Self {
            inner: base_client,
            forbid_overwrite_inner: forbid_overwrite_client,
            mode,
        })
    }

    /// Returns the resolved conditional-put wire strategy.
    #[must_use]
    pub const fn mode(&self) -> ResolvedConditionalPutMode {
        self.mode
    }
}

fn build_s3_client(
    cfg: &S3BackendConfig,
    default_headers: Option<HeaderMap>,
) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
    let mut client_opts = ClientOptions::new().with_allow_http(cfg.effective_allow_http());
    if let Some(headers) = default_headers {
        client_opts = client_opts.with_default_headers(headers);
    }

    let mut builder = AmazonS3Builder::from_env()
        .with_endpoint(&cfg.endpoint)
        .with_bucket_name(&cfg.bucket)
        .with_region(cfg.effective_region())
        .with_virtual_hosted_style_request(cfg.effective_virtual_hosted_style())
        .with_conditional_put(S3ConditionalPut::ETagMatch)
        .with_client_options(client_opts);

    if let Some(key) = &cfg.access_key_id {
        builder = builder.with_access_key_id(key);
    }
    if let Some(secret) = &cfg.secret_access_key {
        builder = builder.with_secret_access_key(secret);
    }
    if let Some(token) = &cfg.session_token {
        builder = builder.with_token(token);
    }

    Ok(Arc::new(builder.build()?))
}

/// Constructs an `Arc<dyn ObjectStore>` from [`ObjectStoreBackendConfig`].
///
/// # Errors
///
/// Returns [`object_store::Error`] if local directory creation or S3 client
/// initialization fails.
pub fn build_object_store(
    config: &ObjectStoreBackendConfig,
) -> ObjectStoreResult<Arc<dyn ObjectStore>> {
    match config {
        ObjectStoreBackendConfig::Memory => Ok(Arc::new(InMemory::new())),
        ObjectStoreBackendConfig::Local { root } => {
            let store = LocalFileSystem::new_with_prefix(root)?;
            Ok(Arc::new(store))
        }
        ObjectStoreBackendConfig::S3(s3) => Ok(Arc::new(OssCompatObjectStore::from_s3_config(s3)?)),
    }
}

fn normalize_create_conflict(location: &Path, err: ObjectStoreError) -> ObjectStoreError {
    match err {
        ObjectStoreError::AlreadyExists { .. } => err,
        e @ (ObjectStoreError::Precondition { .. } | ObjectStoreError::NotModified { .. }) => {
            ObjectStoreError::AlreadyExists {
                path: location.to_string(),
                source: Box::new(e),
            }
        }
        other => other,
    }
}

#[async_trait]
impl ObjectStore for OssCompatObjectStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> ObjectStoreResult<PutResult> {
        if self.mode == ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
            && matches!(opts.mode, PutMode::Create)
            && let Some(forbid_store) = &self.forbid_overwrite_inner
        {
            let translated = PutOptions {
                mode: PutMode::Overwrite,
                tags: opts.tags,
                attributes: opts.attributes,
                extensions: opts.extensions,
            };
            return forbid_store
                .put_opts(location, payload, translated)
                .await
                .map_err(|err| normalize_create_conflict(location, err));
        }

        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> ObjectStoreResult<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> ObjectStoreResult<GetResult> {
        self.inner.get_opts(location, options).await
    }

    async fn get_ranges(
        &self,
        location: &Path,
        ranges: &[Range<u64>],
    ) -> ObjectStoreResult<Vec<Bytes>> {
        self.inner.get_ranges(location, ranges).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, ObjectStoreResult<Path>>,
    ) -> BoxStream<'static, ObjectStoreResult<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, ObjectStoreResult<ObjectMeta>> {
        self.inner.list(prefix)
    }

    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> BoxStream<'static, ObjectStoreResult<ObjectMeta>> {
        self.inner.list_with_offset(prefix, offset)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> ObjectStoreResult<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> ObjectStoreResult<()> {
        if self.mode == ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
            && matches!(options.mode, CopyMode::Create)
            && let Some(forbid_store) = &self.forbid_overwrite_inner
        {
            let translated = CopyOptions {
                mode: CopyMode::Overwrite,
                extensions: options.extensions,
            };
            return forbid_store
                .copy_opts(from, to, translated)
                .await
                .map_err(|err| normalize_create_conflict(to, err));
        }
        self.inner.copy_opts(from, to, options).await
    }

    async fn rename_opts(
        &self,
        from: &Path,
        to: &Path,
        options: RenameOptions,
    ) -> ObjectStoreResult<()> {
        self.inner.rename_opts(from, to, options).await
    }
}

/// Lightweight atomic operation counter wrapping any [`ObjectStore`].
///
/// Used for observability and group-commit scale verification (measuring exact
/// OSS `PUT` rate under high-concurrency Patroni cluster renewals).
pub struct CountingObjectStore {
    inner: Arc<dyn ObjectStore>,
    put_calls: AtomicU64,
    conditional_create_calls: AtomicU64,
    get_calls: AtomicU64,
}

impl fmt::Debug for CountingObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountingObjectStore")
            .field("put_calls", &self.put_calls())
            .field("conditional_create_calls", &self.conditional_create_calls())
            .field("get_calls", &self.get_calls())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CountingObjectStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CountingObjectStore({})", self.inner)
    }
}

impl CountingObjectStore {
    /// Wraps `inner` with atomic request counters.
    #[must_use]
    pub fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            put_calls: AtomicU64::new(0),
            conditional_create_calls: AtomicU64::new(0),
            get_calls: AtomicU64::new(0),
        }
    }

    /// Total `put_opts` calls observed.
    #[must_use]
    pub fn put_calls(&self) -> u64 {
        self.put_calls.load(Ordering::Relaxed)
    }

    /// Total `put_opts` calls with `PutMode::Create` observed.
    #[must_use]
    pub fn conditional_create_calls(&self) -> u64 {
        self.conditional_create_calls.load(Ordering::Relaxed)
    }

    /// Total `get_opts` calls observed.
    #[must_use]
    pub fn get_calls(&self) -> u64 {
        self.get_calls.load(Ordering::Relaxed)
    }

    /// Resets all counters to zero.
    pub fn reset(&self) {
        self.put_calls.store(0, Ordering::Relaxed);
        self.conditional_create_calls.store(0, Ordering::Relaxed);
        self.get_calls.store(0, Ordering::Relaxed);
    }
}

#[async_trait]
impl ObjectStore for CountingObjectStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: PutPayload,
        opts: PutOptions,
    ) -> ObjectStoreResult<PutResult> {
        self.put_calls.fetch_add(1, Ordering::Relaxed);
        if matches!(opts.mode, PutMode::Create) {
            self.conditional_create_calls
                .fetch_add(1, Ordering::Relaxed);
        }
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        opts: PutMultipartOptions,
    ) -> ObjectStoreResult<Box<dyn MultipartUpload>> {
        self.put_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(&self, location: &Path, options: GetOptions) -> ObjectStoreResult<GetResult> {
        self.get_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.get_opts(location, options).await
    }

    async fn get_ranges(
        &self,
        location: &Path,
        ranges: &[Range<u64>],
    ) -> ObjectStoreResult<Vec<Bytes>> {
        self.get_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.get_ranges(location, ranges).await
    }

    fn delete_stream(
        &self,
        locations: BoxStream<'static, ObjectStoreResult<Path>>,
    ) -> BoxStream<'static, ObjectStoreResult<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(&self, prefix: Option<&Path>) -> BoxStream<'static, ObjectStoreResult<ObjectMeta>> {
        self.inner.list(prefix)
    }

    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> BoxStream<'static, ObjectStoreResult<ObjectMeta>> {
        self.inner.list_with_offset(prefix, offset)
    }

    async fn list_with_delimiter(&self, prefix: Option<&Path>) -> ObjectStoreResult<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: CopyOptions,
    ) -> ObjectStoreResult<()> {
        self.inner.copy_opts(from, to, options).await
    }

    async fn rename_opts(
        &self,
        from: &Path,
        to: &Path,
        options: RenameOptions,
    ) -> ObjectStoreResult<()> {
        self.inner.rename_opts(from, to, options).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_detects_alibaba_oss_vs_standard_s3_endpoints() {
        assert_eq!(
            resolve_conditional_put_mode(
                "https://oss-cn-hangzhou.aliyuncs.com",
                ConditionalPutMode::Auto
            ),
            ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
        );
        assert_eq!(
            resolve_conditional_put_mode(
                "https://oss-cn-beijing-internal.aliyuncs.com",
                ConditionalPutMode::Auto
            ),
            ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
        );
        assert_eq!(
            resolve_conditional_put_mode(
                "https://s3.us-east-1.amazonaws.com",
                ConditionalPutMode::Auto
            ),
            ResolvedConditionalPutMode::StandardIfNoneMatch
        );
        assert_eq!(
            resolve_conditional_put_mode("http://127.0.0.1:9000", ConditionalPutMode::Auto),
            ResolvedConditionalPutMode::StandardIfNoneMatch
        );
        // Explicit override for custom-domain OSS gateways
        assert_eq!(
            resolve_conditional_put_mode(
                "https://oss-proxy.internal.example",
                ConditionalPutMode::AlibabaOssForbidOverwrite
            ),
            ResolvedConditionalPutMode::AlibabaOssForbidOverwrite
        );
    }

    #[test]
    fn derives_region_and_addressing_style_automatically() {
        let oss = S3BackendConfig {
            endpoint: "https://oss-cn-shanghai-internal.aliyuncs.com".to_string(),
            bucket: "mabox-dcs".to_string(),
            region: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            virtual_hosted_style: None,
            allow_http: None,
            conditional_put_mode: ConditionalPutMode::Auto,
        };
        assert_eq!(oss.effective_region(), "oss-cn-shanghai");
        assert!(oss.effective_virtual_hosted_style());
        assert!(!oss.effective_allow_http());

        let minio = S3BackendConfig {
            endpoint: "http://127.0.0.1:9000".to_string(),
            bucket: "mabox-dcs".to_string(),
            region: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            virtual_hosted_style: None,
            allow_http: None,
            conditional_put_mode: ConditionalPutMode::Auto,
        };
        assert_eq!(minio.effective_region(), "us-east-1");
        assert!(!minio.effective_virtual_hosted_style());
        assert!(minio.effective_allow_http());
    }
}
