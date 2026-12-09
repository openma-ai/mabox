//! Production S3-compatible object store backend (`S3ObjectStore`) supporting
//! AWS S3, Alibaba Cloud OSS, Cloudflare R2, Google Cloud Storage (S3 interop),
//! and `MinIO` with fail-closed SSRF endpoint validation and streaming Multipart
//! uploads (ADR-015 §4.1).

use std::collections::HashMap;
use std::env;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use mabox_control::{ObjectStoreAddressingStyle, ObjectStoreMountConfig};
use tokio::runtime::Runtime;

fn shared_s3_runtime() -> Result<Arc<Runtime>, VfsError> {
    static SHARED_RUNTIME: OnceLock<Result<Arc<Runtime>, String>> = OnceLock::new();
    match SHARED_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("mabox-vfs-s3")
            .build()
            .map(Arc::new)
            .map_err(|err| format!("tokio runtime: {err}"))
    }) {
        Ok(rt) => Ok(Arc::clone(rt)),
        Err(msg) => Err(VfsError::BackendIo(msg.clone())),
    }
}

use crate::VfsError;
use crate::backend::{ListPage, MultipartUploadHandle, ObjectMeta, UploadedPart, VfsObjectStore};
use crate::ssrf::{OutboundEndpointPolicy, validate_outbound_endpoint};

/// Resolved credentials for an external S3/OSS-compatible bucket.
#[derive(Clone, Debug, Default)]
pub struct ResolvedObjectCredentials {
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    pub session_token: Option<String>,
}

impl ResolvedObjectCredentials {
    /// Returns `true` when explicit credentials are configured (private bucket).
    #[must_use]
    pub const fn has_credentials(&self) -> bool {
        self.access_key.is_some() && self.secret_key.is_some()
    }

    /// Resolves credentials from an optional `credential_ref` using either
    /// caller-provided `secret_overrides` or `env://ACCESS_VAR:SECRET_VAR[:TOKEN_VAR]`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::PermissionDenied`] or [`VfsError::InvalidInput`] if
    /// `credential_ref` is specified but cannot be resolved.
    pub fn resolve(
        credential_ref: Option<&str>,
        secret_overrides: &HashMap<String, String>,
    ) -> Result<Self, VfsError> {
        let Some(raw_ref) = credential_ref.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(Self::default());
        };
        if let Some(override_val) = secret_overrides.get(raw_ref) {
            return Self::parse_inline_secret(override_val);
        }
        if let Some(env_spec) = raw_ref.strip_prefix("env://") {
            let parts: Vec<&str> = env_spec.split(':').collect();
            return match parts.as_slice() {
                [single_var] => {
                    let val = env::var(single_var).map_err(|_| {
                        VfsError::PermissionDenied(format!(
                            "object_store credential env var {single_var:?} is unset"
                        ))
                    })?;
                    Self::parse_inline_secret(&val)
                }
                [ak_var, sk_var] => {
                    let ak = env::var(ak_var).map_err(|_| {
                        VfsError::PermissionDenied(format!(
                            "object_store access key env var {ak_var:?} is unset"
                        ))
                    })?;
                    let sk = env::var(sk_var).map_err(|_| {
                        VfsError::PermissionDenied(format!(
                            "object_store secret key env var {sk_var:?} is unset"
                        ))
                    })?;
                    Ok(Self {
                        access_key: Some(ak),
                        secret_key: Some(sk),
                        session_token: None,
                    })
                }
                [ak_var, sk_var, token_var] => {
                    let ak = env::var(ak_var).map_err(|_| {
                        VfsError::PermissionDenied(format!(
                            "object_store access key env var {ak_var:?} is unset"
                        ))
                    })?;
                    let sk = env::var(sk_var).map_err(|_| {
                        VfsError::PermissionDenied(format!(
                            "object_store secret key env var {sk_var:?} is unset"
                        ))
                    })?;
                    let tok = env::var(token_var).ok().filter(|s| !s.is_empty());
                    Ok(Self {
                        access_key: Some(ak),
                        secret_key: Some(sk),
                        session_token: tok,
                    })
                }
                _ => Err(VfsError::InvalidInput(format!(
                    "malformed env:// credential_ref {raw_ref:?}; expected env://VAR or env://AK_VAR:SK_VAR[:TOKEN_VAR]"
                ))),
            };
        }
        Err(VfsError::PermissionDenied(format!(
            "credential_ref {raw_ref:?} requires Vault/override resolution and was not supplied"
        )))
    }

    fn parse_inline_secret(raw: &str) -> Result<Self, VfsError> {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            #[derive(serde::Deserialize)]
            struct JsonCreds {
                access_key: String,
                secret_key: String,
                #[serde(default)]
                session_token: Option<String>,
            }
            let parsed: JsonCreds = serde_json::from_str(trimmed).map_err(|err| {
                VfsError::InvalidInput(format!("invalid JSON object_store credentials: {err}"))
            })?;
            return Ok(Self {
                access_key: Some(parsed.access_key),
                secret_key: Some(parsed.secret_key),
                session_token: parsed.session_token,
            });
        }
        let parts: Vec<&str> = trimmed.splitn(3, ':').collect();
        match parts.as_slice() {
            [ak, sk] if !ak.is_empty() && !sk.is_empty() => Ok(Self {
                access_key: Some((*ak).to_owned()),
                secret_key: Some((*sk).to_owned()),
                session_token: None,
            }),
            [ak, sk, tok] if !ak.is_empty() && !sk.is_empty() => Ok(Self {
                access_key: Some((*ak).to_owned()),
                secret_key: Some((*sk).to_owned()),
                session_token: (!tok.is_empty()).then(|| (*tok).to_owned()),
            }),
            _ => Err(VfsError::InvalidInput(
                "inline object_store credentials must be `ACCESS_KEY:SECRET_KEY[:SESSION_TOKEN]` or JSON"
                    .into(),
            )),
        }
    }
}

/// Real S3 / Aliyun OSS / Cloudflare R2 / GCS S3-interop / `MinIO` backend built
/// on `rust-s3` with fail-closed SSRF validation.
#[derive(Debug)]
pub struct S3ObjectStore {
    endpoint: String,
    bucket_name: String,
    bucket: Arc<s3::Bucket>,
    runtime: Arc<Runtime>,
    private_bucket: bool,
    /// Tracks `upload_id -> (part_number -> byte_len)` so `complete_multipart`
    /// can compute the exact object size even if a follow-up `HEAD` is unavailable.
    multipart_part_sizes: Mutex<HashMap<String, HashMap<u32, u64>>>,
}

impl S3ObjectStore {
    /// Connects to an arbitrary S3/OSS-compatible bucket after enforcing the
    /// fail-closed [`OutboundEndpointPolicy`] SSRF filter.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError::SsrfBlocked`], [`VfsError::PermissionDenied`],
    /// [`VfsError::InvalidInput`], or [`VfsError::BackendIo`].
    pub fn connect(
        config: &ObjectStoreMountConfig,
        endpoint_policy: &OutboundEndpointPolicy,
        credentials: &ResolvedObjectCredentials,
    ) -> Result<Self, VfsError> {
        let validated = validate_outbound_endpoint(&config.endpoint, endpoint_policy)?;
        let region_name = config
            .region
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map_or_else(
                || infer_region_from_host(&validated.host),
                ToOwned::to_owned,
            );
        let region = s3::Region::Custom {
            region: region_name,
            endpoint: validated.normalized_url.clone(),
        };

        let s3_creds = match (
            credentials.access_key.as_deref(),
            credentials.secret_key.as_deref(),
        ) {
            (Some(ak), Some(sk)) => s3::creds::Credentials::new(
                Some(ak),
                Some(sk),
                None,
                credentials.session_token.as_deref(),
                None,
            )
            .map_err(|err| VfsError::PermissionDenied(err.to_string()))?,
            (None, None) => s3::creds::Credentials::anonymous()
                .map_err(|err| VfsError::PermissionDenied(err.to_string()))?,
            _ => {
                return Err(VfsError::InvalidInput(
                    "access_key and secret_key must be provided together".into(),
                ));
            }
        };

        let use_path_style = resolve_use_path_style(config.addressing_style, &validated.host);
        let bucket = s3::Bucket::new(&config.bucket, region, s3_creds)
            .map_err(|err| VfsError::BackendIo(err.to_string()))?;
        let bucket = if use_path_style {
            bucket.with_path_style()
        } else {
            bucket
        };
        let runtime = shared_s3_runtime()?;
        Ok(Self {
            endpoint: validated.normalized_url,
            bucket_name: config.bucket.clone(),
            bucket: Arc::new(*bucket),
            runtime,
            private_bucket: credentials.has_credentials(),
            multipart_part_sizes: Mutex::new(HashMap::new()),
        })
    }

    fn map_s3_error(op: &str, err: &s3::error::S3Error) -> VfsError {
        match err {
            s3::error::S3Error::HttpFailWithBody(404, _) => {
                VfsError::NotFound(format!("S3 {op}: object not found"))
            }
            s3::error::S3Error::HttpFailWithBody(401 | 403, body) => {
                VfsError::PermissionDenied(format!("S3 {op} unauthorized: {body}"))
            }
            s3::error::S3Error::HttpFailWithBody(412, body) => {
                VfsError::PreconditionFailed(format!("S3 {op} precondition failed: {body}"))
            }
            s3::error::S3Error::HttpFailWithBody(_, body)
                if body.contains("<Code>PreconditionFailed</Code>") =>
            {
                VfsError::PreconditionFailed(format!("S3 {op} precondition failed: {body}"))
            }
            other => VfsError::BackendIo(format!("S3 {op} failed: {other}")),
        }
    }
}

/// Determines whether path-style bucket addressing should be used.
///
/// Under [`ObjectStoreAddressingStyle::Auto`], cloud providers that require or
/// prefer virtual-host addressing (Alibaba Cloud OSS, AWS S3 / S3 Express,
/// Cloudflare R2, Google Cloud Storage) automatically use virtual-host style,
/// while custom S3 gateways (`MinIO`, `RustFS`, Ceph RGW, IP literals) default
/// to path-style. Explicit `VirtualHost` / `Path` overrides remain available
/// for custom-domain proxies whose routing cannot be inferred from hostname.
#[must_use]
pub fn resolve_use_path_style(style: ObjectStoreAddressingStyle, host: &str) -> bool {
    match style {
        ObjectStoreAddressingStyle::VirtualHost => false,
        ObjectStoreAddressingStyle::Path => true,
        ObjectStoreAddressingStyle::Auto => {
            let lower = host.to_ascii_lowercase();
            !(lower.ends_with(".aliyuncs.com")
                || lower.contains("s3express-")
                || lower.ends_with(".amazonaws.com")
                || lower.ends_with(".r2.cloudflarestorage.com")
                || lower == "storage.googleapis.com")
        }
    }
}

/// Automatically infers a `SigV4` region name from standard cloud object-store
/// hostnames (e.g. `oss-cn-hangzhou.aliyuncs.com` -> `cn-hangzhou`,
/// `s3.us-west-2.amazonaws.com` -> `us-west-2`, `*.r2.cloudflarestorage.com` ->
/// `auto`), falling back to `"us-east-1"`.
#[must_use]
pub fn infer_region_from_host(host: &str) -> String {
    let lower = host.to_ascii_lowercase();
    if lower.ends_with(".r2.cloudflarestorage.com") {
        return "auto".to_owned();
    }
    if let Some(prefix) = lower.strip_suffix(".aliyuncs.com")
        && let Some(rest) = prefix.strip_prefix("oss-")
    {
        let region = rest.strip_suffix("-internal").unwrap_or(rest);
        if !region.is_empty() {
            return region.to_owned();
        }
    }
    if let Some(prefix) = lower.strip_suffix(".amazonaws.com")
        && let Some(region) = prefix
            .strip_prefix("s3.")
            .or_else(|| prefix.strip_prefix("s3-"))
            .filter(|r| !r.is_empty() && !r.contains('.'))
    {
        return region.to_owned();
    }
    "us-east-1".to_owned()
}

impl VfsObjectStore for S3ObjectStore {
    fn endpoint_id(&self) -> &str {
        &self.endpoint
    }

    fn bucket_name(&self) -> &str {
        &self.bucket_name
    }

    fn requires_auth_gate(&self) -> bool {
        self.private_bucket
    }

    fn verify_access(&self, prefix: &str) -> Result<(), VfsError> {
        let bucket = Arc::clone(&self.bucket);
        let prefix = prefix.to_owned();
        self.runtime.block_on(async move {
            bucket
                .list_page(prefix, Some("/".to_owned()), None, None, Some(1))
                .await
                .map(|_| ())
                .map_err(|err| Self::map_s3_error("verify_access", &err))
        })
    }

    fn head_object(&self, key: &str) -> Result<Option<ObjectMeta>, VfsError> {
        let bucket = Arc::clone(&self.bucket);
        let key_owned = key.to_owned();
        self.runtime.block_on(async move {
            match bucket.head_object(&key_owned).await {
                Ok((head, status)) if (200..300).contains(&status) => Ok(Some(ObjectMeta {
                    key: key_owned,
                    size_bytes: u64::try_from(head.content_length.unwrap_or(0)).unwrap_or(0),
                    etag: head.e_tag.unwrap_or_default(),
                    last_modified_unix_secs: 0,
                })),
                Ok((_, 404)) | Err(s3::error::S3Error::HttpFailWithBody(404, _)) => Ok(None),
                Ok((_, status)) => Err(VfsError::BackendIo(format!(
                    "S3 head_object returned HTTP {status}"
                ))),
                Err(err) => Err(Self::map_s3_error("head_object", &err)),
            }
        })
    }

    fn list_prefix(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        continuation_token: Option<&str>,
        max_keys: usize,
    ) -> Result<ListPage, VfsError> {
        let bucket = Arc::clone(&self.bucket);
        let prefix_owned = prefix.to_owned();
        let delim_owned = delimiter.map(ToOwned::to_owned);
        let cont_owned = continuation_token.map(ToOwned::to_owned);
        let max_keys_opt = Some(max_keys.max(1));
        self.runtime.block_on(async move {
            let (result, status) = bucket
                .list_page(prefix_owned, delim_owned, cont_owned, None, max_keys_opt)
                .await
                .map_err(|err| Self::map_s3_error("list_prefix", &err))?;
            if !(200..300).contains(&status) {
                return Err(VfsError::BackendIo(format!(
                    "S3 list_prefix returned HTTP {status}"
                )));
            }
            let next_continuation_token = result.next_continuation_token;
            let objects = result
                .contents
                .into_iter()
                .map(|obj| ObjectMeta {
                    key: obj.key,
                    size_bytes: obj.size,
                    etag: obj.e_tag.unwrap_or_default(),
                    last_modified_unix_secs: 0,
                })
                .collect();
            let common_prefixes = result
                .common_prefixes
                .unwrap_or_default()
                .into_iter()
                .map(|cp| cp.prefix)
                .collect();
            Ok(ListPage {
                objects,
                common_prefixes,
                next_continuation_token,
            })
        })
    }

    fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: usize,
    ) -> Result<(Vec<u8>, ObjectMeta), VfsError> {
        if len == 0 {
            let meta = self
                .head_object(key)?
                .ok_or_else(|| VfsError::NotFound(key.to_owned()))?;
            return Ok((Vec::new(), meta));
        }
        let bucket = Arc::clone(&self.bucket);
        let key_owned = key.to_owned();
        let end_inclusive =
            offset.saturating_add(u64::try_from(len).unwrap_or(u64::MAX).saturating_sub(1));
        self.runtime.block_on(async move {
            let resp = bucket
                .get_object_range(&key_owned, offset, Some(end_inclusive))
                .await
                .map_err(|err| Self::map_s3_error("get_range", &err))?;
            let status = resp.status_code();
            if !(200..300).contains(&status) {
                return Err(VfsError::BackendIo(format!(
                    "S3 get_range returned HTTP {status}"
                )));
            }
            let headers = resp.headers();
            let etag = headers.get("etag").cloned().unwrap_or_default();
            let total_size = headers
                .get("content-range")
                .and_then(|cr| cr.rsplit_once('/'))
                .and_then(|(_, total)| total.parse::<u64>().ok())
                .unwrap_or_else(|| u64::try_from(resp.as_slice().len()).unwrap_or(0));
            let bytes = resp.into_bytes().to_vec();
            Ok((
                bytes,
                ObjectMeta {
                    key: key_owned,
                    size_bytes: total_size,
                    etag,
                    last_modified_unix_secs: 0,
                },
            ))
        })
    }

    fn put_object(
        &self,
        key: &str,
        data: &[u8],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        let mut bucket = (*self.bucket).clone();
        if let Some(etag) = if_match {
            bucket.add_header("if-match", etag);
        }
        let key_owned = key.to_owned();
        let payload = data.to_vec();
        let size_bytes = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        self.runtime.block_on(async move {
            let resp = bucket
                .put_object(&key_owned, &payload)
                .await
                .map_err(|err| Self::map_s3_error("put_object", &err))?;
            let status = resp.status_code();
            if status == 412 {
                return Err(VfsError::PreconditionFailed(format!(
                    "S3 put_object {key_owned:?} ETag precondition failed"
                )));
            }
            if !(200..300).contains(&status) {
                return Err(VfsError::BackendIo(format!(
                    "S3 put_object returned HTTP {status}"
                )));
            }
            let etag = resp.headers().get("etag").cloned().unwrap_or_default();
            Ok(ObjectMeta {
                key: key_owned,
                size_bytes,
                etag,
                last_modified_unix_secs: 0,
            })
        })
    }

    fn start_multipart(&self, key: &str) -> Result<MultipartUploadHandle, VfsError> {
        let bucket = Arc::clone(&self.bucket);
        let key_owned = key.to_owned();
        self.runtime.block_on(async move {
            let init = bucket
                .initiate_multipart_upload(&key_owned, "application/octet-stream")
                .await
                .map_err(|err| Self::map_s3_error("start_multipart", &err))?;
            Ok(MultipartUploadHandle {
                key: init.key,
                upload_id: init.upload_id,
            })
        })
    }

    fn upload_part(
        &self,
        handle: &MultipartUploadHandle,
        part_number: u32,
        data: Vec<u8>,
    ) -> Result<UploadedPart, VfsError> {
        let bucket = Arc::clone(&self.bucket);
        let key = handle.key.clone();
        let upload_id = handle.upload_id.clone();
        let data_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let uploaded = self.runtime.block_on(async move {
            let part = bucket
                .put_multipart_chunk(
                    data,
                    &key,
                    part_number,
                    &upload_id,
                    "application/octet-stream",
                )
                .await
                .map_err(|err| Self::map_s3_error("upload_part", &err))?;
            Ok::<UploadedPart, VfsError>(UploadedPart {
                part_number: part.part_number,
                etag: part.etag,
            })
        })?;
        self.multipart_part_sizes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(handle.upload_id.clone())
            .or_default()
            .insert(uploaded.part_number, data_len);
        Ok(uploaded)
    }

    fn complete_multipart(
        &self,
        handle: &MultipartUploadHandle,
        parts: &[UploadedPart],
        if_match: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        let mut bucket = (*self.bucket).clone();
        if let Some(etag) = if_match {
            bucket.add_header("if-match", etag);
        }
        let head_bucket = Arc::clone(&self.bucket);
        let key = handle.key.clone();
        let upload_id = handle.upload_id.clone();
        let tracked_sizes = self
            .multipart_part_sizes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.upload_id);
        let summed_size = tracked_sizes.as_ref().map_or(0_u64, |sizes| {
            parts
                .iter()
                .filter_map(|p| sizes.get(&p.part_number).copied())
                .fold(0_u64, u64::saturating_add)
        });
        let s3_parts: Vec<s3::serde_types::Part> = parts
            .iter()
            .map(|p| s3::serde_types::Part {
                part_number: p.part_number,
                etag: p.etag.clone(),
            })
            .collect();
        self.runtime.block_on(async move {
            let resp = bucket
                .complete_multipart_upload(&key, &upload_id, s3_parts)
                .await
                .map_err(|err| Self::map_s3_error("complete_multipart", &err))?;
            let status = resp.status_code();
            if status == 412 {
                return Err(VfsError::PreconditionFailed(format!(
                    "S3 complete_multipart {key:?} ETag precondition failed"
                )));
            }
            if !(200..300).contains(&status) {
                return Err(VfsError::BackendIo(format!(
                    "S3 complete_multipart returned HTTP {status}"
                )));
            }
            let header_etag = resp.headers().get("etag").cloned().unwrap_or_default();
            if let Ok((head, head_status)) = head_bucket.head_object(&key).await
                && (200..300).contains(&head_status)
            {
                let size_bytes = head
                    .content_length
                    .and_then(|v| u64::try_from(v).ok())
                    .unwrap_or(summed_size);
                let etag = head.e_tag.filter(|e| !e.is_empty()).unwrap_or(header_etag);
                return Ok(ObjectMeta {
                    key,
                    size_bytes,
                    etag,
                    last_modified_unix_secs: 0,
                });
            }
            Ok(ObjectMeta {
                key,
                size_bytes: summed_size,
                etag: header_etag,
                last_modified_unix_secs: 0,
            })
        })
    }

    fn abort_multipart(&self, handle: &MultipartUploadHandle) -> Result<(), VfsError> {
        self.multipart_part_sizes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.upload_id);
        let bucket = Arc::clone(&self.bucket);
        let key = handle.key.clone();
        let upload_id = handle.upload_id.clone();
        self.runtime.block_on(async move {
            bucket
                .abort_upload(&key, &upload_id)
                .await
                .map_err(|err| Self::map_s3_error("abort_multipart", &err))
        })
    }

    fn copy_object(
        &self,
        src_key: &str,
        dst_key: &str,
        if_match_dst: Option<&str>,
    ) -> Result<ObjectMeta, VfsError> {
        let mut bucket = (*self.bucket).clone();
        if let Some(etag) = if_match_dst {
            bucket.add_header("if-match", etag);
        }
        let head_bucket = Arc::clone(&self.bucket);
        let src_owned = src_key.to_owned();
        let dst_owned = dst_key.to_owned();
        self.runtime.block_on(async move {
            let status = bucket
                .copy_object_internal(&src_owned, &dst_owned)
                .await
                .map_err(|err| Self::map_s3_error("copy_object", &err))?;
            if status == 412 {
                return Err(VfsError::PreconditionFailed(format!(
                    "S3 copy_object {dst_owned:?} ETag precondition failed"
                )));
            }
            if !(200..300).contains(&status) {
                return Err(VfsError::BackendIo(format!(
                    "S3 copy_object returned HTTP {status}"
                )));
            }
            if let Ok((head, head_status)) = head_bucket.head_object(&dst_owned).await
                && (200..300).contains(&head_status)
            {
                return Ok(ObjectMeta {
                    key: dst_owned,
                    size_bytes: u64::try_from(head.content_length.unwrap_or(0)).unwrap_or(0),
                    etag: head.e_tag.unwrap_or_default(),
                    last_modified_unix_secs: 0,
                });
            }
            let fallback_size = match head_bucket.head_object(&src_owned).await {
                Ok((head, head_status)) if (200..300).contains(&head_status) => {
                    u64::try_from(head.content_length.unwrap_or(0)).unwrap_or(0)
                }
                _ => 0,
            };
            Ok(ObjectMeta {
                key: dst_owned,
                size_bytes: fallback_size,
                etag: String::new(),
                last_modified_unix_secs: 0,
            })
        })
    }

    fn delete_object(&self, key: &str, if_match: Option<&str>) -> Result<(), VfsError> {
        let mut bucket = (*self.bucket).clone();
        if let Some(etag) = if_match {
            bucket.add_header("if-match", etag);
        }
        let key_owned = key.to_owned();
        self.runtime.block_on(async move {
            let resp = bucket
                .delete_object(&key_owned)
                .await
                .map_err(|err| Self::map_s3_error("delete_object", &err))?;
            let status = resp.status_code();
            if status == 412 {
                return Err(VfsError::PreconditionFailed(format!(
                    "S3 delete_object {key_owned:?} ETag precondition failed"
                )));
            }
            if !(200..300).contains(&status) && status != 404 {
                return Err(VfsError::BackendIo(format!(
                    "S3 delete_object returned HTTP {status}"
                )));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addressing_style_and_region_auto_detect_with_explicit_overrides() {
        assert!(!resolve_use_path_style(
            ObjectStoreAddressingStyle::Auto,
            "oss-cn-hangzhou.aliyuncs.com"
        ));
        assert!(!resolve_use_path_style(
            ObjectStoreAddressingStyle::Auto,
            "s3.us-west-2.amazonaws.com"
        ));
        assert!(!resolve_use_path_style(
            ObjectStoreAddressingStyle::Auto,
            "acct123.r2.cloudflarestorage.com"
        ));
        assert!(!resolve_use_path_style(
            ObjectStoreAddressingStyle::Auto,
            "storage.googleapis.com"
        ));
        assert!(resolve_use_path_style(
            ObjectStoreAddressingStyle::Auto,
            "minio.example.com"
        ));
        assert!(!resolve_use_path_style(
            ObjectStoreAddressingStyle::VirtualHost,
            "oss.corp.internal"
        ));
        assert!(resolve_use_path_style(
            ObjectStoreAddressingStyle::Path,
            "oss-cn-hangzhou.aliyuncs.com"
        ));

        assert_eq!(
            infer_region_from_host("oss-cn-hangzhou.aliyuncs.com"),
            "cn-hangzhou"
        );
        assert_eq!(
            infer_region_from_host("oss-cn-shanghai-internal.aliyuncs.com"),
            "cn-shanghai"
        );
        assert_eq!(
            infer_region_from_host("s3.us-west-2.amazonaws.com"),
            "us-west-2"
        );
        assert_eq!(
            infer_region_from_host("acct123.r2.cloudflarestorage.com"),
            "auto"
        );
        assert_eq!(infer_region_from_host("minio.example.com"), "us-east-1");
    }

    #[test]
    fn credential_resolution_parses_overrides_and_rejects_missing_vault_ref() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "vault://oss/acme".to_owned(),
            "AKIA123:SECRET456".to_owned(),
        );
        overrides.insert(
            "vault://oss/sts".to_owned(),
            r#"{"access_key":"AK2","secret_key":"SK2","session_token":"TOK2"}"#.to_owned(),
        );

        let c1 = ResolvedObjectCredentials::resolve(Some("vault://oss/acme"), &overrides).unwrap();
        assert_eq!(c1.access_key.as_deref(), Some("AKIA123"));
        assert_eq!(c1.secret_key.as_deref(), Some("SECRET456"));
        assert!(c1.has_credentials());

        let c2 = ResolvedObjectCredentials::resolve(Some("vault://oss/sts"), &overrides).unwrap();
        assert_eq!(c2.session_token.as_deref(), Some("TOK2"));

        let anon = ResolvedObjectCredentials::resolve(None, &overrides).unwrap();
        assert!(!anon.has_credentials());

        assert!(
            ResolvedObjectCredentials::resolve(Some("vault://missing/ref"), &overrides).is_err()
        );
    }
}
