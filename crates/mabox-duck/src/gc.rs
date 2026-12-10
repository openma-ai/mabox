//! Trusted Out-of-Band Grace-Window Orphan Parquet Compactor / GC (RFC-0005 Phase 2, `#173`).
//!
//! Runs strictly outside untrusted query sandboxes (which always hold
//! `allow_delete = false` per `INV-S19`). Sweeps unreferenced orphan Parquet
//! files ONLY when:
//! 1. The object path is absent from the authoritative union of live Parquet files
//!    across `main` and every `#90` PG `CoW` branch (`INV-S25`);
//! 2. The object has a valid modification timestamp and its age is strictly
//!    `>= gc_grace_ms` (failing closed when timestamp is missing while `gc_grace_ms > 0`).

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use futures_util::TryStreamExt;
use object_store::aws::AmazonS3Builder;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};
use serde::{Deserialize, Serialize};

use crate::fsm::{OrphanGcCandidate, OrphanGcDecision, evaluate_orphan_parquet_sweep};
use crate::mabox_api::BoxFuture;

/// Default orphan Parquet grace window (15 minutes) preventing races with
/// concurrently streaming remote writers (`ADR-021` `INV-S18` / `INV-S25`).
pub const DEFAULT_ORPHAN_GC_GRACE_MS: u64 = 15 * 60 * 1_000;

/// Errors emitted by [`OrphanParquetCompactor`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GcError {
    pub message: String,
}

impl GcError {
    #[must_use]
    pub fn new(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
        }
    }
}

impl fmt::Display for GcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for GcError {}

/// Outcome report returned by a trusted orphan Parquet GC sweep.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OrphanGcReport {
    pub dry_run: bool,
    pub prefix: String,
    pub gc_grace_ms: u64,
    pub scanned_objects: usize,
    pub kept_live: usize,
    pub kept_within_grace: usize,
    pub kept_missing_timestamp: usize,
    pub reclaimed_objects: Vec<String>,
    pub reclaimed_bytes: u64,
}

/// Pluggable object prefix backend used by [`OrphanParquetCompactor`].
pub trait ObjectPrefixStore: Send + Sync {
    /// Lists all candidate objects under `prefix`.
    fn list_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<OrphanGcCandidate>, GcError>>;

    /// Permanently deletes one verified orphan object key.
    fn delete_object<'a>(&'a self, object_path: &'a str) -> BoxFuture<'a, Result<(), GcError>>;
}

/// Local filesystem WORM directory backend used in embedded/local dev parity mode.
pub struct LocalWormPrefixStore {
    worm_root: PathBuf,
}

impl LocalWormPrefixStore {
    #[must_use]
    pub fn new(worm_root: impl Into<PathBuf>) -> Self {
        Self {
            worm_root: worm_root.into(),
        }
    }
}

fn collect_local_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<OrphanGcCandidate>,
) -> Result<(), GcError> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| GcError::new(format!("read_dir {}: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| GcError::new(format!("dir entry: {e}")))?;
        let path = entry.path();
        if path.is_dir() {
            collect_local_files(root, &path, out)?;
        } else if path.is_file() {
            let meta = entry
                .metadata()
                .map_err(|e| GcError::new(format!("metadata {}: {e}", path.display())))?;
            let rel = path
                .strip_prefix(root)
                .map_err(|e| GcError::new(format!("strip_prefix: {e}")))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let mtime_ms = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .and_then(|d| u64::try_from(d.as_millis()).ok());
            out.push(OrphanGcCandidate {
                object_path: rel_posix,
                size_bytes: meta.len(),
                last_modified_unix_ms: mtime_ms,
            });
        }
    }
    Ok(())
}

impl ObjectPrefixStore for LocalWormPrefixStore {
    fn list_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<OrphanGcCandidate>, GcError>> {
        let root = self.worm_root.clone();
        let target = root.join(prefix.trim_start_matches('/'));
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut out = Vec::new();
                collect_local_files(&root, &target, &mut out)?;
                Ok(out)
            })
            .await
            .map_err(|e| GcError::new(format!("list_prefix join: {e}")))?
        })
    }

    fn delete_object<'a>(&'a self, object_path: &'a str) -> BoxFuture<'a, Result<(), GcError>> {
        let obj = object_path.to_owned();
        let full = self.worm_root.join(obj.trim_start_matches('/'));
        let root = self.worm_root.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                if obj.contains("..") || !full.starts_with(&root) {
                    return Err(GcError::new(format!(
                        "refusing unsafe orphan delete path `{obj}`"
                    )));
                }
                if full.exists() {
                    std::fs::remove_file(&full).map_err(|e| {
                        GcError::new(format!("remove_file {}: {e}", full.display()))
                    })?;
                }
                Ok(())
            })
            .await
            .map_err(|e| GcError::new(format!("delete_object join: {e}")))?
        })
    }
}

/// Real S3 / Aliyun OSS / Cloudflare R2 / GCS backend powered by `object_store`.
pub struct RemoteObjectPrefixStore {
    store: Arc<dyn ObjectStore>,
}

impl RemoteObjectPrefixStore {
    /// Builds an S3-compatible remote prefix store (AWS S3, Cloudflare R2, Aliyun OSS, `MinIO`).
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] if builder configuration fails.
    pub fn from_s3_config(
        endpoint: &str,
        bucket: &str,
        region: &str,
        access_key_id: &str,
        secret_access_key: &str,
        virtual_hosted: bool,
    ) -> Result<Self, GcError> {
        let s3 = AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name(bucket)
            .with_region(region)
            .with_access_key_id(access_key_id)
            .with_secret_access_key(secret_access_key)
            .with_virtual_hosted_style_request(virtual_hosted)
            .with_allow_http(
                endpoint.starts_with("http://127.0.0.1")
                    || endpoint.starts_with("http://localhost"),
            )
            .build()
            .map_err(|e| GcError::new(format!("build S3 object_store: {e}")))?;
        Ok(Self {
            store: Arc::new(s3),
        })
    }

    /// Wraps any existing [`ObjectStore`] implementation.
    #[must_use]
    pub fn from_store(store: Arc<dyn ObjectStore>) -> Self {
        Self { store }
    }
}

impl ObjectPrefixStore for RemoteObjectPrefixStore {
    fn list_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<OrphanGcCandidate>, GcError>> {
        let store = Arc::clone(&self.store);
        let parsed = ObjPath::from(prefix.trim_start_matches('/'));
        Box::pin(async move {
            let metas = store
                .list(Some(&parsed))
                .try_collect::<Vec<_>>()
                .await
                .map_err(|e| GcError::new(format!("remote list({parsed}): {e}")))?;
            let mut out = Vec::with_capacity(metas.len());
            for meta in metas {
                let ts_ms = u64::try_from(meta.last_modified.timestamp_millis()).ok();
                out.push(OrphanGcCandidate {
                    object_path: meta.location.to_string(),
                    size_bytes: meta.size,
                    last_modified_unix_ms: ts_ms,
                });
            }
            Ok(out)
        })
    }

    fn delete_object<'a>(&'a self, object_path: &'a str) -> BoxFuture<'a, Result<(), GcError>> {
        let store = Arc::clone(&self.store);
        let loc = ObjPath::from(object_path.trim_start_matches('/'));
        Box::pin(async move {
            store
                .delete(&loc)
                .await
                .map_err(|e| GcError::new(format!("remote delete({loc}): {e}")))
        })
    }
}

/// Trusted out-of-band orphan Parquet compactor / garbage collector (`INV-S25`).
pub struct OrphanParquetCompactor {
    backend: Arc<dyn ObjectPrefixStore>,
}

impl OrphanParquetCompactor {
    #[must_use]
    pub fn new(backend: Arc<dyn ObjectPrefixStore>) -> Self {
        Self { backend }
    }

    /// Executes a grace-window orphan Parquet sweep against `prefix`, preserving
    /// every path in `authoritative_live_set` and every object younger than `gc_grace_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`GcError`] on prefix listing or deletion failure.
    pub async fn sweep_orphans(
        &self,
        prefix: &str,
        authoritative_live_set: &BTreeSet<String>,
        now_unix_ms: u64,
        gc_grace_ms: u64,
        dry_run: bool,
    ) -> Result<OrphanGcReport, GcError> {
        let candidates = self.backend.list_prefix(prefix).await?;
        let mut report = OrphanGcReport {
            dry_run,
            prefix: prefix.to_owned(),
            gc_grace_ms,
            scanned_objects: candidates.len(),
            ..OrphanGcReport::default()
        };

        for cand in candidates {
            match evaluate_orphan_parquet_sweep(
                &cand,
                authoritative_live_set,
                now_unix_ms,
                gc_grace_ms,
            ) {
                OrphanGcDecision::KeepLiveReferenced => report.kept_live += 1,
                OrphanGcDecision::KeepWithinGrace => report.kept_within_grace += 1,
                OrphanGcDecision::KeepMissingTimestampFailClosed => {
                    report.kept_missing_timestamp += 1;
                }
                OrphanGcDecision::ReclaimOrphan => {
                    if !dry_run {
                        self.backend.delete_object(&cand.object_path).await?;
                    }
                    report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(cand.size_bytes);
                    report.reclaimed_objects.push(cand.object_path);
                }
            }
        }
        Ok(report)
    }
}
