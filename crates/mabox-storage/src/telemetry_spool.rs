//! Zero-dependency `mabox`-native OTLP JSONL local-disk telemetry spool and
//! sealed [`ObjectStore`] shipper.
//!
//! Architecture (aligned with `ROADMAP` `#112`, `RFC-0005`, and `#147`):
//! - **Hot path on production nodes**: lock-free `AtomicU64` counters only.
//! - **Local rolling disk spool**: periodic flushes append one standard
//!   OpenTelemetry OTLP/HTTP JSON (`ExportMetricsServiceRequest`) line to
//!   `active.otlp.jsonl` and rotate into immutable `sealed-<ts>-<seq>.otlp.jsonl`
//!   segments with a strict local retention cap (disk-full proof).
//! - **`mabox`-native OSS collection**: [`OtlpDiskSpool::ship_sealed_to_store`]
//!   uploads sealed segments immutably via [`ObjectStore::put_raw_if_absent`]
//!   (reusing existing S3/R2/OSS/GCS adapters with zero extra host daemons) and
//!   removes local sealed files only after durable upload succeeds.
//! - **Isolated analysis**: an isolated small `mabox` sandbox (`mabox duck` /
//!   Quickwit) reads the shipped OTLP JSONL segments straight from OSS /
//!   `mabox-vfs` without touching production worker compute or I/O.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::{
    ObjectStore, StorageError, StorageObservabilitySnapshot, storage_observability_snapshot,
};

/// Default local segment rotation threshold (`4 MiB`).
pub const DEFAULT_OTLP_SPOOL_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
/// Default cap on retained local sealed segments if OSS is unreachable.
pub const DEFAULT_OTLP_SPOOL_MAX_SEGMENTS: usize = 64;

const ACTIVE_SEGMENT_NAME: &str = "active.otlp.jsonl";
const SEALED_PREFIX: &str = "sealed-";
const SEALED_SUFFIX: &str = ".otlp.jsonl";

static SEGMENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// OTLP metric kind for a single lock-free counter or gauge sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OtlpMetricKind {
    /// Monotonic cumulative sum (`isMonotonic = true`).
    Counter,
    /// Point-in-time instantaneous gauge.
    Gauge,
}

/// One typed metric data point ready for OTLP JSON serialization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OtlpMetricSample {
    /// OpenTelemetry / Prometheus metric name (e.g. `mabox_storage_gc_runs_total`).
    pub name: String,
    /// Counter or gauge semantics.
    pub kind: OtlpMetricKind,
    /// Optional OTLP unit string (`"1"`, `"By"`, `"ms"`).
    pub unit: &'static str,
    /// Integer counter/gauge reading.
    pub value: u64,
    /// Low-cardinality key-value attributes.
    pub attributes: Vec<(&'static str, String)>,
}

impl OtlpMetricSample {
    /// Constructs a monotonic counter sample with optional attributes.
    #[must_use]
    pub fn counter(
        name: impl Into<String>,
        unit: &'static str,
        value: u64,
        attributes: Vec<(&'static str, String)>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: OtlpMetricKind::Counter,
            unit,
            value,
            attributes,
        }
    }

    /// Constructs a point-in-time gauge sample with optional attributes.
    #[must_use]
    pub fn gauge(
        name: impl Into<String>,
        unit: &'static str,
        value: u64,
        attributes: Vec<(&'static str, String)>,
    ) -> Self {
        Self {
            name: name.into(),
            kind: OtlpMetricKind::Gauge,
            unit,
            value,
            attributes,
        }
    }
}

/// Converts a [`StorageObservabilitySnapshot`] into standard OTLP metric samples.
#[must_use]
pub fn storage_snapshot_to_otlp_samples(
    snap: StorageObservabilitySnapshot,
) -> Vec<OtlpMetricSample> {
    vec![
        OtlpMetricSample::counter(
            "mabox_storage_flat_view_derivations_total",
            "1",
            snap.flat_view_derivations_delta_total,
            vec![("mode", "delta".to_owned())],
        ),
        OtlpMetricSample::counter(
            "mabox_storage_flat_view_derivations_total",
            "1",
            snap.flat_view_derivations_auto_flatten_total,
            vec![("mode", "auto_flatten".to_owned())],
        ),
        OtlpMetricSample::counter(
            "mabox_storage_flat_view_delta_upload_bytes_total",
            "By",
            snap.flat_view_delta_upload_bytes_total,
            Vec::new(),
        ),
        OtlpMetricSample::gauge(
            "mabox_storage_flat_view_max_chain_depth",
            "1",
            snap.flat_view_max_chain_depth,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_gc_runs_total",
            "1",
            snap.gc_runs_total,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_gc_blobs_scanned_total",
            "1",
            snap.gc_blobs_scanned_total,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_gc_blobs_retained_total",
            "1",
            snap.gc_blobs_retained_total,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_gc_blobs_deleted_total",
            "1",
            snap.gc_blobs_deleted_total,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_gc_blobs_skipped_grace_total",
            "1",
            snap.gc_blobs_skipped_grace_total,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_overlaybd_range_fetches_total",
            "1",
            snap.overlaybd_range_fetches_total,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_overlaybd_range_wire_bytes_total",
            "By",
            snap.overlaybd_wire_bytes_total,
            Vec::new(),
        ),
        OtlpMetricSample::counter(
            "mabox_storage_overlaybd_cache_hits_total",
            "1",
            snap.overlaybd_cache_hits_total,
            Vec::new(),
        ),
    ]
}

/// Captures the current process-wide storage counters as OTLP metric samples.
#[must_use]
pub fn current_storage_otlp_samples() -> Vec<OtlpMetricSample> {
    storage_snapshot_to_otlp_samples(storage_observability_snapshot())
}

/// Encodes `samples` into a single-line standard OTLP/HTTP JSON
/// `ExportMetricsServiceRequest` payload (suitable for JSONL disk spools,
/// `DuckDB` `read_json_auto`, Quickwit, and OTLP/HTTP `/v1/metrics`).
#[must_use]
pub fn encode_otlp_metrics_json_line(
    service_name: &str,
    host_name: &str,
    observed_unix_ns: u64,
    samples: &[OtlpMetricSample],
) -> String {
    let ts_str = observed_unix_ns.to_string();
    let metrics: Vec<Value> = samples
        .iter()
        .map(|sample| {
            let attrs: Vec<Value> = sample
                .attributes
                .iter()
                .map(|(k, v)| {
                    json!({
                        "key": k,
                        "value": { "stringValue": v }
                    })
                })
                .collect();
            let data_point = json!({
                "timeUnixNano": ts_str,
                "asInt": sample.value.to_string(),
                "attributes": attrs,
            });
            match sample.kind {
                OtlpMetricKind::Counter => json!({
                    "name": sample.name,
                    "unit": sample.unit,
                    "sum": {
                        "aggregationTemporality": 2,
                        "isMonotonic": true,
                        "dataPoints": [data_point]
                    }
                }),
                OtlpMetricKind::Gauge => json!({
                    "name": sample.name,
                    "unit": sample.unit,
                    "gauge": {
                        "dataPoints": [data_point]
                    }
                }),
            }
        })
        .collect();

    let payload = json!({
        "resourceMetrics": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": service_name } },
                    { "key": "host.name", "value": { "stringValue": host_name } }
                ]
            },
            "scopeMetrics": [{
                "scope": { "name": "mabox" },
                "metrics": metrics
            }]
        }]
    });
    payload.to_string()
}

/// Configuration for [`OtlpDiskSpool`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OtlpDiskSpoolConfig {
    /// Local spool directory for `active.otlp.jsonl` and sealed segments.
    pub spool_dir: PathBuf,
    /// `OTel` `service.name` resource attribute (e.g. `mabox-node` or `mabox-control`).
    pub service_name: String,
    /// `OTel` `host.name` resource attribute (node/host identifier).
    pub host_name: String,
    /// Rotate `active.otlp.jsonl` into a sealed segment once it reaches this size.
    pub max_segment_bytes: u64,
    /// Hard cap on locally retained sealed segments (oldest dropped first).
    pub max_retained_segments: usize,
}

impl OtlpDiskSpoolConfig {
    /// Creates a bounded spool configuration with safe defaults (`4 MiB` segment,
    /// max `64` retained sealed segments).
    #[must_use]
    pub fn new(
        spool_dir: impl Into<PathBuf>,
        service_name: impl Into<String>,
        host_name: impl Into<String>,
    ) -> Self {
        Self {
            spool_dir: spool_dir.into(),
            service_name: service_name.into(),
            host_name: host_name.into(),
            max_segment_bytes: DEFAULT_OTLP_SPOOL_SEGMENT_BYTES,
            max_retained_segments: DEFAULT_OTLP_SPOOL_MAX_SEGMENTS,
        }
    }
}

/// Outcome summary returned by [`OtlpDiskSpool::ship_sealed_to_store`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OtlpShipReport {
    /// Sealed segments uploaded to the remote [`ObjectStore`].
    pub segments_shipped: usize,
    /// Sealed segments already present remotely (idempotent skip) and cleaned locally.
    pub segments_deduplicated: usize,
    /// Total bytes durably shipped to the remote [`ObjectStore`].
    pub bytes_shipped: u64,
}

/// Bounded local-disk OTLP JSONL spool with `mabox`-native [`ObjectStore`] shipper.
#[derive(Clone, Debug)]
pub struct OtlpDiskSpool {
    config: OtlpDiskSpoolConfig,
}

impl OtlpDiskSpool {
    /// Opens (and creates if absent) a bounded OTLP JSONL spool directory.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if the spool directory cannot be created.
    pub fn open(config: OtlpDiskSpoolConfig) -> Result<Self, StorageError> {
        fs::create_dir_all(&config.spool_dir).map_err(StorageError::Io)?;
        Ok(Self { config })
    }

    /// Returns the spool configuration.
    #[must_use]
    pub fn config(&self) -> &OtlpDiskSpoolConfig {
        &self.config
    }

    /// Appends one OTLP metrics snapshot line to `active.otlp.jsonl` and
    /// automatically seals the segment if it crosses `max_segment_bytes`.
    ///
    /// Returns `Ok(Some(sealed_path))` when rotation occurred, or `Ok(None)`
    /// when the line remains in `active.otlp.jsonl`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] on filesystem write/rotation failure.
    pub fn append_metrics_snapshot(
        &self,
        samples: &[OtlpMetricSample],
    ) -> Result<Option<PathBuf>, StorageError> {
        if samples.is_empty() {
            return Ok(None);
        }
        let now_ns = unix_timestamp_ns();
        let line = encode_otlp_metrics_json_line(
            &self.config.service_name,
            &self.config.host_name,
            now_ns,
            samples,
        );
        let active_path = self.config.spool_dir.join(ACTIVE_SEGMENT_NAME);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active_path)
            .map_err(StorageError::Io)?;
        file.write_all(line.as_bytes()).map_err(StorageError::Io)?;
        file.write_all(b"\n").map_err(StorageError::Io)?;
        file.flush().map_err(StorageError::Io)?;
        let len = file.metadata().map_err(StorageError::Io)?.len();
        drop(file);

        if len >= self.config.max_segment_bytes.max(1) {
            return self.seal_active();
        }
        Ok(None)
    }

    /// Atomically rotates `active.otlp.jsonl` into an immutable
    /// `sealed-<unix_ms>-<seq>.otlp.jsonl` file and enforces the local segment cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if renaming or pruning fails.
    pub fn seal_active(&self) -> Result<Option<PathBuf>, StorageError> {
        let active_path = self.config.spool_dir.join(ACTIVE_SEGMENT_NAME);
        if !active_path.exists() {
            return Ok(None);
        }
        let meta = fs::metadata(&active_path).map_err(StorageError::Io)?;
        if meta.len() == 0 {
            let _ = fs::remove_file(&active_path);
            return Ok(None);
        }
        // Best-effort sync before immutable rename so sealed files are complete.
        if let Ok(file) = File::open(&active_path) {
            let _ = file.sync_data();
        }
        let seq = SEGMENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let now_ms = unix_timestamp_ms();
        let sealed_name = format!("{SEALED_PREFIX}{now_ms:016}-{seq:08}{SEALED_SUFFIX}");
        let sealed_path = self.config.spool_dir.join(sealed_name);
        fs::rename(&active_path, &sealed_path).map_err(StorageError::Io)?;
        self.enforce_retention_cap()?;
        Ok(Some(sealed_path))
    }

    /// Lists sealed local segments in deterministic chronological order.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if the spool directory cannot be read.
    pub fn list_sealed_segments(&self) -> Result<Vec<PathBuf>, StorageError> {
        let mut segments = Vec::new();
        for entry in fs::read_dir(&self.config.spool_dir).map_err(StorageError::Io)? {
            let entry = entry.map_err(StorageError::Io)?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with(SEALED_PREFIX) && name_str.ends_with(SEALED_SUFFIX) {
                segments.push(entry.path());
            }
        }
        segments.sort();
        Ok(segments)
    }

    /// Ships all sealed local segments immutably to `store` under
    /// `<remote_prefix>/<service>/<host>/<segment_name>` using `mabox`'s native
    /// [`ObjectStore::put_raw_if_absent`] (no extra host collector daemon), then
    /// deletes each local sealed segment only after durable remote confirmation.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if uploading a segment fails (leaving that
    /// segment intact on local disk for retry).
    pub fn ship_sealed_to_store(
        &self,
        store: &dyn ObjectStore,
        remote_prefix: &str,
    ) -> Result<OtlpShipReport, StorageError> {
        let prefix = remote_prefix.trim_matches('/');
        let service = sanitize_key_component(&self.config.service_name);
        let host = sanitize_key_component(&self.config.host_name);
        let mut report = OtlpShipReport::default();

        for path in self.list_sealed_segments()? {
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let bytes = fs::metadata(&path).map_err(StorageError::Io)?.len();
            let key = if prefix.is_empty() {
                format!("{service}/{host}/{file_name}")
            } else {
                format!("{prefix}/{service}/{host}/{file_name}")
            };
            let uploaded = store.put_raw_if_absent(&key, &path)?;
            if uploaded {
                report.segments_shipped = report.segments_shipped.saturating_add(1);
                report.bytes_shipped = report.bytes_shipped.saturating_add(bytes);
            } else {
                report.segments_deduplicated = report.segments_deduplicated.saturating_add(1);
            }
            fs::remove_file(&path).map_err(StorageError::Io)?;
        }
        Ok(report)
    }

    fn enforce_retention_cap(&self) -> Result<(), StorageError> {
        let cap = self.config.max_retained_segments.max(1);
        let segments = self.list_sealed_segments()?;
        if segments.len() <= cap {
            return Ok(());
        }
        let excess = segments.len() - cap;
        for stale in segments.into_iter().take(excess) {
            let _ = fs::remove_file(stale);
        }
        Ok(())
    }
}

fn sanitize_key_component(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

fn unix_timestamp_ns() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
}

fn unix_timestamp_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Mutex;

    use super::*;

    #[derive(Debug, Default)]
    struct MemoryObjectStore {
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl ObjectStore for MemoryObjectStore {
        fn put(&self, key: &str, source: &Path) -> Result<u64, StorageError> {
            let bytes = fs::read(source).map_err(StorageError::Io)?;
            let len = bytes.len() as u64;
            self.objects
                .lock()
                .expect("lock")
                .insert(key.to_owned(), bytes);
            Ok(len)
        }

        fn contains(&self, key: &str) -> Result<bool, StorageError> {
            Ok(self.objects.lock().expect("lock").contains_key(key))
        }

        fn get(&self, key: &str, destination: &Path) -> Result<u64, StorageError> {
            let bytes = self
                .objects
                .lock()
                .expect("lock")
                .get(key)
                .cloned()
                .ok_or_else(|| StorageError::Backend(format!("missing key {key}")))?;
            fs::write(destination, &bytes).map_err(StorageError::Io)?;
            Ok(bytes.len() as u64)
        }

        fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.objects.lock().expect("lock").remove(key);
            Ok(())
        }

        fn list(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
            Ok(self
                .objects
                .lock()
                .expect("lock")
                .keys()
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect())
        }
    }

    #[test]
    fn otlp_disk_spool_rotates_caps_retention_and_ships_to_object_store() {
        let root = std::env::temp_dir().join(format!(
            "mabox-otlp-spool-test-{}-{}",
            std::process::id(),
            unix_timestamp_ns()
        ));
        let mut cfg = OtlpDiskSpoolConfig::new(&root, "mabox-node", "worker-ewr-1");
        cfg.max_segment_bytes = 64; // force rotation on every snapshot
        cfg.max_retained_segments = 2; // verify bounded local retention cap
        let spool = OtlpDiskSpool::open(cfg).expect("open spool");

        let sample = vec![
            OtlpMetricSample::counter(
                "mabox_node_template_cache_ghost_hits_total",
                "1",
                3,
                Vec::new(),
            ),
            OtlpMetricSample::gauge(
                "mabox_storage_flat_view_max_chain_depth",
                "1",
                4,
                Vec::new(),
            ),
        ];

        for _ in 0..4 {
            let sealed = spool
                .append_metrics_snapshot(&sample)
                .expect("append snapshot");
            assert!(sealed.is_some(), "small segment cap should seal each line");
        }

        // Local disk retention strictly capped at 2 segments.
        let sealed_before = spool.list_sealed_segments().expect("list sealed");
        assert_eq!(sealed_before.len(), 2);

        // Native ObjectStore shipper uploads raw OTLP JSONL and cleans local sealed files.
        let store = MemoryObjectStore::default();
        let report = spool
            .ship_sealed_to_store(&store, "telemetry/otlp")
            .expect("ship sealed segments");
        assert_eq!(report.segments_shipped, 2);
        assert_eq!(report.segments_deduplicated, 0);
        assert!(report.bytes_shipped > 0);
        assert_eq!(
            spool.list_sealed_segments().expect("list after"),
            Vec::<PathBuf>::new()
        );

        let remote_keys = store
            .list("telemetry/otlp/mabox-node/worker-ewr-1/")
            .expect("list");
        assert_eq!(remote_keys.len(), 2);
        let first_payload = store
            .objects
            .lock()
            .expect("lock")
            .get(&remote_keys[0])
            .cloned()
            .expect("payload");
        let parsed: Value = serde_json::from_slice(&first_payload).expect("valid OTLP JSON");
        assert_eq!(
            parsed["resourceMetrics"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "mabox-node"
        );
        assert_eq!(
            parsed["resourceMetrics"][0]["scopeMetrics"][0]["metrics"][0]["name"],
            "mabox_node_template_cache_ghost_hits_total"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
