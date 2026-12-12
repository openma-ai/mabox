//! Zero-dependency `mabox`-native OTLP JSONL local-disk telemetry spool and
//! sealed [`ObjectStore`] shipper.
//!
//! Architecture (aligned with `ROADMAP` `#112`, `RFC-0005`, and `#147`):
//! - **Hot path on production nodes**: lock-free `AtomicU64` counters only.
//! - **Per-signal homogeneous local disk spool**: appends standard
//!   OpenTelemetry OTLP/HTTP JSON (`ExportMetricsServiceRequest`,
//!   `ExportTraceServiceRequest`, `ExportLogsServiceRequest`) lines into
//!   signal-partitioned directories (`metrics/`, `traces/`, `logs/`), rotating
//!   into immutable `sealed-<ts>-<seq>.otlp.jsonl` segments by size (`4 MiB`)
//!   or max age (`60 s`), with a strict local retention cap (disk-full proof).
//! - **Fail-closed sandbox attribution**: [`stamp_otlp_json_resource_attributes`]
//!   validates incoming OTLP JSON payloads and overwrites `mabox.tenant_id`,
//!   `mabox.sandbox_id`, and `mabox.node_id` so sandboxes cannot spoof another
//!   tenant's telemetry.
//! - **`mabox`-native OSS collection**: [`OtlpDiskSpool::ship_sealed_to_store`]
//!   uploads sealed segments immutably via [`ObjectStore::put_raw_if_absent`]
//!   under `<prefix>/<signal>/<service>/<host>/<segment>.otlp.jsonl` (reusing
//!   existing S3/R2/OSS/GCS adapters with zero extra host daemons) and removes
//!   local sealed files only after durable upload succeeds.
//! - **Isolated analysis**: an isolated small `mabox` sandbox (`mabox duck` /
//!   Quickwit) queries the shipped homogeneous OTLP JSONL prefixes straight
//!   from OSS / `mabox-vfs` without touching production worker compute or I/O.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::{
    ObjectStore, StorageError, StorageObservabilitySnapshot, storage_observability_snapshot,
};

/// Default local segment rotation threshold (`4 MiB`).
pub const DEFAULT_OTLP_SPOOL_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
/// Default cap on retained local sealed segments per signal if OSS is unreachable.
pub const DEFAULT_OTLP_SPOOL_MAX_SEGMENTS: usize = 64;
/// Default max age before sealing a partially filled active segment (`60 s`).
pub const DEFAULT_OTLP_SPOOL_MAX_AGE_SECS: u64 = 60;

const ACTIVE_SEGMENT_NAME: &str = "active.otlp.jsonl";
const SEALED_PREFIX: &str = "sealed-";
const SEALED_SUFFIX: &str = ".otlp.jsonl";

static SEGMENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// OpenTelemetry signal partition for homogeneous JSONL schemas on OSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum OtlpSignal {
    /// OTLP/HTTP `/v1/metrics` (`resourceMetrics`).
    Metrics,
    /// OTLP/HTTP `/v1/traces` (`resourceSpans`).
    Traces,
    /// OTLP/HTTP `/v1/logs` (`resourceLogs`).
    Logs,
}

impl OtlpSignal {
    /// All three OTLP signal partitions in deterministic order.
    pub const ALL: [Self; 3] = [Self::Metrics, Self::Traces, Self::Logs];

    /// Deterministic array slot index for per-signal metadata tables.
    #[must_use]
    const fn index(self) -> usize {
        match self {
            Self::Metrics => 0,
            Self::Traces => 1,
            Self::Logs => 2,
        }
    }

    /// Canonical lowercase signal partition name used in directory and OSS keys.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Metrics => "metrics",
            Self::Traces => "traces",
            Self::Logs => "logs",
        }
    }

    /// Top-level OTLP/HTTP JSON array key for this signal.
    #[must_use]
    pub const fn envelope_key(self) -> &'static str {
        match self {
            Self::Metrics => "resourceMetrics",
            Self::Traces => "resourceSpans",
            Self::Logs => "resourceLogs",
        }
    }

    /// Parses a standard OTLP/HTTP endpoint path (`/v1/metrics`, `/v1/traces`, `/v1/logs`).
    #[must_use]
    pub fn from_http_path(path: &str) -> Option<Self> {
        let trimmed = path.split('?').next().unwrap_or(path).trim_end_matches('/');
        match trimmed {
            "/v1/metrics" => Some(Self::Metrics),
            "/v1/traces" => Some(Self::Traces),
            "/v1/logs" => Some(Self::Logs),
            _ => None,
        }
    }
}

/// Verified host-side identity stamped onto incoming sandbox OTLP envelopes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OtlpVerifiedIdentity {
    /// Verified tenant identifier (stripped & overwritten on every resource).
    pub tenant_id: Option<String>,
    /// Verified sandbox identifier (stripped & overwritten on every resource).
    pub sandbox_id: Option<String>,
    /// Verified host/worker node identifier.
    pub node_id: Option<String>,
}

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

/// Validates an incoming raw OTLP/HTTP JSON payload for `signal`, strips any
/// untrusted `mabox.tenant_id` / `mabox.sandbox_id` / `mabox.node_id` resource
/// attributes, stamps the verified `identity` authoritatively, and returns a
/// canonical compact single-line JSON string suitable for JSONL spooling.
///
/// # Errors
///
/// Returns an error string when `raw_json` is not valid UTF-8 JSON or does not
/// match the expected OTLP top-level envelope (`resourceMetrics` /
/// `resourceSpans` / `resourceLogs`).
pub fn stamp_otlp_json_resource_attributes(
    signal: OtlpSignal,
    raw_json: &[u8],
    identity: &OtlpVerifiedIdentity,
) -> Result<String, String> {
    let mut root: Value =
        serde_json::from_slice(raw_json).map_err(|err| format!("invalid OTLP JSON: {err}"))?;
    let Some(root_obj) = root.as_object_mut() else {
        return Err("OTLP JSON root must be an object".to_owned());
    };
    let envelope_key = signal.envelope_key();
    let Some(items) = root_obj.get_mut(envelope_key).and_then(Value::as_array_mut) else {
        return Err(format!(
            "OTLP JSON missing expected array field {envelope_key:?}"
        ));
    };

    for item in items.iter_mut() {
        let Some(item_obj) = item.as_object_mut() else {
            return Err(format!("OTLP {envelope_key} entry must be an object"));
        };
        let resource_val = item_obj
            .entry("resource")
            .or_insert_with(|| Value::Object(Map::new()));
        let Some(resource_obj) = resource_val.as_object_mut() else {
            return Err("OTLP resource field must be an object".to_owned());
        };
        let attrs_val = resource_obj
            .entry("attributes")
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(attrs) = attrs_val.as_array_mut() else {
            return Err("OTLP resource.attributes must be an array".to_owned());
        };

        // Fail closed: strip any tenant/sandbox/node labels forged by untrusted workloads.
        attrs.retain(|entry| {
            !matches!(
                entry.get("key").and_then(Value::as_str),
                Some("mabox.tenant_id" | "mabox.sandbox_id" | "mabox.node_id")
            )
        });

        if let Some(tenant) = &identity.tenant_id {
            attrs.push(otlp_string_attr("mabox.tenant_id", tenant));
        }
        if let Some(sandbox) = &identity.sandbox_id {
            attrs.push(otlp_string_attr("mabox.sandbox_id", sandbox));
        }
        if let Some(node) = &identity.node_id {
            attrs.push(otlp_string_attr("mabox.node_id", node));
        }
    }

    serde_json::to_string(&root).map_err(|err| format!("serialize OTLP JSON failed: {err}"))
}

fn otlp_string_attr(key: &str, value: &str) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": value }
    })
}

/// Decompresses a `gzip`-encoded OTLP/HTTP request body with a strict output
/// ceiling (`max_bytes`) to prevent decompression-bomb memory exhaustion.
///
/// # Errors
///
/// Returns an error string if the stream is corrupt or exceeds `max_bytes`.
pub fn decompress_gzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let decoder = flate2::read::GzDecoder::new(compressed);
    let mut out = Vec::new();
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    decoder
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|err| format!("gzip decode failed: {err}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "decompressed OTLP payload exceeds limit of {max_bytes} bytes"
        ));
    }
    Ok(out)
}

/// Decompresses a `zstd`-encoded OTLP/HTTP request body with a strict output
/// ceiling (`max_bytes`) to prevent decompression-bomb memory exhaustion.
///
/// # Errors
///
/// Returns an error string if the stream is corrupt or exceeds `max_bytes`.
pub fn decompress_zstd_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let decoder = zstd::stream::read::Decoder::new(compressed)
        .map_err(|err| format!("invalid zstd stream: {err}"))?;
    let mut out = Vec::new();
    let limit = u64::try_from(max_bytes.saturating_add(1)).unwrap_or(u64::MAX);
    decoder
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|err| format!("zstd decode failed: {err}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "decompressed OTLP payload exceeds limit of {max_bytes} bytes"
        ));
    }
    Ok(out)
}

/// Configuration for [`OtlpDiskSpool`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OtlpDiskSpoolConfig {
    /// Local spool root directory containing `metrics/`, `traces/`, and `logs/`.
    pub spool_dir: PathBuf,
    /// `OTel` `service.name` resource attribute (e.g. `mabox-node` or `mabox-control`).
    pub service_name: String,
    /// `OTel` `host.name` resource attribute (node/host identifier).
    pub host_name: String,
    /// Rotate `active.otlp.jsonl` into a sealed segment once it reaches this size.
    pub max_segment_bytes: u64,
    /// Hard cap on locally retained sealed segments per signal (oldest dropped first).
    pub max_retained_segments: usize,
    /// Seal a partially filled `active.otlp.jsonl` once it is older than this age.
    pub max_segment_age: Duration,
}

impl OtlpDiskSpoolConfig {
    /// Creates a bounded spool configuration with safe defaults (`4 MiB` segment,
    /// max `64` retained sealed segments per signal, `60 s` max active age).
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
            max_segment_age: Duration::from_secs(DEFAULT_OTLP_SPOOL_MAX_AGE_SECS),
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

/// Thread-safe bounded local-disk OTLP JSONL spool with `mabox`-native
/// [`ObjectStore`] shipper.
#[derive(Clone, Debug)]
pub struct OtlpDiskSpool {
    config: OtlpDiskSpoolConfig,
    write_lock: Arc<Mutex<()>>,
    // Tracks each signal's active segment creation/open time independently of
    // filesystem mtime so steady appends never starve age-based sealing.
    active_opened_at: Arc<Mutex<[Option<SystemTime>; 3]>>,
}

impl OtlpDiskSpool {
    /// Opens (and creates if absent) a bounded per-signal OTLP JSONL spool tree.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if any spool directory cannot be created.
    pub fn open(config: OtlpDiskSpoolConfig) -> Result<Self, StorageError> {
        fs::create_dir_all(&config.spool_dir).map_err(StorageError::Io)?;
        let mut opened_at = [None; 3];
        for signal in OtlpSignal::ALL {
            let signal_dir = config.spool_dir.join(signal.as_str());
            fs::create_dir_all(&signal_dir).map_err(StorageError::Io)?;
            let active_path = signal_dir.join(ACTIVE_SEGMENT_NAME);
            if let Ok(meta) = fs::metadata(&active_path)
                && meta.len() > 0
            {
                opened_at[signal.index()] = meta.created().ok().or_else(|| meta.modified().ok());
            }
        }
        Ok(Self {
            config,
            write_lock: Arc::new(Mutex::new(())),
            active_opened_at: Arc::new(Mutex::new(opened_at)),
        })
    }

    /// Returns the spool configuration.
    #[must_use]
    pub fn config(&self) -> &OtlpDiskSpoolConfig {
        &self.config
    }

    /// Returns the local directory for a given OTLP signal partition.
    #[must_use]
    pub fn signal_dir(&self, signal: OtlpSignal) -> PathBuf {
        self.config.spool_dir.join(signal.as_str())
    }

    /// Appends one pre-validated single-line OTLP JSON payload to `signal`'s
    /// active segment, rotating into an immutable sealed segment once
    /// `max_segment_bytes` is reached.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] on filesystem write/rotation failure.
    pub fn append_json_line(
        &self,
        signal: OtlpSignal,
        single_line_json: &str,
    ) -> Result<Option<PathBuf>, StorageError> {
        self.append_json_line_at(signal, single_line_json, SystemTime::now())
    }

    /// Appends one pre-validated single-line OTLP JSON payload at explicit
    /// timestamp `now` (recording the active segment's open time only when
    /// opening a fresh segment, never resetting it on subsequent appends).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] on filesystem write/rotation failure.
    pub fn append_json_line_at(
        &self,
        signal: OtlpSignal,
        single_line_json: &str,
        now: SystemTime,
    ) -> Result<Option<PathBuf>, StorageError> {
        if single_line_json.trim().is_empty() {
            return Ok(None);
        }
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = self.signal_dir(signal);
        let active_path = dir.join(ACTIVE_SEGMENT_NAME);
        let prior_meta = fs::metadata(&active_path).ok();
        let was_open = prior_meta.as_ref().is_some_and(|m| m.len() > 0);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active_path)
            .map_err(StorageError::Io)?;
        file.write_all(single_line_json.as_bytes())
            .map_err(StorageError::Io)?;
        if !single_line_json.ends_with('\n') {
            file.write_all(b"\n").map_err(StorageError::Io)?;
        }
        file.flush().map_err(StorageError::Io)?;
        let len = file.metadata().map_err(StorageError::Io)?.len();
        drop(file);

        {
            let mut opened = self
                .active_opened_at
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let slot = &mut opened[signal.index()];
            if !was_open {
                *slot = Some(now);
            } else if slot.is_none() {
                *slot = prior_meta
                    .as_ref()
                    .and_then(|m| m.created().ok().or_else(|| m.modified().ok()))
                    .or(Some(now));
            }
        }

        if len >= self.config.max_segment_bytes.max(1) {
            return self.seal_signal_locked(signal);
        }
        Ok(None)
    }

    /// Appends one OTLP metrics snapshot line into the `metrics/` partition and
    /// automatically seals the segment if it crosses `max_segment_bytes`.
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
        self.append_json_line(OtlpSignal::Metrics, &line)
    }

    /// Atomically rotates `metrics/active.otlp.jsonl` into an immutable sealed
    /// segment and enforces the local segment cap.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if renaming or pruning fails.
    pub fn seal_active(&self) -> Result<Option<PathBuf>, StorageError> {
        self.seal_signal(OtlpSignal::Metrics)
    }

    /// Atomically rotates `signal`'s `active.otlp.jsonl` into an immutable
    /// `sealed-<unix_ms>-<seq>.otlp.jsonl` segment.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if renaming or pruning fails.
    pub fn seal_signal(&self, signal: OtlpSignal) -> Result<Option<PathBuf>, StorageError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.seal_signal_locked(signal)
    }

    /// Seals any non-empty `active.otlp.jsonl` across all signals (used on
    /// graceful shutdown or explicit flush).
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if rotation fails.
    pub fn seal_all_active(&self) -> Result<Vec<PathBuf>, StorageError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut sealed = Vec::new();
        for signal in OtlpSignal::ALL {
            if let Some(path) = self.seal_signal_locked(signal)? {
                sealed.push(path);
            }
        }
        Ok(sealed)
    }

    /// Seals any non-empty `active.otlp.jsonl` across all signals whose
    /// segment open age (`now - opened_at`) meets or exceeds `max_age`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if metadata inspection or rotation fails.
    pub fn seal_aged_active(&self, max_age: Duration) -> Result<Vec<PathBuf>, StorageError> {
        self.seal_aged_active_at(max_age, SystemTime::now())
    }

    /// Deterministic clock variant of [`Self::seal_aged_active`] evaluating open
    /// age against `now`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if metadata inspection or rotation fails.
    pub fn seal_aged_active_at(
        &self,
        max_age: Duration,
        now: SystemTime,
    ) -> Result<Vec<PathBuf>, StorageError> {
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut sealed = Vec::new();
        for signal in OtlpSignal::ALL {
            let active_path = self.signal_dir(signal).join(ACTIVE_SEGMENT_NAME);
            let Ok(meta) = fs::metadata(&active_path) else {
                self.clear_opened_at(signal);
                continue;
            };
            if meta.len() == 0 {
                self.clear_opened_at(signal);
                continue;
            }
            let opened_at = {
                let mut opened = self
                    .active_opened_at
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let slot = &mut opened[signal.index()];
                if let Some(ts) = *slot {
                    ts
                } else {
                    let fallback = meta
                        .created()
                        .ok()
                        .or_else(|| meta.modified().ok())
                        .unwrap_or(now);
                    *slot = Some(fallback);
                    fallback
                }
            };
            let age = now.duration_since(opened_at).unwrap_or_default();
            if age >= max_age
                && let Some(path) = self.seal_signal_locked(signal)?
            {
                sealed.push(path);
            }
        }
        Ok(sealed)
    }

    /// Lists sealed local segments for a single signal in chronological order.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if the signal directory cannot be read.
    pub fn list_sealed_segments_for(
        &self,
        signal: OtlpSignal,
    ) -> Result<Vec<PathBuf>, StorageError> {
        list_sealed_in_dir(&self.signal_dir(signal))
    }

    /// Lists all sealed local segments across all signals in deterministic order.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Io`] if any signal directory cannot be read.
    pub fn list_sealed_segments(&self) -> Result<Vec<PathBuf>, StorageError> {
        let mut all = Vec::new();
        for signal in OtlpSignal::ALL {
            all.extend(self.list_sealed_segments_for(signal)?);
        }
        Ok(all)
    }

    /// Ships all sealed local segments across `metrics/`, `traces/`, and `logs/`
    /// immutably to `store` under
    /// `<remote_prefix>/<signal>/<service>/<host>/<segment_name>` using `mabox`'s
    /// native [`ObjectStore::put_raw_if_absent`] (no extra host collector daemon),
    /// then deletes each local sealed segment only after durable remote confirmation.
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

        for signal in OtlpSignal::ALL {
            let signal_name = signal.as_str();
            for path in self.list_sealed_segments_for(signal)? {
                let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let bytes = fs::metadata(&path).map_err(StorageError::Io)?.len();
                let key = if prefix.is_empty() {
                    format!("{signal_name}/{service}/{host}/{file_name}")
                } else {
                    format!("{prefix}/{signal_name}/{service}/{host}/{file_name}")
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
        }
        Ok(report)
    }

    fn clear_opened_at(&self, signal: OtlpSignal) {
        let mut opened = self
            .active_opened_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        opened[signal.index()] = None;
    }

    fn seal_signal_locked(&self, signal: OtlpSignal) -> Result<Option<PathBuf>, StorageError> {
        let dir = self.signal_dir(signal);
        let active_path = dir.join(ACTIVE_SEGMENT_NAME);
        if !active_path.exists() {
            self.clear_opened_at(signal);
            return Ok(None);
        }
        let meta = fs::metadata(&active_path).map_err(StorageError::Io)?;
        if meta.len() == 0 {
            let _ = fs::remove_file(&active_path);
            self.clear_opened_at(signal);
            return Ok(None);
        }
        if let Ok(file) = File::open(&active_path) {
            let _ = file.sync_data();
        }
        let seq = SEGMENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let now_ms = unix_timestamp_ms();
        let sealed_name = format!("{SEALED_PREFIX}{now_ms:016}-{seq:08}{SEALED_SUFFIX}");
        let sealed_path = dir.join(sealed_name);
        fs::rename(&active_path, &sealed_path).map_err(StorageError::Io)?;
        self.clear_opened_at(signal);
        self.enforce_retention_cap_locked(signal)?;
        Ok(Some(sealed_path))
    }

    fn enforce_retention_cap_locked(&self, signal: OtlpSignal) -> Result<(), StorageError> {
        let cap = self.config.max_retained_segments.max(1);
        let segments = list_sealed_in_dir(&self.signal_dir(signal))?;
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

fn list_sealed_in_dir(dir: &Path) -> Result<Vec<PathBuf>, StorageError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut segments = Vec::new();
    for entry in fs::read_dir(dir).map_err(StorageError::Io)? {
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
        cfg.max_segment_bytes = 64;
        cfg.max_retained_segments = 2;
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

        // Also append one trace and one log line to verify homogeneous per-signal partitioning.
        let stamped_trace = stamp_otlp_json_resource_attributes(
            OtlpSignal::Traces,
            br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"mabox.tenant_id","value":{"stringValue":"SPOOFED"}},{"key":"service.name","value":{"stringValue":"agent-app"}}]},"scopeSpans":[]}]}"#,
            &OtlpVerifiedIdentity {
                tenant_id: Some("tenant-real".to_owned()),
                sandbox_id: Some("sb-42".to_owned()),
                node_id: Some("worker-ewr-1".to_owned()),
            },
        )
        .expect("stamp trace");
        assert!(stamped_trace.contains("\"tenant-real\""));
        assert!(!stamped_trace.contains("\"SPOOFED\""));
        spool
            .append_json_line(OtlpSignal::Traces, &stamped_trace)
            .expect("append trace");

        let stamped_log = stamp_otlp_json_resource_attributes(
            OtlpSignal::Logs,
            br#"{"resourceLogs":[{"resource":{"attributes":[]},"scopeLogs":[]}]}"#,
            &OtlpVerifiedIdentity {
                tenant_id: Some("tenant-real".to_owned()),
                sandbox_id: Some("sb-42".to_owned()),
                node_id: Some("worker-ewr-1".to_owned()),
            },
        )
        .expect("stamp log");
        spool
            .append_json_line(OtlpSignal::Logs, &stamped_log)
            .expect("append log");

        // Local disk retention strictly capped at 2 segments for metrics.
        assert_eq!(
            spool
                .list_sealed_segments_for(OtlpSignal::Metrics)
                .expect("list sealed metrics")
                .len(),
            2
        );

        let store = MemoryObjectStore::default();
        let report = spool
            .ship_sealed_to_store(&store, "telemetry/otlp")
            .expect("ship sealed segments");
        assert_eq!(report.segments_shipped, 4); // 2 metrics + 1 trace + 1 log
        assert_eq!(report.segments_deduplicated, 0);
        assert!(report.bytes_shipped > 0);
        assert_eq!(
            spool.list_sealed_segments().expect("list after"),
            Vec::<PathBuf>::new()
        );

        assert_eq!(
            store
                .list("telemetry/otlp/metrics/mabox-node/worker-ewr-1/")
                .expect("list metrics")
                .len(),
            2
        );
        assert_eq!(
            store
                .list("telemetry/otlp/traces/mabox-node/worker-ewr-1/")
                .expect("list traces")
                .len(),
            1
        );
        assert_eq!(
            store
                .list("telemetry/otlp/logs/mabox-node/worker-ewr-1/")
                .expect("list logs")
                .len(),
            1
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn issue_224_seal_aged_active_seals_continuously_appended_segment_by_open_time() {
        let root = std::env::temp_dir().join(format!(
            "mabox-issue-224-otlp-open-time-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut cfg = OtlpDiskSpoolConfig::new(&root, "mabox-node", "worker-soak-1");
        cfg.max_segment_bytes = 4 * 1024 * 1024;
        let spool = OtlpDiskSpool::open(cfg).expect("open spool");

        let t0 = UNIX_EPOCH + Duration::from_secs(1_770_000_001);
        let max_age = Duration::from_secs(60);

        for step in 0..4_u64 {
            let now = t0 + Duration::from_secs(step * 15);
            let sealed_on_append = spool
                .append_json_line_at(OtlpSignal::Metrics, r#"{"resourceMetrics":[]}"#, now)
                .expect("append");
            assert!(sealed_on_append.is_none());
            let sealed_by_age = spool
                .seal_aged_active_at(max_age, now)
                .expect("seal aged check");
            assert!(
                sealed_by_age.is_empty(),
                "segment opened at t0 must not seal early at +{}s",
                step * 15
            );
        }

        let t60 = t0 + Duration::from_secs(60);
        let _ = spool
            .append_json_line_at(OtlpSignal::Metrics, r#"{"resourceMetrics":[]}"#, t60)
            .expect("append at t60");
        let sealed = spool
            .seal_aged_active_at(max_age, t60)
            .expect("seal at t60");
        assert_eq!(
            sealed.len(),
            1,
            "continuously appended active segment must seal once open age reaches max_age"
        );
        assert_eq!(
            spool
                .list_sealed_segments_for(OtlpSignal::Metrics)
                .expect("list sealed")
                .len(),
            1
        );

        let t75 = t0 + Duration::from_secs(75);
        let _ = spool
            .append_json_line_at(OtlpSignal::Metrics, r#"{"resourceMetrics":[]}"#, t75)
            .expect("append fresh segment");
        assert_eq!(
            spool
                .seal_aged_active_at(max_age, t75 + Duration::from_secs(45))
                .expect("fresh segment age 45s"),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            spool
                .seal_aged_active_at(max_age, t75 + Duration::from_secs(60))
                .expect("fresh segment age 60s")
                .len(),
            1
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn issue_224_seal_aged_active_wall_clock_steady_appends_not_starved_by_mtime() {
        let root = std::env::temp_dir().join(format!(
            "mabox-issue-224-otlp-wallclock-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut cfg = OtlpDiskSpoolConfig::new(&root, "mabox-node", "worker-soak-2");
        cfg.max_segment_bytes = 4 * 1024 * 1024;
        let spool = OtlpDiskSpool::open(cfg).expect("open spool");

        let max_age = Duration::from_millis(80);
        let mut sealed_total = 0usize;
        for _ in 0..7 {
            spool
                .append_json_line(OtlpSignal::Metrics, r#"{"resourceMetrics":[]}"#)
                .expect("append");
            sealed_total += spool.seal_aged_active(max_age).expect("seal_aged").len();
            std::thread::sleep(Duration::from_millis(20));
        }
        sealed_total += spool
            .seal_aged_active(max_age)
            .expect("final seal_aged")
            .len();
        assert!(
            sealed_total >= 1,
            "steady wall-clock appends must still trigger age-based sealing (got {sealed_total})"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
