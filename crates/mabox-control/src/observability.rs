//! Observability primitives for Mabox services:
//! - Structured `tracing` logging (`MABOX_LOG` / `RUST_LOG`, `MABOX_LOG_FORMAT=json|compact`)
//! - Optional non-blocking OTLP/HTTP JSON trace export (`OTEL_EXPORTER_OTLP_ENDPOINT`)
//! - W3C `traceparent` parsing and trace/span ID generation
//! - Lock-free Prometheus text exposition (`0.0.4`) counters, gauges, and latency histograms

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::io::{self, Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use papaya::HashMap as LockFreeMap;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;

/// Standard Prometheus text exposition media type.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const OTLP_QUEUE_CAPACITY: usize = 4096;
const OTLP_BATCH_MAX_SPANS: usize = 64;
const OTLP_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
const OTLP_HTTP_TIMEOUT: Duration = Duration::from_secs(3);

/// Histogram bucket upper bounds in seconds (1ms .. 10s).
pub const LATENCY_BUCKET_BOUNDS_SECS: [f64; 12] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
const LATENCY_BUCKET_BOUNDS_MICROS: [u64; 12] = [
    1_000, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000,
    5_000_000, 10_000_000,
];

static TRACING_INITIALIZED: OnceLock<()> = OnceLock::new();
static ID_COUNTER: AtomicU64 = AtomicU64::new(1);
static OTLP_SPANS_EXPORTED: AtomicU64 = AtomicU64::new(0);
static OTLP_SPANS_DROPPED: AtomicU64 = AtomicU64::new(0);
static OTLP_EXPORT_ERRORS: AtomicU64 = AtomicU64::new(0);

/// Returns the process-wide count of spans successfully exported via OTLP/HTTP.
#[must_use]
pub fn otlp_spans_exported_total() -> u64 {
    OTLP_SPANS_EXPORTED.load(Ordering::Relaxed)
}

/// Returns the process-wide count of spans dropped due to OTLP queue backpressure.
#[must_use]
pub fn otlp_spans_dropped_total() -> u64 {
    OTLP_SPANS_DROPPED.load(Ordering::Relaxed)
}

/// Returns the process-wide count of failed OTLP HTTP export batches.
#[must_use]
pub fn otlp_export_errors_total() -> u64 {
    OTLP_EXPORT_ERRORS.load(Ordering::Relaxed)
}

/// Structured output format for stderr logs (`MABOX_LOG_FORMAT`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LogFormat {
    /// Human-readable single-line stderr logs (default).
    #[default]
    Compact,
    /// Structured NDJSON logs (`MABOX_LOG_FORMAT=json`).
    Json,
}

impl LogFormat {
    /// Parses `MABOX_LOG_FORMAT` (`"json"` vs `"compact"`/`"text"`).
    #[must_use]
    pub fn from_env() -> Self {
        match env::var("MABOX_LOG_FORMAT")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("json" | "ndjson") => Self::Json,
            _ => Self::Compact,
        }
    }
}

/// Lightweight target/level log directive filter (`MABOX_LOG` / `RUST_LOG`).
#[derive(Clone, Debug)]
pub struct LogFilter {
    default_level: Option<Level>,
    directives: Vec<(String, Option<Level>)>,
}

impl LogFilter {
    /// Parses a comma-separated filter spec (e.g. `"info,mabox_control=debug,hyper=warn"`).
    #[must_use]
    pub fn parse(spec: &str) -> Self {
        let mut default_level = Some(Level::INFO);
        let mut directives = Vec::new();
        for raw in spec.split(',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            if let Some((target, level_str)) = token.split_once('=') {
                let target = target.trim();
                if !target.is_empty()
                    && let Some(parsed) = parse_level_opt(level_str)
                {
                    directives.push((target.to_owned(), parsed));
                }
            } else if let Some(parsed) = parse_level_opt(token) {
                default_level = parsed;
            }
        }
        // Sort longest prefix first for deterministic most-specific matching.
        directives.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        Self {
            default_level,
            directives,
        }
    }

    /// Reads `MABOX_LOG` (fallback `RUST_LOG`, default `"info"`).
    #[must_use]
    pub fn from_env() -> Self {
        let raw = env::var("MABOX_LOG")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| env::var("RUST_LOG").ok().filter(|v| !v.trim().is_empty()))
            .unwrap_or_else(|| "info".to_owned());
        Self::parse(&raw)
    }

    /// Returns whether an event for `target` at `level` should be emitted.
    #[must_use]
    pub fn allows(&self, target: &str, level: Level) -> bool {
        let max_level = self
            .directives
            .iter()
            .find(|(prefix, _)| {
                target == prefix
                    || target
                        .strip_prefix(prefix.as_str())
                        .is_some_and(|rest| rest.starts_with("::"))
            })
            .map_or(self.default_level, |(_, lvl)| *lvl);
        max_level.is_some_and(|max| level <= max)
    }
}

#[allow(clippy::option_option)]
fn parse_level_opt(raw: &str) -> Option<Option<Level>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "none" => Some(None),
        "error" => Some(Some(Level::ERROR)),
        "warn" | "warning" => Some(Some(Level::WARN)),
        "info" => Some(Some(Level::INFO)),
        "debug" => Some(Some(Level::DEBUG)),
        "trace" => Some(Some(Level::TRACE)),
        _ => None,
    }
}

/// Parsed W3C `traceparent` header context (`00-<trace_id>-<parent_span_id>-<flags>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TraceContext {
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub sampled: bool,
}

/// Parses a W3C `traceparent` header value per Trace Context Level 1.
#[must_use]
pub fn parse_traceparent(header: &str) -> Option<TraceContext> {
    let mut parts = header.trim().split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version.len() != 2
        || version.eq_ignore_ascii_case("ff")
        || !version.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    if trace_id.len() != 32
        || !trace_id.bytes().all(|b| b.is_ascii_hexdigit())
        || trace_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    if parent_id.len() != 16
        || !parent_id.bytes().all(|b| b.is_ascii_hexdigit())
        || parent_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    if flags.len() != 2 || !flags.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let flags_byte = u8::from_str_radix(flags, 16).ok()?;
    Some(TraceContext {
        trace_id: trace_id.to_ascii_lowercase(),
        parent_span_id: Some(parent_id.to_ascii_lowercase()),
        sampled: (flags_byte & 0x01) != 0,
    })
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn unix_now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Generates a non-zero 128-bit lowercase hex trace ID (32 hex chars).
#[must_use]
pub fn generate_trace_id() -> String {
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let seed = unix_now_nanos() ^ (u64::from(std::process::id()) << 32) ^ seq;
    let hi = splitmix64(seed);
    let lo = splitmix64(seed.wrapping_add(0x517c_c1b7_2722_0a95));
    let (hi, lo) = if hi == 0 && lo == 0 { (1, 1) } else { (hi, lo) };
    format!("{hi:016x}{lo:016x}")
}

/// Generates a non-zero 64-bit lowercase hex span ID (16 hex chars).
#[must_use]
pub fn generate_span_id() -> String {
    let seq = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let seed = unix_now_nanos() ^ (u64::from(std::process::id()) << 16) ^ seq.rotate_left(13);
    let id = splitmix64(seed);
    let id = if id == 0 { 1 } else { id };
    format!("{id:016x}")
}

/// Formats UTC epoch nanoseconds as an ISO-8601 string (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
#[must_use]
pub fn format_utc_rfc3339_millis(epoch_nanos: u64) -> String {
    let total_secs = epoch_nanos / 1_000_000_000;
    let millis = (epoch_nanos / 1_000_000) % 1_000;
    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[derive(Default)]
struct JsonFieldVisitor {
    fields: BTreeMap<String, Value>,
}

impl Visit for JsonFieldVisitor {
    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), Value::from(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if let Some(num) = serde_json::Number::from_f64(value) {
            self.fields
                .insert(field.name().to_owned(), Value::Number(num));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), Value::String(value.to_owned()));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.fields
            .insert(field.name().to_owned(), Value::String(value.to_string()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), Value::String(format!("{value:?}")));
    }
}

#[derive(Clone, Debug)]
struct SpanData {
    name: String,
    target: String,
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
    start_time_unix_nano: u64,
    fields: BTreeMap<String, Value>,
}

type LogWriter = Arc<dyn Fn(&str) + Send + Sync>;

/// Structured `tracing_subscriber::Layer` supporting compact text and NDJSON output.
pub struct StructuredLogLayer {
    service_name: String,
    format: LogFormat,
    filter: LogFilter,
    writer: LogWriter,
}

impl StructuredLogLayer {
    /// Creates a structured log layer writing to process stderr.
    #[must_use]
    pub fn stderr(service_name: impl Into<String>, format: LogFormat, filter: LogFilter) -> Self {
        Self {
            service_name: service_name.into(),
            format,
            filter,
            writer: Arc::new(|line: &str| {
                let mut stderr = io::stderr().lock();
                let _ = writeln!(stderr, "{line}");
            }),
        }
    }

    /// Creates a structured log layer writing formatted lines to a custom callback
    /// (useful for deterministic unit tests).
    #[must_use]
    pub fn with_writer<F>(
        service_name: impl Into<String>,
        format: LogFormat,
        filter: LogFilter,
        writer: F,
    ) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        Self {
            service_name: service_name.into(),
            format,
            filter,
            writer: Arc::new(writer),
        }
    }
}

impl<S> Layer<S> for StructuredLogLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = JsonFieldVisitor::default();
        attrs.record(&mut visitor);

        // Reuse SpanData if another layer (e.g. OtlpJsonLayer) already populated it.
        if span.extensions().get::<SpanData>().is_some() {
            return;
        }
        let data = build_span_data(
            attrs.metadata().name(),
            attrs.metadata().target(),
            span.parent().as_ref(),
            visitor.fields,
        );
        span.extensions_mut().insert(data);
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = JsonFieldVisitor::default();
        values.record(&mut visitor);
        if let Some(data) = span.extensions_mut().get_mut::<SpanData>() {
            merge_span_fields(data, visitor.fields);
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let meta = event.metadata();
        if !self.filter.allows(meta.target(), *meta.level()) {
            return;
        }
        let mut visitor = JsonFieldVisitor::default();
        event.record(&mut visitor);

        let mut span_name: Option<String> = None;
        let mut trace_id: Option<String> = None;
        let mut span_id: Option<String> = None;
        let mut merged_fields = BTreeMap::new();

        if let Some(scope) = ctx.event_scope(event) {
            for span in scope.from_root() {
                if let Some(data) = span.extensions().get::<SpanData>() {
                    span_name = Some(data.name.clone());
                    trace_id = Some(data.trace_id.clone());
                    span_id = Some(data.span_id.clone());
                    for (k, v) in &data.fields {
                        if k != "trace_id" && k != "parent_span_id" {
                            merged_fields.insert(k.clone(), v.clone());
                        }
                    }
                }
            }
        }

        let message = visitor
            .fields
            .remove("message")
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        for (k, v) in visitor.fields {
            merged_fields.insert(k, v);
        }

        let ts = format_utc_rfc3339_millis(unix_now_nanos());
        let line = match self.format {
            LogFormat::Json => {
                let mut obj = Map::new();
                obj.insert("ts".to_owned(), Value::String(ts));
                obj.insert("level".to_owned(), Value::String(meta.level().to_string()));
                obj.insert(
                    "service".to_owned(),
                    Value::String(self.service_name.clone()),
                );
                obj.insert("target".to_owned(), Value::String(meta.target().to_owned()));
                if let Some(name) = span_name {
                    obj.insert("span".to_owned(), Value::String(name));
                }
                if let Some(tid) = trace_id {
                    obj.insert("trace_id".to_owned(), Value::String(tid));
                }
                if let Some(sid) = span_id {
                    obj.insert("span_id".to_owned(), Value::String(sid));
                }
                obj.insert("message".to_owned(), Value::String(message));
                for (k, v) in merged_fields {
                    obj.insert(k, v);
                }
                serde_json::to_string(&Value::Object(obj)).unwrap_or_default()
            }
            LogFormat::Compact => {
                let mut out = String::with_capacity(160);
                let _ = write!(
                    out,
                    "{ts} {} [{}] {}",
                    meta.level(),
                    self.service_name,
                    meta.target()
                );
                if let Some(name) = span_name {
                    let _ = write!(out, " span={name}");
                }
                if let Some(tid) = trace_id {
                    let short = &tid[..tid.len().min(16)];
                    let _ = write!(out, " trace_id={short}");
                }
                if !message.is_empty() {
                    let _ = write!(out, ": {message}");
                }
                for (k, v) in merged_fields {
                    match v {
                        Value::String(s) => {
                            let _ = write!(out, " {k}={s}");
                        }
                        other => {
                            let _ = write!(out, " {k}={other}");
                        }
                    }
                }
                out
            }
        };
        (self.writer)(&line);
    }
}

fn build_span_data<'a, S>(
    name: &str,
    target: &str,
    parent: Option<&tracing_subscriber::registry::SpanRef<'a, S>>,
    fields: BTreeMap<String, Value>,
) -> SpanData
where
    S: Subscriber + for<'b> LookupSpan<'b>,
{
    let explicit_trace_id = fields
        .get("trace_id")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    let explicit_parent_span_id = fields
        .get("parent_span_id")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);

    let (parent_trace_id, parent_sid) = parent
        .and_then(|p| {
            p.extensions()
                .get::<SpanData>()
                .map(|d| (Some(d.trace_id.clone()), Some(d.span_id.clone())))
        })
        .unwrap_or((None, None));

    let trace_id = explicit_trace_id
        .or(parent_trace_id)
        .unwrap_or_else(generate_trace_id);
    let parent_span_id = explicit_parent_span_id.or(parent_sid);

    SpanData {
        name: name.to_owned(),
        target: target.to_owned(),
        trace_id,
        span_id: generate_span_id(),
        parent_span_id,
        start_time_unix_nano: unix_now_nanos(),
        fields,
    }
}

fn merge_span_fields(data: &mut SpanData, incoming: BTreeMap<String, Value>) {
    for (k, v) in incoming {
        if k == "trace_id"
            && let Some(s) = v.as_str()
            && s.len() == 32
            && s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            data.trace_id = s.to_ascii_lowercase();
        } else if k == "parent_span_id"
            && let Some(s) = v.as_str()
            && s.len() == 16
            && s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            data.parent_span_id = Some(s.to_ascii_lowercase());
        }
        data.fields.insert(k, v);
    }
}

/// Snapshot of self-process survival gauges (`process_resident_memory_bytes`,
/// `process_open_fds`) sampled directly from the OS with zero external daemons.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcessSurvivalMetrics {
    /// Current process resident set size (RSS) in bytes (`0` if unavailable on platform).
    pub resident_memory_bytes: u64,
    /// Current number of open file descriptors in this process (`0` if unavailable).
    pub open_fds: u64,
}

/// Samples current process resident memory bytes and open FD count without
/// spawning subprocesses or using `unsafe`.
#[must_use]
pub fn sample_process_survival_metrics() -> ProcessSurvivalMetrics {
    #[cfg(target_os = "linux")]
    {
        let resident_memory_bytes = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|raw| mabox_core::parse_proc_status_vm_rss_bytes(&raw))
            .unwrap_or(0);
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .ok()
            .map_or(0, |entries| {
                u64::try_from(entries.count()).unwrap_or(u64::MAX)
            });
        ProcessSurvivalMetrics {
            resident_memory_bytes,
            open_fds,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let open_fds = std::fs::read_dir("/dev/fd").ok().map_or(0, |entries| {
            u64::try_from(entries.count()).unwrap_or(u64::MAX)
        });
        ProcessSurvivalMetrics {
            resident_memory_bytes: 0,
            open_fds,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ProcessSurvivalMetrics::default()
    }
}

/// Configuration for optional periodic OTLP/HTTP JSON metrics export
/// (`OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT`).
#[derive(Clone, Debug)]
pub struct OtlpMetricsConfig {
    /// Target OTLP/HTTP metrics URL (e.g. `http://127.0.0.1:4318/v1/metrics`).
    pub metrics_endpoint: String,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// `host.name` resource attribute.
    pub host_name: String,
    /// Optional extra HTTP headers parsed from `OTEL_EXPORTER_OTLP_HEADERS`.
    pub headers: Vec<(String, String)>,
    /// Periodic export interval (`OTEL_METRIC_EXPORT_INTERVAL` in ms, default `15s`).
    pub export_interval: Duration,
}

impl OtlpMetricsConfig {
    /// Loads optional OTLP metrics configuration from standard OpenTelemetry
    /// environment variables. Returns `None` when neither
    /// `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` nor `OTEL_EXPORTER_OTLP_ENDPOINT`
    /// is set.
    #[must_use]
    pub fn from_env(default_service_name: &str) -> Option<Self> {
        let metrics_endpoint = env::var("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .or_else(|| {
                env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                    .ok()
                    .map(|v| v.trim().trim_end_matches('/').to_owned())
                    .filter(|v| !v.is_empty())
                    .map(|base| {
                        if base.ends_with("/v1/metrics") {
                            base
                        } else {
                            format!("{base}/v1/metrics")
                        }
                    })
            })?;

        let service_name = env::var("OTEL_SERVICE_NAME")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default_service_name.to_owned());

        let host_name = env::var("HOSTNAME")
            .ok()
            .or_else(|| env::var("MABOX_NODE_ID").ok())
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "localhost".to_owned());

        let headers = env::var("OTEL_EXPORTER_OTLP_HEADERS")
            .ok()
            .map_or_default(|raw| {
                raw.split(',')
                    .filter_map(|pair| {
                        let (k, v) = pair.split_once('=')?;
                        let k = k.trim();
                        let v = v.trim();
                        if k.is_empty() {
                            None
                        } else {
                            Some((k.to_owned(), v.to_owned()))
                        }
                    })
                    .collect::<Vec<_>>()
            });

        let export_interval = env::var("OTEL_METRIC_EXPORT_INTERVAL")
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .filter(|ms| *ms >= 1000)
            .map_or(Duration::from_secs(15), Duration::from_millis);

        Some(Self {
            metrics_endpoint,
            service_name,
            host_name,
            headers,
            export_interval,
        })
    }
}

/// Handle to a running background OTLP/HTTP JSON metrics exporter thread.
pub struct OtlpMetricsExporterHandle {
    stop: Arc<std::sync::atomic::AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl OtlpMetricsExporterHandle {
    /// Signals the exporter thread to flush one final metrics payload and exit.
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for OtlpMetricsExporterHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Starts a non-blocking background thread that periodically exports
/// [`ControlMetrics`] (including `process_resident_memory_bytes` and
/// `process_open_fds`) as standard OTLP/HTTP JSON (`POST /v1/metrics`).
///
/// # Errors
///
/// Returns an error if `config.metrics_endpoint` cannot be parsed as an HTTP(S) URL.
pub fn start_control_otlp_metrics_exporter(
    config: OtlpMetricsConfig,
    metrics: Arc<ControlMetrics>,
) -> Result<OtlpMetricsExporterHandle, String> {
    let parsed = ParsedHttpUrl::parse(&config.metrics_endpoint)?;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let interval = config.export_interval.max(Duration::from_millis(50));

    let join = thread::Builder::new()
        .name("mabox-ctrl-otlp-metrics".to_owned())
        .spawn(move || {
            let mut next_tick = Instant::now();
            while !stop_flag.load(Ordering::SeqCst) {
                if Instant::now() >= next_tick {
                    let payload =
                        metrics.otlp_metrics_json_payload(&config.service_name, &config.host_name);
                    let _ = post_otlp_json(&parsed, &config.headers, payload.as_bytes());
                    next_tick = Instant::now() + interval;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let payload =
                metrics.otlp_metrics_json_payload(&config.service_name, &config.host_name);
            let _ = post_otlp_json(&parsed, &config.headers, payload.as_bytes());
        })
        .map_err(|err| format!("spawn control OTLP metrics exporter: {err}"))?;

    Ok(OtlpMetricsExporterHandle {
        stop,
        join: Some(join),
    })
}
/// Configuration for optional OTLP/HTTP JSON trace export (`OTEL_EXPORTER_OTLP_ENDPOINT`).
#[derive(Clone, Debug)]
pub struct OtlpConfig {
    /// Target OTLP/HTTP traces URL (e.g. `http://127.0.0.1:4318/v1/traces`).
    pub traces_endpoint: String,
    /// `service.name` resource attribute.
    pub service_name: String,
    /// Optional extra HTTP headers parsed from `OTEL_EXPORTER_OTLP_HEADERS`.
    pub headers: Vec<(String, String)>,
}

impl OtlpConfig {
    /// Loads optional OTLP configuration from standard OpenTelemetry environment variables.
    ///
    /// Returns `None` when neither `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` nor
    /// `OTEL_EXPORTER_OTLP_ENDPOINT` is configured.
    #[must_use]
    pub fn from_env(default_service_name: &str) -> Option<Self> {
        let traces_endpoint = env::var("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .or_else(|| {
                env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
                    .ok()
                    .map(|v| v.trim().trim_end_matches('/').to_owned())
                    .filter(|v| !v.is_empty())
                    .map(|base| {
                        if base.ends_with("/v1/traces") {
                            base
                        } else {
                            format!("{base}/v1/traces")
                        }
                    })
            })?;

        let service_name = env::var("OTEL_SERVICE_NAME")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| default_service_name.to_owned());

        let headers = env::var("OTEL_EXPORTER_OTLP_HEADERS")
            .ok()
            .map_or_default(|raw| {
                raw.split(',')
                    .filter_map(|pair| {
                        let (k, v) = pair.split_once('=')?;
                        let k = k.trim();
                        let v = v.trim();
                        if k.is_empty() {
                            None
                        } else {
                            Some((k.to_owned(), v.to_owned()))
                        }
                    })
                    .collect::<Vec<_>>()
            });

        Some(Self {
            traces_endpoint,
            service_name,
            headers,
        })
    }
}

#[derive(Clone, Debug)]
struct FinishedSpan {
    name: String,
    target: String,
    trace_id: String,
    span_id: String,
    parent_span_id: Option<String>,
    start_time_unix_nano: u64,
    end_time_unix_nano: u64,
    attributes: BTreeMap<String, Value>,
}

enum OtlpMsg {
    Span(FinishedSpan),
    Flush(mpsc::Sender<()>),
}

/// Handle allowing callers (and unit tests) to synchronously flush queued OTLP spans.
#[derive(Clone)]
pub struct OtlpFlushHandle {
    tx: mpsc::SyncSender<OtlpMsg>,
}

impl OtlpFlushHandle {
    /// Flushes all previously queued spans and waits up to `timeout` for delivery.
    #[must_use]
    pub fn flush(&self, timeout: Duration) -> bool {
        let (ack_tx, ack_rx) = mpsc::channel();
        if self.tx.send(OtlpMsg::Flush(ack_tx)).is_err() {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }
}

/// Non-blocking `tracing_subscriber::Layer` exporting completed spans in
/// standard OTLP/HTTP JSON (`ExportTraceServiceRequest`) format.
pub struct OtlpJsonLayer {
    tx: mpsc::SyncSender<OtlpMsg>,
}

impl OtlpJsonLayer {
    /// Starts the background OTLP batch exporter thread and returns the layer + flush handle.
    ///
    /// # Errors
    ///
    /// Returns an error if `config.traces_endpoint` cannot be parsed as an HTTP(S) URL.
    pub fn start(config: OtlpConfig) -> Result<(Self, OtlpFlushHandle), String> {
        let parsed = ParsedHttpUrl::parse(&config.traces_endpoint)?;
        let (tx, rx) = mpsc::sync_channel::<OtlpMsg>(OTLP_QUEUE_CAPACITY);
        let service_name = config.service_name;
        let headers = config.headers;

        let _ = thread::Builder::new()
            .name("mabox-otlp-exporter".to_owned())
            .spawn(move || {
                run_otlp_exporter_loop(&parsed, &service_name, &headers, &rx);
            });

        let handle = OtlpFlushHandle { tx: tx.clone() };
        Ok((Self { tx }, handle))
    }
}

impl<S> Layer<S> for OtlpJsonLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        if span.extensions().get::<SpanData>().is_some() {
            return;
        }
        let mut visitor = JsonFieldVisitor::default();
        attrs.record(&mut visitor);
        let data = build_span_data(
            attrs.metadata().name(),
            attrs.metadata().target(),
            span.parent().as_ref(),
            visitor.fields,
        );
        span.extensions_mut().insert(data);
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = JsonFieldVisitor::default();
        values.record(&mut visitor);
        if let Some(data) = span.extensions_mut().get_mut::<SpanData>() {
            merge_span_fields(data, visitor.fields);
        }
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(&id) else {
            return;
        };
        let Some(data) = span.extensions().get::<SpanData>().cloned() else {
            return;
        };
        let finished = FinishedSpan {
            name: data.name,
            target: data.target,
            trace_id: data.trace_id,
            span_id: data.span_id,
            parent_span_id: data.parent_span_id,
            start_time_unix_nano: data.start_time_unix_nano,
            end_time_unix_nano: unix_now_nanos().max(data.start_time_unix_nano),
            attributes: data.fields,
        };
        if self.tx.try_send(OtlpMsg::Span(finished)).is_err() {
            OTLP_SPANS_DROPPED.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn run_otlp_exporter_loop(
    url: &ParsedHttpUrl,
    service_name: &str,
    headers: &[(String, String)],
    rx: &mpsc::Receiver<OtlpMsg>,
) {
    let mut batch: Vec<FinishedSpan> = Vec::with_capacity(OTLP_BATCH_MAX_SPANS);
    loop {
        let recv_result = if batch.is_empty() {
            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        } else {
            rx.recv_timeout(OTLP_FLUSH_INTERVAL)
        };
        match recv_result {
            Ok(OtlpMsg::Span(span)) => {
                batch.push(span);
                if batch.len() >= OTLP_BATCH_MAX_SPANS {
                    flush_otlp_batch(url, service_name, headers, &mut batch);
                }
            }
            Ok(OtlpMsg::Flush(ack)) => {
                // Drain any already-buffered spans and coalesce concurrent flush
                // requests so every caller's ack channel is signaled after flush.
                let mut acks = vec![ack];
                while let Ok(msg) = rx.try_recv() {
                    match msg {
                        OtlpMsg::Span(span) => batch.push(span),
                        OtlpMsg::Flush(extra_ack) => acks.push(extra_ack),
                    }
                }
                flush_otlp_batch(url, service_name, headers, &mut batch);
                for tx in acks {
                    let _ = tx.send(());
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                flush_otlp_batch(url, service_name, headers, &mut batch);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                flush_otlp_batch(url, service_name, headers, &mut batch);
                break;
            }
        }
    }
}

fn flush_otlp_batch(
    url: &ParsedHttpUrl,
    service_name: &str,
    headers: &[(String, String)],
    batch: &mut Vec<FinishedSpan>,
) {
    if batch.is_empty() {
        return;
    }
    let count = u64::try_from(batch.len()).unwrap_or(0);
    let payload = render_otlp_json_payload(service_name, batch);
    batch.clear();
    if post_otlp_json(url, headers, &payload).is_ok() {
        OTLP_SPANS_EXPORTED.fetch_add(count, Ordering::Relaxed);
    } else {
        OTLP_EXPORT_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
}

fn otlp_any_value(value: &Value) -> Value {
    match value {
        Value::String(s) => serde_json::json!({ "stringValue": s }),
        Value::Bool(b) => serde_json::json!({ "boolValue": b }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::json!({ "intValue": i.to_string() })
            } else if let Some(u) = n.as_u64() {
                serde_json::json!({ "intValue": u.to_string() })
            } else {
                serde_json::json!({ "doubleValue": n.as_f64().unwrap_or(0.0) })
            }
        }
        other => serde_json::json!({ "stringValue": other.to_string() }),
    }
}

fn render_otlp_json_payload(service_name: &str, spans: &[FinishedSpan]) -> Vec<u8> {
    let otlp_spans: Vec<Value> = spans
        .iter()
        .map(|s| {
            let mut attrs: Vec<Value> = Vec::with_capacity(s.attributes.len() + 1);
            attrs.push(serde_json::json!({
                "key": "code.namespace",
                "value": { "stringValue": s.target }
            }));
            for (k, v) in &s.attributes {
                if k == "trace_id" || k == "parent_span_id" {
                    continue;
                }
                attrs.push(serde_json::json!({
                    "key": k,
                    "value": otlp_any_value(v)
                }));
            }
            let mut span_obj = Map::new();
            span_obj.insert("traceId".to_owned(), Value::String(s.trace_id.clone()));
            span_obj.insert("spanId".to_owned(), Value::String(s.span_id.clone()));
            if let Some(parent) = &s.parent_span_id {
                span_obj.insert("parentSpanId".to_owned(), Value::String(parent.clone()));
            }
            span_obj.insert("name".to_owned(), Value::String(s.name.clone()));
            // SPAN_KIND_SERVER = 2, SPAN_KIND_INTERNAL = 1
            let kind = if s.name == "http.request" { 2 } else { 1 };
            span_obj.insert("kind".to_owned(), Value::from(kind));
            span_obj.insert(
                "startTimeUnixNano".to_owned(),
                Value::String(s.start_time_unix_nano.to_string()),
            );
            span_obj.insert(
                "endTimeUnixNano".to_owned(),
                Value::String(s.end_time_unix_nano.to_string()),
            );
            span_obj.insert("attributes".to_owned(), Value::Array(attrs));
            Value::Object(span_obj)
        })
        .collect();

    let body = serde_json::json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [{
                    "key": "service.name",
                    "value": { "stringValue": service_name }
                }]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "mabox",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "spans": otlp_spans
            }]
        }]
    });
    serde_json::to_vec(&body).unwrap_or_default()
}

#[derive(Clone, Debug)]
struct ParsedHttpUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

impl ParsedHttpUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(format!(
                "OTLP endpoint must start with http:// or https://: {trimmed:?}"
            ));
        };
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
            None => (rest, "/v1/traces".to_owned()),
        };
        if authority.is_empty() {
            return Err(format!("missing host in OTLP endpoint: {trimmed:?}"));
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let Some(end) = bracketed.find(']') else {
                return Err(format!(
                    "invalid IPv6 authority in OTLP endpoint: {trimmed:?}"
                ));
            };
            let h = &bracketed[..end];
            let port_part = &bracketed[end + 1..];
            let p = if let Some(p_str) = port_part.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in OTLP endpoint: {trimmed:?}"))?
            } else {
                default_port
            };
            (h.to_owned(), p)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in OTLP endpoint: {trimmed:?}"))?;
            (h.to_owned(), p)
        } else {
            (authority.to_owned(), default_port)
        };
        Ok(Self {
            https,
            host,
            port,
            path,
        })
    }
}

fn post_otlp_json(
    url: &ParsedHttpUrl,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(), String> {
    let addr_str = format!("{}:{}", url.host, url.port);
    let addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr_str}: {e}"))?
        .next()
        .ok_or_else(|| format!("no address for {addr_str}"))?;

    let stream = TcpStream::connect_timeout(&addr, OTLP_HTTP_TIMEOUT)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(OTLP_HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(OTLP_HTTP_TIMEOUT));

    let mut req = String::with_capacity(256 + body.len());
    let _ = write!(
        req,
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        url.path,
        url.host,
        url.port,
        body.len()
    );
    for (k, v) in headers {
        if !k.contains('\r') && !k.contains('\n') && !v.contains('\r') && !v.contains('\n') {
            let _ = write!(req, "{k}: {v}\r\n");
        }
    }
    req.push_str("\r\n");

    let mut resp_buf = [0_u8; 256];
    let n = if url.https {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_name = ServerName::try_from(url.host.clone())
            .map_err(|_| format!("invalid TLS server name {}", url.host))?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("TLS handshake init: {e}"))?;
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(req.as_bytes())
            .and_then(|()| tls.write_all(body))
            .and_then(|()| tls.flush())
            .map_err(|e| format!("TLS write: {e}"))?;
        tls.read(&mut resp_buf).unwrap_or(0)
    } else {
        let mut tcp = stream;
        tcp.write_all(req.as_bytes())
            .and_then(|()| tcp.write_all(body))
            .and_then(|()| tcp.flush())
            .map_err(|e| format!("TCP write: {e}"))?;
        tcp.read(&mut resp_buf).unwrap_or(0)
    };

    let status_line = String::from_utf8_lossy(&resp_buf[..n]);
    if status_line.contains(" 200") || status_line.contains(" 202") || status_line.contains(" 204")
    {
        Ok(())
    } else {
        Err(format!(
            "unexpected OTLP HTTP response: {}",
            status_line.lines().next().unwrap_or("<empty>")
        ))
    }
}

/// Initializes process-global structured `tracing` logging and optional OTLP/HTTP
/// trace export for one Mabox service binary.
///
/// Controlled by:
/// - `MABOX_LOG` / `RUST_LOG` (default `"info"`)
/// - `MABOX_LOG_FORMAT` (`"compact"` default, or `"json"`)
/// - `OTEL_EXPORTER_OTLP_ENDPOINT` / `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (optional)
/// - `OTEL_EXPORTER_OTLP_HEADERS` (optional `k=v,k2=v2`)
/// - `OTEL_SERVICE_NAME` (defaults to `service_name`)
pub fn init_tracing(service_name: &str) {
    TRACING_INITIALIZED.get_or_init(|| {
        let format = LogFormat::from_env();
        let filter = LogFilter::from_env();
        let log_layer = StructuredLogLayer::stderr(service_name, format, filter);
        let otlp_layer =
            OtlpConfig::from_env(service_name).and_then(|cfg| match OtlpJsonLayer::start(cfg) {
                Ok((layer, _handle)) => Some(layer),
                Err(err) => {
                    eprintln!("mabox observability warning: disabling OTLP export: {err}");
                    None
                }
            });
        let subscriber = tracing_subscriber::registry()
            .with(log_layer)
            .with(otlp_layer);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

/// Escapes a Prometheus label value per the text exposition specification.
#[must_use]
pub fn escape_prom_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Lock-free atomic Prometheus latency histogram with fixed standard second buckets.
pub struct LatencyHistogram {
    buckets: [AtomicU64; 12],
    count: AtomicU64,
    sum_micros: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    /// Creates an empty lock-free latency histogram.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buckets: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            count: AtomicU64::new(0),
            sum_micros: AtomicU64::new(0),
        }
    }

    /// Records one observed latency duration without locks.
    pub fn observe(&self, duration: Duration) {
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
        for (idx, bound_micros) in LATENCY_BUCKET_BOUNDS_MICROS.iter().enumerate() {
            if micros <= *bound_micros {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Total number of recorded observations.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Appends Prometheus `# HELP`, `# TYPE`, `_bucket`, `_sum`, and `_count` lines.
    #[allow(clippy::cast_precision_loss)]
    pub fn render_prometheus(
        &self,
        out: &mut String,
        metric_name: &str,
        help: &str,
        extra_labels: &str,
    ) {
        let _ = writeln!(out, "# HELP {metric_name} {help}");
        let _ = writeln!(out, "# TYPE {metric_name} histogram");
        let prefix = if extra_labels.is_empty() {
            String::new()
        } else {
            format!("{extra_labels},")
        };
        for (idx, bound) in LATENCY_BUCKET_BOUNDS_SECS.iter().enumerate() {
            let val = self.buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(out, "{metric_name}_bucket{{{prefix}le=\"{bound}\"}} {val}");
        }
        let total = self.count.load(Ordering::Relaxed);
        let sum_secs = (self.sum_micros.load(Ordering::Relaxed) as f64) / 1_000_000.0;
        let _ = writeln!(out, "{metric_name}_bucket{{{prefix}le=\"+Inf\"}} {total}");
        if extra_labels.is_empty() {
            let _ = writeln!(out, "{metric_name}_sum {sum_secs:.6}");
            let _ = writeln!(out, "{metric_name}_count {total}");
        } else {
            let _ = writeln!(out, "{metric_name}_sum{{{extra_labels}}} {sum_secs:.6}");
            let _ = writeln!(out, "{metric_name}_count{{{extra_labels}}} {total}");
        }
    }
}

/// Normalizes an HTTP request path to a low-cardinality Prometheus route label.
#[must_use]
pub fn normalize_http_route(raw_path: &str) -> String {
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segments.as_slice() {
        [] => "/".to_owned(),
        ["healthz"] => "/healthz".to_owned(),
        ["readyz"] => "/readyz".to_owned(),
        ["metrics"] => "/metrics".to_owned(),
        ["v1", "state"] => "/v1/state".to_owned(),
        ["v1", "command"] => "/v1/command".to_owned(),
        ["v1", "sandboxes"] => "/v1/sandboxes".to_owned(),
        ["v1", "sandboxes", _] => "/v1/sandboxes/:id".to_owned(),
        ["v1", "sandboxes", _, sub] => format!("/v1/sandboxes/:id/{sub}"),
        ["v1", "sandboxes", _, "exec", _, "signal"] => {
            "/v1/sandboxes/:id/exec/:exec_id/signal".to_owned()
        }
        ["v1", "sandboxes", _, sub, sub2, ..] => format!("/v1/sandboxes/:id/{sub}/{sub2}"),
        ["v1", "operations"] => "/v1/operations".to_owned(),
        ["v1", "operations", _] => "/v1/operations/:id".to_owned(),
        ["v1", "operations", _, sub] => format!("/v1/operations/:id/{sub}"),
        ["v1", "nodes"] => "/v1/nodes".to_owned(),
        ["v1", "nodes", _] => "/v1/nodes/:id".to_owned(),
        ["v1", "nodes", _, sub] => format!("/v1/nodes/:id/{sub}"),
        ["v1", "nodes", _, sub, sub2, ..] => format!("/v1/nodes/:id/{sub}/{sub2}"),
        ["v1", "snapshots"] => "/v1/snapshots".to_owned(),
        ["v1", "snapshots", _] => "/v1/snapshots/:id".to_owned(),
        ["v1", "snapshots", _, sub] => format!("/v1/snapshots/:id/{sub}"),
        ["v1", "templates"] => "/v1/templates".to_owned(),
        ["v1", "templates", "event"] => "/v1/templates/event".to_owned(),
        ["v1", "templates", _] => "/v1/templates/:id".to_owned(),
        ["v1", "templates", _, "builds"] => "/v1/templates/:id/builds".to_owned(),
        ["v1", "templates", _, "builds", _] => "/v1/templates/:id/builds/:build_id".to_owned(),
        ["v1", "templates", _, "builds", _, "start"] => {
            "/v1/templates/:id/builds/:build_id/start".to_owned()
        }
        ["v1", "templates", _, sub] => format!("/v1/templates/:id/{sub}"),
        ["v1", "volumes"] => "/v1/volumes".to_owned(),
        ["v1", "volumes", _] => "/v1/volumes/:id".to_owned(),
        ["v1", "volumes", _, sub] => format!("/v1/volumes/:id/{sub}"),
        ["v1", "harnesses"] => "/v1/harnesses".to_owned(),
        ["v1", "harnesses", _] => "/v1/harnesses/:id".to_owned(),
        ["v1", "package-caches"] => "/v1/package-caches".to_owned(),
        ["v1", "package-caches", _] => "/v1/package-caches/:id".to_owned(),
        ["v1", "ingress", "route", _] => "/v1/ingress/route/:id".to_owned(),
        ["v1", "auth", "keys"] => "/v1/auth/keys".to_owned(),
        ["v1", "auth", "keys", _] => "/v1/auth/keys/:id".to_owned(),
        ["v1", "quotas", _] => "/v1/quotas/:tenant".to_owned(),
        ["v1", first, ..] => format!("/v1/{first}"),
        _ => "/other".to_owned(),
    }
}

/// Live fleet gauge snapshot rendered alongside monotonic counters on `GET /metrics`.
#[derive(Clone, Debug, Default)]
pub struct ControlStateMetricsSnapshot {
    pub sandboxes_by_state: BTreeMap<String, u64>,
    pub nodes_by_status: BTreeMap<String, u64>,
    pub operations_by_phase: BTreeMap<String, u64>,
    pub template_builds_by_phase: BTreeMap<String, u64>,
    pub templates_total: u64,
    pub checkpoints_total: u64,
}

impl ControlStateMetricsSnapshot {
    /// Summarizes live gauges from a [`crate::ControlState`] snapshot.
    #[must_use]
    pub fn from_control_state(state: &crate::ControlState) -> Self {
        let mut out = Self {
            templates_total: u64::try_from(state.templates.len()).unwrap_or(0),
            checkpoints_total: u64::try_from(state.checkpoints.len()).unwrap_or(0),
            ..Self::default()
        };
        for sb in &state.sandboxes {
            let label = format!("{:?}", sb.observed).to_ascii_lowercase();
            *out.sandboxes_by_state.entry(label).or_insert(0) += 1;
        }
        for node in &state.nodes {
            let label = if node.preempting || node.capacity_cpu == 0 {
                "draining"
            } else {
                "ready"
            };
            *out.nodes_by_status.entry(label.to_owned()).or_insert(0) += 1;
        }
        for op in &state.operations {
            let label = format!("{:?}", op.phase).to_ascii_lowercase();
            *out.operations_by_phase.entry(label).or_insert(0) += 1;
        }
        for tmpl in &state.templates {
            for build in &tmpl.builds {
                let label = format!("{:?}", build.phase).to_ascii_lowercase();
                *out.template_builds_by_phase.entry(label).or_insert(0) += 1;
            }
        }
        out
    }
}

/// Lock-free Prometheus metrics registry for `mabox-control-server`.
pub struct ControlMetrics {
    started_at: Instant,
    http_requests: LockFreeMap<(String, String, &'static str), AtomicU64>,
    http_duration: LatencyHistogram,
    reattached_sandboxes_total: AtomicU64,
    node_restart_failed_sandboxes_total: AtomicU64,
    orphan_reaps_issued_total: AtomicU64,
    orphan_reaps_confirmed_total: AtomicU64,
    exec_stream_chunks_total: AtomicU64,
    exec_signals_total: AtomicU64,
    data_rpcs_total: AtomicU64,
    route_cache_hits_total: AtomicU64,
    route_cache_misses_total: AtomicU64,
    direct_execs_total: AtomicU64,
    zero_db_poll_wakeups_total: AtomicU64,
    template_builds_allocated_total: AtomicU64,
    template_builds_ready_total: AtomicU64,
    template_builds_failed_total: AtomicU64,
    template_builds_cancelled_total: AtomicU64,
    template_build_reaped_total: AtomicU64,
    template_build_publish_conflicts_total: AtomicU64,
}

impl Default for ControlMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlMetrics {
    /// Creates a new lock-free control-plane metrics registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            http_requests: LockFreeMap::new(),
            http_duration: LatencyHistogram::new(),
            reattached_sandboxes_total: AtomicU64::new(0),
            node_restart_failed_sandboxes_total: AtomicU64::new(0),
            orphan_reaps_issued_total: AtomicU64::new(0),
            orphan_reaps_confirmed_total: AtomicU64::new(0),
            exec_stream_chunks_total: AtomicU64::new(0),
            exec_signals_total: AtomicU64::new(0),
            data_rpcs_total: AtomicU64::new(0),
            route_cache_hits_total: AtomicU64::new(0),
            route_cache_misses_total: AtomicU64::new(0),
            direct_execs_total: AtomicU64::new(0),
            zero_db_poll_wakeups_total: AtomicU64::new(0),
            template_builds_allocated_total: AtomicU64::new(0),
            template_builds_ready_total: AtomicU64::new(0),
            template_builds_failed_total: AtomicU64::new(0),
            template_builds_cancelled_total: AtomicU64::new(0),
            template_build_reaped_total: AtomicU64::new(0),
            template_build_publish_conflicts_total: AtomicU64::new(0),
        }
    }

    /// Records one completed HTTP request without locks.
    pub fn record_http_request(
        &self,
        method: &str,
        raw_path: &str,
        status: u16,
        elapsed: Duration,
    ) {
        self.http_duration.observe(elapsed);
        let route = normalize_http_route(raw_path);
        let status_class = match status {
            200..=299 => "2xx",
            300..=399 => "3xx",
            400..=499 => "4xx",
            500..=599 => "5xx",
            _ => "other",
        };
        let key = (method.to_owned(), route, status_class);
        let guard = self.http_requests.pin();
        if let Some(counter) = guard.get(&key) {
            counter.fetch_add(1, Ordering::Relaxed);
        } else {
            let entry = guard.get_or_insert_with(key, || AtomicU64::new(0));
            entry.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records sandboxes preserved/failed during a worker restart reconciliation.
    pub fn record_node_restart_reconcile(&self, preserved: usize, failed: u64) {
        if preserved > 0 {
            self.reattached_sandboxes_total
                .fetch_add(u64::try_from(preserved).unwrap_or(0), Ordering::Relaxed);
        }
        if failed > 0 {
            self.node_restart_failed_sandboxes_total
                .fetch_add(failed, Ordering::Relaxed);
        }
    }

    /// Records post-PITR reverse orphan-VM reap directives issued and confirmed reaped (Issue #196).
    pub fn record_orphan_vm_reconcile(&self, issued: usize, confirmed: u64) {
        self.orphan_reaps_issued_total
            .fetch_add(u64::try_from(issued).unwrap_or(0), Ordering::Relaxed);
        self.orphan_reaps_confirmed_total
            .fetch_add(confirmed, Ordering::Relaxed);
    }

    /// Records one live exec chunk relayed from a worker.
    pub fn inc_exec_stream_chunk(&self) {
        self.exec_stream_chunks_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records one exec signal request dispatched to a worker.
    pub fn inc_exec_signal(&self) {
        self.exec_signals_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one control-relayed data RPC (archive/process list/direct exec).
    pub fn inc_data_rpc(&self) {
        self.data_rpcs_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one sandbox route cache hit (0 DB reads).
    pub fn inc_route_cache_hit(&self) {
        self.route_cache_hits_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one sandbox route cache miss (fell back to repository lookup).
    pub fn inc_route_cache_miss(&self) {
        self.route_cache_misses_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records one zero-DB direct `POST /v1/exec` handled via in-memory `DataRpcHub`.
    pub fn inc_direct_exec(&self) {
        self.direct_execs_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one worker long-poll wakeup served directly from in-memory data RPCs with 0 DB queries.
    pub fn inc_zero_db_poll_wakeup(&self) {
        self.zero_db_poll_wakeups_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records one allocated two-phase or legacy template build attempt (ADR-024).
    pub fn inc_template_build_allocated(&self) {
        self.template_builds_allocated_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records a terminal template build outcome (`ready` or `failed`).
    pub fn record_template_build_terminal(&self, ready: bool) {
        if ready {
            self.template_builds_ready_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.template_builds_failed_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records one client-cancelled template build.
    pub fn inc_template_build_cancelled(&self) {
        self.template_builds_cancelled_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records `count` orphan/expired-lease template builds reaped by control-plane reconciliation.
    pub fn record_template_builds_reaped(&self, count: usize) {
        if count > 0 {
            self.template_build_reaped_total
                .fetch_add(u64::try_from(count).unwrap_or(0), Ordering::Relaxed);
        }
    }

    /// Records one `409 Conflict` cancel rejection during atomic `Publishing` (`INV-S27`).
    pub fn inc_template_build_publish_conflict(&self) {
        self.template_build_publish_conflicts_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Renders all control-plane metrics in Prometheus `0.0.4` text format.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(
        &self,
        state_snapshot: Option<&ControlStateMetricsSnapshot>,
    ) -> String {
        let mut out = String::with_capacity(4096);

        let _ = writeln!(
            out,
            "# HELP mabox_control_http_requests_total Total HTTP requests handled by mabox-control-server."
        );
        let _ = writeln!(out, "# TYPE mabox_control_http_requests_total counter");
        let mut rows: Vec<(String, String, &str, u64)> = {
            let guard = self.http_requests.pin();
            guard
                .iter()
                .map(|((m, r, s), c)| (m.clone(), r.clone(), *s, c.load(Ordering::Relaxed)))
                .collect()
        };
        rows.sort_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));
        for (method, route, status_class, count) in rows {
            let _ = writeln!(
                out,
                "mabox_control_http_requests_total{{method=\"{}\",route=\"{}\",status=\"{status_class}\"}} {count}",
                escape_prom_label(&method),
                escape_prom_label(&route)
            );
        }

        self.http_duration.render_prometheus(
            &mut out,
            "mabox_control_http_request_duration_seconds",
            "HTTP request latency distribution in seconds.",
            "",
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_reattached_sandboxes_total Sandboxes preserved across worker restarts via runtime reattach."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_reattached_sandboxes_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_reattached_sandboxes_total {}",
            self.reattached_sandboxes_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_node_restart_failed_sandboxes_total Sandboxes failed closed on worker restart."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_node_restart_failed_sandboxes_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_node_restart_failed_sandboxes_total {}",
            self.node_restart_failed_sandboxes_total
                .load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_orphan_reaps_issued_total Post-PITR reverse orphan-VM DestroyOrphan directives issued to workers."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_orphan_reaps_issued_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_orphan_reaps_issued_total {}",
            self.orphan_reaps_issued_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_orphan_reaps_confirmed_total Orphan VMs confirmed destroyed and vanished from worker inventories."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_orphan_reaps_confirmed_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_orphan_reaps_confirmed_total {}",
            self.orphan_reaps_confirmed_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_exec_stream_chunks_total Live stdout/stderr exec chunks relayed through control plane."
        );
        let _ = writeln!(out, "# TYPE mabox_control_exec_stream_chunks_total counter");
        let _ = writeln!(
            out,
            "mabox_control_exec_stream_chunks_total {}",
            self.exec_stream_chunks_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_exec_signals_total POSIX exec signal requests dispatched to workers."
        );
        let _ = writeln!(out, "# TYPE mabox_control_exec_signals_total counter");
        let _ = writeln!(
            out,
            "mabox_control_exec_signals_total {}",
            self.exec_signals_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_data_rpcs_total Control-relayed sandbox data RPCs (processes/archives/direct exec)."
        );
        let _ = writeln!(out, "# TYPE mabox_control_data_rpcs_total counter");
        let _ = writeln!(
            out,
            "mabox_control_data_rpcs_total {}",
            self.data_rpcs_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_route_cache_hits_total Sandbox routing lookups served from short-TTL memory cache (0 DB reads)."
        );
        let _ = writeln!(out, "# TYPE mabox_control_route_cache_hits_total counter");
        let _ = writeln!(
            out,
            "mabox_control_route_cache_hits_total {}",
            self.route_cache_hits_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_route_cache_misses_total Sandbox routing lookups that queried the backing repository."
        );
        let _ = writeln!(out, "# TYPE mabox_control_route_cache_misses_total counter");
        let _ = writeln!(
            out,
            "mabox_control_route_cache_misses_total {}",
            self.route_cache_misses_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_direct_execs_total Synchronous POST /v1/exec calls served via zero-DB memory fast-path."
        );
        let _ = writeln!(out, "# TYPE mabox_control_direct_execs_total counter");
        let _ = writeln!(
            out,
            "mabox_control_direct_execs_total {}",
            self.direct_execs_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_zero_db_poll_wakeups_total Worker poll wakeups served directly from in-memory data RPCs with 0 DB queries."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_zero_db_poll_wakeups_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_zero_db_poll_wakeups_total {}",
            self.zero_db_poll_wakeups_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_otlp_spans_exported_total Tracing spans exported over OTLP/HTTP JSON."
        );
        let _ = writeln!(out, "# TYPE mabox_otlp_spans_exported_total counter");
        let _ = writeln!(
            out,
            "mabox_otlp_spans_exported_total {}",
            otlp_spans_exported_total()
        );

        let _ = writeln!(
            out,
            "# HELP mabox_otlp_spans_dropped_total Tracing spans dropped due to OTLP queue backpressure."
        );
        let _ = writeln!(out, "# TYPE mabox_otlp_spans_dropped_total counter");
        let _ = writeln!(
            out,
            "mabox_otlp_spans_dropped_total {}",
            otlp_spans_dropped_total()
        );

        if let Some(snap) = state_snapshot {
            let _ = writeln!(
                out,
                "# HELP mabox_control_sandboxes Current number of sandboxes by observed state."
            );
            let _ = writeln!(out, "# TYPE mabox_control_sandboxes gauge");
            for (state, count) in &snap.sandboxes_by_state {
                let _ = writeln!(
                    out,
                    "mabox_control_sandboxes{{state=\"{}\"}} {count}",
                    escape_prom_label(state)
                );
            }

            let _ = writeln!(
                out,
                "# HELP mabox_control_nodes Current number of worker nodes by status."
            );
            let _ = writeln!(out, "# TYPE mabox_control_nodes gauge");
            for (status, count) in &snap.nodes_by_status {
                let _ = writeln!(
                    out,
                    "mabox_control_nodes{{status=\"{}\"}} {count}",
                    escape_prom_label(status)
                );
            }

            let _ = writeln!(
                out,
                "# HELP mabox_control_operations Current number of tracked operations by phase."
            );
            let _ = writeln!(out, "# TYPE mabox_control_operations gauge");
            for (phase, count) in &snap.operations_by_phase {
                let _ = writeln!(
                    out,
                    "mabox_control_operations{{phase=\"{}\"}} {count}",
                    escape_prom_label(phase)
                );
            }

            let _ = writeln!(
                out,
                "# HELP mabox_control_templates_total Current number of registered templates."
            );
            let _ = writeln!(out, "# TYPE mabox_control_templates_total gauge");
            let _ = writeln!(
                out,
                "mabox_control_templates_total {}",
                snap.templates_total
            );

            let _ = writeln!(
                out,
                "# HELP mabox_control_template_builds Current number of tracked two-phase template builds by phase."
            );
            let _ = writeln!(out, "# TYPE mabox_control_template_builds gauge");
            for (phase, count) in &snap.template_builds_by_phase {
                let _ = writeln!(
                    out,
                    "mabox_control_template_builds{{phase=\"{}\"}} {count}",
                    escape_prom_label(phase)
                );
            }

            let _ = writeln!(
                out,
                "# HELP mabox_control_checkpoints_total Current number of registered checkpoints."
            );
            let _ = writeln!(out, "# TYPE mabox_control_checkpoints_total gauge");
            let _ = writeln!(
                out,
                "mabox_control_checkpoints_total {}",
                snap.checkpoints_total
            );
        }

        let _ = writeln!(
            out,
            "# HELP mabox_control_template_builds_allocated_total Total template build attempts allocated (ADR-024)."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_template_builds_allocated_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_template_builds_allocated_total {}",
            self.template_builds_allocated_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_template_builds_completed_total Terminal template build completions by outcome."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_template_builds_completed_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_template_builds_completed_total{{outcome=\"ready\"}} {}",
            self.template_builds_ready_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "mabox_control_template_builds_completed_total{{outcome=\"failed\"}} {}",
            self.template_builds_failed_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "mabox_control_template_builds_completed_total{{outcome=\"cancelled\"}} {}",
            self.template_builds_cancelled_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_template_build_reaped_total Orphan or expired-lease template builds reaped by reconciliation."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_template_build_reaped_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_template_build_reaped_total {}",
            self.template_build_reaped_total.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_control_template_build_publish_conflicts_total Build cancel requests rejected with 409 Conflict during Publishing."
        );
        let _ = writeln!(
            out,
            "# TYPE mabox_control_template_build_publish_conflicts_total counter"
        );
        let _ = writeln!(
            out,
            "mabox_control_template_build_publish_conflicts_total {}",
            self.template_build_publish_conflicts_total
                .load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP mabox_process_uptime_seconds Process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE mabox_process_uptime_seconds gauge");
        let _ = writeln!(
            out,
            "mabox_process_uptime_seconds {:.3}",
            self.started_at.elapsed().as_secs_f64()
        );

        let proc_survival = sample_process_survival_metrics();
        let _ = writeln!(
            out,
            "# HELP process_resident_memory_bytes Resident memory size in bytes."
        );
        let _ = writeln!(out, "# TYPE process_resident_memory_bytes gauge");
        let _ = writeln!(
            out,
            "process_resident_memory_bytes {}",
            proc_survival.resident_memory_bytes
        );

        let _ = writeln!(
            out,
            "# HELP process_open_fds Number of open file descriptors."
        );
        let _ = writeln!(out, "# TYPE process_open_fds gauge");
        let _ = writeln!(out, "process_open_fds {}", proc_survival.open_fds);

        out
    }

    /// Encodes current control-plane survival and operational metrics as a
    /// standard OTLP/HTTP JSON `ExportMetricsServiceRequest` payload.
    #[must_use]
    pub fn otlp_metrics_json_payload(&self, service_name: &str, host_name: &str) -> String {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        let now_ns_str = now_ns.to_string();
        let proc_survival = sample_process_survival_metrics();

        let gauge = |name: &str, unit: &str, value: u64| {
            serde_json::json!({
                "name": name,
                "unit": unit,
                "gauge": {
                    "dataPoints": [{
                        "timeUnixNano": &now_ns_str,
                        "asInt": value.to_string(),
                    }]
                }
            })
        };
        let counter = |name: &str, unit: &str, value: u64| {
            serde_json::json!({
                "name": name,
                "unit": unit,
                "sum": {
                    "aggregationTemporality": 2,
                    "isMonotonic": true,
                    "dataPoints": [{
                        "timeUnixNano": &now_ns_str,
                        "asInt": value.to_string(),
                    }]
                }
            })
        };

        let metrics = vec![
            gauge(
                "process_resident_memory_bytes",
                "By",
                proc_survival.resident_memory_bytes,
            ),
            gauge("process_open_fds", "1", proc_survival.open_fds),
            gauge(
                "mabox_process_uptime_seconds",
                "s",
                self.started_at.elapsed().as_secs(),
            ),
            counter(
                "mabox_control_reattached_sandboxes_total",
                "1",
                self.reattached_sandboxes_total.load(Ordering::Relaxed),
            ),
            counter(
                "mabox_control_node_restart_failed_sandboxes_total",
                "1",
                self.node_restart_failed_sandboxes_total
                    .load(Ordering::Relaxed),
            ),
            counter(
                "mabox_control_orphan_reaps_issued_total",
                "1",
                self.orphan_reaps_issued_total.load(Ordering::Relaxed),
            ),
            counter(
                "mabox_control_orphan_reaps_confirmed_total",
                "1",
                self.orphan_reaps_confirmed_total.load(Ordering::Relaxed),
            ),
            counter(
                "mabox_control_data_rpcs_total",
                "1",
                self.data_rpcs_total.load(Ordering::Relaxed),
            ),
            counter(
                "mabox_control_exec_stream_chunks_total",
                "1",
                self.exec_stream_chunks_total.load(Ordering::Relaxed),
            ),
            counter(
                "mabox_control_route_cache_hits_total",
                "1",
                self.route_cache_hits_total.load(Ordering::Relaxed),
            ),
        ];

        serde_json::json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": service_name } },
                        { "key": "host.name", "value": { "stringValue": host_name } }
                    ]
                },
                "scopeMetrics": [{
                    "scope": { "name": "mabox-control", "version": env!("CARGO_PKG_VERSION") },
                    "metrics": metrics
                }]
            }]
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use tracing::Level;
    use tracing_subscriber::layer::SubscriberExt;

    use super::{
        ControlMetrics, ControlStateMetricsSnapshot, LogFilter, LogFormat, OtlpConfig,
        OtlpJsonLayer, StructuredLogLayer, normalize_http_route, parse_traceparent,
    };

    #[test]
    fn traceparent_parser_and_route_normalization() {
        let valid = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .expect("valid traceparent");
        assert_eq!(valid.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(valid.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert!(valid.sampled);

        assert!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );
        assert!(parse_traceparent("garbage").is_none());

        assert_eq!(
            normalize_http_route("/v1/sandboxes?limit=20"),
            "/v1/sandboxes"
        );
        assert_eq!(
            normalize_http_route("/v1/sandboxes/sb-123/exec/op-9/signal"),
            "/v1/sandboxes/:id/exec/:exec_id/signal"
        );
        assert_eq!(
            normalize_http_route("/v1/operations/op-1/events"),
            "/v1/operations/:id/events"
        );
        assert_eq!(normalize_http_route("/metrics"), "/metrics");
    }

    #[test]
    fn structured_json_log_layer_and_filter_work() {
        let filter = LogFilter::parse("warn,mabox_control::observability=debug");
        assert!(!filter.allows("other_crate", Level::INFO));
        assert!(filter.allows("other_crate", Level::WARN));
        assert!(filter.allows("mabox_control::observability::tests", Level::DEBUG));

        let lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let layer = StructuredLogLayer::with_writer(
            "mabox-test",
            LogFormat::Json,
            LogFilter::parse("debug"),
            move |line| {
                sink.lock().expect("lock").push(line.to_owned());
            },
        );
        let sub = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(sub, || {
            let span = tracing::info_span!(
                "http.request",
                trace_id = "4bf92f3577b34da6a3ce929d0e0e4736",
                method = "GET",
                route = "/v1/sandboxes"
            );
            let _enter = span.enter();
            tracing::info!(status = 200_u16, "handled request");
        });

        let captured = lines.lock().expect("lock");
        assert_eq!(captured.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(&captured[0]).expect("valid json");
        assert_eq!(parsed["service"], "mabox-test");
        assert_eq!(parsed["level"], "INFO");
        assert_eq!(parsed["span"], "http.request");
        assert_eq!(parsed["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parsed["method"], "GET");
        assert_eq!(parsed["status"], 200);
        assert_eq!(parsed["message"], "handled request");
    }

    #[test]
    fn otlp_json_layer_exports_spans_over_http() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock otlp");
        let addr = listener.local_addr().expect("addr");

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept otlp");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            let mut raw = Vec::new();
            let mut buf = [0_u8; 4096];
            let mut header_end = None;
            let mut content_len = 0_usize;
            loop {
                let n = stream.read(&mut buf).expect("read");
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdrs = String::from_utf8_lossy(&raw[..pos]);
                    for line in hdrs.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && raw.len() >= end + content_len
                {
                    break;
                }
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            );
            let end = header_end.expect("header end");
            let req_head = String::from_utf8_lossy(&raw[..end]).into_owned();
            let req_body = raw[end..end + content_len].to_vec();
            (req_head, req_body)
        });

        let cfg = OtlpConfig {
            traces_endpoint: format!("http://{addr}/v1/traces"),
            service_name: "mabox-control-test".to_owned(),
            headers: vec![("x-otlp-token".to_owned(), "secret-123".to_owned())],
        };
        let (layer, flush) = OtlpJsonLayer::start(cfg).expect("start otlp");
        let sub = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(sub, || {
            let span = tracing::info_span!(
                "http.request",
                trace_id = "4bf92f3577b34da6a3ce929d0e0e4736",
                parent_span_id = "00f067aa0ba902b7",
                http.route = "/v1/sandboxes"
            );
            let _enter = span.enter();
        });
        assert!(flush.flush(Duration::from_secs(3)), "otlp flush timed out");

        let (head, body) = server.join().expect("server join");
        assert!(head.starts_with("POST /v1/traces HTTP/1.1"));
        assert!(head.contains("x-otlp-token: secret-123"));
        let json: serde_json::Value = serde_json::from_slice(&body).expect("otlp json");
        let rs = &json["resourceSpans"][0];
        assert_eq!(
            rs["resource"]["attributes"][0]["value"]["stringValue"],
            "mabox-control-test"
        );
        let span = &rs["scopeSpans"][0]["spans"][0];
        assert_eq!(span["name"], "http.request");
        assert_eq!(span["traceId"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(span["parentSpanId"], "00f067aa0ba902b7");
    }

    #[test]
    fn control_metrics_render_prometheus_exposition() {
        let metrics = ControlMetrics::new();
        metrics.record_http_request(
            "GET",
            "/v1/sandboxes?limit=25",
            200,
            Duration::from_millis(8),
        );
        metrics.record_http_request(
            "POST",
            "/v1/sandboxes/sb-1/exec",
            500,
            Duration::from_millis(42),
        );
        metrics.record_node_restart_reconcile(3, 1);
        metrics.inc_exec_stream_chunk();
        metrics.inc_exec_signal();
        metrics.inc_data_rpc();

        let mut snap = ControlStateMetricsSnapshot::default();
        snap.sandboxes_by_state.insert("running".to_owned(), 7);
        snap.nodes_by_status.insert("ready".to_owned(), 2);
        snap.operations_by_phase.insert("succeeded".to_owned(), 11);

        let text = metrics.render_prometheus(Some(&snap));
        assert!(text.contains(
            "mabox_control_http_requests_total{method=\"GET\",route=\"/v1/sandboxes\",status=\"2xx\"} 1"
        ));
        assert!(text.contains(
            "mabox_control_http_requests_total{method=\"POST\",route=\"/v1/sandboxes/:id/exec\",status=\"5xx\"} 1"
        ));
        assert!(text.contains("mabox_control_http_request_duration_seconds_count 2"));
        assert!(text.contains("mabox_control_reattached_sandboxes_total 3"));
        assert!(text.contains("mabox_control_node_restart_failed_sandboxes_total 1"));
        assert!(text.contains("mabox_control_sandboxes{state=\"running\"} 7"));
        assert!(text.contains("mabox_control_nodes{status=\"ready\"} 2"));
        assert!(text.contains("mabox_control_operations{phase=\"succeeded\"} 11"));
        assert!(text.contains("mabox_control_template_builds_allocated_total 0"));
        assert!(text.contains("mabox_control_template_build_publish_conflicts_total 0"));

        // Verify ADR-024 two-phase build & volume route normalization.
        assert_eq!(
            normalize_http_route("/v1/templates/py-api/builds"),
            "/v1/templates/:id/builds"
        );
        assert_eq!(
            normalize_http_route("/v1/templates/py-api/builds/bld-123"),
            "/v1/templates/:id/builds/:build_id"
        );
        assert_eq!(
            normalize_http_route("/v1/templates/py-api/builds/bld-123/start?wait_ms=1000"),
            "/v1/templates/:id/builds/:build_id/start"
        );
        assert_eq!(normalize_http_route("/v1/volumes/vol-9"), "/v1/volumes/:id");
    }

    #[test]
    fn otlp_exporter_coalesces_concurrent_flush_acks_without_dropping() {
        use super::{OtlpMsg, ParsedHttpUrl, run_otlp_exporter_loop};
        use std::sync::mpsc;

        let parsed = ParsedHttpUrl::parse("http://127.0.0.1:9/v1/traces").expect("url");
        let (tx, rx) = mpsc::sync_channel::<OtlpMsg>(16);
        let (ack1_tx, ack1_rx) = mpsc::channel();
        let (ack2_tx, ack2_rx) = mpsc::channel();
        let (ack3_tx, ack3_rx) = mpsc::channel();

        // Pre-queue three concurrent Flush requests before starting the loop so
        // the second and third are drained by `rx.try_recv()` inside the first Flush arm.
        tx.send(OtlpMsg::Flush(ack1_tx)).expect("send flush 1");
        tx.send(OtlpMsg::Flush(ack2_tx)).expect("send flush 2");
        tx.send(OtlpMsg::Flush(ack3_tx)).expect("send flush 3");
        drop(tx);

        run_otlp_exporter_loop(&parsed, "mabox-test", &[], &rx);

        assert!(ack1_rx.recv_timeout(Duration::from_secs(1)).is_ok());
        assert!(ack2_rx.recv_timeout(Duration::from_secs(1)).is_ok());
        assert!(ack3_rx.recv_timeout(Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn issue_224_control_survival_metrics_exposed_in_prometheus_and_otlp_export() {
        use super::{OtlpMetricsConfig, start_control_otlp_metrics_exporter};
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::sync::mpsc;

        assert_eq!(
            mabox_core::parse_proc_status_vm_rss_bytes("Name:\tmabox\nVmRSS:\t  84200 kB\n"),
            Some(84_200 * 1024)
        );
        let metrics = Arc::new(ControlMetrics::new());
        let prom = metrics.render_prometheus(None);
        assert!(prom.contains("process_resident_memory_bytes "));
        assert!(prom.contains("process_open_fds "));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock otlp");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = mpsc::channel::<String>();
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut raw = Vec::new();
                let mut chunk = [0_u8; 4096];
                while let Ok(n) = stream.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&raw[..hdr_end]);
                        let content_len = headers
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = tx.send(String::from_utf8_lossy(&raw).into_owned());
            }
        });

        let cfg = OtlpMetricsConfig {
            metrics_endpoint: format!("http://{addr}/v1/metrics"),
            service_name: "mabox-control-server".to_owned(),
            host_name: "ctrl-1".to_owned(),
            headers: Vec::new(),
            export_interval: Duration::from_millis(50),
        };
        let mut handle =
            start_control_otlp_metrics_exporter(cfg, Arc::clone(&metrics)).expect("start");
        let req = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("receive OTLP /v1/metrics request");
        handle.shutdown();
        let _ = srv.join();

        assert!(req.starts_with("POST /v1/metrics HTTP/1.1"));
        assert!(req.contains("process_resident_memory_bytes"));
        assert!(req.contains("process_open_fds"));
        assert!(req.contains("mabox-control-server"));
    }

    #[test]
    fn control_metrics_records_orphan_vm_reconcile_counters_issue_196() {
        let metrics = ControlMetrics::new();
        metrics.record_orphan_vm_reconcile(0, 0);
        metrics.record_orphan_vm_reconcile(2, 1);
        let prom = metrics.render_prometheus(None);
        assert!(prom.contains("mabox_control_orphan_reaps_issued_total 2"));
        assert!(prom.contains("mabox_control_orphan_reaps_confirmed_total 1"));
        let otlp = metrics.otlp_metrics_json_payload("mabox-control", "host-1");
        assert!(otlp.contains("mabox_control_orphan_reaps_issued_total"));
        assert!(otlp.contains("mabox_control_orphan_reaps_confirmed_total"));
        assert_eq!(
            normalize_http_route("/v1/package-caches"),
            "/v1/package-caches"
        );
        assert_eq!(
            normalize_http_route("/v1/package-caches/uv@1.0"),
            "/v1/package-caches/:id"
        );
    }
}
