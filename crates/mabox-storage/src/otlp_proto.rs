//! Lossless OpenTelemetry OTLP v1 Protobuf wire decoder (`application/x-protobuf`)
//! using the workspace's existing `prost` crate (zero `tonic` / gRPC bloat).
//!
//! Decodes standard OTLP/HTTP `ExportTraceServiceRequest`,
//! `ExportMetricsServiceRequest`, and `ExportLogsServiceRequest` binary
//! payloads sent by official Python, Go, Java, Rust, and Node.js `OTel` SDKs,
//! strips untrusted `mabox.tenant_id` / `mabox.sandbox_id` / `mabox.node_id`
//! resource attributes, stamps host-verified identity, and emits canonical
//! single-line OTLP JSONL for [`crate::telemetry_spool::OtlpDiskSpool`] and
//! direct `DuckDB` / Quickwit querying.

use std::fmt::Write as _;

use prost::Message;
use serde_json::{Map, Value, json};

use crate::telemetry_spool::{OtlpSignal, OtlpVerifiedIdentity};

// ---- opentelemetry/proto/common/v1/common.proto ----

#[derive(Clone, PartialEq, Message)]
struct KeyValue {
    #[prost(string, tag = "1")]
    key: String,
    #[prost(message, optional, tag = "2")]
    value: Option<AnyValue>,
}

#[derive(Clone, PartialEq, Message)]
struct AnyValue {
    #[prost(oneof = "any_value::Value", tags = "1, 2, 3, 4, 5, 6, 7")]
    value: Option<any_value::Value>,
}

mod any_value {
    use super::{ArrayValue, KeyValueList};
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    #[allow(clippy::enum_variant_names)]
    pub enum Value {
        #[prost(string, tag = "1")]
        StringValue(String),
        #[prost(bool, tag = "2")]
        BoolValue(bool),
        #[prost(int64, tag = "3")]
        IntValue(i64),
        #[prost(double, tag = "4")]
        DoubleValue(f64),
        #[prost(message, tag = "5")]
        ArrayValue(ArrayValue),
        #[prost(message, tag = "6")]
        KvlistValue(KeyValueList),
        #[prost(bytes, tag = "7")]
        BytesValue(Vec<u8>),
    }
}

#[derive(Clone, PartialEq, Message)]
struct ArrayValue {
    #[prost(message, repeated, tag = "1")]
    values: Vec<AnyValue>,
}

#[derive(Clone, PartialEq, Message)]
struct KeyValueList {
    #[prost(message, repeated, tag = "1")]
    values: Vec<KeyValue>,
}

#[derive(Clone, PartialEq, Message)]
struct InstrumentationScope {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    version: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "4")]
    dropped_attributes_count: u32,
}

// ---- opentelemetry/proto/resource/v1/resource.proto ----

#[derive(Clone, PartialEq, Message)]
struct Resource {
    #[prost(message, repeated, tag = "1")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "2")]
    dropped_attributes_count: u32,
}

// ---- opentelemetry/proto/trace/v1/trace.proto ----

#[derive(Clone, PartialEq, Message)]
struct ExportTraceServiceRequest {
    #[prost(message, repeated, tag = "1")]
    resource_spans: Vec<ResourceSpans>,
}

#[derive(Clone, PartialEq, Message)]
struct ResourceSpans {
    #[prost(message, optional, tag = "1")]
    resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    scope_spans: Vec<ScopeSpans>,
    #[prost(string, tag = "3")]
    schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
struct ScopeSpans {
    #[prost(message, optional, tag = "1")]
    scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    spans: Vec<Span>,
    #[prost(string, tag = "3")]
    schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
#[allow(clippy::struct_field_names)]
struct Span {
    #[prost(bytes = "vec", tag = "1")]
    trace_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    span_id: Vec<u8>,
    #[prost(string, tag = "3")]
    trace_state: String,
    #[prost(bytes = "vec", tag = "4")]
    parent_span_id: Vec<u8>,
    #[prost(string, tag = "5")]
    name: String,
    #[prost(int32, tag = "6")]
    kind: i32,
    #[prost(fixed64, tag = "7")]
    start_time_unix_nano: u64,
    #[prost(fixed64, tag = "8")]
    end_time_unix_nano: u64,
    #[prost(message, repeated, tag = "9")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "10")]
    dropped_attributes_count: u32,
    #[prost(message, repeated, tag = "11")]
    events: Vec<SpanEvent>,
    #[prost(uint32, tag = "12")]
    dropped_events_count: u32,
    #[prost(message, repeated, tag = "13")]
    links: Vec<SpanLink>,
    #[prost(uint32, tag = "14")]
    dropped_links_count: u32,
    #[prost(message, optional, tag = "15")]
    status: Option<SpanStatus>,
    #[prost(fixed32, tag = "16")]
    flags: u32,
}

#[derive(Clone, PartialEq, Message)]
struct SpanEvent {
    #[prost(fixed64, tag = "1")]
    time_unix_nano: u64,
    #[prost(string, tag = "2")]
    name: String,
    #[prost(message, repeated, tag = "3")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "4")]
    dropped_attributes_count: u32,
}

#[derive(Clone, PartialEq, Message)]
struct SpanLink {
    #[prost(bytes = "vec", tag = "1")]
    trace_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    span_id: Vec<u8>,
    #[prost(string, tag = "3")]
    trace_state: String,
    #[prost(message, repeated, tag = "4")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "5")]
    dropped_attributes_count: u32,
    #[prost(fixed32, tag = "6")]
    flags: u32,
}

#[derive(Clone, PartialEq, Message)]
struct SpanStatus {
    #[prost(string, tag = "2")]
    message: String,
    #[prost(int32, tag = "3")]
    code: i32,
}

// ---- opentelemetry/proto/metrics/v1/metrics.proto ----

#[derive(Clone, PartialEq, Message)]
struct ExportMetricsServiceRequest {
    #[prost(message, repeated, tag = "1")]
    resource_metrics: Vec<ResourceMetrics>,
}

#[derive(Clone, PartialEq, Message)]
struct ResourceMetrics {
    #[prost(message, optional, tag = "1")]
    resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    scope_metrics: Vec<ScopeMetrics>,
    #[prost(string, tag = "3")]
    schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
struct ScopeMetrics {
    #[prost(message, optional, tag = "1")]
    scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    metrics: Vec<Metric>,
    #[prost(string, tag = "3")]
    schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
struct Metric {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    description: String,
    #[prost(string, tag = "3")]
    unit: String,
    #[prost(oneof = "metric_data::Data", tags = "5, 7, 9, 10, 11")]
    data: Option<metric_data::Data>,
}

mod metric_data {
    use super::{ExponentialHistogram, Gauge, Histogram, Sum, Summary};
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Data {
        #[prost(message, tag = "5")]
        Gauge(Gauge),
        #[prost(message, tag = "7")]
        Sum(Sum),
        #[prost(message, tag = "9")]
        Histogram(Histogram),
        #[prost(message, tag = "10")]
        ExponentialHistogram(ExponentialHistogram),
        #[prost(message, tag = "11")]
        Summary(Summary),
    }
}

#[derive(Clone, PartialEq, Message)]
struct Gauge {
    #[prost(message, repeated, tag = "1")]
    data_points: Vec<NumberDataPoint>,
}

#[derive(Clone, PartialEq, Message)]
struct Sum {
    #[prost(message, repeated, tag = "1")]
    data_points: Vec<NumberDataPoint>,
    #[prost(int32, tag = "2")]
    aggregation_temporality: i32,
    #[prost(bool, tag = "3")]
    is_monotonic: bool,
}

#[derive(Clone, PartialEq, Message)]
struct Histogram {
    #[prost(message, repeated, tag = "1")]
    data_points: Vec<HistogramDataPoint>,
    #[prost(int32, tag = "2")]
    aggregation_temporality: i32,
}

#[derive(Clone, PartialEq, Message)]
struct ExponentialHistogram {
    #[prost(message, repeated, tag = "1")]
    data_points: Vec<ExponentialHistogramDataPoint>,
    #[prost(int32, tag = "2")]
    aggregation_temporality: i32,
}

#[derive(Clone, PartialEq, Message)]
struct Summary {
    #[prost(message, repeated, tag = "1")]
    data_points: Vec<SummaryDataPoint>,
}

#[derive(Clone, PartialEq, Message)]
struct NumberDataPoint {
    #[prost(fixed64, tag = "2")]
    start_time_unix_nano: u64,
    #[prost(fixed64, tag = "3")]
    time_unix_nano: u64,
    #[prost(oneof = "number_data_point::Value", tags = "4, 6")]
    value: Option<number_data_point::Value>,
    #[prost(message, repeated, tag = "7")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "8")]
    flags: u32,
}

mod number_data_point {
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    #[allow(clippy::enum_variant_names)]
    pub enum Value {
        #[prost(double, tag = "4")]
        AsDouble(f64),
        #[prost(sfixed64, tag = "6")]
        AsInt(i64),
    }
}

#[derive(Clone, PartialEq, Message)]
struct HistogramDataPoint {
    #[prost(fixed64, tag = "2")]
    start_time_unix_nano: u64,
    #[prost(fixed64, tag = "3")]
    time_unix_nano: u64,
    #[prost(fixed64, tag = "4")]
    count: u64,
    #[prost(double, optional, tag = "5")]
    sum: Option<f64>,
    #[prost(fixed64, repeated, tag = "6")]
    bucket_counts: Vec<u64>,
    #[prost(double, repeated, tag = "7")]
    explicit_bounds: Vec<f64>,
    #[prost(message, repeated, tag = "9")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "10")]
    flags: u32,
    #[prost(double, optional, tag = "11")]
    min: Option<f64>,
    #[prost(double, optional, tag = "12")]
    max: Option<f64>,
}

#[derive(Clone, PartialEq, Message)]
struct ExponentialHistogramDataPoint {
    #[prost(message, repeated, tag = "1")]
    attributes: Vec<KeyValue>,
    #[prost(fixed64, tag = "2")]
    start_time_unix_nano: u64,
    #[prost(fixed64, tag = "3")]
    time_unix_nano: u64,
    #[prost(fixed64, tag = "4")]
    count: u64,
    #[prost(double, optional, tag = "5")]
    sum: Option<f64>,
    #[prost(sint32, tag = "6")]
    scale: i32,
    #[prost(fixed64, tag = "7")]
    zero_count: u64,
    #[prost(uint32, tag = "10")]
    flags: u32,
    #[prost(double, optional, tag = "12")]
    min: Option<f64>,
    #[prost(double, optional, tag = "13")]
    max: Option<f64>,
}

#[derive(Clone, PartialEq, Message)]
struct SummaryDataPoint {
    #[prost(fixed64, tag = "2")]
    start_time_unix_nano: u64,
    #[prost(fixed64, tag = "3")]
    time_unix_nano: u64,
    #[prost(fixed64, tag = "4")]
    count: u64,
    #[prost(double, tag = "5")]
    sum: f64,
    #[prost(message, repeated, tag = "7")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "8")]
    flags: u32,
}

// ---- opentelemetry/proto/logs/v1/logs.proto ----

#[derive(Clone, PartialEq, Message)]
struct ExportLogsServiceRequest {
    #[prost(message, repeated, tag = "1")]
    resource_logs: Vec<ResourceLogs>,
}

#[derive(Clone, PartialEq, Message)]
struct ResourceLogs {
    #[prost(message, optional, tag = "1")]
    resource: Option<Resource>,
    #[prost(message, repeated, tag = "2")]
    scope_logs: Vec<ScopeLogs>,
    #[prost(string, tag = "3")]
    schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
struct ScopeLogs {
    #[prost(message, optional, tag = "1")]
    scope: Option<InstrumentationScope>,
    #[prost(message, repeated, tag = "2")]
    log_records: Vec<LogRecord>,
    #[prost(string, tag = "3")]
    schema_url: String,
}

#[derive(Clone, PartialEq, Message)]
struct LogRecord {
    #[prost(fixed64, tag = "1")]
    time_unix_nano: u64,
    #[prost(int32, tag = "2")]
    severity_number: i32,
    #[prost(string, tag = "3")]
    severity_text: String,
    #[prost(message, optional, tag = "5")]
    body: Option<AnyValue>,
    #[prost(message, repeated, tag = "6")]
    attributes: Vec<KeyValue>,
    #[prost(uint32, tag = "7")]
    dropped_attributes_count: u32,
    #[prost(fixed32, tag = "8")]
    flags: u32,
    #[prost(bytes = "vec", tag = "9")]
    trace_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "10")]
    span_id: Vec<u8>,
    #[prost(fixed64, tag = "11")]
    observed_time_unix_nano: u64,
}

// ---- Conversion to canonical OTLP JSON with fail-closed identity stamping ----

/// Decodes a binary OTLP/HTTP `application/x-protobuf` payload for `signal`,
/// strips any forged `mabox.tenant_id` / `mabox.sandbox_id` / `mabox.node_id`
/// resource attributes, stamps `identity` authoritatively, and returns a
/// canonical single-line OTLP JSON string.
///
/// # Errors
///
/// Returns an error string when `raw_proto` fails protobuf decoding or JSON
/// serialization.
pub fn decode_otlp_protobuf_to_stamped_json_line(
    signal: OtlpSignal,
    raw_proto: &[u8],
    identity: &OtlpVerifiedIdentity,
) -> Result<String, String> {
    let payload = match signal {
        OtlpSignal::Traces => {
            let req = ExportTraceServiceRequest::decode(raw_proto)
                .map_err(|err| format!("invalid OTLP trace protobuf: {err}"))?;
            json!({
                "resourceSpans": req.resource_spans.into_iter().map(|rs| {
                    let mut obj = Map::new();
                    obj.insert("resource".to_owned(), resource_to_json(rs.resource, identity));
                    obj.insert(
                        "scopeSpans".to_owned(),
                        Value::Array(rs.scope_spans.into_iter().map(scope_spans_to_json).collect()),
                    );
                    if !rs.schema_url.is_empty() {
                        obj.insert("schemaUrl".to_owned(), Value::String(rs.schema_url));
                    }
                    Value::Object(obj)
                }).collect::<Vec<_>>()
            })
        }
        OtlpSignal::Metrics => {
            let req = ExportMetricsServiceRequest::decode(raw_proto)
                .map_err(|err| format!("invalid OTLP metrics protobuf: {err}"))?;
            json!({
                "resourceMetrics": req.resource_metrics.into_iter().map(|rm| {
                    let mut obj = Map::new();
                    obj.insert("resource".to_owned(), resource_to_json(rm.resource, identity));
                    obj.insert(
                        "scopeMetrics".to_owned(),
                        Value::Array(rm.scope_metrics.into_iter().map(scope_metrics_to_json).collect()),
                    );
                    if !rm.schema_url.is_empty() {
                        obj.insert("schemaUrl".to_owned(), Value::String(rm.schema_url));
                    }
                    Value::Object(obj)
                }).collect::<Vec<_>>()
            })
        }
        OtlpSignal::Logs => {
            let req = ExportLogsServiceRequest::decode(raw_proto)
                .map_err(|err| format!("invalid OTLP logs protobuf: {err}"))?;
            json!({
                "resourceLogs": req.resource_logs.into_iter().map(|rl| {
                    let mut obj = Map::new();
                    obj.insert("resource".to_owned(), resource_to_json(rl.resource, identity));
                    obj.insert(
                        "scopeLogs".to_owned(),
                        Value::Array(rl.scope_logs.into_iter().map(scope_logs_to_json).collect()),
                    );
                    if !rl.schema_url.is_empty() {
                        obj.insert("schemaUrl".to_owned(), Value::String(rl.schema_url));
                    }
                    Value::Object(obj)
                }).collect::<Vec<_>>()
            })
        }
    };
    serde_json::to_string(&payload).map_err(|err| format!("serialize OTLP JSON failed: {err}"))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn any_value_to_json(val: AnyValue) -> Value {
    match val.value {
        Some(any_value::Value::StringValue(s)) => json!({ "stringValue": s }),
        Some(any_value::Value::BoolValue(b)) => json!({ "boolValue": b }),
        Some(any_value::Value::IntValue(i)) => json!({ "intValue": i.to_string() }),
        Some(any_value::Value::DoubleValue(d)) => json!({ "doubleValue": d }),
        Some(any_value::Value::ArrayValue(arr)) => json!({
            "arrayValue": {
                "values": arr.values.into_iter().map(any_value_to_json).collect::<Vec<_>>()
            }
        }),
        Some(any_value::Value::KvlistValue(kv)) => json!({
            "kvlistValue": {
                "values": kv.values.into_iter().map(kv_to_json).collect::<Vec<_>>()
            }
        }),
        Some(any_value::Value::BytesValue(b)) => json!({ "bytesValue": hex_lower(&b) }),
        None => Value::Object(Map::new()),
    }
}

fn kv_to_json(kv: KeyValue) -> Value {
    let val = kv
        .value
        .map_or_else(|| Value::Object(Map::new()), any_value_to_json);
    json!({
        "key": kv.key,
        "value": val,
    })
}

fn resource_to_json(resource: Option<Resource>, identity: &OtlpVerifiedIdentity) -> Value {
    let mut attrs: Vec<Value> = resource
        .map_or_default(|r| r.attributes)
        .into_iter()
        .filter(|kv| {
            !matches!(
                kv.key.as_str(),
                "mabox.tenant_id" | "mabox.sandbox_id" | "mabox.node_id"
            )
        })
        .map(kv_to_json)
        .collect();
    if let Some(tenant) = &identity.tenant_id {
        attrs.push(json!({ "key": "mabox.tenant_id", "value": { "stringValue": tenant } }));
    }
    if let Some(sandbox) = &identity.sandbox_id {
        attrs.push(json!({ "key": "mabox.sandbox_id", "value": { "stringValue": sandbox } }));
    }
    if let Some(node) = &identity.node_id {
        attrs.push(json!({ "key": "mabox.node_id", "value": { "stringValue": node } }));
    }
    json!({ "attributes": attrs })
}

fn scope_to_json(scope: Option<InstrumentationScope>) -> Value {
    let Some(s) = scope else {
        return Value::Object(Map::new());
    };
    let mut obj = Map::new();
    if !s.name.is_empty() {
        obj.insert("name".to_owned(), Value::String(s.name));
    }
    if !s.version.is_empty() {
        obj.insert("version".to_owned(), Value::String(s.version));
    }
    if !s.attributes.is_empty() {
        obj.insert(
            "attributes".to_owned(),
            Value::Array(s.attributes.into_iter().map(kv_to_json).collect()),
        );
    }
    Value::Object(obj)
}

fn scope_spans_to_json(ss: ScopeSpans) -> Value {
    let mut obj = Map::new();
    obj.insert("scope".to_owned(), scope_to_json(ss.scope));
    obj.insert(
        "spans".to_owned(),
        Value::Array(ss.spans.into_iter().map(span_to_json).collect()),
    );
    if !ss.schema_url.is_empty() {
        obj.insert("schemaUrl".to_owned(), Value::String(ss.schema_url));
    }
    Value::Object(obj)
}

fn span_to_json(span: Span) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "traceId".to_owned(),
        Value::String(hex_lower(&span.trace_id)),
    );
    obj.insert("spanId".to_owned(), Value::String(hex_lower(&span.span_id)));
    if !span.parent_span_id.is_empty() {
        obj.insert(
            "parentSpanId".to_owned(),
            Value::String(hex_lower(&span.parent_span_id)),
        );
    }
    if !span.trace_state.is_empty() {
        obj.insert("traceState".to_owned(), Value::String(span.trace_state));
    }
    obj.insert("name".to_owned(), Value::String(span.name));
    obj.insert("kind".to_owned(), json!(span.kind));
    obj.insert(
        "startTimeUnixNano".to_owned(),
        Value::String(span.start_time_unix_nano.to_string()),
    );
    obj.insert(
        "endTimeUnixNano".to_owned(),
        Value::String(span.end_time_unix_nano.to_string()),
    );
    obj.insert(
        "attributes".to_owned(),
        Value::Array(span.attributes.into_iter().map(kv_to_json).collect()),
    );
    if !span.events.is_empty() {
        obj.insert(
            "events".to_owned(),
            Value::Array(
                span.events
                    .into_iter()
                    .map(|ev| {
                        json!({
                            "timeUnixNano": ev.time_unix_nano.to_string(),
                            "name": ev.name,
                            "attributes": ev.attributes.into_iter().map(kv_to_json).collect::<Vec<_>>(),
                        })
                    })
                    .collect(),
            ),
        );
    }
    if !span.links.is_empty() {
        obj.insert(
            "links".to_owned(),
            Value::Array(
                span.links
                    .into_iter()
                    .map(|lk| {
                        json!({
                            "traceId": hex_lower(&lk.trace_id),
                            "spanId": hex_lower(&lk.span_id),
                            "attributes": lk.attributes.into_iter().map(kv_to_json).collect::<Vec<_>>(),
                        })
                    })
                    .collect(),
            ),
        );
    }
    if let Some(status) = span.status {
        let mut st = Map::new();
        if !status.message.is_empty() {
            st.insert("message".to_owned(), Value::String(status.message));
        }
        st.insert("code".to_owned(), json!(status.code));
        obj.insert("status".to_owned(), Value::Object(st));
    }
    Value::Object(obj)
}

fn scope_metrics_to_json(sm: ScopeMetrics) -> Value {
    let mut obj = Map::new();
    obj.insert("scope".to_owned(), scope_to_json(sm.scope));
    obj.insert(
        "metrics".to_owned(),
        Value::Array(sm.metrics.into_iter().map(metric_to_json).collect()),
    );
    if !sm.schema_url.is_empty() {
        obj.insert("schemaUrl".to_owned(), Value::String(sm.schema_url));
    }
    Value::Object(obj)
}

fn number_dp_to_json(dp: NumberDataPoint) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "attributes".to_owned(),
        Value::Array(dp.attributes.into_iter().map(kv_to_json).collect()),
    );
    if dp.start_time_unix_nano > 0 {
        obj.insert(
            "startTimeUnixNano".to_owned(),
            Value::String(dp.start_time_unix_nano.to_string()),
        );
    }
    obj.insert(
        "timeUnixNano".to_owned(),
        Value::String(dp.time_unix_nano.to_string()),
    );
    match dp.value {
        Some(number_data_point::Value::AsDouble(d)) => {
            obj.insert("asDouble".to_owned(), json!(d));
        }
        Some(number_data_point::Value::AsInt(i)) => {
            obj.insert("asInt".to_owned(), Value::String(i.to_string()));
        }
        None => {}
    }
    Value::Object(obj)
}

fn hist_dp_to_json(dp: HistogramDataPoint) -> Value {
    let mut obj = Map::new();
    obj.insert(
        "attributes".to_owned(),
        Value::Array(dp.attributes.into_iter().map(kv_to_json).collect()),
    );
    if dp.start_time_unix_nano > 0 {
        obj.insert(
            "startTimeUnixNano".to_owned(),
            Value::String(dp.start_time_unix_nano.to_string()),
        );
    }
    obj.insert(
        "timeUnixNano".to_owned(),
        Value::String(dp.time_unix_nano.to_string()),
    );
    obj.insert("count".to_owned(), Value::String(dp.count.to_string()));
    if let Some(sum) = dp.sum {
        obj.insert("sum".to_owned(), json!(sum));
    }
    obj.insert(
        "bucketCounts".to_owned(),
        Value::Array(
            dp.bucket_counts
                .into_iter()
                .map(|c| Value::String(c.to_string()))
                .collect(),
        ),
    );
    obj.insert("explicitBounds".to_owned(), json!(dp.explicit_bounds));
    if let Some(min) = dp.min {
        obj.insert("min".to_owned(), json!(min));
    }
    if let Some(max) = dp.max {
        obj.insert("max".to_owned(), json!(max));
    }
    Value::Object(obj)
}

fn metric_to_json(metric: Metric) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_owned(), Value::String(metric.name));
    if !metric.description.is_empty() {
        obj.insert("description".to_owned(), Value::String(metric.description));
    }
    if !metric.unit.is_empty() {
        obj.insert("unit".to_owned(), Value::String(metric.unit));
    }
    match metric.data {
        Some(metric_data::Data::Gauge(g)) => {
            obj.insert(
                "gauge".to_owned(),
                json!({
                    "dataPoints": g.data_points.into_iter().map(number_dp_to_json).collect::<Vec<_>>()
                }),
            );
        }
        Some(metric_data::Data::Sum(s)) => {
            obj.insert(
                "sum".to_owned(),
                json!({
                    "aggregationTemporality": s.aggregation_temporality,
                    "isMonotonic": s.is_monotonic,
                    "dataPoints": s.data_points.into_iter().map(number_dp_to_json).collect::<Vec<_>>()
                }),
            );
        }
        Some(metric_data::Data::Histogram(h)) => {
            obj.insert(
                "histogram".to_owned(),
                json!({
                    "aggregationTemporality": h.aggregation_temporality,
                    "dataPoints": h.data_points.into_iter().map(hist_dp_to_json).collect::<Vec<_>>()
                }),
            );
        }
        Some(metric_data::Data::ExponentialHistogram(eh)) => {
            obj.insert(
                "exponentialHistogram".to_owned(),
                json!({
                    "aggregationTemporality": eh.aggregation_temporality,
                    "dataPoints": eh.data_points.into_iter().map(|dp| json!({
                        "attributes": dp.attributes.into_iter().map(kv_to_json).collect::<Vec<_>>(),
                        "timeUnixNano": dp.time_unix_nano.to_string(),
                        "count": dp.count.to_string(),
                        "sum": dp.sum,
                        "scale": dp.scale,
                        "zeroCount": dp.zero_count.to_string(),
                    })).collect::<Vec<_>>()
                }),
            );
        }
        Some(metric_data::Data::Summary(s)) => {
            obj.insert(
                "summary".to_owned(),
                json!({
                    "dataPoints": s.data_points.into_iter().map(|dp| json!({
                        "attributes": dp.attributes.into_iter().map(kv_to_json).collect::<Vec<_>>(),
                        "timeUnixNano": dp.time_unix_nano.to_string(),
                        "count": dp.count.to_string(),
                        "sum": dp.sum,
                    })).collect::<Vec<_>>()
                }),
            );
        }
        None => {}
    }
    Value::Object(obj)
}

fn scope_logs_to_json(sl: ScopeLogs) -> Value {
    let mut obj = Map::new();
    obj.insert("scope".to_owned(), scope_to_json(sl.scope));
    obj.insert(
        "logRecords".to_owned(),
        Value::Array(sl.log_records.into_iter().map(log_record_to_json).collect()),
    );
    if !sl.schema_url.is_empty() {
        obj.insert("schemaUrl".to_owned(), Value::String(sl.schema_url));
    }
    Value::Object(obj)
}

fn log_record_to_json(lr: LogRecord) -> Value {
    let mut obj = Map::new();
    if lr.time_unix_nano > 0 {
        obj.insert(
            "timeUnixNano".to_owned(),
            Value::String(lr.time_unix_nano.to_string()),
        );
    }
    if lr.observed_time_unix_nano > 0 {
        obj.insert(
            "observedTimeUnixNano".to_owned(),
            Value::String(lr.observed_time_unix_nano.to_string()),
        );
    }
    if lr.severity_number != 0 {
        obj.insert("severityNumber".to_owned(), json!(lr.severity_number));
    }
    if !lr.severity_text.is_empty() {
        obj.insert("severityText".to_owned(), Value::String(lr.severity_text));
    }
    if let Some(body) = lr.body {
        obj.insert("body".to_owned(), any_value_to_json(body));
    }
    obj.insert(
        "attributes".to_owned(),
        Value::Array(lr.attributes.into_iter().map(kv_to_json).collect()),
    );
    if !lr.trace_id.is_empty() {
        obj.insert("traceId".to_owned(), Value::String(hex_lower(&lr.trace_id)));
    }
    if !lr.span_id.is_empty() {
        obj.insert("spanId".to_owned(), Value::String(hex_lower(&lr.span_id)));
    }
    Value::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn otlp_protobuf_trace_metric_log_decode_and_strip_spoofed_tenant() {
        let id = OtlpVerifiedIdentity {
            tenant_id: Some("tenant-real".to_owned()),
            sandbox_id: Some("sb-proto-1".to_owned()),
            node_id: Some("node-ewr".to_owned()),
        };

        let trace_req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![
                        KeyValue {
                            key: "mabox.tenant_id".to_owned(),
                            value: Some(AnyValue {
                                value: Some(any_value::Value::StringValue("SPOOFED".to_owned())),
                            }),
                        },
                        KeyValue {
                            key: "service.name".to_owned(),
                            value: Some(AnyValue {
                                value: Some(any_value::Value::StringValue(
                                    "python-agent".to_owned(),
                                )),
                            }),
                        },
                    ],
                    dropped_attributes_count: 0,
                }),
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "python-app".to_owned(),
                        version: "1.0.0".to_owned(),
                        attributes: Vec::new(),
                        dropped_attributes_count: 0,
                    }),
                    spans: vec![Span {
                        trace_id: vec![0xab; 16],
                        span_id: vec![0xcd; 8],
                        trace_state: String::new(),
                        parent_span_id: Vec::new(),
                        name: "python-inference-step".to_owned(),
                        kind: 1,
                        start_time_unix_nano: 1_000_000,
                        end_time_unix_nano: 2_500_000,
                        attributes: vec![KeyValue {
                            key: "model".to_owned(),
                            value: Some(AnyValue {
                                value: Some(any_value::Value::StringValue("llama".to_owned())),
                            }),
                        }],
                        dropped_attributes_count: 0,
                        events: Vec::new(),
                        dropped_events_count: 0,
                        links: Vec::new(),
                        dropped_links_count: 0,
                        status: Some(SpanStatus {
                            message: String::new(),
                            code: 1,
                        }),
                        flags: 0,
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };

        let wire = trace_req.encode_to_vec();
        let line = decode_otlp_protobuf_to_stamped_json_line(OtlpSignal::Traces, &wire, &id)
            .expect("decode trace protobuf");
        assert!(line.contains("\"python-inference-step\""));
        assert!(line.contains("\"tenant-real\""));
        assert!(line.contains("\"sb-proto-1\""));
        assert!(!line.contains("\"SPOOFED\""));
        let parsed: Value = serde_json::from_str(&line).expect("valid json");
        assert_eq!(
            parsed["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["traceId"],
            "ab".repeat(16)
        );

        let metric_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: None,
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![Metric {
                        name: "py_tokens_total".to_owned(),
                        description: String::new(),
                        unit: "1".to_owned(),
                        data: Some(metric_data::Data::Sum(Sum {
                            data_points: vec![NumberDataPoint {
                                start_time_unix_nano: 10,
                                time_unix_nano: 20,
                                value: Some(number_data_point::Value::AsInt(42)),
                                attributes: Vec::new(),
                                flags: 0,
                            }],
                            aggregation_temporality: 2,
                            is_monotonic: true,
                        })),
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let m_line = decode_otlp_protobuf_to_stamped_json_line(
            OtlpSignal::Metrics,
            &metric_req.encode_to_vec(),
            &id,
        )
        .expect("decode metric protobuf");
        assert!(m_line.contains("\"py_tokens_total\""));
        assert!(m_line.contains("\"42\""));

        let log_req = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: None,
                scope_logs: vec![ScopeLogs {
                    scope: None,
                    log_records: vec![LogRecord {
                        time_unix_nano: 99,
                        severity_number: 9,
                        severity_text: "INFO".to_owned(),
                        body: Some(AnyValue {
                            value: Some(any_value::Value::StringValue(
                                "hello proto log".to_owned(),
                            )),
                        }),
                        attributes: Vec::new(),
                        dropped_attributes_count: 0,
                        flags: 0,
                        trace_id: Vec::new(),
                        span_id: Vec::new(),
                        observed_time_unix_nano: 100,
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let l_line = decode_otlp_protobuf_to_stamped_json_line(
            OtlpSignal::Logs,
            &log_req.encode_to_vec(),
            &id,
        )
        .expect("decode log protobuf");
        assert!(l_line.contains("\"hello proto log\""));
    }
}
