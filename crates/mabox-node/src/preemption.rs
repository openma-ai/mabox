//! Cloud-agnostic Spot / preemption and rebalance recommendation probes.
//!
//! Supports pluggable host-level preemption signals without locking Mabox to any
//! single cloud provider:
//! - **File trigger** (`MABOX_PREEMPTING_FILE`) for bare-metal hosts, Kubernetes
//!   node termination handlers, Nomad, or chaos testing.
//! - **GCP Metadata Server** (`/computeMetadata/v1/instance/preempted`).
//! - **AWS EC2 `IMDSv2`** (`/latest/api/token` + `/latest/meta-data/spot/instance-action`
//!   + `/latest/meta-data/events/recommendations/rebalance`).
//! - **Azure IMDS Scheduled Events** (`/metadata/scheduledevents?api-version=2020-07-01`).
//! - **Generic HTTP webhook probe** (`MABOX_PREEMPTION_HTTP_URL`) for any other
//!   cloud or bare-metal orchestrator (Vultr, Hetzner, Equinix Metal, custom).

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub use mabox_core::fsm::node::PreemptionSeverity;
use mabox_core::fsm::node::{
    PreemptionLatchState, PreemptionObservationOutcome, PreemptionPollPlan,
};
use serde_json::Value;

/// Default network metadata polling interval.
pub const DEFAULT_PREEMPTION_PROBE_INTERVAL: Duration = Duration::from_secs(2);
/// Default link-local cloud metadata server address (`169.254.169.254:80`).
pub const DEFAULT_CLOUD_METADATA_ADDR: &str = "169.254.169.254:80";
/// Default TCP connect/read/write timeout for metadata & webhook probes.
pub const DEFAULT_PREEMPTION_HTTP_TIMEOUT: Duration = Duration::from_millis(200);
/// Default AWS `IMDSv2` session token TTL in seconds (6 hours).
const AWS_IMDSV2_TOKEN_TTL_SECS: u64 = 21_600;
/// Refresh cached AWS `IMDSv2` session token this long before TTL expiry.
const AWS_IMDSV2_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Detected host preemption notice with provenance for structured logging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreemptionNotice {
    pub severity: PreemptionSeverity,
    pub provider: &'static str,
    pub detail: String,
}

/// Cloud-agnostic host preemption signal source.
pub trait PreemptionProbeSource: Send + fmt::Debug {
    /// Short provider identifier (`"file"`, `"gcp"`, `"aws"`, `"azure"`, `"http"`).
    fn name(&self) -> &'static str;

    /// Returns `true` for fast local checks (such as files) that do not require
    /// network throttling between calls.
    fn is_local(&self) -> bool {
        false
    }

    /// Polls this source for a preemption or rebalance signal.
    fn poll(&mut self) -> Option<PreemptionNotice>;
}

/// Local file-based preemption trigger (`MABOX_PREEMPTING_FILE`).
///
/// Recognizes:
/// - `1` / `true` / `yes` / `preempted` / `imminent` -> [`PreemptionSeverity::Imminent`]
/// - `rebalance` / `warning` / `draining` / `rebalance_recommended` ->
///   [`PreemptionSeverity::RebalanceRecommended`]
#[derive(Clone, Debug)]
pub struct FilePreemptionProbe {
    path: PathBuf,
}

impl FilePreemptionProbe {
    /// Creates a file-backed preemption probe watching `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl PreemptionProbeSource for FilePreemptionProbe {
    fn name(&self) -> &'static str {
        "file"
    }

    fn is_local(&self) -> bool {
        true
    }

    fn poll(&mut self) -> Option<PreemptionNotice> {
        let raw = std::fs::read_to_string(&self.path).ok()?;
        let severity = parse_plain_preemption_text(&raw);
        severity.is_active().then(|| PreemptionNotice {
            severity,
            provider: self.name(),
            detail: format!("file {} = {:?}", self.path.display(), raw.trim()),
        })
    }
}

/// Google Compute Engine Spot/Preemptible metadata server probe.
#[derive(Clone, Debug)]
pub struct GcpMetadataPreemptionProbe {
    addr: SocketAddr,
    timeout: Duration,
}

impl GcpMetadataPreemptionProbe {
    /// Creates a GCP probe targeting `169.254.169.254:80`.
    #[must_use]
    pub fn default_metadata() -> Self {
        Self {
            addr: parse_default_metadata_addr(),
            timeout: DEFAULT_PREEMPTION_HTTP_TIMEOUT,
        }
    }

    /// Creates a GCP probe targeting an explicit socket address (for testing or proxies).
    #[must_use]
    pub const fn with_addr(addr: SocketAddr, timeout: Duration) -> Self {
        Self { addr, timeout }
    }
}

impl PreemptionProbeSource for GcpMetadataPreemptionProbe {
    fn name(&self) -> &'static str {
        "gcp"
    }

    fn poll(&mut self) -> Option<PreemptionNotice> {
        let (status, body) = http_request(
            self.addr,
            self.timeout,
            "GET",
            "/computeMetadata/v1/instance/preempted",
            "metadata.google.internal",
            &[("Metadata-Flavor", "Google")],
        )?;
        if status == 200
            && std::str::from_utf8(&body).is_ok_and(|text| text.trim().eq_ignore_ascii_case("true"))
        {
            Some(PreemptionNotice {
                severity: PreemptionSeverity::Imminent,
                provider: self.name(),
                detail: "GCP metadata instance/preempted=TRUE".to_owned(),
            })
        } else {
            None
        }
    }
}

/// AWS EC2 `IMDSv2` Spot interruption & Rebalance Recommendation probe.
///
/// Uses `IMDSv2` session tokens exclusively (`PUT /latest/api/token`), checking
/// `/latest/meta-data/spot/instance-action` (`Imminent`, 2-minute notice) and
/// optionally `/latest/meta-data/events/recommendations/rebalance`
/// (`RebalanceRecommended`, early signal).
#[derive(Clone, Debug)]
pub struct AwsImdsPreemptionProbe {
    addr: SocketAddr,
    timeout: Duration,
    rebalance_enabled: bool,
    cached_token: Option<(String, Instant)>,
}

impl AwsImdsPreemptionProbe {
    /// Creates an AWS `IMDSv2` probe targeting `169.254.169.254:80`.
    #[must_use]
    pub fn default_metadata(rebalance_enabled: bool) -> Self {
        Self {
            addr: parse_default_metadata_addr(),
            timeout: DEFAULT_PREEMPTION_HTTP_TIMEOUT,
            rebalance_enabled,
            cached_token: None,
        }
    }

    /// Creates an AWS `IMDSv2` probe targeting an explicit socket address.
    #[must_use]
    pub const fn with_addr(addr: SocketAddr, timeout: Duration, rebalance_enabled: bool) -> Self {
        Self {
            addr,
            timeout,
            rebalance_enabled,
            cached_token: None,
        }
    }

    fn session_token(&mut self) -> Option<String> {
        let now = Instant::now();
        if let Some((token, expires_at)) = &self.cached_token
            && now < *expires_at
        {
            return Some(token.clone());
        }
        let ttl_header = AWS_IMDSV2_TOKEN_TTL_SECS.to_string();
        let (status, body) = http_request(
            self.addr,
            self.timeout,
            "PUT",
            "/latest/api/token",
            "169.254.169.254",
            &[
                ("X-aws-ec2-metadata-token-ttl-seconds", ttl_header.as_str()),
                ("Content-Length", "0"),
            ],
        )?;
        if status != 200 {
            self.cached_token = None;
            return None;
        }
        let token = std::str::from_utf8(&body).ok()?.trim().to_owned();
        if token.is_empty() {
            self.cached_token = None;
            return None;
        }
        let valid_for = Duration::from_secs(AWS_IMDSV2_TOKEN_TTL_SECS)
            .saturating_sub(AWS_IMDSV2_REFRESH_MARGIN);
        self.cached_token = Some((token.clone(), now + valid_for));
        Some(token)
    }

    fn get_with_token(&mut self, path: &str) -> Option<(u16, Vec<u8>)> {
        let token = self.session_token()?;
        let response = http_request(
            self.addr,
            self.timeout,
            "GET",
            path,
            "169.254.169.254",
            &[("X-aws-ec2-metadata-token", token.as_str())],
        )?;
        if response.0 == 401 {
            // Token expired or invalidated; clear cache and retry once immediately.
            self.cached_token = None;
            let refreshed = self.session_token()?;
            return http_request(
                self.addr,
                self.timeout,
                "GET",
                path,
                "169.254.169.254",
                &[("X-aws-ec2-metadata-token", refreshed.as_str())],
            );
        }
        Some(response)
    }
}

impl PreemptionProbeSource for AwsImdsPreemptionProbe {
    fn name(&self) -> &'static str {
        "aws"
    }

    fn poll(&mut self) -> Option<PreemptionNotice> {
        if let Some((status, body)) = self.get_with_token("/latest/meta-data/spot/instance-action")
            && status == 200
        {
            let text = String::from_utf8_lossy(&body).trim().to_owned();
            if !text.is_empty() {
                return Some(PreemptionNotice {
                    severity: PreemptionSeverity::Imminent,
                    provider: self.name(),
                    detail: format!("AWS IMDSv2 spot/instance-action: {text}"),
                });
            }
        }
        if self.rebalance_enabled
            && let Some((status, body)) =
                self.get_with_token("/latest/meta-data/events/recommendations/rebalance")
            && status == 200
        {
            let text = String::from_utf8_lossy(&body).trim().to_owned();
            if !text.is_empty() {
                return Some(PreemptionNotice {
                    severity: PreemptionSeverity::RebalanceRecommended,
                    provider: self.name(),
                    detail: format!("AWS IMDSv2 rebalance recommendation: {text}"),
                });
            }
        }
        None
    }
}

/// Azure Instance Metadata Service (IMDS) Scheduled Events preemption probe.
#[derive(Clone, Debug)]
pub struct AzureImdsPreemptionProbe {
    addr: SocketAddr,
    timeout: Duration,
}

impl AzureImdsPreemptionProbe {
    /// Creates an Azure IMDS probe targeting `169.254.169.254:80`.
    #[must_use]
    pub fn default_metadata() -> Self {
        Self {
            addr: parse_default_metadata_addr(),
            timeout: DEFAULT_PREEMPTION_HTTP_TIMEOUT,
        }
    }

    /// Creates an Azure IMDS probe targeting an explicit socket address.
    #[must_use]
    pub const fn with_addr(addr: SocketAddr, timeout: Duration) -> Self {
        Self { addr, timeout }
    }
}

impl PreemptionProbeSource for AzureImdsPreemptionProbe {
    fn name(&self) -> &'static str {
        "azure"
    }

    fn poll(&mut self) -> Option<PreemptionNotice> {
        let (status, body) = http_request(
            self.addr,
            self.timeout,
            "GET",
            "/metadata/scheduledevents?api-version=2020-07-01",
            "169.254.169.254",
            &[("Metadata", "true")],
        )?;
        if status != 200 {
            return None;
        }
        let parsed: Value = serde_json::from_slice(&body).ok()?;
        let events = parsed.get("Events")?.as_array()?;
        let mut best: Option<PreemptionNotice> = None;
        for event in events {
            let event_status = event
                .get("EventStatus")
                .and_then(Value::as_str)
                .unwrap_or("");
            if event_status.eq_ignore_ascii_case("complete") {
                continue;
            }
            let event_type = event.get("EventType").and_then(Value::as_str).unwrap_or("");
            let severity = if event_type.eq_ignore_ascii_case("preempt")
                || event_type.eq_ignore_ascii_case("terminate")
            {
                PreemptionSeverity::Imminent
            } else if event_type.eq_ignore_ascii_case("redeploy") {
                PreemptionSeverity::RebalanceRecommended
            } else {
                continue;
            };
            let notice = PreemptionNotice {
                severity,
                provider: self.name(),
                detail: format!("Azure IMDS ScheduledEvent EventType={event_type}"),
            };
            if best
                .as_ref()
                .is_none_or(|prev| notice.severity > prev.severity)
            {
                best = Some(notice);
            }
        }
        best
    }
}

/// Generic HTTP preemption/drain probe for any cloud or bare-metal orchestrator.
///
/// Accepts plain `http://host[:port]/path[?query]` URLs and interprets HTTP 200
/// JSON payloads (`{"preempting": true}`, `{"rebalance": true}`,
/// `{"severity": "imminent" | "rebalance"}`, `{"action": "terminate"}`) or plain
/// text (`true` / `1` / `preempted` / `rebalance`).
#[derive(Clone, Debug)]
pub struct HttpWebhookPreemptionProbe {
    host_header: String,
    connect_target: String,
    path: String,
    extra_header: Option<(String, String)>,
    timeout: Duration,
}

impl HttpWebhookPreemptionProbe {
    /// Parses an `http://host[:port][/path]` URL into a generic HTTP probe.
    ///
    /// Returns `None` if `url` is not a valid `http://` URL.
    #[must_use]
    pub fn from_url(
        url: &str,
        extra_header: Option<(String, String)>,
        timeout: Duration,
    ) -> Option<Self> {
        let stripped = url.trim().strip_prefix("http://")?;
        let (authority, path) = match stripped.find('/') {
            Some(idx) => (&stripped[..idx], &stripped[idx..]),
            None => (stripped, "/"),
        };
        if authority.is_empty() {
            return None;
        }
        let connect_target = if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        Some(Self {
            host_header: authority.to_owned(),
            connect_target,
            path: path.to_owned(),
            extra_header,
            timeout,
        })
    }
}

impl PreemptionProbeSource for HttpWebhookPreemptionProbe {
    fn name(&self) -> &'static str {
        "http"
    }

    fn poll(&mut self) -> Option<PreemptionNotice> {
        let addr = self.connect_target.to_socket_addrs().ok()?.next()?;
        let headers: Vec<(&str, &str)> = self
            .extra_header
            .as_ref()
            .map_or_default(|(k, v)| vec![(k.as_str(), v.as_str())]);
        let (status, body) = http_request(
            addr,
            self.timeout,
            "GET",
            &self.path,
            &self.host_header,
            &headers,
        )?;
        if status != 200 {
            return None;
        }
        let text = std::str::from_utf8(&body).ok()?.trim();
        let severity = parse_http_preemption_body(text);
        severity.is_active().then(|| PreemptionNotice {
            severity,
            provider: self.name(),
            detail: format!("HTTP webhook {} -> {}", self.path, truncate_detail(text)),
        })
    }
}

/// Ordered chain of cloud-agnostic preemption probes with monotonic latching.
///
/// Local probes (such as [`FilePreemptionProbe`]) are checked on every poll so
/// operator/test triggers take effect immediately, while network metadata probes
/// are throttled to `poll_interval`. Once [`PreemptionSeverity::Imminent`]
/// is observed, the chain latches permanently without issuing further metadata
/// requests. When [`PreemptionSeverity::RebalanceRecommended`] is observed, the
/// chain reports active preemption and keeps polling so it can still escalate to
/// [`PreemptionSeverity::Imminent`].
#[derive(Debug)]
pub struct PreemptionProbeChain {
    probes: Vec<Box<dyn PreemptionProbeSource>>,
    epoch: Instant,
    /// Authoritative pure Sans-I/O monotonic latching & network-throttle FSM
    /// (`mabox_core::fsm::node::PreemptionLatchFsm`).
    latch: PreemptionLatchState,
    latched_notice: Option<PreemptionNotice>,
}

impl PreemptionProbeChain {
    /// Builds a probe chain from explicit probe sources and network polling interval.
    #[must_use]
    pub fn new(probes: Vec<Box<dyn PreemptionProbeSource>>, poll_interval: Duration) -> Self {
        let raw_ms = u64::try_from(poll_interval.as_millis()).unwrap_or(u64::MAX);
        let poll_interval_ms = if poll_interval.is_zero() {
            0
        } else {
            raw_ms.max(1)
        };
        Self {
            probes,
            epoch: Instant::now(),
            latch: PreemptionLatchState::new(poll_interval_ms),
            latched_notice: None,
        }
    }

    /// Builds a cloud-agnostic probe chain from process environment variables.
    ///
    /// Environment variables:
    /// - `MABOX_PREEMPTION_PROBES`: optional comma-separated list of `file`,
    ///   `gcp`, `aws`, `azure`, `http`, `none`, or `auto`.
    /// - `MABOX_PREEMPTING_FILE`: path watched by the `file` probe.
    /// - `MABOX_GCP_PREEMPTION_PROBE`: legacy boolean toggle for `gcp`.
    /// - `MABOX_AWS_PREEMPTION_PROBE`: boolean toggle for `aws` (`IMDSv2`).
    /// - `MABOX_AWS_REBALANCE_RECOMMENDATION`: boolean toggle for AWS early
    ///   rebalance recommendations (default `true`).
    /// - `MABOX_AZURE_PREEMPTION_PROBE`: boolean toggle for `azure`.
    /// - `MABOX_PREEMPTION_HTTP_URL`: generic HTTP probe endpoint (`http://...`).
    /// - `MABOX_PREEMPTION_HTTP_HEADER`: optional `Header-Name: value` header for
    ///   the generic HTTP probe.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Builds a probe chain from an arbitrary key lookup closure (for unit tests).
    #[must_use]
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let file_path = lookup("MABOX_PREEMPTING_FILE")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let http_url = lookup("MABOX_PREEMPTION_HTTP_URL")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let http_header = lookup("MABOX_PREEMPTION_HTTP_HEADER").and_then(|raw| {
            let (name, value) = raw.split_once(':')?;
            let name = name.trim();
            let value = value.trim();
            (!name.is_empty()).then(|| (name.to_owned(), value.to_owned()))
        });
        let aws_rebalance =
            lookup("MABOX_AWS_REBALANCE_RECOMMENDATION").is_none_or(|raw| !parse_env_false(&raw));

        let mut probes: Vec<Box<dyn PreemptionProbeSource>> = Vec::new();
        let explicit_list = lookup("MABOX_PREEMPTION_PROBES")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());

        if let Some(list) = explicit_list {
            let mut seen = Vec::new();
            for token in list.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                if token.is_empty() || token == "none" {
                    continue;
                }
                if token == "auto" {
                    push_unique_probe(
                        &mut probes,
                        &mut seen,
                        "file",
                        file_path.as_ref(),
                        http_url.as_deref(),
                        http_header.as_ref(),
                        aws_rebalance,
                    );
                    push_unique_probe(
                        &mut probes,
                        &mut seen,
                        "http",
                        file_path.as_ref(),
                        http_url.as_deref(),
                        http_header.as_ref(),
                        aws_rebalance,
                    );
                    for cloud in ["gcp", "aws", "azure"] {
                        push_unique_probe(
                            &mut probes,
                            &mut seen,
                            cloud,
                            file_path.as_ref(),
                            http_url.as_deref(),
                            http_header.as_ref(),
                            aws_rebalance,
                        );
                    }
                    continue;
                }
                push_unique_probe(
                    &mut probes,
                    &mut seen,
                    &token,
                    file_path.as_ref(),
                    http_url.as_deref(),
                    http_header.as_ref(),
                    aws_rebalance,
                );
            }
        } else {
            if let Some(path) = file_path {
                probes.push(Box::new(FilePreemptionProbe::new(path)));
            }
            if let Some(url) = http_url
                && let Some(probe) = HttpWebhookPreemptionProbe::from_url(
                    &url,
                    http_header,
                    DEFAULT_PREEMPTION_HTTP_TIMEOUT,
                )
            {
                probes.push(Box::new(probe));
            }
            if lookup("MABOX_GCP_PREEMPTION_PROBE").is_some_and(|v| parse_env_true(&v)) {
                probes.push(Box::new(GcpMetadataPreemptionProbe::default_metadata()));
            }
            if lookup("MABOX_AWS_PREEMPTION_PROBE").is_some_and(|v| parse_env_true(&v)) {
                probes.push(Box::new(AwsImdsPreemptionProbe::default_metadata(
                    aws_rebalance,
                )));
            }
            if lookup("MABOX_AZURE_PREEMPTION_PROBE").is_some_and(|v| parse_env_true(&v)) {
                probes.push(Box::new(AzureImdsPreemptionProbe::default_metadata()));
            }
        }

        Self::new(probes, DEFAULT_PREEMPTION_PROBE_INTERVAL)
    }

    /// Returns the configured probe provider names in evaluation order.
    #[must_use]
    pub fn probe_names(&self) -> Vec<&'static str> {
        self.probes.iter().map(|probe| probe.name()).collect()
    }

    /// Polls configured probes and returns the highest latched [`PreemptionNotice`].
    pub fn poll_notice(&mut self) -> Option<PreemptionNotice> {
        let now_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        let plan = self.latch.plan_poll(now_ms);
        if plan == PreemptionPollPlan::SkipAllLatchedImminent {
            return self.latched_notice.clone();
        }

        let allow_network = plan.allows_network();
        let mut polled_network = false;

        for probe in &mut self.probes {
            if !probe.is_local() {
                if !allow_network {
                    continue;
                }
                polled_network = true;
            }
            if let Some(notice) = probe.poll() {
                match self.latch.observe_signal(notice.severity) {
                    PreemptionObservationOutcome::Ignored => {}
                    PreemptionObservationOutcome::EscalatedContinueSweep => {
                        self.latched_notice = Some(notice);
                    }
                    PreemptionObservationOutcome::EscalatedImminentStopSweep => {
                        self.latched_notice = Some(notice);
                        break;
                    }
                }
            }
        }

        if polled_network {
            let done_ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.latch.complete_network_sweep(done_ms);
        }

        self.latched_notice.clone()
    }

    /// Returns `true` when any probe has signaled rebalance recommendation or
    /// imminent preemption.
    pub fn is_preempting(&mut self) -> bool {
        self.poll_notice()
            .is_some_and(|notice| notice.severity.is_active())
    }
}

fn push_unique_probe(
    probes: &mut Vec<Box<dyn PreemptionProbeSource>>,
    seen: &mut Vec<&'static str>,
    kind: &str,
    file_path: Option<&PathBuf>,
    http_url: Option<&str>,
    http_header: Option<&(String, String)>,
    aws_rebalance: bool,
) {
    match kind {
        "file" => {
            if !seen.contains(&"file")
                && let Some(path) = file_path
            {
                seen.push("file");
                probes.push(Box::new(FilePreemptionProbe::new(path.clone())));
            }
        }
        "gcp" => {
            if !seen.contains(&"gcp") {
                seen.push("gcp");
                probes.push(Box::new(GcpMetadataPreemptionProbe::default_metadata()));
            }
        }
        "aws" => {
            if !seen.contains(&"aws") {
                seen.push("aws");
                probes.push(Box::new(AwsImdsPreemptionProbe::default_metadata(
                    aws_rebalance,
                )));
            }
        }
        "azure" => {
            if !seen.contains(&"azure") {
                seen.push("azure");
                probes.push(Box::new(AzureImdsPreemptionProbe::default_metadata()));
            }
        }
        "http" => {
            if !seen.contains(&"http")
                && let Some(url) = http_url
                && let Some(probe) = HttpWebhookPreemptionProbe::from_url(
                    url,
                    http_header.cloned(),
                    DEFAULT_PREEMPTION_HTTP_TIMEOUT,
                )
            {
                seen.push("http");
                probes.push(Box::new(probe));
            }
        }
        _ => {}
    }
}

fn parse_env_true(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_env_false(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn parse_plain_preemption_text(raw: &str) -> PreemptionSeverity {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "preempted" | "imminent" | "terminate" => {
            PreemptionSeverity::Imminent
        }
        "rebalance" | "warning" | "draining" | "rebalance_recommended" => {
            PreemptionSeverity::RebalanceRecommended
        }
        _ => PreemptionSeverity::None,
    }
}

fn parse_http_preemption_body(text: &str) -> PreemptionSeverity {
    if text.starts_with('{')
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text)
    {
        if map.get("preempting").and_then(Value::as_bool) == Some(true)
            || map.get("imminent").and_then(Value::as_bool) == Some(true)
        {
            return PreemptionSeverity::Imminent;
        }
        if let Some(sev) = map.get("severity").and_then(Value::as_str) {
            let parsed = parse_plain_preemption_text(sev);
            if parsed.is_active() {
                return parsed;
            }
        }
        if let Some(action) = map.get("action").and_then(Value::as_str) {
            let lower = action.trim().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "terminate" | "stop" | "hibernate" | "preempt"
            ) {
                return PreemptionSeverity::Imminent;
            }
            if matches!(lower.as_str(), "rebalance" | "drain") {
                return PreemptionSeverity::RebalanceRecommended;
            }
        }
        if map.get("rebalance").and_then(Value::as_bool) == Some(true)
            || map.get("draining").and_then(Value::as_bool) == Some(true)
        {
            return PreemptionSeverity::RebalanceRecommended;
        }
        return PreemptionSeverity::None;
    }
    parse_plain_preemption_text(text)
}

fn truncate_detail(text: &str) -> String {
    const MAX_LEN: usize = 120;
    if text.len() <= MAX_LEN {
        text.to_owned()
    } else {
        let end = text.floor_char_boundary(MAX_LEN);
        format!("{}...", &text[..end])
    }
}

fn parse_default_metadata_addr() -> SocketAddr {
    DEFAULT_CLOUD_METADATA_ADDR
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([169, 254, 169, 254], 80)))
}

/// Probes cloud instance metadata endpoints (AWS `IMDSv2`, GCP Metadata Server,
/// Azure IMDS) at `addr` with a short bounded `timeout` to auto-detect the
/// host's cloud availability zone (Issue #85 Phase 0).
#[must_use]
pub fn detect_availability_zone_from_metadata(
    addr: SocketAddr,
    timeout: Duration,
) -> Option<String> {
    // 1. AWS EC2 IMDSv2 (`/latest/api/token` -> `/latest/meta-data/placement/availability-zone`).
    if let Some((200, token_bytes)) = http_request(
        addr,
        timeout,
        "PUT",
        "/latest/api/token",
        "169.254.169.254",
        &[("X-aws-ec2-metadata-token-ttl-seconds", "60")],
    ) && let Ok(token) = std::str::from_utf8(&token_bytes)
    {
        let token = token.trim();
        if !token.is_empty()
            && let Some((200, body)) = http_request(
                addr,
                timeout,
                "GET",
                "/latest/meta-data/placement/availability-zone",
                "169.254.169.254",
                &[("X-aws-ec2-metadata-token", token)],
            )
            && let Ok(text) = std::str::from_utf8(&body)
            && let Some(az) = mabox_control::normalize_availability_zone(Some(text.to_owned()))
        {
            return Some(az);
        }
    }

    // 2. GCP Metadata Server (`/computeMetadata/v1/instance/zone` -> `projects/<num>/zones/<zone>`).
    if let Some((200, body)) = http_request(
        addr,
        timeout,
        "GET",
        "/computeMetadata/v1/instance/zone",
        "metadata.google.internal",
        &[("Metadata-Flavor", "Google")],
    ) && let Ok(text) = std::str::from_utf8(&body)
    {
        let last_segment = text.trim().rsplit('/').next().unwrap_or_default();
        if let Some(az) = mabox_control::normalize_availability_zone(Some(last_segment.to_owned()))
        {
            return Some(az);
        }
    }

    // 3. Azure IMDS (`/metadata/instance/compute/zone?api-version=2021-02-01&format=text`).
    if let Some((200, body)) = http_request(
        addr,
        timeout,
        "GET",
        "/metadata/instance/compute/zone?api-version=2021-02-01&format=text",
        "169.254.169.254",
        &[("Metadata", "true")],
    ) && let Ok(text) = std::str::from_utf8(&body)
        && let Some(az) = mabox_control::normalize_availability_zone(Some(text.to_owned()))
    {
        return Some(az);
    }

    None
}

/// Resolves the host's availability zone from an explicit CLI override,
/// `MABOX_AVAILABILITY_ZONE`, or (when `probe_cloud_metadata` is true) cloud
/// instance metadata auto-detection (Issue #85 Phase 0).
#[must_use]
pub fn resolve_availability_zone(
    cli_override: Option<&str>,
    probe_cloud_metadata: bool,
) -> Option<String> {
    if let Some(az) =
        mabox_control::normalize_availability_zone(cli_override.map(ToOwned::to_owned))
    {
        return Some(az);
    }
    if let Some(az) =
        mabox_control::normalize_availability_zone(std::env::var("MABOX_AVAILABILITY_ZONE").ok())
    {
        return Some(az);
    }
    if probe_cloud_metadata {
        return detect_availability_zone_from_metadata(
            parse_default_metadata_addr(),
            DEFAULT_PREEMPTION_HTTP_TIMEOUT,
        );
    }
    None
}

fn http_request(
    addr: SocketAddr,
    timeout: Duration,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
) -> Option<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");

    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::with_capacity(512);
    stream.read_to_end(&mut raw).ok()?;
    mabox_control::http_client::parse_http_response(&raw).ok()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{
        AwsImdsPreemptionProbe, AzureImdsPreemptionProbe, FilePreemptionProbe,
        GcpMetadataPreemptionProbe, HttpWebhookPreemptionProbe, PreemptionProbeChain,
        PreemptionProbeSource, PreemptionSeverity,
    };

    fn spawn_mock_http_server<F>(
        max_requests: usize,
        handler: F,
    ) -> (SocketAddr, thread::JoinHandle<()>)
    where
        F: Fn(&str) -> (u16, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock metadata server");
        let addr = listener.local_addr().expect("local addr");
        let handle = thread::spawn(move || {
            for _ in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (status, body) = handler(&req);
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (addr, handle)
    }

    #[test]
    fn file_probe_distinguishes_rebalance_warning_and_imminent_and_latches_monotonically() {
        let path = std::env::temp_dir().join(format!(
            "mabox-preempt-file-{}-{}.flag",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);

        let mut chain = PreemptionProbeChain::new(
            vec![Box::new(FilePreemptionProbe::new(&path))],
            Duration::from_secs(60),
        );
        assert_eq!(chain.poll_notice(), None);
        assert!(!chain.is_preempting());

        // Early rebalance warning triggers active preemption without latching Imminent.
        std::fs::write(&path, "rebalance\n").expect("write rebalance");
        let early = chain.poll_notice().expect("rebalance notice");
        assert_eq!(early.severity, PreemptionSeverity::RebalanceRecommended);
        assert_eq!(early.provider, "file");
        assert!(chain.is_preempting());

        // Escalates to Imminent once hard notice lands, and latches permanently.
        std::fs::write(&path, "preempted\n").expect("write preempted");
        let hard = chain.poll_notice().expect("imminent notice");
        assert_eq!(hard.severity, PreemptionSeverity::Imminent);

        let _ = std::fs::remove_file(&path);
        let latched = chain.poll_notice().expect("latched imminent");
        assert_eq!(latched.severity, PreemptionSeverity::Imminent);
    }

    #[test]
    fn gcp_metadata_probe_detects_preempted_true_and_ignores_false() {
        let count = Arc::new(AtomicUsize::new(0));
        let count_srv = Arc::clone(&count);
        let (addr, server) = spawn_mock_http_server(2, move |req| {
            assert!(req.contains("GET /computeMetadata/v1/instance/preempted HTTP/1.1"));
            assert!(req.contains("Metadata-Flavor: Google"));
            let seq = count_srv.fetch_add(1, Ordering::SeqCst);
            if seq == 0 {
                (200, "FALSE".to_owned())
            } else {
                (200, "TRUE".to_owned())
            }
        });

        let mut probe = GcpMetadataPreemptionProbe::with_addr(addr, Duration::from_secs(1));
        assert_eq!(probe.poll(), None);
        let notice = probe.poll().expect("GCP preempted=TRUE");
        assert_eq!(notice.severity, PreemptionSeverity::Imminent);
        assert_eq!(notice.provider, "gcp");
        server.join().expect("mock gcp server exit");
    }

    #[test]
    fn aws_imdsv2_probe_caches_token_detects_rebalance_and_escalates_to_spot_action() {
        let token_puts = Arc::new(AtomicUsize::new(0));
        let token_puts_srv = Arc::clone(&token_puts);
        let action_calls = Arc::new(AtomicUsize::new(0));
        let action_calls_srv = Arc::clone(&action_calls);

        // Request sequence across 2 polls:
        // Poll 1: PUT /latest/api/token -> 200 "tok-v2",
        //         GET /spot/instance-action -> 404,
        //         GET /events/recommendations/rebalance -> 200 {"noticeTime":"..."}
        // Poll 2: (reuses cached token! no second PUT)
        //         GET /spot/instance-action -> 200 {"action":"terminate","time":"..."}
        let (addr, server) = spawn_mock_http_server(4, move |req| {
            if req.starts_with("PUT /latest/api/token ") {
                assert!(req.contains("X-aws-ec2-metadata-token-ttl-seconds:"));
                token_puts_srv.fetch_add(1, Ordering::SeqCst);
                return (200, "tok-v2".to_owned());
            }
            assert!(req.contains("X-aws-ec2-metadata-token: tok-v2"));
            if req.starts_with("GET /latest/meta-data/spot/instance-action ") {
                let n = action_calls_srv.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    return (404, "Not Found".to_owned());
                }
                return (
                    200,
                    r#"{"action":"terminate","time":"2026-12-04T13:00:00Z"}"#.to_owned(),
                );
            }
            if req.starts_with("GET /latest/meta-data/events/recommendations/rebalance ") {
                return (200, r#"{"noticeTime":"2026-12-04T12:55:00Z"}"#.to_owned());
            }
            (404, String::new())
        });

        let mut chain = PreemptionProbeChain::new(
            vec![Box::new(AwsImdsPreemptionProbe::with_addr(
                addr,
                Duration::from_secs(1),
                true,
            ))],
            Duration::ZERO,
        );

        let early = chain.poll_notice().expect("AWS rebalance recommendation");
        assert_eq!(early.severity, PreemptionSeverity::RebalanceRecommended);
        assert_eq!(early.provider, "aws");

        let imminent = chain.poll_notice().expect("AWS 2-min spot action");
        assert_eq!(imminent.severity, PreemptionSeverity::Imminent);
        assert_eq!(imminent.provider, "aws");
        assert_eq!(
            token_puts.load(Ordering::SeqCst),
            1,
            "IMDSv2 token must be cached across polls"
        );
        server.join().expect("mock aws server exit");
    }

    #[test]
    fn azure_imds_probe_parses_scheduled_events_preempt_and_ignores_complete() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&calls);
        let (addr, server) = spawn_mock_http_server(2, move |req| {
            assert!(req.contains("GET /metadata/scheduledevents?api-version=2020-07-01 HTTP/1.1"));
            assert!(req.contains("Metadata: true"));
            let n = calls_srv.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                (
                    200,
                    r#"{"DocumentIncarnation":1,"Events":[{"EventType":"Preempt","EventStatus":"Complete"}]}"#.to_owned(),
                )
            } else {
                (
                    200,
                    r#"{"DocumentIncarnation":2,"Events":[{"EventType":"Preempt","EventStatus":"Scheduled"}]}"#.to_owned(),
                )
            }
        });

        let mut probe = AzureImdsPreemptionProbe::with_addr(addr, Duration::from_secs(1));
        assert_eq!(probe.poll(), None);
        let notice = probe.poll().expect("Azure scheduled preempt event");
        assert_eq!(notice.severity, PreemptionSeverity::Imminent);
        assert_eq!(notice.provider, "azure");
        server.join().expect("mock azure server exit");
    }

    #[test]
    fn generic_http_webhook_probe_supports_json_and_custom_header() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = Arc::clone(&calls);
        let (addr, server) = spawn_mock_http_server(3, move |req| {
            assert!(req.contains("GET /hooks/preempt HTTP/1.1"));
            assert!(req.contains("X-Mabox-Token: secret-hook"));
            match calls_srv.fetch_add(1, Ordering::SeqCst) {
                0 => (200, r#"{"preempting":false}"#.to_owned()),
                1 => (200, r#"{"rebalance":true}"#.to_owned()),
                _ => (
                    200,
                    r#"{"preempting":true,"action":"terminate"}"#.to_owned(),
                ),
            }
        });

        let url = format!("http://{addr}/hooks/preempt");
        let mut probe = HttpWebhookPreemptionProbe::from_url(
            &url,
            Some(("X-Mabox-Token".to_owned(), "secret-hook".to_owned())),
            Duration::from_secs(1),
        )
        .expect("valid http url");

        assert_eq!(probe.poll(), None);
        let warn = probe.poll().expect("webhook rebalance");
        assert_eq!(warn.severity, PreemptionSeverity::RebalanceRecommended);
        assert_eq!(warn.provider, "http");

        let hard = probe.poll().expect("webhook imminent");
        assert_eq!(hard.severity, PreemptionSeverity::Imminent);
        server.join().expect("mock webhook server exit");
    }

    #[test]
    fn env_config_builds_cloud_agnostic_and_legacy_probe_chains() {
        // Explicit cloud-agnostic list
        let explicit = PreemptionProbeChain::from_lookup(|key| match key {
            "MABOX_PREEMPTION_PROBES" => Some("file,aws,azure,http".to_owned()),
            "MABOX_PREEMPTING_FILE" => Some("/tmp/mabox-preempt.flag".to_owned()),
            "MABOX_PREEMPTION_HTTP_URL" => Some("http://127.0.0.1:9999/preempt".to_owned()),
            _ => None,
        });
        assert_eq!(explicit.probe_names(), vec!["file", "aws", "azure", "http"]);

        // Legacy env vars continue working unchanged
        let legacy = PreemptionProbeChain::from_lookup(|key| match key {
            "MABOX_PREEMPTING_FILE" => Some("/tmp/legacy.flag".to_owned()),
            "MABOX_GCP_PREEMPTION_PROBE" => Some("true".to_owned()),
            _ => None,
        });
        assert_eq!(legacy.probe_names(), vec!["file", "gcp"]);

        // Auto mode activates all built-in cloud probes without locking to one cloud
        let auto = PreemptionProbeChain::from_lookup(|key| match key {
            "MABOX_PREEMPTION_PROBES" => Some("auto".to_owned()),
            _ => None,
        });
        assert_eq!(auto.probe_names(), vec!["gcp", "aws", "azure"]);
    }

    #[test]
    fn probe_chain_ignores_none_severity_notices_and_throttles_network_probes() {
        #[derive(Debug)]
        struct ScriptedProbe {
            local: bool,
            calls: Arc<AtomicUsize>,
            severity: PreemptionSeverity,
        }
        impl PreemptionProbeSource for ScriptedProbe {
            fn name(&self) -> &'static str {
                if self.local { "local-mock" } else { "net-mock" }
            }
            fn is_local(&self) -> bool {
                self.local
            }
            fn poll(&mut self) -> Option<super::PreemptionNotice> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Some(super::PreemptionNotice {
                    severity: self.severity,
                    provider: self.name(),
                    detail: "scripted".to_owned(),
                })
            }
        }

        let local_calls = Arc::new(AtomicUsize::new(0));
        let net_calls = Arc::new(AtomicUsize::new(0));
        let mut chain = PreemptionProbeChain::new(
            vec![
                Box::new(ScriptedProbe {
                    local: true,
                    calls: Arc::clone(&local_calls),
                    severity: PreemptionSeverity::None,
                }),
                Box::new(ScriptedProbe {
                    local: false,
                    calls: Arc::clone(&net_calls),
                    severity: PreemptionSeverity::None,
                }),
            ],
            Duration::from_secs(60),
        );

        // Bug #28 regression: None-severity notices must never be latched by poll_notice().
        assert_eq!(chain.poll_notice(), None);
        assert!(!chain.is_preempting());
        assert_eq!(local_calls.load(Ordering::SeqCst), 2);
        // Network probe ran once on first poll, then remained throttled on second poll.
        assert_eq!(net_calls.load(Ordering::SeqCst), 1);
    }
}
