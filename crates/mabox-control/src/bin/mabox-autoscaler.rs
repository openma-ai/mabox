//! Lightweight K8s-free `0 -> N` worker node autoscaler controller binary.
//!
//! Polls `mabox-control-server` over plain HTTP/1.1 (`std::net::TcpStream`),
//! reconciles fleet demand via [`mabox_control::autoscaler::AutoscalerState`],
//! triggers low-utilization defragmentation (`POST /v1/nodes/defrag`), and
//! provisions or terminates Intel nested-KVM GCE workers via `gcloud`.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::autoscaler::{
    AutoscalerDecision, AutoscalerPolicy, AutoscalerState, CloudWorkerDriver, GceWorkerConfig,
    GceWorkerDriver,
};
use mabox_control::{ControlState, DefragExecutionReport};

const DEFAULT_CONTROL_ENDPOINT: &str = "http://127.0.0.1:8080";
const DEFAULT_POLL_INTERVAL_SECS: u64 = 15;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Eq, PartialEq)]
struct ParsedEndpoint {
    host_header: String,
    connect_addr: String,
    base_path: String,
}

fn parse_http_endpoint(raw: &str) -> Result<ParsedEndpoint, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = if let Some(after) = trimmed.strip_prefix("http://") {
        after
    } else if trimmed.starts_with("https://") {
        return Err(
            "https:// control endpoints are not supported by the plain-TCP autoscaler; terminate TLS at a local sidecar or use an internal http:// endpoint"
                .to_owned(),
        );
    } else {
        trimmed
    };
    if rest.is_empty() {
        return Err("MABOX_CONTROL_ENDPOINT must not be empty".to_owned());
    }
    let (authority, base_path) = match rest.split_once('/') {
        Some((auth, path)) => (auth, format!("/{}", path.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(format!("invalid control endpoint: {raw:?}"));
    }
    let connect_addr = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    Ok(ParsedEndpoint {
        host_header: authority.to_owned(),
        connect_addr,
        base_path,
    })
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf_offset) = raw[pos..].windows(2).position(|pair| pair == b"\r\n") else {
            return Err("malformed chunked HTTP body: missing size delimiter".to_owned());
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf_offset])
            .map_err(|error| format!("invalid chunk size line: {error}"))?;
        let hex_part = size_line.split(';').next().unwrap_or(size_line).trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|error| format!("invalid chunk length {hex_part:?}: {error}"))?;
        pos += crlf_offset + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("truncated chunked HTTP body".to_owned());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let Some(header_end) = raw.windows(4).position(|win| win == b"\r\n\r\n") else {
        return Err("malformed HTTP response: missing header terminator".to_owned());
    };
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|error| format!("non-UTF8 HTTP response headers: {error}"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response status line".to_owned())?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?
        .parse::<u16>()
        .map_err(|error| format!("invalid HTTP status code in {status_line:?}: {error}"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let body_slice = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = content_length {
        body_slice[..len.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };
    Ok((status_code, body))
}

fn http_request(
    endpoint: &ParsedEndpoint,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect(&endpoint.connect_addr)
        .map_err(|error| format!("failed to connect to {}: {error}", endpoint.connect_addr))?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));

    let full_path = format!("{}{}", endpoint.base_path, path);
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
        endpoint.host_header
    );
    if let Some(bearer) = token.filter(|value| !value.trim().is_empty()) {
        req.push_str("Authorization: Bearer ");
        req.push_str(bearer.trim());
        req.push_str("\r\n");
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        let _ = write!(req, "Content-Length: {}\r\n", payload.len());
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .and_then(|()| stream.write_all(payload))
        .and_then(|()| stream.flush())
        .map_err(|error| format!("failed to send HTTP {method} {full_path}: {error}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|error| format!("failed to read HTTP {method} {full_path} response: {error}"))?;
    parse_http_response(&raw)
}

fn fetch_control_state(
    endpoint: &ParsedEndpoint,
    token: Option<&str>,
) -> Result<ControlState, String> {
    let (status, body) = http_request(endpoint, token, "GET", "/v1/state", None)?;
    if status != 200 {
        let snippet = String::from_utf8_lossy(&body);
        return Err(format!(
            "GET /v1/state returned HTTP {status}: {}",
            snippet.trim()
        ));
    }
    serde_json::from_slice(&body)
        .map_err(|error| format!("failed to decode /v1/state JSON: {error}"))
}

fn trigger_defrag(
    endpoint: &ParsedEndpoint,
    token: Option<&str>,
    dry_run: bool,
) -> Result<DefragExecutionReport, String> {
    let payload = format!("{{\"dry_run\":{dry_run}}}");
    let (status, body) = http_request(
        endpoint,
        token,
        "POST",
        "/v1/nodes/defrag",
        Some(payload.as_bytes()),
    )?;
    if status != 200 {
        let snippet = String::from_utf8_lossy(&body);
        return Err(format!(
            "POST /v1/nodes/defrag returned HTTP {status}: {}",
            snippet.trim()
        ));
    }
    serde_json::from_slice(&body)
        .map_err(|error| format!("failed to decode /v1/nodes/defrag JSON: {error}"))
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn env_usize(name: &str) -> Option<usize> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
}

fn env_u64(name: &str) -> Option<u64> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
}

fn env_u32(name: &str) -> Option<u32> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
}

fn env_u8(name: &str) -> Option<u8> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u8>().ok())
}

fn env_bool(name: &str, default: bool) -> bool {
    env::var(name).ok().map_or(default, |value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn infer_machine_vcpu_and_memory(machine_type: &str) -> (u32, u64) {
    let lowered = machine_type.trim().to_ascii_lowercase();
    let vcpu = lowered
        .rsplit('-')
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .unwrap_or(8);
    let gib_per_vcpu: u64 = if lowered.contains("highcpu") {
        2
    } else if lowered.contains("highmem") {
        8
    } else {
        4
    };
    (vcpu, u64::from(vcpu) * gib_per_vcpu * 1024)
}

#[derive(Clone, Debug)]
struct AutoscalerRuntimeConfig {
    endpoint: ParsedEndpoint,
    api_token: Option<String>,
    policy: AutoscalerPolicy,
    gce: GceWorkerConfig,
    poll_interval_secs: u64,
    dry_run: bool,
}

impl AutoscalerRuntimeConfig {
    fn from_env() -> Result<Self, String> {
        let endpoint_raw = env::var("MABOX_CONTROL_ENDPOINT")
            .unwrap_or_else(|_| DEFAULT_CONTROL_ENDPOINT.to_owned());
        let endpoint = parse_http_endpoint(&endpoint_raw)?;
        let api_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());

        let machine_type =
            env::var("MABOX_GCE_MACHINE_TYPE").unwrap_or_else(|_| "n4-highcpu-8".to_owned());
        let (inferred_vcpu, inferred_mem_mib) = infer_machine_vcpu_and_memory(&machine_type);

        let min_nodes = env_usize("MABOX_AUTOSCALER_MIN_NODES").unwrap_or(0);
        let max_nodes = env_usize("MABOX_AUTOSCALER_MAX_NODES").unwrap_or(16);
        let idle_cooldown_secs = env_u64("MABOX_AUTOSCALER_IDLE_COOLDOWN_SECS").unwrap_or(300);
        let poll_interval_secs =
            env_u64("MABOX_AUTOSCALER_POLL_INTERVAL_SECS").unwrap_or(DEFAULT_POLL_INTERVAL_SECS);
        let policy = AutoscalerPolicy {
            min_nodes,
            max_nodes: max_nodes.max(min_nodes),
            node_vcpu: env_u32("MABOX_AUTOSCALER_NODE_VCPU").unwrap_or(inferred_vcpu),
            node_memory_mib: env_u64("MABOX_AUTOSCALER_NODE_MEMORY_MIB")
                .unwrap_or(inferred_mem_mib),
            idle_cooldown_ms: idle_cooldown_secs.saturating_mul(1_000),
            headroom_vcpu: env_u32("MABOX_AUTOSCALER_HEADROOM_VCPU").unwrap_or(0),
            headroom_memory_mib: env_u64("MABOX_AUTOSCALER_HEADROOM_MEMORY_MIB").unwrap_or(0),
            enable_defrag: env_bool("MABOX_AUTOSCALER_ENABLE_DEFRAG", true),
        };

        let project = env::var("MABOX_GCP_PROJECT").unwrap_or_default();
        let zone = env::var("MABOX_GCP_ZONE").unwrap_or_else(|_| "us-central1-a".to_owned());
        let spot = env_bool("MABOX_GCE_SPOT", true);
        let startup_script_path = env::var_os("MABOX_GCE_STARTUP_SCRIPT")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let instance_prefix =
            env::var("MABOX_GCE_INSTANCE_PREFIX").unwrap_or_else(|_| "mabox-worker".to_owned());
        let local_ssd_count = env_u8("MABOX_GCE_LOCAL_SSD_COUNT").unwrap_or(0);
        let dry_run = env_bool("MABOX_AUTOSCALER_DRY_RUN", false);

        Ok(Self {
            endpoint,
            api_token,
            policy,
            gce: GceWorkerConfig {
                project,
                zone,
                machine_type,
                spot,
                startup_script_path,
                instance_prefix,
                labels: BTreeMap::new(),
                local_ssd_count,
            },
            poll_interval_secs: poll_interval_secs.max(1),
            dry_run,
        })
    }
}

fn run_reconcile_cycle(
    cfg: &AutoscalerRuntimeConfig,
    driver: &dyn CloudWorkerDriver,
    state: &mut AutoscalerState,
    now_ms: u64,
) -> Result<AutoscalerDecision, String> {
    let control_state = fetch_control_state(&cfg.endpoint, cfg.api_token.as_deref())?;
    let instances = driver.list_instances()?;
    let decision = state.reconcile(&cfg.policy, &control_state, &instances, now_ms);

    eprintln!(
        "mabox-autoscaler: {} (dry_run={})",
        decision.reason, cfg.dry_run
    );

    if decision.trigger_defrag {
        match trigger_defrag(&cfg.endpoint, cfg.api_token.as_deref(), cfg.dry_run) {
            Ok(report) => eprintln!(
                "mabox-autoscaler: defrag planned={} paused={} restored={} drained={}",
                report.planned.len(),
                report.paused_operations.len(),
                report.restored_operations.len(),
                report.drained_nodes.len()
            ),
            Err(error) => eprintln!("mabox-autoscaler: defrag error: {error}"),
        }
    }

    for idx in 0..decision.scale_up_count {
        let name = format!("{}-{}-{idx}", cfg.gce.instance_prefix, now_ms / 1_000);
        if cfg.dry_run {
            eprintln!("mabox-autoscaler: [dry-run] would create worker {name}");
        } else {
            let created = driver.create_instance(&name)?;
            eprintln!(
                "mabox-autoscaler: created worker {} ({}, spot={})",
                created.name, created.machine_type, created.spot
            );
        }
    }

    for node_name in &decision.scale_down_nodes {
        if cfg.dry_run {
            eprintln!("mabox-autoscaler: [dry-run] would delete idle worker {node_name}");
        } else {
            driver.delete_instance(node_name)?;
            eprintln!("mabox-autoscaler: deleted idle worker {node_name}");
        }
    }

    Ok(decision)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CliAction {
    Help,
    Run { once: bool },
}

fn parse_cli_args<I, S>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut once = false;
    for arg in args {
        match arg.as_ref() {
            "--help" | "-h" => return Ok(CliAction::Help),
            "--once" => once = true,
            other => {
                return Err(format!(
                    "unknown argument {other:?}; run with --help for usage"
                ));
            }
        }
    }
    Ok(CliAction::Run { once })
}

fn print_usage() {
    println!(
        "\
mabox-autoscaler — K8s-free 0->N worker node autoscaler for mabox

USAGE:
    mabox-autoscaler [--once] [--help]

OPTIONS:
    --once        Execute a single reconciliation tick and exit
    -h, --help    Print this help message

ENVIRONMENT VARIABLES:
    MABOX_CONTROL_ENDPOINT               Control-plane HTTP URL (default: {DEFAULT_CONTROL_ENDPOINT})
    MABOX_CONTROL_API_TOKEN              Optional Bearer token for control-plane API
    MABOX_AUTOSCALER_MIN_NODES           Minimum worker count (default: 0)
    MABOX_AUTOSCALER_MAX_NODES           Maximum worker count (default: 16)
    MABOX_AUTOSCALER_IDLE_COOLDOWN_SECS  Idle seconds before scale-down (default: 300)
    MABOX_AUTOSCALER_POLL_INTERVAL_SECS  Poll cadence in seconds (default: {DEFAULT_POLL_INTERVAL_SECS})
    MABOX_AUTOSCALER_DRY_RUN             Log actions without mutating cloud VMs (default: false)
    MABOX_GCP_PROJECT                    GCP project ID (required)
    MABOX_GCP_ZONE                       GCP zone (default: us-central1-a)
    MABOX_GCE_MACHINE_TYPE               Intel machine type (default: n4-highcpu-8; rejects AMD c3d/n2d)
    MABOX_GCE_SPOT                       Use Spot VMs (default: true)
    MABOX_GCE_STARTUP_SCRIPT             Optional startup script path for worker VM boot
    MABOX_GCE_INSTANCE_PREFIX            Managed instance name prefix (default: mabox-worker)
    MABOX_GCE_LOCAL_SSD_COUNT            Number of NVMe local SSDs to attach (default: 0)"
    );
}

fn main() -> ExitCode {
    let action = match parse_cli_args(env::args().skip(1)) {
        Ok(action) => action,
        Err(error) => {
            eprintln!("mabox-autoscaler: {error}");
            return ExitCode::FAILURE;
        }
    };
    let once = match action {
        CliAction::Help => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        CliAction::Run { once } => once,
    };

    let cfg = match AutoscalerRuntimeConfig::from_env() {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("mabox-autoscaler configuration error: {error}");
            return ExitCode::FAILURE;
        }
    };
    let driver = match GceWorkerDriver::new(cfg.gce.clone()) {
        Ok(driver) => driver,
        Err(error) => {
            eprintln!("mabox-autoscaler GCE driver error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut state = AutoscalerState::new();
    loop {
        match run_reconcile_cycle(&cfg, &driver, &mut state, unix_now_ms()) {
            Ok(_) if once => return ExitCode::SUCCESS,
            Ok(_) => {}
            Err(error) => {
                eprintln!("mabox-autoscaler cycle failed: {error}");
                if once {
                    return ExitCode::FAILURE;
                }
            }
        }
        thread::sleep(Duration::from_secs(cfg.poll_interval_secs));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_control::autoscaler::CloudWorkerInstance;
    use std::net::TcpListener;

    #[test]
    fn cli_args_and_endpoint_parser_work() {
        assert_eq!(parse_cli_args(["--help"]).expect("help"), CliAction::Help);
        assert_eq!(
            parse_cli_args(["--once"]).expect("once"),
            CliAction::Run { once: true }
        );
        assert_eq!(
            parse_cli_args(std::iter::empty::<&str>()).expect("loop"),
            CliAction::Run { once: false }
        );
        assert!(parse_cli_args(["--bogus"]).is_err());

        let parsed = parse_http_endpoint("http://127.0.0.1:8080/api/").expect("endpoint");
        assert_eq!(parsed.host_header, "127.0.0.1:8080");
        assert_eq!(parsed.connect_addr, "127.0.0.1:8080");
        assert_eq!(parsed.base_path, "/api");
        assert!(parse_http_endpoint("https://example.com").is_err());
    }

    #[test]
    fn http_response_parser_decodes_content_length_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let (status, body) = parse_http_response(plain).expect("plain");
        assert_eq!(status, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let (status, body) = parse_http_response(chunked).expect("chunked");
        assert_eq!(status, 200);
        assert_eq!(body, br#"{"ok":true}"#);
    }

    struct DummyDriver;

    impl CloudWorkerDriver for DummyDriver {
        fn list_instances(&self) -> Result<Vec<CloudWorkerInstance>, String> {
            Ok(Vec::new())
        }

        fn create_instance(&self, name: &str) -> Result<CloudWorkerInstance, String> {
            Ok(CloudWorkerInstance {
                name: name.to_owned(),
                zone: "us-central1-a".to_owned(),
                machine_type: "n4-highcpu-8".to_owned(),
                spot: true,
                created_unix_ms: 1_000,
            })
        }

        fn delete_instance(&self, _name: &str) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn loopback_cycle_fetches_control_state_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let state_json = serde_json::to_vec(&ControlState::default()).expect("json");
        let server_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut req_buf = [0_u8; 1024];
            let read_len = stream.read(&mut req_buf).expect("read");
            let req_text = String::from_utf8_lossy(&req_buf[..read_len]);
            assert!(req_text.starts_with("GET /v1/state HTTP/1.1"));
            assert!(req_text.contains("Authorization: Bearer secret-tok"));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                state_json.len()
            );
            stream.write_all(response.as_bytes()).expect("write hdr");
            stream.write_all(&state_json).expect("write body");
        });

        let cfg = AutoscalerRuntimeConfig {
            endpoint: parse_http_endpoint(&format!("http://{addr}")).expect("ep"),
            api_token: Some("secret-tok".to_owned()),
            policy: AutoscalerPolicy {
                min_nodes: 1,
                max_nodes: 2,
                ..AutoscalerPolicy::default()
            },
            gce: GceWorkerConfig {
                project: "test-proj".to_owned(),
                ..GceWorkerConfig::default()
            },
            poll_interval_secs: 5,
            dry_run: true,
        };
        let mut autoscaler = AutoscalerState::new();
        let decision = run_reconcile_cycle(&cfg, &DummyDriver, &mut autoscaler, 5_000)
            .expect("reconcile cycle");
        assert_eq!(decision.scale_up_count, 1);
        server_thread.join().expect("server thread");
    }
}
