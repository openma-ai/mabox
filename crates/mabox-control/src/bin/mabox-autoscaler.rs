//! Lightweight K8s-free `0 -> N` worker node autoscaler controller binary.
//!
//! Connects to `mabox-control-server` over native HTTP/1.1 or HTTPS/TLS
//! (`mabox_control::http_client`, zero extra crates), reconciles fleet demand
//! via [`mabox_control::autoscaler::AutoscalerState`], triggers smooth idle-first
//! rebalance evacuation (`POST /v1/nodes/rebalance`) and low-utilization
//! defragmentation (`POST /v1/nodes/defrag`), and provisions or terminates Intel
//! nested-KVM GCE workers (with mixed seed/burst tiers and Spot stockout fallback).

use std::env;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::autoscaler::{
    AutoscalerDecision, AutoscalerPolicy, AutoscalerState, CloudWorkerDriver, ScaleUpRole,
    worker_driver_from_env,
};
use mabox_control::http_client::{self, HttpEndpoint};
use mabox_control::{ControlState, DefragExecutionReport, RebalanceExecutionReport};

const DEFAULT_CONTROL_ENDPOINT: &str = "http://127.0.0.1:8080";
const DEFAULT_POLL_INTERVAL_SECS: u64 = 10;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

fn fetch_control_state(
    endpoint: &HttpEndpoint,
    token: Option<&str>,
) -> Result<ControlState, String> {
    let (status, body) =
        http_client::request(endpoint, token, "GET", "/v1/state", None, HTTP_TIMEOUT)?;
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
    endpoint: &HttpEndpoint,
    token: Option<&str>,
    dry_run: bool,
) -> Result<DefragExecutionReport, String> {
    let payload = format!("{{\"dry_run\":{dry_run}}}");
    let (status, body) = http_client::request(
        endpoint,
        token,
        "POST",
        "/v1/nodes/defrag",
        Some(payload.as_bytes()),
        HTTP_TIMEOUT,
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

fn trigger_rebalance(
    endpoint: &HttpEndpoint,
    token: Option<&str>,
    max_host_memory_used_pct: u8,
    max_host_cpu_used_pct: u8,
    evacuate_overcommitted: bool,
    dry_run: bool,
) -> Result<RebalanceExecutionReport, String> {
    let payload = format!(
        "{{\"dry_run\":{dry_run},\"max_host_memory_used_pct\":{max_host_memory_used_pct},\"max_host_cpu_used_pct\":{max_host_cpu_used_pct},\"evacuate_overcommitted\":{evacuate_overcommitted}}}"
    );
    let (status, body) = http_client::request(
        endpoint,
        token,
        "POST",
        "/v1/nodes/rebalance",
        Some(payload.as_bytes()),
        HTTP_TIMEOUT,
    )?;
    if status != 200 {
        let snippet = String::from_utf8_lossy(&body);
        return Err(format!(
            "POST /v1/nodes/rebalance returned HTTP {status}: {}",
            snippet.trim()
        ));
    }
    serde_json::from_slice(&body)
        .map_err(|error| format!("failed to decode /v1/nodes/rebalance JSON: {error}"))
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

fn env_non_empty(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn env_u64(name: &str) -> Option<u64> {
    env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
}

fn env_bool(name: &str, default: bool) -> bool {
    env::var(name).ok().map_or(default, |value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

#[derive(Clone, Debug)]
struct AutoscalerRuntimeConfig {
    endpoint: HttpEndpoint,
    api_token: Option<String>,
    policy: AutoscalerPolicy,
    instance_prefix: String,
    poll_interval_secs: u64,
    dry_run: bool,
}

impl AutoscalerRuntimeConfig {
    fn from_env() -> Result<(Self, std::sync::Arc<dyn CloudWorkerDriver>), String> {
        let endpoint_raw = env::var("MABOX_CONTROL_ENDPOINT")
            .unwrap_or_else(|_| DEFAULT_CONTROL_ENDPOINT.to_owned());
        let endpoint = HttpEndpoint::parse(&endpoint_raw)?;
        let api_token = env_non_empty(&["MABOX_CONTROL_API_TOKEN"]);
        let resolved = worker_driver_from_env(Some(&endpoint_raw))?;
        let driver = resolved.driver.ok_or_else(|| {
            "no worker driver configured (set MABOX_WORKER_DRIVER=http|static|gce or MABOX_GCE_PROJECT)".to_owned()
        })?;
        let policy = AutoscalerPolicy::from_env(&resolved.hint_machine_type);
        validate_hint_machine_type(
            &resolved.hint_machine_type,
            env_non_empty(&["MABOX_AUTOSCALER_NODE_VCPU"]).as_deref(),
            env_non_empty(&["MABOX_AUTOSCALER_NODE_MEMORY_MIB"]).as_deref(),
        )?;
        policy.validate()?;
        let poll_interval_secs = env_u64("MABOX_AUTOSCALER_POLL_INTERVAL_SECS")
            .unwrap_or(DEFAULT_POLL_INTERVAL_SECS)
            .max(1);
        let dry_run = env_bool("MABOX_AUTOSCALER_DRY_RUN", false);

        Ok((
            Self {
                endpoint,
                api_token,
                policy,
                instance_prefix: resolved.instance_prefix,
                poll_interval_secs: poll_interval_secs.max(1),
                dry_run,
            },
            driver,
        ))
    }
}

#[allow(clippy::too_many_lines)]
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

    if decision.trigger_rebalance {
        match trigger_rebalance(
            &cfg.endpoint,
            cfg.api_token.as_deref(),
            cfg.policy.max_host_memory_used_pct,
            cfg.policy.max_host_cpu_used_pct,
            cfg.policy.should_evacuate_overcommitted(),
            cfg.dry_run,
        ) {
            Ok(report) => eprintln!(
                "mabox-autoscaler: rebalance planned={} paused={} restored={} overcommitted={} preempting={}",
                report.planned.len(),
                report.paused_operations.len(),
                report.restored_operations.len(),
                report.overcommitted_nodes.len(),
                report.preempting_nodes.len(),
            ),
            Err(error) => eprintln!("mabox-autoscaler: rebalance error: {error}"),
        }
    }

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

    if decision.scale_up_count > 0 {
        let batch: Vec<mabox_control::autoscaler::ProvisionRequest> = (0..decision.scale_up_count)
            .map(|idx| {
                let role = decision
                    .scale_up_roles
                    .get(idx)
                    .copied()
                    .unwrap_or(ScaleUpRole::Burst);
                let tenant_scope = decision.scale_up_tenants.get(idx).and_then(Clone::clone);
                let name = mabox_control::autoscaler::format_provision_instance_name(
                    &cfg.instance_prefix,
                    role,
                    tenant_scope.as_deref(),
                    now_ms / 1_000,
                    idx,
                );
                let isolation_class = cfg
                    .policy
                    .resolved_provision_isolation_class(tenant_scope.is_some());
                mabox_control::autoscaler::ProvisionRequest {
                    name,
                    role,
                    trusted_tenant_scope: tenant_scope,
                    isolation_class,
                }
            })
            .collect();
        if cfg.dry_run {
            for req in &batch {
                eprintln!(
                    "mabox-autoscaler: [dry-run] would create {} worker {} (tenant_scope={:?})",
                    req.role.as_str(),
                    req.name,
                    req.trusted_tenant_scope
                );
            }
        } else {
            let created_batch = driver.create_instances_for_requests_dyn(&batch)?;
            for created in created_batch {
                eprintln!(
                    "mabox-autoscaler: created worker {} ({}, zone={}, spot={}, tenant_scope={:?})",
                    created.name,
                    created.machine_type,
                    created.zone,
                    created.spot,
                    created.trusted_tenant_scope
                );
            }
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
    MABOX_CONTROL_ENDPOINT                   Control-plane HTTP/HTTPS URL (default: {DEFAULT_CONTROL_ENDPOINT})
    MABOX_CONTROL_API_TOKEN                  Optional Bearer token for control-plane API
    MABOX_TLS_CA_FILE                        Optional PEM CA bundle for HTTPS endpoints
    MABOX_AUTOSCALER_MIN_NODES               Minimum worker count (default: 0)
    MABOX_AUTOSCALER_MAX_NODES               Maximum worker count (default: 16)
    MABOX_AUTOSCALER_IDLE_COOLDOWN_SECS      Idle seconds before scale-down (default: 300)
    MABOX_AUTOSCALER_BURST_IDLE_COOLDOWN_SECS Optional shorter idle cooldown for burst nodes
    MABOX_AUTOSCALER_POLL_INTERVAL_SECS      Poll cadence in seconds (default: {DEFAULT_POLL_INTERVAL_SECS})
    MABOX_AUTOSCALER_OVERSUBSCRIPTION_MODE   Density policy: strict | mild_sponge | high_density (default: mild_sponge)
    MABOX_AUTOSCALER_SCALE_UP_UTILIZATION_PCT Proactive utilization watermark (default: 80; 0 disables)
    MABOX_AUTOSCALER_SCALE_UP_ON_OVERCOMMIT  Scale up when nodes enter mild overcommit sponge (default: true)
    MABOX_AUTOSCALER_ENABLE_REBALANCE        Evacuate pressured/preempting (and in sponge mode, overcommitted) nodes (default: true)
    MABOX_AUTOSCALER_ENABLE_DEFRAG           Consolidate low-utilization nodes (default: true)
    MABOX_AUTOSCALER_DISABLE_REBALANCE_POOLS Comma-separated worker pools where rebalance is disabled
    MABOX_AUTOSCALER_DISABLE_DEFRAG_POOLS    Comma-separated worker pools where defrag is disabled
    MABOX_AUTOSCALER_MAX_HOST_MEMORY_USED_PCT Host RAM pressure threshold for rebalance/scale-up (default: 80)
    MABOX_AUTOSCALER_DRY_RUN                 Log actions without mutating worker hosts (default: false)
    MABOX_WORKER_DRIVER                      Cloud-agnostic driver: auto | http | static | gce | none (default: auto)
    MABOX_WORKER_INSTANCE_PREFIX             Managed instance name prefix (default: mabox-worker)
    MABOX_HTTP_DRIVER_ENDPOINT / _TOKEN      Generic REST webhook worker driver endpoint & bearer token
    MABOX_STATIC_WORKERS                     Comma-separated fixed bare-metal/on-prem worker hostnames
    MABOX_GCE_PROJECT / MABOX_GCP_PROJECT    Optional GCE adapter project ID
    MABOX_GCE_TRANSPORT                      GCE transport: auto | rest | gcloud (default: auto; rest needs no gcloud CLI)
    MABOX_GCE_VALIDATE_MACHINE_TYPE          Validate GCE KVM SKU family (default: true; allows Intel, AMD n4d, *-metal)
    MABOX_GCE_ZONE / MABOX_GCP_ZONE          Primary GCP zone (default: us-central1-a)
    MABOX_GCE_MACHINE_TYPE                   Burst Intel machine type (default: n4-highcpu-8; rejects AMD c3d/n2d)
    MABOX_GCE_SEED_MACHINE_TYPE              Optional cheaper Intel warm-seed shape (e.g. c3-highcpu-4)
    MABOX_GCE_FALLBACK_MACHINE_TYPES         Comma-separated Intel Spot fallback shapes
    MABOX_GCE_FALLBACK_ZONES                 Comma-separated same-region fallback zones
    MABOX_GCE_FALLBACK_TO_ON_DEMAND          Fall back to On-Demand on Spot stockout (default: true)
    MABOX_GCE_SPOT                           Use Spot VMs (default: true)
    MABOX_GCE_SERVICE_ACCOUNT                Worker GCE service account email
    MABOX_GCE_NETWORK / MABOX_GCE_SUBNET     Optional VPC network & subnet
    MABOX_GCE_IMAGE                          Optional pre-baked custom worker image
    MABOX_GCE_IMAGE_FAMILY / _PROJECT        OS image family/project (default: debian-12 / debian-cloud)
    MABOX_GCE_GCS_BUCKET                     GCS checkpoint bucket injected into worker metadata
    MABOX_GCE_ARTIFACTS_GCS_PREFIX           Optional GCS prefix for runtime binaries/images
    MABOX_GCE_CPU_OVERCOMMIT_RATIO           Optional worker CPU overcommit ratio (e.g. 1.5)
    MABOX_GCE_MEMORY_OVERCOMMIT_RATIO        Optional worker RAM overcommit ratio (e.g. 1.35)
    MABOX_GCE_STARTUP_SCRIPT                 Optional startup script path for worker VM boot
    MABOX_GCE_INSTANCE_PREFIX                Managed instance name prefix (default: mabox-worker)
    MABOX_GCE_LOCAL_SSD_COUNT                Number of NVMe local SSDs to attach (default: 0)"
    );
}

fn validate_hint_machine_type(
    hint_machine_type: &str,
    node_vcpu_override: Option<&str>,
    node_memory_override: Option<&str>,
) -> Result<(), String> {
    if !hint_machine_type.trim().is_empty()
        && (node_vcpu_override.is_none() || node_memory_override.is_none())
    {
        let _ = mabox_control::autoscaler::parse_machine_vcpu_and_memory(hint_machine_type)?;
    }
    Ok(())
}

fn next_cycle_action<T>(
    result: Result<T, String>,
    once: bool,
    base_poll_ms: u64,
    max_backoff_ms: u64,
    consecutive_errors: &mut u32,
    now_ms: u64,
) -> std::ops::ControlFlow<ExitCode, Duration> {
    match result {
        Ok(_) => {
            if once {
                return std::ops::ControlFlow::Break(ExitCode::SUCCESS);
            }
            *consecutive_errors = 0;
            std::ops::ControlFlow::Continue(Duration::from_millis(base_poll_ms))
        }
        Err(error) => {
            eprintln!("mabox-autoscaler cycle failed: {error}");
            if once {
                return std::ops::ControlFlow::Break(ExitCode::FAILURE);
            }
            let delay_ms = mabox_core::fsm::autoscaler::compute_jittered_backoff_ms(
                base_poll_ms,
                max_backoff_ms,
                *consecutive_errors,
                now_ms,
            );
            *consecutive_errors = consecutive_errors.saturating_add(1);
            std::ops::ControlFlow::Continue(Duration::from_millis(delay_ms))
        }
    }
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

    let (cfg, driver) = match AutoscalerRuntimeConfig::from_env() {
        Ok(result) => result,
        Err(error) => {
            eprintln!("mabox-autoscaler configuration error: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut state = AutoscalerState::new();
    let mut consecutive_errors: u32 = 0;
    let base_poll_ms = cfg.poll_interval_secs.max(1).saturating_mul(1_000);
    let max_backoff_ms = base_poll_ms.saturating_mul(8).max(60_000);
    loop {
        let now_ms = unix_now_ms();
        match next_cycle_action(
            run_reconcile_cycle(&cfg, driver.as_ref(), &mut state, now_ms),
            once,
            base_poll_ms,
            max_backoff_ms,
            &mut consecutive_errors,
            now_ms,
        ) {
            std::ops::ControlFlow::Break(code) => return code,
            std::ops::ControlFlow::Continue(sleep_dur) => thread::sleep(sleep_dur),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_control::autoscaler::CloudWorkerInstance;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn cli_args_and_endpoint_parser_work_for_http_and_https() {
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

        let parsed = HttpEndpoint::parse("http://127.0.0.1:8080/api/").expect("endpoint");
        assert!(!parsed.use_tls);
        assert_eq!(parsed.host_header, "127.0.0.1:8080");
        assert_eq!(parsed.base_path, "/api");

        let https = HttpEndpoint::parse("https://mabox-control.a.run.app").expect("https");
        assert!(https.use_tls);
        assert_eq!(https.host, "mabox-control.a.run.app");
        assert_eq!(https.port, 443);

        assert_eq!(
            mabox_control::autoscaler::infer_machine_vcpu_and_memory("c3-highcpu-4"),
            (4, 8_192)
        );
        assert_eq!(
            mabox_control::autoscaler::infer_machine_vcpu_and_memory("c3-highcpu-8-lssd"),
            (8, 16_384)
        );
        assert_eq!(
            mabox_control::autoscaler::infer_machine_vcpu_and_memory("n4-highcpu-8"),
            (8, 16_384)
        );
    }

    #[test]
    fn http_response_parser_decodes_content_length_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        let (status, body) = http_client::parse_http_response(plain).expect("plain");
        assert_eq!(status, 200);
        assert_eq!(body, br#"{"ok":true}"#);

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"ok\"\r\n6\r\n:true}\r\n0\r\n\r\n";
        let (status, body) = http_client::parse_http_response(chunked).expect("chunked");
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
                trusted_tenant_scope: None,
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
            endpoint: HttpEndpoint::parse(&format!("http://{addr}")).expect("ep"),
            api_token: Some("secret-tok".to_owned()),
            policy: AutoscalerPolicy {
                min_nodes: 1,
                max_nodes: 2,
                ..AutoscalerPolicy::default()
            },
            instance_prefix: "mabox-worker".to_owned(),
            poll_interval_secs: 5,
            dry_run: true,
        };
        let mut autoscaler = AutoscalerState::new();
        let decision = run_reconcile_cycle(&cfg, &DummyDriver, &mut autoscaler, 5_000)
            .expect("reconcile cycle");
        assert_eq!(decision.scale_up_count, 1);
        assert_eq!(decision.scale_up_roles, vec![ScaleUpRole::Seed]);
        server_thread.join().expect("server thread");
    }

    #[test]
    fn validate_hint_machine_type_and_cycle_backoff_decisions_issue_145() {
        // Empty hint skips parsing even with no overrides.
        assert!(validate_hint_machine_type("   ", None, None).is_ok());
        // Valid hint passes with no overrides.
        assert!(validate_hint_machine_type("n4-highcpu-8", None, None).is_ok());
        // Invalid hint fails when either override is missing.
        assert!(validate_hint_machine_type("bogus-shape", None, None).is_err());
        assert!(validate_hint_machine_type("bogus-shape", Some("8"), None).is_err());
        assert!(validate_hint_machine_type("bogus-shape", None, Some("16384")).is_err());
        // Invalid hint is bypassed only when BOTH explicit overrides are supplied.
        assert!(validate_hint_machine_type("bogus-shape", Some("8"), Some("16384")).is_ok());

        // Cycle action covers once=true/false and Ok/Err + consecutive_errors reset/increment.
        let mut errs = 3_u32;
        assert!(matches!(
            next_cycle_action(Ok(()), true, 5_000, 60_000, &mut errs, 10_000),
            std::ops::ControlFlow::Break(code) if code == ExitCode::SUCCESS
        ));
        assert!(matches!(
            next_cycle_action(Ok(()), false, 5_000, 60_000, &mut errs, 10_000),
            std::ops::ControlFlow::Continue(dur) if dur == Duration::from_millis(5_000)
        ));
        assert_eq!(errs, 0);
        assert!(matches!(
            next_cycle_action::<()>(Err("boom".into()), true, 5_000, 60_000, &mut errs, 10_000),
            std::ops::ControlFlow::Break(code) if code == ExitCode::FAILURE
        ));
        let expected_backoff =
            mabox_core::fsm::autoscaler::compute_jittered_backoff_ms(5_000, 60_000, 0, 10_000);
        assert!(matches!(
            next_cycle_action::<()>(Err("boom".into()), false, 5_000, 60_000, &mut errs, 10_000),
            std::ops::ControlFlow::Continue(dur) if dur == Duration::from_millis(expected_backoff)
        ));
        assert_eq!(errs, 1);
    }
}
