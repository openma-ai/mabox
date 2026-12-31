//! Unified cross-platform CLI and embedded local dev server for `mabox`.
//!
//! Speaks the exact same native HTTP control-plane API (`/v1/command`,
//! `/v1/exec`, `/v1/exec/{id}/stream`, `/v1/nodes`, `/v1/profiles`, `/v1/state`)
//! against both local `mabox dev` and remote cloud `mabox-control-server`
//! deployments.

mod acp_proxy;
mod apple_routing;
mod compose;
mod dev_ingress;
mod dev_server;
mod dev_stdio_ws;
mod docker_api;
mod dockerfile;
mod duck_cli;
mod git_cli;
mod http_client;
mod local_attach;
mod migrate;
mod worktree;
mod wt_mcp;
mod wt_tui;

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Cursor, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_control::{
    CheckpointDurability, MountKind, MountSpec, MountWriteMode, NetworkAction, NetworkDirection,
    NetworkMode, NetworkPolicy, NetworkRule, SandboxPolicy, SecretBinding, TemplateBuildStep,
    TemplateSpec,
};
use mabox_core::{IsolationClass, SandboxId};
#[cfg(any(target_os = "linux", test))]
use mabox_node::PINNED_CRUN_VERSION;
#[cfg(target_os = "linux")]
use mabox_node::probe_crun_capabilities;
use mabox_node::{
    ContainerRuntime, ContainerRuntimeConfig, RuntimeBackendKind, RuntimeSelection,
    default_local_artifacts_dir, discover_crun_binary, pinned_crun_download_url,
    pinned_crun_sha256, probe_host_runtime_report,
};
use mabox_protocol::ExecSignal;
use serde_json::{Value, json};

use crate::dev_server::{
    DevServerOptions, LocalStoreKind, default_local_state_dir, read_local_node_metadata,
    run_dev_foreground,
};
use crate::http_client::{ApiClient, ApiError};

const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8080";
const DEFAULT_TENANT: &str = "default";
const DEFAULT_WAIT_MS: u64 = 15_000;
const READY_TIMEOUT_MS: u64 = 60_000;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
struct GlobalOpts {
    endpoint: String,
    token: Option<String>,
    tenant: String,
    json_output: bool,
}

impl GlobalOpts {
    fn from_env() -> Self {
        let endpoint = env::var("MABOX_ENDPOINT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_ENDPOINT.to_owned());
        let token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let tenant = env::var("MABOX_TENANT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_TENANT.to_owned());
        Self {
            endpoint,
            token,
            tenant,
            json_output: false,
        }
    }

    fn client(&self) -> Result<ApiClient, String> {
        ApiClient::new(&self.endpoint, self.token.clone()).map_err(|err| err.to_string())
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug)]
pub(crate) struct CreateFlags {
    pub(crate) sandbox_id: Option<String>,
    pub(crate) node_id: Option<String>,
    pub(crate) pool: Option<String>,
    pub(crate) template: Option<String>,
    pub(crate) image_ref: String,
    pub(crate) isolation_class: Option<IsolationClass>,
    pub(crate) profile: Option<String>,
    pub(crate) harness: Option<String>,
    pub(crate) vcpu_count: u8,
    pub(crate) memory_mib: u32,
    pub(crate) disk_size_mib: Option<u32>,
    pub(crate) hard_ttl_ms: Option<u64>,
    pub(crate) lease_ttl_ms: Option<u64>,
    pub(crate) renewal_window_ms: u64,
    pub(crate) deny_network: bool,
    pub(crate) allow_private_ips: bool,
    pub(crate) pids_limit: Option<u64>,
    pub(crate) network_mode: NetworkMode,
    pub(crate) private_network_id: Option<String>,
    pub(crate) private_dns_name: Option<String>,
    pub(crate) net_rules: Vec<NetworkRule>,
    pub(crate) allowed_hosts: Vec<String>,
    pub(crate) blocked_hosts: Vec<String>,
    pub(crate) secrets: Vec<SecretBinding>,
    pub(crate) mounts: Vec<MountSpec>,
    pub(crate) shadow_hides: Vec<String>,
    pub(crate) env_vars: BTreeMap<String, String>,
    pub(crate) workdir: Option<String>,
    pub(crate) service_mode: bool,
    pub(crate) service_cmd: Option<Vec<String>>,
    pub(crate) service_port: Option<u16>,
    pub(crate) publish_ports: Vec<String>,
    pub(crate) autopause_idle_ttl_ms: Option<u64>,
    pub(crate) autopause_grace_period_ms: Option<u64>,
    pub(crate) labels: BTreeMap<String, String>,
    pub(crate) ephemeral: bool,
    pub(crate) checkpoint_durability: CheckpointDurability,
}

impl Default for CreateFlags {
    fn default() -> Self {
        Self {
            sandbox_id: None,
            node_id: None,
            pool: None,
            template: None,
            image_ref: "/rootfs.ext4".to_owned(),
            isolation_class: None,
            profile: None,
            harness: None,
            vcpu_count: 1,
            memory_mib: 256,
            disk_size_mib: None,
            hard_ttl_ms: None,
            lease_ttl_ms: None,
            renewal_window_ms: 30_000,
            deny_network: false,
            allow_private_ips: false,
            pids_limit: None,
            network_mode: NetworkMode::Airgapped,
            private_network_id: None,
            private_dns_name: None,
            net_rules: Vec::new(),
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            secrets: Vec::new(),
            mounts: Vec::new(),
            shadow_hides: Vec::new(),
            env_vars: BTreeMap::new(),
            workdir: None,
            service_mode: false,
            service_cmd: None,
            service_port: None,
            publish_ports: Vec::new(),
            autopause_idle_ttl_ms: None,
            autopause_grace_period_ms: None,
            labels: BTreeMap::new(),
            ephemeral: false,
            checkpoint_durability: CheckpointDurability::Remote,
        }
    }
}

impl CreateFlags {
    fn build_policy(&self) -> SandboxPolicy {
        let mut mounts = self.mounts.clone();
        if !self.shadow_hides.is_empty() {
            for mount in &mut mounts {
                if mount.kind == MountKind::Shadow && mount.hide_paths.is_empty() {
                    mount.hide_paths.clone_from(&self.shadow_hides);
                }
            }
        }
        let network = if self.deny_network
            || !self.allowed_hosts.is_empty()
            || !self.blocked_hosts.is_empty()
            || self.allow_private_ips
            || self.network_mode != NetworkMode::Airgapped
            || !self.net_rules.is_empty()
            || self.private_network_id.is_some()
            || self.private_dns_name.is_some()
        {
            let default_egress = if self.deny_network
                || !self.allowed_hosts.is_empty()
                || !self.net_rules.is_empty()
            {
                NetworkAction::Deny
            } else {
                NetworkAction::Allow
            };
            NetworkPolicy {
                default_ingress: NetworkAction::Deny,
                default_egress,
                rules: self.net_rules.clone(),
                allowed_hosts: self.allowed_hosts.clone(),
                blocked_hosts: self.blocked_hosts.clone(),
                allow_private_ips: self.allow_private_ips,
                mode: self.network_mode,
                private_network_id: self.private_network_id.clone(),
                private_dns_name: self.private_dns_name.clone(),
                ..NetworkPolicy::default()
            }
        } else {
            NetworkPolicy::default()
        };

        let mut labels = self.labels.clone();
        if self.service_mode {
            labels.insert("mabox.run_oci_entrypoint".to_owned(), "true".to_owned());
        }
        if let Some(cmd) = &self.service_cmd
            && let Ok(encoded) = serde_json::to_string(cmd)
        {
            labels.insert("mabox.service_cmd".to_owned(), encoded);
        }
        if let Some(port) = self.service_port {
            labels.insert("mabox.service_port".to_owned(), port.to_string());
        }
        if !self.publish_ports.is_empty() {
            labels.insert(
                "mabox.publish_ports".to_owned(),
                self.publish_ports.join(","),
            );
        }
        let autopause = if let Some(idle_ttl_ms) = self.autopause_idle_ttl_ms {
            mabox_control::AutopausePolicy {
                enabled: idle_ttl_ms > 0,
                idle_ttl_ms,
                grace_period_ms: self.autopause_grace_period_ms.unwrap_or(5_000),
            }
        } else {
            mabox_control::AutopausePolicy::default()
        };

        let mut policy = SandboxPolicy {
            profile: self.profile.clone(),
            harness: self.harness.clone(),
            pool: self.pool.clone().unwrap_or_default(),
            disk_size_mib: self.disk_size_mib,
            pids_limit: self.pids_limit,
            autopause,
            network,
            vaults: Vec::new(),
            mounts,
            secrets: self.secrets.clone(),
            ephemeral: self.ephemeral,
            checkpoint_durability: if self.ephemeral {
                CheckpointDurability::LocalOnly
            } else {
                self.checkpoint_durability
            },
            template_env: self.env_vars.clone(),
            template_workdir: self.workdir.clone(),
            labels,
            ..SandboxPolicy::default()
        };
        if let Some(min_class) = self.isolation_class {
            policy.isolation.min_class = min_class;
        }
        policy.ensure_secret_placeholders();
        policy
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    mabox_node::install_default_crypto_provider();
    let raw_args: Vec<String> = env::args().skip(1).collect();
    match Box::pin(dispatch_cli(&raw_args)).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("mabox: {error}");
            ExitCode::from(1)
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn dispatch_cli(raw_args: &[String]) -> Result<ExitCode, String> {
    let (mut globals, rest) = parse_global_prefix(raw_args)?;
    let Some((command, args)) = rest.split_first() else {
        println!("{MAIN_HELP}");
        return Ok(ExitCode::SUCCESS);
    };

    match command.as_str() {
        "-h" | "--help" | "help" => {
            println!("{MAIN_HELP}");
            Ok(ExitCode::SUCCESS)
        }
        "-V" | "--version" | "version" => {
            println!(
                "{}",
                format_version(version_wants_json(globals.json_output, args))?
            );
            Ok(ExitCode::SUCCESS)
        }
        "doctor" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox doctor [--json]\n\nCheck KVM/Firecracker, Apple VZ, Linux namespaces, gVisor, WSL2, and container runtime readiness."
                );
                return Ok(ExitCode::SUCCESS);
            }
            let json_flag = globals.json_output || args.iter().any(|a| a == "--json");
            cmd_doctor(json_flag)?;
            Ok(ExitCode::SUCCESS)
        }
        "init" => {
            cmd_init(args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "dev" => {
            cmd_dev(args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "create" | "up" => {
            if args_request_help_before_separator(args) {
                println!("{}", format_create_or_run_help(command));
                return Ok(ExitCode::SUCCESS);
            }
            cmd_create(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "run" => {
            if args_request_help_before_separator(args) {
                println!("{}", format_create_or_run_help("run"));
                return Ok(ExitCode::SUCCESS);
            }
            cmd_run(&mut globals, args).await
        }
        "exec" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox exec <SANDBOX> [--cwd DIR] [--env K=V]... [--timeout-ms MS] [--stream] [--detach] -- <CMD...>\n\nExecute a command inside a running sandbox."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_exec(&mut globals, args).await
        }
        "kill" | "signal" | "cancel" => {
            cmd_kill(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "archive" => {
            cmd_archive(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "pause" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox pause <SANDBOX> [--checkpoint ID] [--no-wait] [--timeout-ms MS]\n\nPause a running sandbox and commit a durable checkpoint."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_pause(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "resume" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox resume <SANDBOX> [--no-wait] [--timeout-ms MS]\n\nResume a paused sandbox."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_resume(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "restore" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox restore <SANDBOX> --checkpoint <ID> [--mode memory|disk|auto] [--vcpu N] [--memory-mib MIB] [--disk-size-mib MIB] [--no-wait]\n\nRestore or roll back a sandbox to a saved checkpoint."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_restore(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "fork" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox fork <SOURCE_SANDBOX> [--count N] [--id CHILD] [--checkpoint ID] [--node NODE|auto] [--mode memory|disk|auto] [--vcpu N] [--memory-mib MIB] [--disk-size-mib MIB]\n\nLive-fork 1 or N copy-on-write sandboxes directly from a running sandbox (or from a specific --checkpoint)."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_fork(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "snapshot" | "snapshots" | "checkpoint" | "checkpoints" => {
            cmd_snapshot(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "key" | "keys" => {
            cmd_key(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "quotas" | "quota" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox quotas [--tenant TENANT] [--json]\n\nInspect live tenant quota usage and configured ceilings."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_quotas(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "rm" | "destroy" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox rm <SANDBOX> [--no-wait] [--timeout-ms MS]\n\nDestroy a sandbox and release its compute slot."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_destroy(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "ps" | "ls" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox ps [--status STATE] [--node NODE_ID] [--label K=V]... [--limit N] [--cursor TOKEN] [--all] [--json]\n\nList sandboxes for the active tenant."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_ps(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "ops" | "operations" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox ops [--sandbox ID] [--kind KIND] [--phase PHASE] [--limit N] [--cursor TOKEN] [--all] [--json]\n\nList control-plane operations."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_ops(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "node" | "nodes" => {
            cmd_nodes(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "release" | "releases" => {
            cmd_release(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "rollout" | "rollouts" => {
            cmd_rollout(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "profiles" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox profiles [--json]\n\nList available workload trimming profiles."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_profiles(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "template" | "templates" => {
            cmd_template(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "service" | "services" | "svc" => {
            cmd_service(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "volume" | "volumes" | "vol" => {
            cmd_volume(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "network" | "networks" | "net" => {
            cmd_network(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "logs" => {
            cmd_logs(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "compose" => compose::cmd_compose(&mut globals, args).await,
        "docker-shim" => {
            let forwarded = build_docker_shim_dev_args(args);
            cmd_dev(&forwarded).await?;
            Ok(ExitCode::SUCCESS)
        }
        "promote" => {
            if args_request_help_before_separator(args) {
                print_promote_help();
                return Ok(ExitCode::SUCCESS);
            }
            cmd_promote(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "migrate" => {
            migrate::cmd_migrate(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "worktree" | "wt" => worktree::cmd_worktree(&mut globals, args).await,
        "duck" => duck_cli::cmd_duck(&mut globals, args).await,
        "git" => git_cli::cmd_git(&mut globals, args).await,
        "inspect" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox inspect <SANDBOX> [--json]\n\nPrint the full JSON record for one sandbox."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_inspect(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "cp" => {
            if args_request_help_before_separator(args) {
                println!(
                    "Usage: mabox cp <LOCAL_PATH> <SANDBOX>:/GUEST/PATH\n       mabox cp <SANDBOX>:/GUEST/PATH <LOCAL_PATH>\n\nCopy a file between the host and a running sandbox."
                );
                return Ok(ExitCode::SUCCESS);
            }
            cmd_cp(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "shell" => cmd_shell(&mut globals, args).await,
        "pipe" => cmd_pipe(&mut globals, args).await,
        "acp" => acp_proxy::cmd_acp(&globals, args).await,
        "stdio" => acp_proxy::cmd_stdio(&globals, args).await,
        "port-forward" | "pf" => {
            cmd_port_forward(&mut globals, args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "verify-attestation" => cmd_verify_attestation(&mut globals, args).await,
        other => Err(format!("unknown command {other:?}; run `mabox --help`")),
    }
}

fn parse_global_prefix(args: &[String]) -> Result<(GlobalOpts, Vec<String>), String> {
    let mut opts = GlobalOpts::from_env();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => {
                opts.endpoint = take_value(args, &mut index, "--endpoint")?;
            }
            "--token" => {
                opts.token = Some(take_value(args, &mut index, "--token")?);
            }
            "--tenant" => {
                opts.tenant = take_value(args, &mut index, "--tenant")?;
            }
            "--json" => {
                opts.json_output = true;
                index += 1;
            }
            _ => break,
        }
    }
    Ok((opts, args[index..].to_vec()))
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    let value = args
        .get(*index)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    *index += 1;
    Ok(value.clone())
}

/// Returns `true` if `args` contains `-h` or `--help` strictly before any `--`
/// argument separator so guest commands like `mabox exec sb -- ls --help` pass
/// `--help` straight through to the guest process (Issue #289).
pub(crate) fn args_request_help_before_separator(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            return false;
        }
        if arg == "-h" || arg == "--help" {
            return true;
        }
    }
    false
}

fn version_wants_json(globals_json: bool, args: &[String]) -> bool {
    globals_json || args.iter().any(|a| a == "--json")
}

fn format_version(json_output: bool) -> Result<String, String> {
    let version = env!("CARGO_PKG_VERSION");
    if json_output {
        serde_json::to_string_pretty(&json!({
            "name": "mabox",
            "version": version,
        }))
        .map_err(|e| e.to_string())
    } else {
        Ok(format!("mabox {version}"))
    }
}

fn format_create_or_run_help(command: &str) -> String {
    if command == "run" {
        "Usage: mabox run [OPTIONS] -- <CMD...>\n\nRun one command in an ephemeral sandbox and destroy it on exit.\n\nCOMMON OPTIONS\n  --template ID                     Launch from a Ready template\n  --image REF                       OCI image or rootfs path\n  --vcpu N                          Guest vCPU count (default 1)\n  --memory MIB                      Guest memory MiB (default 256)\n  --pids-limit N                    Override guest/container PID limit\n  --allow-host HOST                 Allow L7 egress host (repeatable)\n  --block-host HOST                 Block L7 egress host (repeatable)\n  --allow-private-ips               Allow RFC1918/private egress (IMDS always blocked)\n  --shadow HOST:/GUEST[:ro]         Mount isolated CoW shadow directory\n  --hide PATTERN                    Hide relative paths inside shadow mounts\n  --secret ENV=ref@host1,host2      Placeholder-injected egress secret\n  --stream                          Stream stdout/stderr live\n  --no-wait                         Return immediately without waiting".to_owned()
    } else {
        format!(
            "Usage: mabox {command} [OPTIONS]\n\nCreate, assign, and wait for a sandbox.\n\nCOMMON OPTIONS\n  --id SANDBOX_ID                   Explicit sandbox identifier\n  --template ID                     Launch from a Ready template\n  --image REF                       OCI image or rootfs path\n  --profile NAME                    Runtime profile\n  --pool POOL                       Target worker pool\n  --vcpu N                          Guest vCPU count (default 1)\n  --memory MIB                      Guest memory MiB (default 256)\n  --disk-mib MIB                    Writable rootfs size in MiB\n  --pids-limit N                    Override guest/container PID limit\n  --allow-host HOST                 Allow L7 egress host (repeatable)\n  --block-host HOST                 Block L7 egress host (repeatable)\n  --deny-network                    Default-deny outbound egress\n  --allow-private-ips               Allow RFC1918/private egress (IMDS always blocked)\n  --shadow HOST:/GUEST[:ro]         Mount isolated CoW shadow directory\n  --mount HOST:/GUEST[:ro]          Mount host path directly\n  --hide PATTERN                    Hide relative paths inside shadow mounts\n  --secret ENV=ref@host1,host2      Placeholder-injected egress secret\n  -l, --label K=V                   Attach metadata label (repeatable)\n  --ephemeral                       Local-only ephemeral checkpoint durability\n  --no-wait                         Return immediately without waiting"
        )
    }
}

fn format_gvisor_doctor_status(
    os: &str,
    gvisor: &mabox_node::GVisorCapabilities,
    mkfs_erofs: bool,
) -> String {
    if gvisor.available {
        format!(
            "ready (version={} binary={} erofs={} overlay2_self={} mkfs_erofs={} nvproxy={})",
            gvisor.version.as_deref().unwrap_or("unknown"),
            gvisor
                .binary
                .as_ref()
                .map_or("-".to_owned(), |p| p.display().to_string()),
            gvisor.erofs.supported,
            gvisor.erofs.overlay2_supported,
            mkfs_erofs,
            gvisor.nvproxy_available,
        )
    } else if os == "linux" {
        format!(
            "unavailable ({}; install via `sudo MABOX_INSTALL_ONLY=true deploy/production/setup-worker-gvisor.sh`)",
            gvisor
                .detail
                .as_deref()
                .unwrap_or("runsc not found in PATH")
        )
    } else {
        format!(
            "unavailable ({})",
            gvisor.detail.as_deref().unwrap_or("gVisor is Linux-only")
        )
    }
}

fn format_crun_doctor_diagnostics(crun: &mabox_node::CrunCapabilities) -> Vec<String> {
    let mut lines = Vec::new();
    match crun.docker_forward_posture {
        mabox_node::engine_kit::DockerForwardPosture::AllowOrAbsent
        | mabox_node::engine_kit::DockerForwardPosture::DropWithPassthrough => {}
        mabox_node::engine_kit::DockerForwardPosture::DropNeedsDockerUserPassthrough => {
            lines.push(
                "    note (Docker FWD):  mabox auto-installs scoped `mbxc*` rules in `ip filter DOCKER-USER` on startup (or set MABOX_DOCKER_USER_AUTO_BYPASS=false and run `nft insert rule ip filter DOCKER-USER iifname \"mbxc*\" accept && nft insert rule ip filter DOCKER-USER oifname \"mbxc*\" ct state established,related accept`)"
                    .to_owned(),
            );
        }
        mabox_node::engine_kit::DockerForwardPosture::DropWithoutDockerUserChain => {
            lines.push(
                "    note (Docker FWD):  host `table ip filter` chain `FORWARD` has `policy drop` without `DOCKER-USER`; direct-egress `crun` traffic on `mbxc*` may be dropped"
                    .to_owned(),
            );
        }
    }
    if let Some(warn) = &crun.userns_default_state_dir_warning {
        lines.push(format!("    warn (userns dir):  {warn}"));
    }
    lines
}

#[allow(clippy::too_many_lines)]
fn cmd_doctor(json_output: bool) -> Result<(), String> {
    let report = probe_host_runtime_report();
    if json_output {
        let rendered = serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?;
        println!("{rendered}");
        return Ok(());
    }
    println!("mabox host diagnostics ({}/{})", report.os, report.arch);
    if report.host_kernel.version.is_some() {
        println!(
            "  Host Linux kernel:    {} (min_supported={} full_feature={} recommended={} uffdio_continue={} ublk_send_zc={} ublk_zero_copy={} fuse_passthrough={})",
            report.host_kernel.version_label(),
            report.host_kernel.meets_min_supported,
            report.host_kernel.meets_full_feature,
            report.host_kernel.meets_recommended,
            report.host_kernel.supports_uffdio_continue,
            report.host_kernel.supports_ublk_and_send_zc,
            report.host_kernel.supports_ublk_zero_copy,
            report.host_kernel.supports_fuse_passthrough,
        );
    }
    println!(
        "  Firecracker / KVM:    kvm={} vsock={} tun={} uffd={} artifacts={} version={} (full_feature={} entropy={} pmem={} sync_snapshot_files={} free_page_reporting={})",
        report.firecracker.kvm,
        report.firecracker.vsock,
        report.firecracker.tun,
        report.uffd_supported,
        report.firecracker_artifacts_configured,
        report.firecracker_caps.version_label(),
        report.firecracker_caps.meets_full_feature,
        report.firecracker_caps.entropy_device,
        report.firecracker_caps.virtio_pmem,
        report.firecracker_caps.sync_snapshot_files,
        report.firecracker_caps.free_page_reporting,
    );
    let apple_vz_status = if report.apple_vz.available {
        format!(
            "ready (save_restore={} kernel={} rootfs={})",
            report.apple_vz.save_restore_supported,
            report
                .apple_vz
                .kernel_path
                .as_ref()
                .map_or("-".to_owned(), |p| p.display().to_string()),
            report
                .apple_vz
                .rootfs_path
                .as_ref()
                .map_or("-".to_owned(), |p| p.display().to_string()),
        )
    } else {
        format!(
            "unavailable ({})",
            report
                .apple_vz
                .detail
                .as_deref()
                .unwrap_or("macOS Virtualization.framework not ready")
        )
    };
    println!("  Apple Virtualization: {apple_vz_status}");
    let mkfs_erofs = env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|dir| dir.join("mkfs.erofs").is_file()));
    let gvisor_status = format_gvisor_doctor_status(&report.os, &report.gvisor, mkfs_erofs);
    println!("  gVisor (runsc):       {gvisor_status}");
    let crun_status = if report.crun.supported {
        format!(
            "ready (version={} binary={} cgroup_v2={} storage_mode={} mkfs_erofs={})",
            report.crun.crun_version.as_deref().unwrap_or("unknown"),
            report
                .crun
                .binary
                .as_ref()
                .map_or("crun".to_owned(), |p| p.display().to_string()),
            report.crun.cgroup_v2,
            report.crun.storage_mode(),
            report.crun.mkfs_erofs_available,
        )
    } else {
        format!(
            "unavailable ({}; storage_mode={} mkfs_erofs={})",
            report
                .crun
                .detail
                .as_deref()
                .unwrap_or("daemonless crun not ready"),
            report.crun.storage_mode(),
            report.crun.mkfs_erofs_available,
        )
    };
    println!("  Daemonless crun:      {crun_status}");
    for line in format_crun_doctor_diagnostics(&report.crun) {
        println!("{line}");
    }
    let linux_ns_status = if report.linux_ns.available {
        format!(
            "ready (rootfs={})",
            report
                .linux_ns
                .rootfs_dir
                .as_ref()
                .map_or("-".to_owned(), |p| p.display().to_string())
        )
    } else {
        format!(
            "unavailable ({})",
            report
                .linux_ns
                .detail
                .as_deref()
                .unwrap_or("Linux namespaces not ready")
        )
    };
    println!("  Linux Namespaces:     {linux_ns_status}");
    let wsl_status = if report.wsl.available {
        format!(
            "ready (distro={} nested_kvm={})",
            report.wsl.distro.as_deref().unwrap_or("default"),
            report.wsl.nested_kvm
        )
    } else {
        format!(
            "unavailable ({})",
            report
                .wsl
                .detail
                .as_deref()
                .unwrap_or("Windows Hyper-V / WSL2 not ready")
        )
    };
    println!("  Windows WSL2:         {wsl_status}");
    println!(
        "  Local metadata/FS:    SQLite WAL (group commit) + LocalFS CoW (optional --store lsm)"
    );
    let container_status = if report.container.available {
        format!(
            "ready (engine={} version={})",
            report
                .container
                .engine
                .map_or("unknown".to_owned(), |e| e.to_string()),
            report
                .container
                .server_version
                .as_deref()
                .unwrap_or("unknown")
        )
    } else {
        format!(
            "unavailable ({})",
            report
                .container
                .detail
                .as_deref()
                .unwrap_or("no docker/podman daemon")
        )
    };
    println!("  Container fallback:   {container_status}");
    match report.recommended_local_backend {
        Some(backend) => {
            println!("  Local dev runtime:    {backend} (run `mabox dev` to start)");
        }
        None => {
            println!(
                "  Local dev runtime:    none ready (run `mabox init` for native microVM/namespace artifacts, or start Docker/Podman)"
            );
        }
    }
    Ok(())
}

fn find_local_artifact_builder_script() -> Option<PathBuf> {
    let mut roots = Vec::new();
    if let Some(root) = env::var_os("MABOX_REPO_ROOT").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(root));
    }
    if let Ok(cwd) = env::current_dir() {
        roots.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors() {
            roots.push(ancestor.to_path_buf());
        }
    }
    roots.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    for root in roots {
        let candidate = root.join("scripts").join("build-local-vm-artifacts.sh");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

async fn cmd_init(args: &[String]) -> Result<(), String> {
    let mut artifacts_dir = default_local_artifacts_dir();
    let mut force = false;
    let mut from_source = false;
    let mut init_runtime = "vm".to_owned();
    let mut url: Option<String> = env::var("MABOX_ARTIFACTS_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let mut sha256: Option<String> = env::var("MABOX_ARTIFACTS_SHA256")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox init [OPTIONS]\n\nInitializes local Linux microVM artifacts (`--runtime vm`, default) or installs the SHA-256 verified pinned static `crun` binary (`--runtime crun`) into ~/.mabox/artifacts.\n\n  --runtime KIND    vm | crun (default vm)\n  --dir PATH        Output artifacts directory (default ~/.mabox/artifacts)\n  --url URL         Download URL override (env: MABOX_ARTIFACTS_URL)\n  --sha256 HEX      Expected SHA-256 digest override (auto-verified against runtime-deps.toml for --runtime crun)\n  --from-source     Force local zero-Docker native VM build (rust-lld + Alpine HTTPS + native VZ/Linux builder)\n  --force           Rebuild or re-download artifacts even if already present"
                );
                return Ok(());
            }
            "--runtime" => {
                init_runtime = take_value(args, &mut i, "--runtime")?.to_ascii_lowercase();
            }
            "--dir" => artifacts_dir = PathBuf::from(take_value(args, &mut i, "--dir")?),
            "--url" => url = Some(take_value(args, &mut i, "--url")?),
            "--sha256" => sha256 = Some(take_value(args, &mut i, "--sha256")?),
            "--from-source" => {
                from_source = true;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox init`: {other}")),
        }
    }

    match init_runtime.as_str() {
        "crun" => {
            return init_crun_runtime(&artifacts_dir, url.as_deref(), sha256.as_deref(), force)
                .await;
        }
        "vm" | "default" | "firecracker" | "apple-vz" => {}
        other => {
            return Err(format!(
                "unsupported `mabox init --runtime` {other:?}; use `vm` or `crun`"
            ));
        }
    }

    if !force
        && artifacts_dir.join("vmlinux").is_file()
        && artifacts_dir.join("initramfs.img").is_file()
        && artifacts_dir.join("rootfs.ext4").is_file()
    {
        println!(
            "mabox local artifacts already present in {} (pass --force to refresh)",
            artifacts_dir.display()
        );
        return Ok(());
    }

    if !from_source && let Some(download_url) = url {
        local_attach::download_prebuilt_artifacts(&download_url, sha256.as_deref(), &artifacts_dir)
            .await?;
        println!(
            "mabox local artifacts installed in {} (run `mabox doctor` or `mabox dev`)",
            artifacts_dir.display()
        );
        return Ok(());
    }

    let script = find_local_artifact_builder_script().ok_or_else(|| {
        "could not locate scripts/build-local-vm-artifacts.sh (run from the mabox repository, set MABOX_REPO_ROOT, or pass `--url <release-tarball>`)"
            .to_owned()
    })?;
    let mut cmd = Command::new("bash");
    cmd.arg(&script).env("MABOX_ARTIFACTS_DIR", &artifacts_dir);
    if force {
        cmd.env("MABOX_FORCE_REBUILD", "1");
    }
    let status = cmd
        .status()
        .map_err(|e| format!("failed to run {}: {e}", script.display()))?;
    if !status.success() {
        return Err(format!(
            "{} exited with status {:?}",
            script.display(),
            status.code()
        ));
    }
    println!(
        "mabox local artifacts ready in {} (run `mabox doctor` or `mabox dev`)",
        artifacts_dir.display()
    );
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn resolve_crun_install_target(
    arch: &str,
    url_override: Option<&str>,
    sha256_override: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let download_url = match url_override {
        Some(custom) => custom.to_owned(),
        None => pinned_crun_download_url(arch).ok_or_else(|| {
            format!(
                "no pinned static crun binary available for Linux architecture {arch:?}; install `crun` via your distro package manager or pass `--url <URL> --sha256 <HEX>`"
            )
        })?,
    };
    let expected_sha = match (sha256_override, url_override) {
        (Some(custom), _) => Some(custom.to_owned()),
        (None, None) => pinned_crun_sha256(arch).map(str::to_owned),
        (None, Some(_)) => None,
    };
    Ok((download_url, expected_sha))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn crun_init_erofs_fallback_note(mkfs_erofs_available: bool) -> Option<&'static str> {
    if mkfs_erofs_available {
        None
    } else {
        Some(
            "  note: mabox includes a built-in pure-Rust uncompressed EROFS packer; install `erofs-utils` (`mkfs.erofs` / `fsck.erofs`) for optional compressed EROFS images",
        )
    }
}

#[cfg_attr(not(target_os = "linux"), allow(clippy::unused_async))]
async fn init_crun_runtime(
    artifacts_dir: &Path,
    url_override: Option<&str>,
    sha256_override: Option<&str>,
    force: bool,
) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (artifacts_dir, url_override, sha256_override, force);
        Err(format!(
            "`mabox init --runtime crun` is supported on Linux hosts only (current host: {}/{}); on macOS/Windows run `mabox init` for native VM artifacts",
            env::consts::OS,
            env::consts::ARCH
        ))
    }

    #[cfg(target_os = "linux")]
    {
        let dest = artifacts_dir.join("crun");
        if !force && dest.is_file() {
            let caps = probe_crun_capabilities();
            println!(
                "mabox static crun already present at {} (version={} storage_mode={} mkfs_erofs={}; pass --force to re-download)",
                dest.display(),
                caps.crun_version.as_deref().unwrap_or("unknown"),
                caps.storage_mode(),
                caps.mkfs_erofs_available
            );
            return Ok(());
        }

        let (download_url, expected_sha) =
            resolve_crun_install_target(env::consts::ARCH, url_override, sha256_override)?;

        local_attach::download_and_install_verified_binary(
            &download_url,
            expected_sha.as_deref(),
            &dest,
        )
        .await?;

        let caps = probe_crun_capabilities();
        println!(
            "mabox installed pinned static crun v{PINNED_CRUN_VERSION} -> {}",
            dest.display()
        );
        println!(
            "  rootfs storage mode: {} (cgroup_v2={} mkfs_erofs={})",
            caps.storage_mode(),
            caps.cgroup_v2,
            caps.mkfs_erofs_available
        );
        if let Some(note) = crun_init_erofs_fallback_note(caps.mkfs_erofs_available) {
            println!("{note}");
        }
        println!("  next: run `mabox doctor` or `mabox dev --runtime crun`");
        Ok(())
    }
}

fn build_docker_shim_dev_args(args: &[String]) -> Vec<String> {
    let mut forwarded = vec!["--docker-sock".to_owned()];
    let mut i = 0;
    while i < args.len() {
        if (args[i] == "--sock" || args[i] == "--docker-sock")
            && let Some(path) = args.get(i.saturating_add(1))
        {
            forwarded = vec!["--docker-sock".to_owned(), path.clone()];
            i = i.saturating_add(2);
            continue;
        }
        forwarded.push(args[i].clone());
        i = i.saturating_add(1);
    }
    forwarded
}

fn apply_dev_docker_sock_flag(next: Option<&String>, opts: &mut DevServerOptions) -> bool {
    if opts.docker_context_mode == dev_server::DockerContextMode::Disabled {
        opts.docker_context_mode = dev_server::DockerContextMode::Register;
    }
    if let Some(next) = next
        && !next.starts_with('-')
    {
        opts.docker_sock = Some(PathBuf::from(next));
        true
    } else {
        opts.docker_sock = Some(docker_api::default_docker_sock_path());
        false
    }
}

fn apply_dev_use_context_flag(opts: &mut DevServerOptions) {
    opts.docker_context_mode = dev_server::DockerContextMode::RegisterAndUse;
    if opts.docker_sock.is_none() {
        opts.docker_sock = Some(docker_api::default_docker_sock_path());
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_dev(args: &[String]) -> Result<(), String> {
    let addr = env::var("MABOX_CONTROL_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let state_dir = default_local_state_dir();
    let node_id = env::var("MABOX_NODE_ID").unwrap_or_else(|_| "local-dev".to_owned());
    let runtime = RuntimeSelection::parse(env::var("MABOX_RUNTIME").ok().as_deref())?;
    let store = LocalStoreKind::parse(env::var("MABOX_LOCAL_STORE").ok().as_deref())?;
    let mut opts = DevServerOptions::local_defaults(addr, state_dir, node_id, runtime, store);

    if let Ok(raw) = env::var("MABOX_LOCAL_CONCURRENCY")
        && let Ok(n) = raw.trim().parse::<usize>()
        && n > 0
    {
        opts.concurrency = Some(n);
    }
    if let Ok(raw) = env::var("MABOX_CPU_OVERCOMMIT_RATIO")
        && let Ok(ratio) = raw.trim().parse::<f64>()
        && ratio.is_finite()
        && ratio >= 1.0
    {
        opts.cpu_overcommit = ratio;
    }
    if let Ok(raw) = env::var("MABOX_MEMORY_OVERCOMMIT_RATIO")
        && let Ok(ratio) = raw.trim().parse::<f64>()
        && ratio.is_finite()
        && ratio >= 1.0
    {
        opts.memory_overcommit = ratio;
    }

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox dev [OPTIONS]\n\n  --addr ADDR               Bind address (default 127.0.0.1:8080)\n  --state-dir DIR           State directory (default ~/.mabox/state)\n  --node-id ID              Local worker node id (default local-dev)\n  --runtime KIND            auto | firecracker | apple-vz | gvisor | crun | linux-ns | wsl | container | in-memory (default auto)\n  --store KIND              sqlite | lsm (default sqlite)\n  --concurrency N           Parallel lifecycle worker concurrency (default clamp(2*cores, 16..32))\n  --cpu-overcommit RATIO    Local CPU oversubscription multiplier (default 8.0)\n  --memory-overcommit RATIO Local memory oversubscription multiplier (default 4.0)\n  --max-host-mem-pct PCT    Hard host physical RAM OOM-guard watermark (default 90; 0 disables)\n  --balloon-pct PCT         Soft host physical RAM watermark for virtio-balloon reclaim (default 75)\n  --no-golden               Disable automatic golden hardware snapshot pre-warming/restore\n  --no-evict-on-pause       Keep VM processes alive on pause instead of evicting RAM to disk\n  --default-image IMG       Default OCI image for container fallback runtime (default alpine:3.20)\n  --cpus N                  Explicit advertised CPU capacity override\n  --memory-mib N            Explicit advertised memory capacity override (MiB)"
                );
                return Ok(());
            }
            "--addr" => opts.addr = take_value(args, &mut i, "--addr")?,
            "--state-dir" => {
                opts.state_dir = PathBuf::from(take_value(args, &mut i, "--state-dir")?);
                opts.state_dir_explicit = true;
            }
            "--node-id" => opts.node_id = take_value(args, &mut i, "--node-id")?,
            "--runtime" => {
                opts.runtime =
                    RuntimeSelection::parse(Some(&take_value(args, &mut i, "--runtime")?))?;
            }
            "--store" => {
                opts.store = LocalStoreKind::parse(Some(&take_value(args, &mut i, "--store")?))?;
            }
            "--docker-sock" => {
                let consumed_next =
                    apply_dev_docker_sock_flag(args.get(i.saturating_add(1)), &mut opts);
                i = i.saturating_add(if consumed_next { 2 } else { 1 });
            }
            "--use-context" => {
                apply_dev_use_context_flag(&mut opts);
                i = i.saturating_add(1);
            }
            "--concurrency" => {
                let raw = take_value(args, &mut i, "--concurrency")?;
                let n = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --concurrency: {e}"))?;
                if n == 0 {
                    return Err("--concurrency must be >= 1".to_owned());
                }
                opts.concurrency = Some(n);
            }
            "--cpu-overcommit" => {
                let raw = take_value(args, &mut i, "--cpu-overcommit")?;
                let ratio = raw
                    .parse::<f64>()
                    .map_err(|e| format!("invalid --cpu-overcommit: {e}"))?;
                if !ratio.is_finite() || ratio < 1.0 {
                    return Err("--cpu-overcommit must be >= 1.0".to_owned());
                }
                opts.cpu_overcommit = ratio;
            }
            "--memory-overcommit" => {
                let raw = take_value(args, &mut i, "--memory-overcommit")?;
                let ratio = raw
                    .parse::<f64>()
                    .map_err(|e| format!("invalid --memory-overcommit: {e}"))?;
                if !ratio.is_finite() || ratio < 1.0 {
                    return Err("--memory-overcommit must be >= 1.0".to_owned());
                }
                opts.memory_overcommit = ratio;
            }
            "--max-host-mem-pct" => {
                let raw = take_value(args, &mut i, "--max-host-mem-pct")?;
                let pct = raw
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --max-host-mem-pct: {e}"))?;
                if pct > 99 {
                    return Err("--max-host-mem-pct must be in 0..=99".to_owned());
                }
                opts.max_host_memory_pct = pct;
            }
            "--balloon-pct" => {
                let raw = take_value(args, &mut i, "--balloon-pct")?;
                let pct = raw
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --balloon-pct: {e}"))?;
                if pct > 99 {
                    return Err("--balloon-pct must be in 0..=99".to_owned());
                }
                opts.balloon_reclaim_pct = pct;
            }
            "--no-golden" => {
                opts.golden_snapshots = false;
                i += 1;
            }
            "--no-evict-on-pause" => {
                opts.evict_on_pause = false;
                i += 1;
            }
            "--default-image" => {
                opts.default_image = Some(take_value(args, &mut i, "--default-image")?);
            }
            "--cpus" => {
                let raw = take_value(args, &mut i, "--cpus")?;
                opts.capacity_cpu = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --cpus: {e}"))?,
                );
            }
            "--memory-mib" => {
                let raw = take_value(args, &mut i, "--memory-mib")?;
                opts.capacity_memory_mib = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --memory-mib: {e}"))?,
                );
            }
            "--quiet" | "-q" => {
                opts.quiet = true;
                i += 1;
            }
            "--auto-exit-idle-secs" => {
                let raw = take_value(args, &mut i, "--auto-exit-idle-secs")?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --auto-exit-idle-secs: {e}"))?;
                opts.auto_exit_idle_secs = (secs > 0).then_some(secs);
            }
            "--console-dir" => {
                let raw = take_value(args, &mut i, "--console-dir")?;
                opts.console_dir = Some(PathBuf::from(raw));
            }
            "--no-console" => {
                opts.console_dir = None;
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox dev`: {other}")),
        }
    }

    run_dev_foreground(opts)
        .await
        .map_err(|error| error.to_string())
}

async fn cmd_create(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let (flags, trailing) = parse_create_flags(globals, args, false)?;
    if !trailing.is_empty() {
        return Err(format!(
            "unexpected positional arguments for `mabox create`: {}",
            trailing.join(" ")
        ));
    }
    let client = globals.client()?;
    let record = create_and_start_sandbox(&client, &globals.tenant, &flags).await?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
        );
    } else {
        println!("{}", record["sandbox"].as_str().unwrap_or_default());
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_run(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut cwd: Option<String> = None;
    let mut env_vars = BTreeMap::new();
    let mut timeout_ms: Option<u64> = None;
    let mut stream = false;
    let mut auto_apple = apple_routing::AutoAppleOpts::default();

    // Split on `--` first so guest command flags aren't parsed as mabox flags.
    let (flag_slice, cmd_slice) = match args.iter().position(|a| a == "--") {
        Some(pos) => (&args[..pos], &args[pos + 1..]),
        None => (args, &[][..]),
    };

    let mut filtered_create_args = Vec::new();
    let mut i = 0;
    while i < flag_slice.len() {
        match flag_slice[i].as_str() {
            "--cwd" | "-w" => cwd = Some(take_value(flag_slice, &mut i, "--cwd")?),
            "-e" | "--env" => {
                let raw = take_value(flag_slice, &mut i, "--env")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env {raw:?}; expected KEY=VALUE"))?;
                env_vars.insert(k.to_owned(), v.to_owned());
            }
            "--timeout-ms" => {
                let raw = take_value(flag_slice, &mut i, "--timeout-ms")?;
                timeout_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --timeout-ms: {e}"))?,
                );
            }
            "--stream" => {
                stream = true;
                i += 1;
            }
            "--auto-apple" => {
                auto_apple.enabled = true;
                i += 1;
            }
            "--macos-pool" => {
                auto_apple.macos_pool = take_value(flag_slice, &mut i, "--macos-pool")?;
                auto_apple.enabled = true;
            }
            "--macos-image" => {
                auto_apple.macos_image_ref = take_value(flag_slice, &mut i, "--macos-image")?;
                auto_apple.enabled = true;
            }
            "--workspace" => {
                auto_apple.workspace_dir = Some(take_value(flag_slice, &mut i, "--workspace")?);
            }
            "--macos-workspace" => {
                auto_apple.macos_workspace_dir =
                    Some(take_value(flag_slice, &mut i, "--macos-workspace")?);
            }
            _ => {
                filtered_create_args.push(flag_slice[i].clone());
                i += 1;
            }
        }
    }

    let (flags, positional) = parse_create_flags(globals, &filtered_create_args, true)?;
    let command: Vec<String> = if cmd_slice.is_empty() {
        positional
    } else {
        cmd_slice.to_vec()
    };
    if command.is_empty() {
        return Err("missing command for `mabox run`; example: mabox run -- echo hi".to_owned());
    }

    let client = globals.client()?;
    let record = create_and_start_sandbox(&client, &globals.tenant, &flags).await?;
    let sandbox_id = record["sandbox"]
        .as_str()
        .ok_or_else(|| "control plane omitted sandbox id".to_owned())?
        .to_owned();

    let exec_result = if auto_apple.enabled {
        apple_routing::execute_auto_apple(
            &client,
            &globals.tenant,
            &sandbox_id,
            &command,
            cwd,
            env_vars,
            timeout_ms,
            &auto_apple,
            globals.json_output,
        )
        .await
    } else if stream {
        execute_command_streaming(
            &client,
            &globals.tenant,
            &sandbox_id,
            &command,
            cwd,
            env_vars,
            timeout_ms,
            globals.json_output,
        )
        .await
    } else {
        execute_command(
            &client,
            &globals.tenant,
            &sandbox_id,
            &command,
            cwd,
            env_vars,
            timeout_ms,
            globals.json_output,
        )
        .await
    };

    let destroy_res = destroy_sandbox(&client, &globals.tenant, &sandbox_id).await;
    if let Err(err) = destroy_res {
        eprintln!("mabox: warning: failed to destroy ephemeral sandbox {sandbox_id}: {err}");
    }

    exec_result
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ExecCmdArgs {
    sandbox_id: String,
    cwd: Option<String>,
    env_vars: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    stream: bool,
    detach: bool,
    auto_apple: apple_routing::AutoAppleOpts,
    command: Vec<String>,
}

fn parse_exec_args(globals: &mut GlobalOpts, args: &[String]) -> Result<ExecCmdArgs, String> {
    let mut sandbox_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut env_vars = BTreeMap::new();
    let mut timeout_ms: Option<u64> = None;
    let mut stream = false;
    let mut detach = false;
    let mut auto_apple = apple_routing::AutoAppleOpts::default();
    let mut command: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                command.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--cwd" | "-w" => cwd = Some(take_value(args, &mut i, "--cwd")?),
            "-e" | "--env" => {
                let raw = take_value(args, &mut i, "--env")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env {raw:?}; expected KEY=VALUE"))?;
                env_vars.insert(k.to_owned(), v.to_owned());
            }
            "--timeout-ms" => {
                let raw = take_value(args, &mut i, "--timeout-ms")?;
                timeout_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --timeout-ms: {e}"))?,
                );
            }
            "--stream" => {
                stream = true;
                i += 1;
            }
            "--detach" | "-d" => {
                detach = true;
                i += 1;
            }
            "--auto-apple" => {
                auto_apple.enabled = true;
                i += 1;
            }
            "--macos-pool" => {
                auto_apple.macos_pool = take_value(args, &mut i, "--macos-pool")?;
                auto_apple.enabled = true;
            }
            "--macos-image" => {
                auto_apple.macos_image_ref = take_value(args, &mut i, "--macos-image")?;
                auto_apple.enabled = true;
            }
            "--workspace" => {
                auto_apple.workspace_dir = Some(take_value(args, &mut i, "--workspace")?);
            }
            "--macos-workspace" => {
                auto_apple.macos_workspace_dir =
                    Some(take_value(args, &mut i, "--macos-workspace")?);
            }
            other if sandbox_id.is_none() && !other.starts_with('-') => {
                sandbox_id = Some(other.to_owned());
                i += 1;
            }
            _ => {
                command.extend_from_slice(&args[i..]);
                break;
            }
        }
    }

    if stream && detach {
        return Err("`--stream` and `--detach` cannot be combined".to_owned());
    }
    if auto_apple.enabled && detach {
        return Err("`--auto-apple` and `--detach` cannot be combined".to_owned());
    }
    let sandbox_id = sandbox_id.ok_or_else(|| {
        "usage: mabox exec <sandbox> [--stream|--detach|--auto-apple] [--cwd DIR] [-e KEY=VAL] [--timeout-ms MS] -- <program> [args...]"
            .to_owned()
    })?;
    if command.is_empty() {
        return Err("missing command for `mabox exec`".to_owned());
    }

    Ok(ExecCmdArgs {
        sandbox_id,
        cwd,
        env_vars,
        timeout_ms,
        stream,
        detach,
        auto_apple,
        command,
    })
}

async fn cmd_exec(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") && !args.iter().any(|a| a == "--") {
        println!(
            "Usage: mabox exec <sandbox> [OPTIONS] -- <program> [args...]\n\n  --stream              Stream stdout/stderr chunks live as the process runs\n  --detach, -d          Submit command asynchronously and print its operation_id\n  --auto-apple          Transparently offload Apple tools (xcodebuild/xcrun/simctl/codesign) to macOS pool\n  --macos-pool POOL     Target macOS pool for --auto-apple (default macos-arm64)\n  --macos-image REF     Target macOS guest image ref (default macos)\n  --workspace DIR       Linux workspace directory synced during Apple offload (default /workspace)\n  --macos-workspace DIR macOS workspace directory (defaults to --workspace)\n  --cwd, -w DIR         Working directory inside the sandbox\n  --env, -e K=V         Inject environment variable (repeatable)\n  --timeout-ms MS       Guest execution timeout in milliseconds"
        );
        return Ok(ExitCode::SUCCESS);
    }
    let parsed = parse_exec_args(globals, args)?;
    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &parsed.sandbox_id).await?;
    if parsed.auto_apple.enabled {
        return apple_routing::execute_auto_apple(
            &client,
            &globals.tenant,
            &sandbox_id,
            &parsed.command,
            parsed.cwd,
            parsed.env_vars,
            parsed.timeout_ms,
            &parsed.auto_apple,
            globals.json_output,
        )
        .await;
    }
    if parsed.detach {
        let resp = submit_exec_request(
            &client,
            &globals.tenant,
            &sandbox_id,
            &parsed.command,
            parsed.cwd,
            parsed.env_vars,
            parsed.timeout_ms,
            0,
            false,
        )
        .await?;
        if globals.json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
        } else {
            let op_id = resp["operation_id"]
                .as_str()
                .ok_or_else(|| "missing operation_id from /v1/exec".to_owned())?;
            println!("{op_id}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    if parsed.stream {
        return execute_command_streaming(
            &client,
            &globals.tenant,
            &sandbox_id,
            &parsed.command,
            parsed.cwd,
            parsed.env_vars,
            parsed.timeout_ms,
            globals.json_output,
        )
        .await;
    }
    execute_command(
        &client,
        &globals.tenant,
        &sandbox_id,
        &parsed.command,
        parsed.cwd,
        parsed.env_vars,
        parsed.timeout_ms,
        globals.json_output,
    )
    .await
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct KillCmdArgs {
    operation_id: String,
    signal: ExecSignal,
    wait_ms: u64,
}

fn parse_kill_args(globals: &mut GlobalOpts, args: &[String]) -> Result<KillCmdArgs, String> {
    let mut operation_id: Option<String> = None;
    let mut signal = ExecSignal::Terminate;
    let mut wait_ms = 5_000_u64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--signal" | "-s" => {
                let raw = take_value(args, &mut i, "--signal")?;
                signal = ExecSignal::parse_name(&raw)?;
            }
            "--wait-ms" => {
                let raw = take_value(args, &mut i, "--wait-ms")?;
                wait_ms = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --wait-ms: {e}"))?;
            }
            other if !other.starts_with('-') && operation_id.is_none() => {
                operation_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox kill`: {other}")),
        }
    }
    let operation_id = operation_id.ok_or_else(|| {
        "usage: mabox kill <operation_id> [--signal SIGTERM|SIGINT|SIGKILL|...] [--wait-ms MS]"
            .to_owned()
    })?;
    Ok(KillCmdArgs {
        operation_id,
        signal,
        wait_ms,
    })
}

async fn cmd_kill(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Usage: mabox kill <operation_id> [OPTIONS]\n\nDeliver a POSIX signal to an active exec operation's guest process group.\n\n  --signal, -s SIG  Signal name or number (default SIGTERM; supports SIGINT, SIGTERM, SIGKILL, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2)\n  --wait-ms MS      Milliseconds to wait for worker delivery confirmation (default 5000)"
        );
        return Ok(());
    }
    let parsed = parse_kill_args(globals, args)?;
    let client = globals.client()?;
    let path = format!(
        "/v1/exec/{}/signal",
        percent_encode_query_value(&parsed.operation_id)
    );
    let resp: Value = client
        .post_json(
            &path,
            &json!({
                "signal": parsed.signal.posix_name(),
                "wait_ms": parsed.wait_ms,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let sig_name = resp["signal"]
        .as_str()
        .unwrap_or(parsed.signal.posix_name());
    if resp["already_finished"].as_bool().unwrap_or(false) {
        println!("operation {} already finished", parsed.operation_id);
    } else if resp["delivered"].as_bool().unwrap_or(false) {
        if let Some(pid) = resp["pid"].as_u64() {
            println!(
                "delivered {sig_name} to {} (pid={pid})",
                parsed.operation_id
            );
        } else {
            println!("delivered {sig_name} to {}", parsed.operation_id);
        }
    } else if let Some(err) = resp["error"].as_str() {
        println!("queued {sig_name} for {}: {err}", parsed.operation_id);
    } else {
        println!("queued {sig_name} for {}", parsed.operation_id);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ArchiveCmdArgs {
    Upload {
        sandbox_id: String,
        local_path: PathBuf,
        remote_dir: String,
        create_parents: bool,
        max_bytes: Option<u64>,
        raw: bool,
    },
    Download {
        sandbox_id: String,
        remote_path: String,
        local_dest: PathBuf,
        max_bytes: Option<u64>,
        raw: bool,
    },
}

fn print_archive_help() {
    println!(
        "mabox archive — stream tar archives directly into/out of a running sandbox

USAGE
  mabox archive upload <SANDBOX> <LOCAL_PATH> <REMOTE_DIR> [--create-parents] [--max-bytes N] [--raw]
  mabox archive download <SANDBOX> <REMOTE_PATH> <LOCAL_DEST> [--max-bytes N] [--raw]"
    );
}

fn parse_archive_args(globals: &mut GlobalOpts, args: &[String]) -> Result<ArchiveCmdArgs, String> {
    let Some((subcmd, rest)) = args.split_first() else {
        return Err(
            "usage: mabox archive upload|download <sandbox> <src> <dst> [OPTIONS]".to_owned(),
        );
    };
    let mut create_parents = false;
    let mut max_bytes: Option<u64> = None;
    let mut raw = false;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(rest, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(rest, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(rest, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--create-parents" | "-p" => {
                create_parents = true;
                i += 1;
            }
            "--raw" => {
                raw = true;
                i += 1;
            }
            "--max-bytes" => {
                let val = take_value(rest, &mut i, "--max-bytes")?;
                max_bytes = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid --max-bytes: {e}"))?,
                );
            }
            other if !other.starts_with('-') => {
                positional.push(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown argument for `mabox archive {subcmd}`: {other}"
                ));
            }
        }
    }
    match subcmd.as_str() {
        "upload" | "put" => {
            if positional.len() != 3 {
                return Err(
                    "usage: mabox archive upload <sandbox> <local_path> <remote_dir> [--create-parents]"
                        .to_owned(),
                );
            }
            let remote_dir = positional[2].clone();
            if !remote_dir.starts_with('/') {
                return Err(format!(
                    "remote_dir must be an absolute path: {remote_dir:?}"
                ));
            }
            Ok(ArchiveCmdArgs::Upload {
                sandbox_id: positional[0].clone(),
                local_path: PathBuf::from(&positional[1]),
                remote_dir,
                create_parents,
                max_bytes,
                raw,
            })
        }
        "download" | "get" => {
            if positional.len() != 3 {
                return Err(
                    "usage: mabox archive download <sandbox> <remote_path> <local_dest> [--max-bytes N]"
                        .to_owned(),
                );
            }
            let remote_path = positional[1].clone();
            if !remote_path.starts_with('/') {
                return Err(format!(
                    "remote_path must be an absolute path: {remote_path:?}"
                ));
            }
            Ok(ArchiveCmdArgs::Download {
                sandbox_id: positional[0].clone(),
                remote_path,
                local_dest: PathBuf::from(&positional[2]),
                max_bytes,
                raw,
            })
        }
        other => Err(format!(
            "unknown archive subcommand {other:?}; use `upload` or `download`"
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_archive(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    if args.is_empty()
        || matches!(args[0].as_str(), "-h" | "--help" | "help")
        || args.iter().any(|a| a == "-h" || a == "--help")
    {
        print_archive_help();
        return Ok(());
    }
    let parsed = parse_archive_args(globals, args)?;
    let client = globals.client()?;
    match parsed {
        ArchiveCmdArgs::Upload {
            sandbox_id,
            local_path,
            remote_dir,
            create_parents,
            max_bytes,
            raw,
        } => {
            let tar_bytes = build_local_tar(&local_path, raw)?;
            let mut route = format!(
                "/v1/sandboxes/{}/archive?tenant={}&path={}",
                percent_encode_query_value(&sandbox_id),
                percent_encode_query_value(&globals.tenant),
                percent_encode_query_value(&remote_dir),
            );
            if create_parents {
                route.push_str("&create_parents=true");
            }
            if let Some(limit) = max_bytes {
                let _ = write!(route, "&max_bytes={limit}");
            }
            let resp: Value = client
                .put_bytes_json(&route, "application/x-tar", &tar_bytes)
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "uploaded {} tar bytes ({} entries) -> {sandbox_id}:{remote_dir}",
                    tar_bytes.len(),
                    resp["entries"].as_u64().unwrap_or(0),
                );
            }
            Ok(())
        }
        ArchiveCmdArgs::Download {
            sandbox_id,
            remote_path,
            local_dest,
            max_bytes,
            raw,
        } => {
            let mut route = format!(
                "/v1/sandboxes/{}/archive?tenant={}&path={}",
                percent_encode_query_value(&sandbox_id),
                percent_encode_query_value(&globals.tenant),
                percent_encode_query_value(&remote_path),
            );
            if let Some(limit) = max_bytes {
                let _ = write!(route, "&max_bytes={limit}");
            }
            let tar_bytes = client
                .get_bytes(&route, "application/x-tar")
                .await
                .map_err(|e| e.to_string())?;
            let write_raw_tar = raw
                || local_dest
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("tar"));
            if write_raw_tar {
                if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                fs::write(&local_dest, &tar_bytes)
                    .map_err(|e| format!("failed to write {}: {e}", local_dest.display()))?;
                if globals.json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "bytes": tar_bytes.len(),
                            "path": local_dest.display().to_string(),
                            "extracted": false,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "downloaded {} tar bytes -> {}",
                        tar_bytes.len(),
                        local_dest.display()
                    );
                }
            } else {
                let extracted = extract_tar_safely(&tar_bytes, &local_dest)?;
                if globals.json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "bytes": tar_bytes.len(),
                            "entries": extracted,
                            "path": local_dest.display().to_string(),
                            "extracted": true,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "downloaded {} tar bytes ({extracted} entries) -> {}",
                        tar_bytes.len(),
                        local_dest.display()
                    );
                }
            }
            Ok(())
        }
    }
}

fn build_local_tar(local_path: &Path, raw: bool) -> Result<Vec<u8>, String> {
    if !local_path.exists() {
        return Err(format!(
            "local path does not exist: {}",
            local_path.display()
        ));
    }
    let is_tar_file = local_path.is_file()
        && local_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("tar"));
    if raw || is_tar_file {
        return fs::read(local_path)
            .map_err(|e| format!("failed to read tar archive {}: {e}", local_path.display()));
    }
    let mut builder = tar::Builder::new(Vec::new());
    builder.follow_symlinks(false);
    if local_path.is_dir() {
        builder
            .append_dir_all(".", local_path)
            .map_err(|e| format!("failed to archive directory {}: {e}", local_path.display()))?;
    } else if local_path.is_file() {
        let name = local_path
            .file_name()
            .ok_or_else(|| format!("cannot determine filename for {}", local_path.display()))?;
        builder
            .append_path_with_name(local_path, name)
            .map_err(|e| format!("failed to archive file {}: {e}", local_path.display()))?;
    } else {
        return Err(format!(
            "unsupported local archive source: {}",
            local_path.display()
        ));
    }
    builder
        .into_inner()
        .map_err(|e| format!("failed to finalize tar archive: {e}"))
}

fn sanitize_archive_relative_path(raw: &Path) -> Result<PathBuf, String> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "unsafe archive path rejected (Zip-Slip protection): {}",
                    raw.display()
                ));
            }
        }
    }
    Ok(clean)
}

fn ensure_safe_dir_inside(
    canon_dest: &Path,
    rel_dir: &Path,
    raw_path: &Path,
) -> Result<(), String> {
    let mut current = canon_dest.to_path_buf();
    for component in rel_dir.components() {
        if let Component::Normal(part) = component {
            current.push(part);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing to traverse symlink ancestor during archive extraction: {}",
                            raw_path.display()
                        ));
                    }
                    if !meta.is_dir() {
                        return Err(format!(
                            "archive path component is not a directory: {}",
                            raw_path.display()
                        ));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&current)
                        .map_err(|e| format!("failed to create dir {}: {e}", current.display()))?;
                }
                Err(err) => {
                    return Err(format!("failed to inspect {}: {err}", current.display()));
                }
            }
        }
    }
    let canon_cur = fs::canonicalize(&current).map_err(|e| e.to_string())?;
    if !canon_cur.starts_with(canon_dest) {
        return Err(format!(
            "archive path escapes destination: {}",
            raw_path.display()
        ));
    }
    Ok(())
}

fn extract_tar_safely(tar_bytes: &[u8], dest_dir: &Path) -> Result<u64, String> {
    fs::create_dir_all(dest_dir)
        .map_err(|e| format!("failed to create destination {}: {e}", dest_dir.display()))?;
    let canon_dest = fs::canonicalize(dest_dir)
        .map_err(|e| format!("failed to canonicalize {}: {e}", dest_dir.display()))?;

    let mut archive = tar::Archive::new(Cursor::new(tar_bytes));
    let entries = archive
        .entries()
        .map_err(|e| format!("invalid tar stream: {e}"))?;
    let mut count = 0_u64;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|e| format!("corrupt tar entry: {e}"))?;
        let raw_path = entry
            .path()
            .map_err(|e| format!("invalid tar entry path: {e}"))?
            .into_owned();
        let rel = sanitize_archive_relative_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = canon_dest.join(&rel);
        let entry_type = entry.header().entry_type();
        if entry_type.is_dir() {
            ensure_safe_dir_inside(&canon_dest, &rel, &raw_path)?;
            count = count.saturating_add(1);
        } else if entry_type.is_file() {
            if let Some(rel_parent) = rel.parent()
                && !rel_parent.as_os_str().is_empty()
            {
                ensure_safe_dir_inside(&canon_dest, rel_parent, &raw_path)?;
            }
            if target
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(format!(
                    "refusing to overwrite symlink during archive extraction: {}",
                    raw_path.display()
                ));
            }
            let mut out = fs::File::create(&target)
                .map_err(|e| format!("failed to create {}: {e}", target.display()))?;
            io::copy(&mut entry, &mut out)
                .map_err(|e| format!("failed to extract {}: {e}", target.display()))?;
            count = count.saturating_add(1);
        } else if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(format!(
                "refusing to extract link entry {} into host directory (pass --raw to save raw .tar)",
                raw_path.display()
            ));
        } else {
            return Err(format!(
                "refusing to extract unsupported tar entry type for {}",
                raw_path.display()
            ));
        }
    }
    Ok(count)
}

async fn cmd_pause(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut sandbox_id: Option<String> = None;
    let mut checkpoint_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--checkpoint" => checkpoint_id = Some(take_value(args, &mut i, "--checkpoint")?),
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox pause`: {other}")),
        }
    }
    let sandbox_id =
        sandbox_id.ok_or_else(|| "usage: mabox pause <sandbox> [--checkpoint ID]".to_owned())?;
    let cp_id = checkpoint_id.unwrap_or_else(|| next_id("cp"));
    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &sandbox_id).await?;
    let latest = get_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    let rev = latest["revision"].as_u64().unwrap_or(0);
    let resp: Value = client
        .post_json(
            "/v1/command",
            &json!({
                "op": "pause",
                "tenant": globals.tenant,
                "sandbox": sandbox_id,
                "expected_revision": rev,
                "idempotency_key": next_id("pause"),
                "checkpoint_id": cp_id,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
    let op_id = resp["operation_id"]
        .as_str()
        .ok_or_else(|| "missing operation_id from pause".to_owned())?;
    wait_for_operation(&client, op_id, READY_TIMEOUT_MS).await?;
    let updated = wait_for_observed(&client, &globals.tenant, &sandbox_id, "Paused").await?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
        );
    } else {
        println!("paused {sandbox_id} (checkpoint={cp_id})");
    }
    Ok(())
}

async fn cmd_resume(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let sandbox_id = parse_single_sandbox_arg(globals, args, "mabox resume <sandbox>")?;
    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &sandbox_id).await?;
    let latest = get_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    let rev = latest["revision"].as_u64().unwrap_or(0);
    let resp: Value = client
        .post_json(
            "/v1/command",
            &json!({
                "op": "resume",
                "tenant": globals.tenant,
                "sandbox": sandbox_id,
                "expected_revision": rev,
                "idempotency_key": next_id("resume"),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
    let op_id = resp["operation_id"]
        .as_str()
        .ok_or_else(|| "missing operation_id from resume".to_owned())?;
    wait_for_operation(&client, op_id, READY_TIMEOUT_MS).await?;
    let updated = wait_for_observed(&client, &globals.tenant, &sandbox_id, "Running").await?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
        );
    } else {
        println!("resumed {sandbox_id}");
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_restore(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut sandbox_id: Option<String> = None;
    let mut checkpoint_id: Option<String> = None;
    let mut node_id: Option<String> = None;
    let mut restore_mode: Option<String> = None;
    let mut vcpu_count: Option<u8> = None;
    let mut memory_mib: Option<u32> = None;
    let mut disk_size_mib: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--checkpoint" => checkpoint_id = Some(take_value(args, &mut i, "--checkpoint")?),
            "--node" => node_id = Some(take_value(args, &mut i, "--node")?),
            "--mode" | "--restore-mode" => {
                let raw = take_value(args, &mut i, "--mode")?;
                let parsed = mabox_control::RestoreMode::parse(&raw).ok_or_else(|| {
                    format!("invalid --mode `{raw}` (expected memory, disk, or auto)")
                })?;
                restore_mode = Some(parsed.as_str().to_owned());
            }
            "--vcpu" => {
                let raw = take_value(args, &mut i, "--vcpu")?;
                vcpu_count = Some(
                    raw.parse::<u8>()
                        .map_err(|_| format!("invalid --vcpu `{raw}`"))?,
                );
            }
            "--memory-mib" => {
                let raw = take_value(args, &mut i, "--memory-mib")?;
                memory_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --memory-mib `{raw}`"))?,
                );
            }
            "--disk-size-mib" => {
                let raw = take_value(args, &mut i, "--disk-size-mib")?;
                disk_size_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --disk-size-mib `{raw}`"))?,
                );
            }
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox restore`: {other}")),
        }
    }
    let sandbox_id = sandbox_id.ok_or_else(|| {
        "usage: mabox restore <sandbox> [--checkpoint ID] [--node NODE|auto] [--mode memory|disk|auto] [--vcpu N] [--memory-mib N] [--disk-size-mib N]".to_owned()
    })?;
    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &sandbox_id).await?;
    let latest = get_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    let rev = latest["revision"].as_u64().unwrap_or(0);
    let resizing = vcpu_count.is_some() || memory_mib.is_some() || disk_size_mib.is_some();
    let target_node = match node_id {
        Some(node) => node,
        None if restore_mode.as_deref() == Some("disk")
            || restore_mode.as_deref() == Some("auto")
            || resizing =>
        {
            "auto".to_owned()
        }
        None => match latest["assigned_node"].as_str().map(ToOwned::to_owned) {
            Some(node) => node,
            None => select_healthy_node(&client, 1, 256).await?,
        },
    };
    let mut body = json!({
        "op": "restore",
        "tenant": globals.tenant,
        "sandbox": sandbox_id,
        "node_id": target_node,
        "expected_revision": rev,
        "idempotency_key": next_id("restore"),
    });
    if let Some(cp_id) = &checkpoint_id {
        body["checkpoint_id"] = json!(cp_id);
    }
    if let Some(mode) = &restore_mode {
        body["restore_mode"] = json!(mode);
    }
    if let Some(vcpu) = vcpu_count {
        body["vcpu_count"] = json!(vcpu);
    }
    if let Some(mem) = memory_mib {
        body["memory_mib"] = json!(mem);
    }
    if let Some(disk) = disk_size_mib {
        body["disk_size_mib"] = json!(disk);
    }
    let resp: Value = client
        .post_json("/v1/command", &body)
        .await
        .map_err(|e| e.to_string())?;
    let op_id = resp["operation_id"]
        .as_str()
        .ok_or_else(|| "missing operation_id from restore".to_owned())?;
    wait_for_operation(&client, op_id, READY_TIMEOUT_MS).await?;
    let updated = wait_for_observed(&client, &globals.tenant, &sandbox_id, "Running").await?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&updated).map_err(|e| e.to_string())?
        );
    } else {
        let actual_node = updated["assigned_node"].as_str().unwrap_or(&target_node);
        let outcome_suffix = updated["restore_outcome"]
            .as_object()
            .and_then(|obj| {
                let mode = obj.get("mode")?.as_str()?;
                let reason = obj
                    .get("fallback_reason")
                    .and_then(Value::as_str)
                    .map_or_default(|r| format!(", reason={r}"));
                Some(format!(" (mode={mode}{reason})"))
            })
            .unwrap_or_default();
        if let Some(cp_id) = checkpoint_id {
            println!(
                "restored {sandbox_id} to checkpoint {cp_id} on {actual_node}{outcome_suffix}"
            );
        } else {
            println!("restored {sandbox_id} on {actual_node}{outcome_suffix}");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn format_fork_output(resp: &Value) -> Vec<String> {
    let fork_source = resp["fork_source"].as_str().unwrap_or("checkpoint");
    let cp_ms = resp["checkpoint_ms"].as_u64().unwrap_or(0);
    let fork_ms = resp["fork_ms"].as_u64().unwrap_or(0);
    if let Some(sandboxes) = resp["sandboxes"].as_array()
        && !sandboxes.is_empty()
    {
        sandboxes
            .iter()
            .map(|sb| {
                let id = sb["sandbox"].as_str().unwrap_or("<unknown>");
                format!("{id}  (source={fork_source}, checkpoint={cp_ms}ms, fork={fork_ms}ms)")
            })
            .collect()
    } else {
        let id = resp["sandbox"]["sandbox"].as_str().unwrap_or("<unknown>");
        vec![format!(
            "{id}  (source={fork_source}, checkpoint={cp_ms}ms, fork={fork_ms}ms)"
        )]
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_fork(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut source: Option<String> = None;
    let mut child_id: Option<String> = None;
    let mut count: Option<usize> = None;
    let mut node_id: Option<String> = None;
    let mut checkpoint_id: Option<String> = None;
    let mut restore_mode: Option<String> = None;
    let mut vcpu_count: Option<u8> = None;
    let mut memory_mib: Option<u32> = None;
    let mut disk_size_mib: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--id" => child_id = Some(take_value(args, &mut i, "--id")?),
            "--count" | "-n" => {
                let raw = take_value(args, &mut i, "--count")?;
                let parsed = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --count `{raw}`"))?;
                if parsed == 0 {
                    return Err("--count must be >= 1".to_owned());
                }
                count = Some(parsed);
            }
            "--node" => node_id = Some(take_value(args, &mut i, "--node")?),
            "--checkpoint" => checkpoint_id = Some(take_value(args, &mut i, "--checkpoint")?),
            "--mode" | "--restore-mode" => {
                let raw = take_value(args, &mut i, "--mode")?;
                let parsed = mabox_control::RestoreMode::parse(&raw).ok_or_else(|| {
                    format!("invalid --mode `{raw}` (expected memory, disk, or auto)")
                })?;
                restore_mode = Some(parsed.as_str().to_owned());
            }
            "--vcpu" => {
                let raw = take_value(args, &mut i, "--vcpu")?;
                vcpu_count = Some(
                    raw.parse::<u8>()
                        .map_err(|_| format!("invalid --vcpu `{raw}`"))?,
                );
            }
            "--memory-mib" => {
                let raw = take_value(args, &mut i, "--memory-mib")?;
                memory_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --memory-mib `{raw}`"))?,
                );
            }
            "--disk-size-mib" => {
                let raw = take_value(args, &mut i, "--disk-size-mib")?;
                disk_size_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|_| format!("invalid --disk-size-mib `{raw}`"))?,
                );
            }
            other if !other.starts_with('-') && source.is_none() => {
                source = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox fork`: {other}")),
        }
    }
    let source = source.ok_or_else(|| {
        "usage: mabox fork <source-sandbox> [--count N] [--id CHILD] [--checkpoint ID] [--node NODE|auto] [--mode memory|disk|auto] [--vcpu N] [--memory-mib N] [--disk-size-mib N]".to_owned()
    })?;
    let client = globals.client()?;
    let source = resolve_sandbox_ref(&client, &globals.tenant, &source).await?;
    let mut body = json!({
        "tenant": globals.tenant,
        "child_tenant": globals.tenant,
        "idempotency_key": next_id("fork"),
        "now_unix_ms": unix_now_ms(),
        "assign": true,
        "wait_ms": READY_TIMEOUT_MS,
    });
    if let Some(child) = child_id {
        body["child_sandbox"] = json!(child);
    }
    if let Some(n) = count {
        body["count"] = json!(n);
    }
    if let Some(node) = node_id {
        body["node_id"] = json!(node);
    }
    if let Some(cp_id) = checkpoint_id {
        body["checkpoint_id"] = json!(cp_id);
    }
    if let Some(mode) = &restore_mode {
        body["restore_mode"] = json!(mode);
    }
    if let Some(vcpu) = vcpu_count {
        body["vcpu_count"] = json!(vcpu);
    }
    if let Some(mem) = memory_mib {
        body["memory_mib"] = json!(mem);
    }
    if let Some(disk) = disk_size_mib {
        body["disk_size_mib"] = json!(disk);
    }
    let path = format!(
        "/v1/sandboxes/{}/fork?tenant={}",
        percent_encode_query_value(&source),
        percent_encode_query_value(&globals.tenant)
    );
    let resp: Value = client
        .post_json(&path, &body)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        for line in format_fork_output(&resp) {
            println!("{line}");
        }
    }
    Ok(())
}

async fn cmd_snapshot(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let Some((subcmd, rest)) = args.split_first() else {
        print_snapshot_help();
        return Ok(());
    };
    if matches!(subcmd.as_str(), "-h" | "--help" | "help")
        || args_request_help_before_separator(rest)
    {
        print_snapshot_help();
        return Ok(());
    }
    match subcmd.as_str() {
        "ls" | "list" => cmd_snapshot_ls(globals, rest).await,
        "inspect" | "get" => cmd_snapshot_inspect(globals, rest).await,
        "rm" | "delete" => cmd_snapshot_rm(globals, rest).await,
        other => Err(format!(
            "unknown snapshot subcommand {other:?}; use `ls`, `inspect`, or `rm`"
        )),
    }
}

fn print_snapshot_help() {
    println!(
        "mabox snapshot — manage durable sandbox checkpoints and reclaim storage

USAGE
  mabox snapshot ls [SANDBOX]
  mabox snapshot inspect <SANDBOX> <CHECKPOINT_ID>
  mabox snapshot rm <SANDBOX> <CHECKPOINT_ID> [--no-wait] [--timeout-ms MS]"
    );
}

async fn cmd_snapshot_ls(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut sandbox_filter: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && sandbox_filter.is_none() => {
                sandbox_filter = Some(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!("unknown argument for `mabox snapshot ls`: {other}"));
            }
        }
    }
    let client = globals.client()?;
    let path = match &sandbox_filter {
        Some(sb) => format!("/v1/sandboxes/{sb}/checkpoints?tenant={}", globals.tenant),
        None => format!("/v1/checkpoints?tenant={}", globals.tenant),
    };
    let resp: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{:<24} {:<24} {:<10} {:<14} {:<12} CREATED_MS",
        "SANDBOX", "CHECKPOINT", "STATUS", "NODE", "BYTES"
    );
    if let Some(list) = resp["checkpoints"].as_array() {
        for cp in list {
            let bytes = cp["storage_bytes"]
                .as_u64()
                .map_or_else(|| "-".to_owned(), |b| b.to_string());
            println!(
                "{:<24} {:<24} {:<10} {:<14} {:<12} {}",
                cp["sandbox"].as_str().unwrap_or("-"),
                cp["checkpoint_id"].as_str().unwrap_or("-"),
                cp["status"].as_str().unwrap_or("-"),
                cp["node_id"].as_str().unwrap_or("-"),
                bytes,
                cp["created_unix_ms"].as_u64().unwrap_or(0),
            );
        }
    }
    Ok(())
}

async fn cmd_snapshot_inspect(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let (sandbox, checkpoint_id) = parse_two_positional_args(
        globals,
        args,
        "mabox snapshot inspect <sandbox> <checkpoint-id>",
    )?;
    let client = globals.client()?;
    let path = format!(
        "/v1/sandboxes/{sandbox}/checkpoints/{checkpoint_id}?tenant={}",
        globals.tenant
    );
    let record: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_snapshot_rm(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut positional: Vec<String> = Vec::new();
    let mut wait = true;
    let mut timeout_ms: u64 = 30_000;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--no-wait" => {
                wait = false;
                i += 1;
            }
            "--timeout-ms" => {
                let raw = take_value(args, &mut i, "--timeout-ms")?;
                timeout_ms = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --timeout-ms: {e}"))?;
            }
            other if !other.starts_with('-') => {
                positional.push(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox snapshot rm`: {other}")),
        }
    }
    if positional.len() != 2 {
        return Err(
            "usage: mabox snapshot rm <sandbox> <checkpoint-id> [--no-wait] [--timeout-ms MS]"
                .to_owned(),
        );
    }
    let sandbox = &positional[0];
    let checkpoint_id = &positional[1];
    let client = globals.client()?;
    let initial_wait = if wait {
        timeout_ms.min(DEFAULT_WAIT_MS)
    } else {
        0
    };
    let delete_path = if initial_wait > 0 {
        format!(
            "/v1/sandboxes/{sandbox}/checkpoints/{checkpoint_id}?tenant={}&wait_ms={initial_wait}",
            globals.tenant
        )
    } else {
        format!(
            "/v1/sandboxes/{sandbox}/checkpoints/{checkpoint_id}?tenant={}",
            globals.tenant
        )
    };
    let mut resp: Value = client
        .delete_json(&delete_path)
        .await
        .map_err(|e| e.to_string())?;
    if wait && !resp["deleted"].as_bool().unwrap_or(false) {
        resp = wait_for_checkpoint_deleted(
            &client,
            &globals.tenant,
            sandbox,
            checkpoint_id,
            timeout_ms,
            resp,
        )
        .await?;
    }
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else if resp["deleted"].as_bool().unwrap_or(false) {
        println!("deleted checkpoint {sandbox}:{checkpoint_id}");
    } else {
        println!("scheduled checkpoint {sandbox}:{checkpoint_id} for deletion");
    }
    Ok(())
}

async fn wait_for_checkpoint_deleted(
    client: &ApiClient,
    tenant: &str,
    sandbox: &str,
    checkpoint_id: &str,
    timeout_ms: u64,
    mut resp: Value,
) -> Result<Value, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    while !resp["deleted"].as_bool().unwrap_or(false) {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(format!(
                "timed out waiting for checkpoint {sandbox}:{checkpoint_id} deletion after {timeout_ms}ms"
            ));
        }
        let remaining = u64::try_from(deadline.saturating_duration_since(now).as_millis())
            .unwrap_or(DEFAULT_WAIT_MS)
            .clamp(100, DEFAULT_WAIT_MS);
        let poll_path = format!(
            "/v1/sandboxes/{sandbox}/checkpoints/{checkpoint_id}?tenant={tenant}&wait_ms={remaining}"
        );
        match client.get_json::<Value>(&poll_path).await {
            Ok(val) => {
                if val["deleted"].as_bool().unwrap_or(false) {
                    resp = val;
                    break;
                }
                if val["status"].as_str() != Some("deleting") {
                    return Err(format!(
                        "checkpoint {sandbox}:{checkpoint_id} deletion aborted (status={})",
                        val["status"].as_str().unwrap_or("unknown")
                    ));
                }
            }
            Err(err) if err.to_string().contains("404") => {
                resp["deleted"] = json!(true);
                resp["status"] = json!("deleted");
                break;
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(resp)
}

fn parse_two_positional_args(
    globals: &mut GlobalOpts,
    args: &[String],
    usage: &str,
) -> Result<(String, String), String> {
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') => {
                positional.push(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument {other:?}; usage: {usage}")),
        }
    }
    if positional.len() != 2 {
        return Err(format!("usage: {usage}"));
    }
    let mut iter = positional.into_iter();
    Ok((
        iter.next().unwrap_or_default(),
        iter.next().unwrap_or_default(),
    ))
}

async fn cmd_destroy(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let sandbox_id = parse_single_sandbox_arg(globals, args, "mabox rm <sandbox>")?;
    let client = globals.client()?;
    let record = destroy_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
        );
    } else {
        println!("destroyed {sandbox_id}");
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct PsFlags {
    status: Option<String>,
    node: Option<String>,
    labels: BTreeMap<String, String>,
    limit: Option<usize>,
    cursor: Option<String>,
    all_pages: bool,
    all_tenants: bool,
}

fn parse_label_kv(raw: &str, flag: &str) -> Result<(String, String), String> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid {flag} {raw:?}; expected KEY=VALUE"))?;
    let k = k.trim();
    if k.is_empty() {
        return Err(format!(
            "invalid {flag} {raw:?}; label key must not be empty"
        ));
    }
    Ok((k.to_owned(), v.to_owned()))
}

fn parse_ps_flags(globals: &mut GlobalOpts, args: &[String]) -> Result<PsFlags, String> {
    let mut flags = PsFlags::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--status" | "--state" => flags.status = Some(take_value(args, &mut i, "--status")?),
            "--node" => flags.node = Some(take_value(args, &mut i, "--node")?),
            "--label" | "-l" => {
                let raw = take_value(args, &mut i, "--label")?;
                let (k, v) = parse_label_kv(&raw, "--label")?;
                flags.labels.insert(k, v);
            }
            "--limit" => {
                let raw = take_value(args, &mut i, "--limit")?;
                flags.limit = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --limit: {e}"))?,
                );
            }
            "--cursor" => flags.cursor = Some(take_value(args, &mut i, "--cursor")?),
            "--all" => {
                flags.all_pages = true;
                i += 1;
            }
            "--all-tenants" => {
                flags.all_tenants = true;
                i += 1;
            }
            other => {
                return Err(format!(
                    "unexpected argument {other:?} for `mabox ps`; supported: --status, --node, --label K=V, --limit, --cursor, --all, --all-tenants"
                ));
            }
        }
    }
    Ok(flags)
}

fn build_sandboxes_query(globals: &GlobalOpts, flags: &PsFlags, cursor: Option<&str>) -> String {
    let mut params = Vec::new();
    if !flags.all_tenants {
        params.push(format!(
            "tenant={}",
            percent_encode_query_value(&globals.tenant)
        ));
    }
    if let Some(status) = &flags.status {
        params.push(format!("status={}", percent_encode_query_value(status)));
    }
    if let Some(node) = &flags.node {
        params.push(format!("node={}", percent_encode_query_value(node)));
    }
    for (k, v) in &flags.labels {
        let kv = format!("{k}={v}");
        params.push(format!("label={}", percent_encode_query_value(&kv)));
    }
    if let Some(limit) = flags.limit {
        params.push(format!("limit={limit}"));
    }
    if let Some(c) = cursor {
        params.push(format!("cursor={}", percent_encode_query_value(c)));
    }
    if params.is_empty() {
        "/v1/sandboxes".to_owned()
    } else {
        format!("/v1/sandboxes?{}", params.join("&"))
    }
}

fn format_labels_compact(sb: &Value) -> String {
    let Some(obj) = sb["policy"]["labels"].as_object() else {
        return "-".to_owned();
    };
    if obj.is_empty() {
        return "-".to_owned();
    }
    obj.iter()
        .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
        .collect::<Vec<_>>()
        .join(",")
}

async fn cmd_ps(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let flags = parse_ps_flags(globals, args)?;
    let client = globals.client()?;

    let mut all_sandboxes: Vec<Value> = Vec::new();
    let mut cursor = flags.cursor.clone();
    let next_cursor: Option<String>;

    loop {
        let path = build_sandboxes_query(globals, &flags, cursor.as_deref());
        match client.get_json::<Value>(&path).await {
            Ok(page) => {
                if let Some(items) = page["sandboxes"].as_array() {
                    all_sandboxes.extend(items.iter().cloned());
                }
                let page_next = page["next_cursor"].as_str().map(str::to_owned);
                if flags.all_pages
                    && let Some(next) = page_next
                {
                    cursor = Some(next);
                    continue;
                }
                if globals.json_output {
                    if flags.all_pages {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "sandboxes": all_sandboxes,
                                "next_cursor": Value::Null,
                            }))
                            .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&page).map_err(|e| e.to_string())?
                        );
                    }
                    return Ok(());
                }
                next_cursor = page_next;
                break;
            }
            Err(err) if err.to_string().contains("404") || err.to_string().contains("405") => {
                // Graceful fallback for older control servers without `GET /v1/sandboxes`.
                let state: Value = client
                    .get_json("/v1/state")
                    .await
                    .map_err(|e| e.to_string())?;
                if globals.json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&state["sandboxes"])
                            .map_err(|e| e.to_string())?
                    );
                    return Ok(());
                }
                if let Some(list) = state["sandboxes"].as_array() {
                    all_sandboxes.extend(list.iter().cloned());
                }
                next_cursor = None;
                break;
            }
            Err(err) => return Err(err.to_string()),
        }
    }

    println!(
        "{:<24} {:<12} {:<10} {:<16} {:<6} {:<24} LABELS",
        "SANDBOX", "TENANT", "STATE", "NODE", "REV", "IMAGE"
    );
    for sb in &all_sandboxes {
        println!(
            "{:<24} {:<12} {:<10} {:<16} {:<6} {:<24} {}",
            sb["sandbox"].as_str().unwrap_or("-"),
            sb["tenant"].as_str().unwrap_or("-"),
            sb["observed"].as_str().unwrap_or("-"),
            sb["assigned_node"].as_str().unwrap_or("-"),
            sb["revision"].as_u64().unwrap_or(0),
            sb["spec"]["image_ref"]
                .as_str()
                .or_else(|| sb["image_ref"].as_str())
                .unwrap_or("-"),
            format_labels_compact(sb),
        );
    }
    if let Some(next) = next_cursor {
        eprintln!("(more results available; re-run with `--cursor {next}` or `--all`)");
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct OpsFlags {
    sandbox: Option<String>,
    kind: Option<String>,
    phase: Option<String>,
    limit: Option<usize>,
    cursor: Option<String>,
    all_pages: bool,
    all_tenants: bool,
}

fn parse_ops_flags(globals: &mut GlobalOpts, args: &[String]) -> Result<OpsFlags, String> {
    let mut flags = OpsFlags::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--sandbox" => flags.sandbox = Some(take_value(args, &mut i, "--sandbox")?),
            "--kind" => flags.kind = Some(take_value(args, &mut i, "--kind")?),
            "--phase" => flags.phase = Some(take_value(args, &mut i, "--phase")?),
            "--limit" => {
                let raw = take_value(args, &mut i, "--limit")?;
                flags.limit = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --limit: {e}"))?,
                );
            }
            "--cursor" => flags.cursor = Some(take_value(args, &mut i, "--cursor")?),
            "--all" => {
                flags.all_pages = true;
                i += 1;
            }
            "--all-tenants" => {
                flags.all_tenants = true;
                i += 1;
            }
            other => {
                return Err(format!(
                    "unexpected argument {other:?} for `mabox ops`; supported: --sandbox, --kind, --phase, --limit, --cursor, --all, --all-tenants"
                ));
            }
        }
    }
    Ok(flags)
}

fn build_operations_query(globals: &GlobalOpts, flags: &OpsFlags, cursor: Option<&str>) -> String {
    let mut params = Vec::new();
    if !flags.all_tenants {
        params.push(format!(
            "tenant={}",
            percent_encode_query_value(&globals.tenant)
        ));
    }
    if let Some(sandbox) = &flags.sandbox {
        params.push(format!("sandbox={}", percent_encode_query_value(sandbox)));
    }
    if let Some(kind) = &flags.kind {
        params.push(format!("kind={}", percent_encode_query_value(kind)));
    }
    if let Some(phase) = &flags.phase {
        params.push(format!("phase={}", percent_encode_query_value(phase)));
    }
    if let Some(limit) = flags.limit {
        params.push(format!("limit={limit}"));
    }
    if let Some(c) = cursor {
        params.push(format!("cursor={}", percent_encode_query_value(c)));
    }
    if params.is_empty() {
        "/v1/operations".to_owned()
    } else {
        format!("/v1/operations?{}", params.join("&"))
    }
}

async fn cmd_ops(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let flags = parse_ops_flags(globals, args)?;
    let client = globals.client()?;

    let mut all_ops: Vec<Value> = Vec::new();
    let mut cursor = flags.cursor.clone();
    let next_cursor: Option<String>;

    loop {
        let path = build_operations_query(globals, &flags, cursor.as_deref());
        let page: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
        if let Some(items) = page["operations"].as_array() {
            all_ops.extend(items.iter().cloned());
        }
        let page_next = page["next_cursor"].as_str().map(str::to_owned);
        if flags.all_pages
            && let Some(next) = page_next
        {
            cursor = Some(next);
            continue;
        }
        if globals.json_output {
            if flags.all_pages {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "operations": all_ops,
                        "next_cursor": Value::Null,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&page).map_err(|e| e.to_string())?
                );
            }
            return Ok(());
        }
        next_cursor = page_next;
        break;
    }

    println!(
        "{:<24} {:<12} {:<20} {:<12} {:<10} ERROR",
        "OPERATION", "TENANT", "SANDBOX", "KIND", "PHASE"
    );
    for op in &all_ops {
        println!(
            "{:<24} {:<12} {:<20} {:<12} {:<10} {}",
            op["id"].as_str().unwrap_or("-"),
            op["tenant"].as_str().unwrap_or("-"),
            op["sandbox"].as_str().unwrap_or("-"),
            op["kind"].as_str().unwrap_or("-"),
            op["phase"].as_str().unwrap_or("-"),
            op["error"].as_str().unwrap_or("-"),
        );
    }
    if let Some(next) = next_cursor {
        eprintln!("(more results available; re-run with `--cursor {next}` or `--all`)");
    }
    Ok(())
}

async fn cmd_nodes(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    const NODE_HELP: &str = "USAGE\n  mabox node [ls|cordon|uncordon|drain] [ARGS]\n\nSUBCOMMANDS\n  ls                                   List worker nodes, lifecycle state, release, and capacity\n  cordon <NODE_ID> [--reason TEXT]     Stop scheduling new sandboxes on a node\n  uncordon <NODE_ID>                   Return a cordoned/draining node to active scheduling\n  drain <NODE_ID> [--reason TEXT] [--deadline-ms MS] [--max-migrations N] [--dry-run]\n                                       Cordon a node and drain sandboxes respecting disruption policy";
    if args_request_help_before_separator(args) {
        println!("{NODE_HELP}");
        return Ok(());
    }
    if let Some((subcmd, rest)) = args.split_first() {
        match subcmd.as_str() {
            "ls" | "list" => return cmd_nodes_list(globals, rest).await,
            "cordon" => return cmd_node_cordon(globals, rest).await,
            "uncordon" => return cmd_node_uncordon(globals, rest).await,
            "drain" => return cmd_node_drain(globals, rest).await,
            "help" => {
                println!("{NODE_HELP}");
                return Ok(());
            }
            other if !other.starts_with('-') => {
                return Err(format!(
                    "unknown `node` subcommand {other:?}; expected ls|cordon|uncordon|drain"
                ));
            }
            _ => {}
        }
    }
    cmd_nodes_list(globals, args).await
}

async fn cmd_nodes_list(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    consume_common_flags(globals, args)?;
    let client = globals.client()?;
    let nodes: Value = client
        .get_json("/v1/nodes")
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&nodes).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{:<20} {:<10} {:<16} {:<11} {:<14} {:<16} SANDBOXES",
        "NODE", "LIFECYCLE", "RELEASE", "SCHEDULABLE", "CPU (AVAIL/TOT)", "MEM MiB (AVAIL/TOT)"
    );
    if let Some(list) = nodes["nodes"].as_array() {
        for node in list {
            let avail_cpu = node["available_cpu"].as_u64().unwrap_or(0);
            let cap_cpu = node["capacity_cpu"].as_u64().unwrap_or(0);
            let avail_mem = node["available_memory_mib"].as_u64().unwrap_or(0);
            let cap_mem = node["capacity_memory_mib"].as_u64().unwrap_or(0);
            let lifecycle = node["lifecycle_state"].as_str().unwrap_or("active");
            let release = node["release_id"]
                .as_str()
                .filter(|v| !v.is_empty())
                .unwrap_or("-");
            println!(
                "{:<20} {:<10} {:<16} {:<11} {:<14} {:<16} {}",
                node["id"].as_str().unwrap_or("-"),
                lifecycle,
                release,
                node["schedulable"].as_bool().unwrap_or(false),
                format!("{avail_cpu}/{cap_cpu}"),
                format!("{avail_mem}/{cap_mem}"),
                node["active_sandboxes"].as_u64().unwrap_or(0),
            );
        }
    }
    Ok(())
}

async fn cmd_node_cordon(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut node_id: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            "--reason" => reason = Some(take_value(args, &mut index, "--reason")?),
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `node cordon`: {other}"));
            }
            positional => {
                if node_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                node_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let node_id =
        node_id.ok_or_else(|| "usage: mabox node cordon <NODE_ID> [--reason TEXT]".to_owned())?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            &format!("/v1/nodes/{node_id}/cordon"),
            &serde_json::json!({ "reason": reason }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "node={} lifecycle_state={} active_sandboxes={}",
            resp["id"].as_str().unwrap_or(&node_id),
            resp["lifecycle_state"].as_str().unwrap_or("cordoned"),
            resp["active_sandboxes"].as_u64().unwrap_or(0),
        );
    }
    Ok(())
}

async fn cmd_node_uncordon(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut node_id: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `node uncordon`: {other}"));
            }
            positional => {
                if node_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                node_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let node_id = node_id.ok_or_else(|| "usage: mabox node uncordon <NODE_ID>".to_owned())?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            &format!("/v1/nodes/{node_id}/uncordon"),
            &serde_json::json!({}),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "node={} lifecycle_state={} active_sandboxes={}",
            resp["id"].as_str().unwrap_or(&node_id),
            resp["lifecycle_state"].as_str().unwrap_or("active"),
            resp["active_sandboxes"].as_u64().unwrap_or(0),
        );
    }
    Ok(())
}

async fn cmd_node_drain(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut node_id: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut deadline_ms: Option<u64> = None;
    let mut max_migrations: Option<usize> = None;
    let mut dry_run = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            "--reason" => reason = Some(take_value(args, &mut index, "--reason")?),
            "--deadline-ms" => {
                let raw = take_value(args, &mut index, "--deadline-ms")?;
                deadline_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --deadline-ms {raw:?}: {e}"))?,
                );
            }
            "--max-migrations" => {
                let raw = take_value(args, &mut index, "--max-migrations")?;
                max_migrations = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --max-migrations {raw:?}: {e}"))?,
                );
            }
            "--dry-run" => {
                dry_run = true;
                index += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `node drain`: {other}"));
            }
            positional => {
                if node_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                node_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let node_id = node_id.ok_or_else(|| {
        "usage: mabox node drain <NODE_ID> [--reason TEXT] [--deadline-ms MS] [--max-migrations N] [--dry-run]".to_owned()
    })?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            &format!("/v1/nodes/{node_id}/drain"),
            &serde_json::json!({
                "reason": reason,
                "deadline_ms": deadline_ms,
                "max_migrations": max_migrations,
                "dry_run": dry_run,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        let node = &resp["node"];
        let planned = resp["drain_report"]["planned"]
            .as_array()
            .map_or(0, Vec::len);
        println!(
            "node={} lifecycle_state={} active_sandboxes={} planned_migrations={} dry_run={}",
            node["id"].as_str().unwrap_or(&node_id),
            node["lifecycle_state"].as_str().unwrap_or("draining"),
            node["active_sandboxes"].as_u64().unwrap_or(0),
            planned,
            dry_run,
        );
    }
    Ok(())
}

async fn cmd_release(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    const RELEASE_HELP: &str = "USAGE\n  mabox release <register|ls|inspect> [ARGS]\n\nSUBCOMMANDS\n  register <MANIFEST.json>   Register an immutable ReleaseManifest bundle\n  ls                         List registered releases newest first\n  inspect <RELEASE_ID>       Print full JSON manifest for one release";
    if args_request_help_before_separator(args) {
        println!("{RELEASE_HELP}");
        return Ok(());
    }
    let Some((subcmd, rest)) = args.split_first() else {
        return cmd_release_list(globals, &[]).await;
    };
    match subcmd.as_str() {
        "ls" | "list" => cmd_release_list(globals, rest).await,
        "register" => cmd_release_register(globals, rest).await,
        "inspect" | "get" => cmd_release_inspect(globals, rest).await,
        "help" => {
            println!("{RELEASE_HELP}");
            Ok(())
        }
        other => Err(format!(
            "unknown `release` subcommand {other:?}; expected register|ls|inspect"
        )),
    }
}

async fn cmd_release_register(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut file_path: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `release register`: {other}"));
            }
            positional => {
                if file_path.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                file_path = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let path =
        file_path.ok_or_else(|| "usage: mabox release register <MANIFEST.json>".to_owned())?;
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| format!("failed to read release manifest {path:?}: {e}"))?;
    let manifest: Value =
        serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in {path:?}: {e}"))?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json("/v1/releases", &manifest)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "registered release={} git_sha={} compat_class={}",
            resp["release_id"].as_str().unwrap_or("-"),
            resp["git_sha"].as_str().unwrap_or("-"),
            resp["runtime_compat"]["compat_class_id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("-"),
        );
    }
    Ok(())
}

async fn cmd_release_list(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    consume_common_flags(globals, args)?;
    let client = globals.client()?;
    let resp: Value = client
        .get_json("/v1/releases")
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{:<24} {:<12} {:<24} SCHEMA",
        "RELEASE", "GIT SHA", "COMPAT CLASS"
    );
    if let Some(list) = resp["releases"].as_array() {
        for rel in list {
            println!(
                "{:<24} {:<12} {:<24} v{}",
                rel["release_id"].as_str().unwrap_or("-"),
                rel["git_sha"].as_str().map_or("-", |s| if s.len() > 10 {
                    &s[..10]
                } else if s.is_empty() {
                    "-"
                } else {
                    s
                }),
                rel["runtime_compat"]["compat_class_id"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .unwrap_or("-"),
                rel["schema_version"].as_u64().unwrap_or(0),
            );
        }
    }
    Ok(())
}

async fn cmd_release_inspect(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut release_id: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `release inspect`: {other}"));
            }
            positional => {
                if release_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                release_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let release_id =
        release_id.ok_or_else(|| "usage: mabox release inspect <RELEASE_ID>".to_owned())?;
    let client = globals.client()?;
    let resp: Value = client
        .get_json(&format!("/v1/releases/{release_id}"))
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_rollout(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    const ROLLOUT_HELP: &str = "USAGE\n  mabox rollout <start|ls|status|promote|pause|resume|rollback> [ARGS]\n\nSUBCOMMANDS\n  start --target <RELEASE_ID> [--pool POOL] [--from RELEASE_ID] [--strategy auto|in_place_reattach|surge_and_drain] [--max-surge N]\n  ls [--pool POOL]                     List rollouts\n  status <ROLLOUT_ID>                  Inspect live rollout phase, waves, and SLO evaluation\n  promote <ROLLOUT_ID> [--force]       Evaluate SLO gates and advance to the next phase/wave\n  pause <ROLLOUT_ID>                   Pause an active rollout\n  resume <ROLLOUT_ID>                  Resume a paused rollout\n  rollback <ROLLOUT_ID> [--reason TXT] Instant rollback: cordon v_new and uncordon v_old";
    if args_request_help_before_separator(args) {
        println!("{ROLLOUT_HELP}");
        return Ok(());
    }
    let Some((subcmd, rest)) = args.split_first() else {
        return cmd_rollout_list(globals, &[]).await;
    };
    match subcmd.as_str() {
        "ls" | "list" => cmd_rollout_list(globals, rest).await,
        "start" => cmd_rollout_start(globals, rest).await,
        "status" | "inspect" => cmd_rollout_status(globals, rest).await,
        "promote" => cmd_rollout_promote(globals, rest).await,
        "pause" => cmd_rollout_simple_action(globals, rest, "pause").await,
        "resume" => cmd_rollout_simple_action(globals, rest, "resume").await,
        "rollback" => cmd_rollout_rollback(globals, rest).await,
        "help" => {
            println!("{ROLLOUT_HELP}");
            Ok(())
        }
        other => Err(format!(
            "unknown `rollout` subcommand {other:?}; expected start|ls|status|promote|pause|resume|rollback"
        )),
    }
}

async fn cmd_rollout_start(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut pool = "default".to_owned();
    let mut target: Option<String> = None;
    let mut from: Option<String> = None;
    let mut strategy = "auto".to_owned();
    let mut max_surge: usize = 1;
    let mut auto_rollback = true;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            "--pool" => pool = take_value(args, &mut index, "--pool")?,
            "--target" => target = Some(take_value(args, &mut index, "--target")?),
            "--from" => from = Some(take_value(args, &mut index, "--from")?),
            "--strategy" => strategy = take_value(args, &mut index, "--strategy")?,
            "--max-surge" => {
                let raw = take_value(args, &mut index, "--max-surge")?;
                max_surge = raw
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --max-surge {raw:?}: {e}"))?;
            }
            "--no-auto-rollback" => {
                auto_rollback = false;
                index += 1;
            }
            other => return Err(format!("unknown flag for `rollout start`: {other}")),
        }
    }
    let target_release_id = target.ok_or_else(|| {
        "usage: mabox rollout start --target <RELEASE_ID> [--pool POOL] [--strategy auto|in_place_reattach|surge_and_drain]".to_owned()
    })?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            "/v1/rollouts",
            &serde_json::json!({
                "pool": pool,
                "from_release_id": from,
                "target_release_id": target_release_id,
                "strategy": strategy,
                "max_surge": max_surge,
                "auto_rollback": auto_rollback,
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "rollout={} pool={} strategy={} phase={} status={}",
            resp["rollout_id"].as_str().unwrap_or("-"),
            resp["pool"].as_str().unwrap_or("-"),
            resp["effective_strategy"].as_str().unwrap_or("-"),
            resp["phase"].as_str().unwrap_or("-"),
            resp["status"].as_str().unwrap_or("-"),
        );
    }
    Ok(())
}

async fn cmd_rollout_list(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut pool: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            "--pool" => pool = Some(take_value(args, &mut index, "--pool")?),
            other => return Err(format!("unknown flag for `rollout ls`: {other}")),
        }
    }
    let path = match pool {
        Some(p) => format!("/v1/rollouts?pool={p}"),
        None => "/v1/rollouts".to_owned(),
    };
    let client = globals.client()?;
    let resp: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{:<28} {:<12} {:<18} {:<14} {:<12} STRATEGY",
        "ROLLOUT", "POOL", "TARGET", "PHASE", "STATUS"
    );
    if let Some(list) = resp["rollouts"].as_array() {
        for ro in list {
            println!(
                "{:<28} {:<12} {:<18} {:<14} {:<12} {}",
                ro["rollout_id"].as_str().unwrap_or("-"),
                ro["pool"].as_str().unwrap_or("-"),
                ro["target_release_id"].as_str().unwrap_or("-"),
                ro["phase"].as_str().unwrap_or("-"),
                ro["status"].as_str().unwrap_or("-"),
                ro["effective_strategy"].as_str().unwrap_or("-"),
            );
        }
    }
    Ok(())
}

async fn cmd_rollout_status(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut rollout_id: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `rollout status`: {other}"));
            }
            positional => {
                if rollout_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                rollout_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let rollout_id =
        rollout_id.ok_or_else(|| "usage: mabox rollout status <ROLLOUT_ID>".to_owned())?;
    let client = globals.client()?;
    let resp: Value = client
        .get_json(&format!("/v1/rollouts/{rollout_id}"))
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_rollout_promote(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut rollout_id: Option<String> = None;
    let mut force = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            "--force" => {
                force = true;
                index += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `rollout promote`: {other}"));
            }
            positional => {
                if rollout_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                rollout_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let rollout_id = rollout_id
        .ok_or_else(|| "usage: mabox rollout promote <ROLLOUT_ID> [--force]".to_owned())?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            &format!("/v1/rollouts/{rollout_id}/promote"),
            &serde_json::json!({ "force": force }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "rollout={} phase={} status={} auto_rolled_back={}",
            resp["rollout"]["rollout_id"]
                .as_str()
                .unwrap_or(&rollout_id),
            resp["rollout"]["phase"].as_str().unwrap_or("-"),
            resp["rollout"]["status"].as_str().unwrap_or("-"),
            resp["auto_rolled_back"].as_bool().unwrap_or(false),
        );
    }
    Ok(())
}

async fn cmd_rollout_simple_action(
    globals: &mut GlobalOpts,
    args: &[String],
    action: &str,
) -> Result<(), String> {
    let mut rollout_id: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `rollout {action}`: {other}"));
            }
            positional => {
                if rollout_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                rollout_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let rollout_id =
        rollout_id.ok_or_else(|| format!("usage: mabox rollout {action} <ROLLOUT_ID>"))?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            &format!("/v1/rollouts/{rollout_id}/{action}"),
            &serde_json::json!({}),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "rollout={} phase={} status={}",
            resp["rollout_id"].as_str().unwrap_or(&rollout_id),
            resp["phase"].as_str().unwrap_or("-"),
            resp["status"].as_str().unwrap_or("-"),
        );
    }
    Ok(())
}

async fn cmd_rollout_rollback(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut rollout_id: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut index, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut index, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut index, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                index += 1;
            }
            "--reason" => reason = Some(take_value(args, &mut index, "--reason")?),
            other if other.starts_with('-') => {
                return Err(format!("unknown flag for `rollout rollback`: {other}"));
            }
            positional => {
                if rollout_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                rollout_id = Some(positional.to_owned());
                index += 1;
            }
        }
    }
    let rollout_id = rollout_id
        .ok_or_else(|| "usage: mabox rollout rollback <ROLLOUT_ID> [--reason TEXT]".to_owned())?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            &format!("/v1/rollouts/{rollout_id}/rollback"),
            &serde_json::json!({ "reason": reason }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "rollout={} status={} uncordoned_old={} cordoned_new={}",
            resp["rollout"]["rollout_id"]
                .as_str()
                .unwrap_or(&rollout_id),
            resp["rollout"]["status"].as_str().unwrap_or("rolled_back"),
            resp["uncordoned_old_nodes"].as_array().map_or(0, Vec::len),
            resp["cordoned_new_nodes"].as_array().map_or(0, Vec::len),
        );
    }
    Ok(())
}

async fn cmd_profiles(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    consume_common_flags(globals, args)?;
    let client = globals.client()?;
    let profiles: Value = client
        .get_json("/v1/profiles")
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&profiles).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{:<16} {:<6} {:<10} DESCRIPTION",
        "PROFILE", "VCPU", "MEM MiB"
    );
    if let Some(list) = profiles["profiles"].as_array() {
        for profile in list {
            println!(
                "{:<16} {:<6} {:<10} {}",
                profile["name"].as_str().unwrap_or("-"),
                profile["default_vcpu_count"].as_u64().unwrap_or(1),
                profile["default_memory_mib"].as_u64().unwrap_or(256),
                profile["description"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

async fn cmd_template(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let Some((subcmd, rest)) = args.split_first() else {
        print_template_help();
        return Ok(());
    };
    if matches!(subcmd.as_str(), "-h" | "--help" | "help")
        || args_request_help_before_separator(rest)
    {
        print_template_help();
        return Ok(());
    }
    match subcmd.as_str() {
        "build" | "create" => cmd_template_build(globals, rest).await,
        "ls" | "list" => cmd_template_ls(globals, rest).await,
        "inspect" | "get" => cmd_template_inspect(globals, rest).await,
        "prewarm" => cmd_template_prewarm(globals, rest).await,
        "prewarm-status" => cmd_template_prewarm_status(globals, rest).await,
        "rm" | "delete" => cmd_template_rm(globals, rest).await,
        other => Err(format!(
            "unknown `mabox template` subcommand {other:?}; use build, ls, inspect, prewarm, prewarm-status, or rm"
        )),
    }
}

fn print_template_help() {
    println!(
        "mabox template — build and manage dynamic OCI-backed sandbox templates

USAGE
  mabox template build <ID> --from <OCI_IMAGE> [OPTIONS]
  mabox template build <ID> --base-template <PARENT_ID> [OPTIONS]
  mabox template build [ID] --preset <rust|node|electron|python> [OPTIONS]
  mabox template ls [--tenant TENANT]
  mabox template inspect <ID>
  mabox template prewarm <ID> [--nodes N | --all-nodes] [--pool POOL] [--no-memory] [--wait-ms MS]
  mabox template prewarm-status <ID> [--pool POOL]
  mabox template rm <ID>

BUILD OPTIONS
  --from IMAGE              OCI image (e.g. python:3.12-slim, ghcr.io/org/app:v1, oci-layout:///path)
  --base-template ID        Incremental CoW fork from an existing Ready parent template in the same tenant
  --preset NAME             Built-in dev preset (`rust`, `node`, `electron`, `python`) with git + e2fsprogs + toolchain
  --alias NAME              Optional human-friendly alias
  --run CMD                 Run a shell step inside the isolated build VM (repeatable)
  -e, --env KEY=VALUE       Persist default runtime env var on template (repeatable)
  -w, --workdir PATH        Set default runtime working directory
  --copy LOCAL:/GUEST/PATH  Copy local file into template rootfs during build (repeatable)
  --start-cmd CMD           Start background process before Golden Snapshot (runs via /bin/sh -lc)
  --ready-cmd CMD           Wait until shell command exits 0 before sealing snapshot
  --ready-timeout-ms MS     Timeout for --ready-cmd (default 30000)
  --allow-build-host HOST   Build-time-only egress allowlist host (repeatable; never inherited at runtime)
  --registry-auth REF       Private registry auth ref (`env://VAR` or `file:///path`)
  --vcpu N                  Build & default vCPU count (default 1)
  --memory MIB              Build & default memory MiB (default 512)
  --disk-mib MIB            Explicit ext4 rootfs size in MiB (auto-sized if omitted)
  --arch ARCH               Target Linux arch (`amd64` or `arm64`, default host arch)
  --pool POOL               Worker pool (default `default`)
  --profile PROFILE         Optional workload trimming profile name
  --no-snapshot             Build CAS ext4 rootfs only without baking Golden Snapshot
  --auto-prewarm            Automatically pre-warm CHBL Home nodes after build and on scale-out
  --prewarm-replicas N      Explicit CHBL Home replica count (1..=64) for automatic pre-warming
  --timeout-ms MS           Max time to wait for template build (default 600000)
  --no-wait                 Return immediately after queueing build (HTTP 202)"
    );
}

struct TemplatePresetDefaults {
    default_id: &'static str,
    base_image: &'static str,
    vcpu_count: u8,
    memory_mib: u32,
    disk_size_mib: u32,
    build_hosts: &'static [&'static str],
    env: &'static [(&'static str, &'static str)],
    setup_cmd: &'static str,
}

fn resolve_template_preset(name: &str) -> Result<TemplatePresetDefaults, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "rust" | "rust-dev" => Ok(TemplatePresetDefaults {
            default_id: "rust-dev",
            base_image: "rust:1.100-slim",
            vcpu_count: 4,
            memory_mib: 4096,
            disk_size_mib: 8192,
            build_hosts: &["deb.debian.org", "security.debian.org"],
            env: &[
                ("CARGO_HOME", "/usr/local/cargo"),
                ("RUSTUP_HOME", "/usr/local/rustup"),
                ("DEBIAN_FRONTEND", "noninteractive"),
            ],
            setup_cmd: "apt-get update && apt-get install -y --no-install-recommends git e2fsprogs pkg-config libssl-dev clang lld ca-certificates && rm -rf /var/lib/apt/lists/*",
        }),
        "node" | "node-dev" => Ok(TemplatePresetDefaults {
            default_id: "node-dev",
            base_image: "node:22-bookworm-slim",
            vcpu_count: 2,
            memory_mib: 2048,
            disk_size_mib: 4096,
            build_hosts: &["deb.debian.org", "security.debian.org"],
            env: &[("DEBIAN_FRONTEND", "noninteractive")],
            setup_cmd: "apt-get update && apt-get install -y --no-install-recommends git e2fsprogs ca-certificates && rm -rf /var/lib/apt/lists/* && (corepack enable || true)",
        }),
        "electron" | "electron-dev" => Ok(TemplatePresetDefaults {
            default_id: "electron-dev",
            base_image: "node:22-bookworm-slim",
            vcpu_count: 4,
            memory_mib: 4096,
            disk_size_mib: 8192,
            build_hosts: &["deb.debian.org", "security.debian.org"],
            env: &[
                ("DEBIAN_FRONTEND", "noninteractive"),
                ("ELECTRON_CACHE", "/usr/local/share/mabox-cache/electron"),
                (
                    "PLAYWRIGHT_BROWSERS_PATH",
                    "/usr/local/share/mabox-cache/ms-playwright",
                ),
                ("ELECTRON_DISABLE_SANDBOX", "1"),
                ("DISPLAY", ":99"),
            ],
            setup_cmd: "apt-get update && apt-get install -y --no-install-recommends git e2fsprogs ca-certificates xvfb xauth dbus-x11 libgtk-3-0 libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 libasound2 libpango-1.0-0 libcairo2 libxshmfence1 fonts-liberation && rm -rf /var/lib/apt/lists/* && mkdir -p /usr/local/share/mabox-cache/electron /usr/local/share/mabox-cache/ms-playwright && (corepack enable || true)",
        }),
        "python" | "python-dev" => Ok(TemplatePresetDefaults {
            default_id: "python-dev",
            base_image: "python:3.12-slim",
            vcpu_count: 2,
            memory_mib: 2048,
            disk_size_mib: 4096,
            build_hosts: &["deb.debian.org", "security.debian.org"],
            env: &[("DEBIAN_FRONTEND", "noninteractive")],
            setup_cmd: "apt-get update && apt-get install -y --no-install-recommends git e2fsprogs build-essential ca-certificates && rm -rf /var/lib/apt/lists/*",
        }),
        other => Err(format!(
            "unknown --preset {other:?}; expected one of: rust, node, electron, python"
        )),
    }
}

/// Single-file inline base64 threshold for `mabox template build --copy`.
/// Larger files stream via `POST /v1/templates/blobs` (`blob://<sha256>`),
/// keeping the `/v1/templates` JSON body tiny and supporting >100 MB binaries (Issue #288).
const INLINE_TEMPLATE_COPY_MAX_BYTES: u64 = 64 * 1024;
const INLINE_TEMPLATE_COPY_TOTAL_MAX_BYTES: u64 = 256 * 1024;

struct ParsedTemplateBuild {
    template_id: String,
    alias: Option<String>,
    spec: TemplateSpec,
    pending_copy_uploads: Vec<(String, PathBuf)>,
    timeout_ms: u64,
    wait_for_ready: bool,
}

#[allow(clippy::too_many_lines)]
fn parse_template_build_args(
    globals: &mut GlobalOpts,
    args: &[String],
) -> Result<ParsedTemplateBuild, String> {
    let mut template_id: Option<String> = None;
    let mut base_image: Option<String> = None;
    let mut base_template_id: Option<String> = None;
    let mut preset_name: Option<String> = None;
    let mut alias: Option<String> = None;
    let mut steps: Vec<TemplateBuildStep> = Vec::new();
    let mut pending_copy_uploads: Vec<(String, PathBuf)> = Vec::new();
    let mut inline_copy_bytes_used: u64 = 0;
    let mut env_acc: BTreeMap<String, String> = BTreeMap::new();
    let mut build_hosts: Vec<String> = Vec::new();
    let mut registry_auth_ref: Option<String> = None;
    let mut vcpu_count: Option<u8> = None;
    let mut memory_mib: Option<u32> = None;
    let mut disk_size_mib: Option<u32> = None;
    let mut arch = if cfg!(target_arch = "aarch64") {
        "arm64".to_owned()
    } else {
        "amd64".to_owned()
    };
    let mut pool = "default".to_owned();
    let mut profile: Option<String> = None;
    let mut bake_snapshot = true;
    let mut auto_prewarm = false;
    let mut prewarm_replicas: Option<u32> = None;
    let mut ready_cmd: Option<String> = None;
    let mut ready_timeout_ms: Option<u64> = None;
    let mut timeout_ms: u64 = 600_000;
    let mut wait_for_ready = true;
    let mut dockerfile_path: Option<PathBuf> = None;
    let mut context_dir: Option<PathBuf> = None;
    let mut target_stage: Option<String> = None;
    let mut build_args: BTreeMap<String, String> = BTreeMap::new();
    let mut build_engine = dockerfile::CliBuildEngine::Native;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--from" | "--image" => {
                base_image = Some(take_value(args, &mut i, "--from")?);
            }
            "--base-template" | "--base-template-id" => {
                base_template_id = Some(take_value(args, &mut i, "--base-template")?);
            }
            "--preset" => {
                preset_name = Some(take_value(args, &mut i, "--preset")?);
            }
            "--alias" => alias = Some(take_value(args, &mut i, "--alias")?),
            "--run" => {
                let cmd = take_value(args, &mut i, "--run")?;
                steps.push(TemplateBuildStep::Run {
                    cmd,
                    cwd: None,
                    env: BTreeMap::new(),
                });
            }
            "-e" | "--env" => {
                let raw = take_value(args, &mut i, "--env")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env {raw:?}; expected KEY=VALUE"))?;
                env_acc.insert(k.to_owned(), v.to_owned());
            }
            "-w" | "--workdir" => {
                let path = take_value(args, &mut i, "--workdir")?;
                steps.push(TemplateBuildStep::Workdir { path });
            }
            "--copy" => {
                let raw = take_value(args, &mut i, "--copy")?;
                let (local_path, dest) = parse_copy_flag(&raw)?;
                let meta = fs::metadata(&local_path)
                    .map_err(|e| format!("failed to stat --copy source {local_path}: {e}"))?;
                if !meta.is_file() {
                    return Err(format!("--copy source {local_path} is not a regular file"));
                }
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt as _;
                    let bits = meta.permissions().mode() & 0o777;
                    (bits & 0o111 != 0).then_some(bits)
                };
                #[cfg(not(unix))]
                let mode = None;

                let file_len = meta.len();
                let next_inline_total = inline_copy_bytes_used.saturating_add(file_len);
                if file_len <= INLINE_TEMPLATE_COPY_MAX_BYTES
                    && next_inline_total <= INLINE_TEMPLATE_COPY_TOTAL_MAX_BYTES
                {
                    let bytes = fs::read(&local_path)
                        .map_err(|e| format!("failed to read --copy source {local_path}: {e}"))?;
                    inline_copy_bytes_used = next_inline_total;
                    steps.push(TemplateBuildStep::Copy {
                        dest,
                        content_base64: base64_encode(&bytes),
                        content_blob_ref: None,
                        mode,
                    });
                } else {
                    let placeholder_key = format!("local-upload://{}", pending_copy_uploads.len());
                    pending_copy_uploads
                        .push((placeholder_key.clone(), PathBuf::from(&local_path)));
                    steps.push(TemplateBuildStep::Copy {
                        dest,
                        content_base64: String::new(),
                        content_blob_ref: Some(placeholder_key),
                        mode,
                    });
                }
            }
            "--start-cmd" => {
                let cmd = take_value(args, &mut i, "--start-cmd")?;
                steps.push(TemplateBuildStep::StartCmd {
                    args: vec!["/bin/sh".to_owned(), "-lc".to_owned(), cmd],
                    cwd: None,
                });
            }
            "--ready-cmd" => {
                ready_cmd = Some(take_value(args, &mut i, "--ready-cmd")?);
            }
            "--ready-timeout-ms" => {
                let raw = take_value(args, &mut i, "--ready-timeout-ms")?;
                ready_timeout_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --ready-timeout-ms: {e}"))?,
                );
            }
            "--allow-build-host" => {
                build_hosts.push(take_value(args, &mut i, "--allow-build-host")?);
            }
            "--registry-auth" => {
                registry_auth_ref = Some(take_value(args, &mut i, "--registry-auth")?);
            }
            "--vcpu" => {
                let raw = take_value(args, &mut i, "--vcpu")?;
                vcpu_count = Some(
                    raw.parse::<u8>()
                        .map_err(|e| format!("invalid --vcpu: {e}"))?,
                );
            }
            "--memory" => {
                let raw = take_value(args, &mut i, "--memory")?;
                memory_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --memory: {e}"))?,
                );
            }
            "--disk-mib" => {
                let raw = take_value(args, &mut i, "--disk-mib")?;
                disk_size_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --disk-mib: {e}"))?,
                );
            }
            "--arch" => arch = take_value(args, &mut i, "--arch")?,
            "--pool" => pool = take_value(args, &mut i, "--pool")?,
            "--profile" => profile = Some(take_value(args, &mut i, "--profile")?),
            "--no-snapshot" => {
                bake_snapshot = false;
                i += 1;
            }
            "--auto-prewarm" => {
                auto_prewarm = true;
                i += 1;
            }
            "--prewarm-replicas" => {
                let raw = take_value(args, &mut i, "--prewarm-replicas")?;
                prewarm_replicas = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --prewarm-replicas: {e}"))?,
                );
            }
            "--timeout-ms" => {
                let raw = take_value(args, &mut i, "--timeout-ms")?;
                timeout_ms = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --timeout-ms: {e}"))?;
            }
            "--no-wait" => {
                wait_for_ready = false;
                i += 1;
            }
            "-f" | "--file" | "--dockerfile" => {
                dockerfile_path = Some(PathBuf::from(take_value(args, &mut i, "--dockerfile")?));
            }
            "--context" => {
                context_dir = Some(PathBuf::from(take_value(args, &mut i, "--context")?));
            }
            "--target" => {
                target_stage = Some(take_value(args, &mut i, "--target")?);
            }
            "--build-arg" => {
                let raw = take_value(args, &mut i, "--build-arg")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --build-arg {raw:?}: expected KEY=VALUE"))?;
                build_args.insert(k.to_owned(), v.to_owned());
            }
            "--build-engine" => {
                let raw = take_value(args, &mut i, "--build-engine")?;
                build_engine = dockerfile::CliBuildEngine::parse(&raw)?;
            }
            other if !other.starts_with('-') && template_id.is_none() => {
                template_id = Some(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox template build`: {other}"
                ));
            }
        }
    }

    let preset = match preset_name.as_deref() {
        Some(name) => Some(resolve_template_preset(name)?),
        None => None,
    };

    if let Some(p) = &preset {
        if template_id.is_none() {
            template_id = Some(p.default_id.to_owned());
        }
        if base_image.is_none() {
            base_image = Some(p.base_image.to_owned());
        }
        if vcpu_count.is_none() {
            vcpu_count = Some(p.vcpu_count);
        }
        if memory_mib.is_none() {
            memory_mib = Some(p.memory_mib);
        }
        if disk_size_mib.is_none() {
            disk_size_mib = Some(p.disk_size_mib);
        }
        for host in p.build_hosts {
            if !build_hosts.iter().any(|h| h == host) {
                build_hosts.push((*host).to_owned());
            }
        }
        for &(k, v) in p.env {
            env_acc.entry(k.to_owned()).or_insert_with(|| v.to_owned());
        }
        steps.insert(
            0,
            TemplateBuildStep::Run {
                cmd: p.setup_cmd.to_owned(),
                cwd: None,
                env: BTreeMap::new(),
            },
        );
    }

    let mut dockerfile_spec = None;
    if let Some(df_path) = &dockerfile_path {
        let df_content = fs::read_to_string(df_path)
            .map_err(|e| format!("failed to read Dockerfile {}: {e}", df_path.display()))?;
        let resolved_ctx = context_dir.clone().unwrap_or_else(|| {
            df_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        });
        match build_engine {
            dockerfile::CliBuildEngine::Native => {
                let parsed = dockerfile::parse_dockerfile(&df_content)?;
                let transpiled = dockerfile::transpile_dockerfile_native(
                    &parsed,
                    &resolved_ctx,
                    target_stage.as_deref(),
                    &build_args,
                )?;
                if base_image.is_none() {
                    base_image = Some(transpiled.base_image);
                }
                let mut combined = transpiled.steps;
                combined.extend(steps);
                steps = combined;
            }
            dockerfile::CliBuildEngine::Buildkit => {
                dockerfile_spec = Some(dockerfile::build_buildkit_spec(
                    df_content,
                    Some(&resolved_ctx),
                    target_stage.clone(),
                    build_args.clone(),
                ));
            }
        }
    }

    let template_id = template_id.ok_or_else(|| {
        "usage: mabox template build <ID> (--from <OCI_IMAGE> | -f <Dockerfile>) [OPTIONS] (or --base-template <PARENT_ID> / --preset rust|node|electron|python)"
            .to_owned()
    })?;
    let base_image = match (
        base_image,
        base_template_id.as_ref(),
        dockerfile_spec.as_ref(),
    ) {
        (Some(img), _, _) => img,
        (None, Some(_), _) | (None, None, Some(_)) => String::new(),
        (None, None, None) => {
            return Err(
                "missing --from <OCI_IMAGE> (e.g. --from python:3.12-slim), -f <Dockerfile>, --base-template <PARENT_ID>, or --preset <rust|node|electron|python>"
                    .to_owned(),
            );
        }
    };

    if !env_acc.is_empty() {
        steps.insert(0, TemplateBuildStep::Env { vars: env_acc });
    }
    if let Some(cmd) = ready_cmd {
        steps.push(TemplateBuildStep::ReadyCmd {
            cmd,
            timeout_ms: ready_timeout_ms,
        });
    }

    let spec = TemplateSpec {
        base_image,
        base_template_id,
        isolation_class: None,
        steps,
        vcpu_count: vcpu_count.unwrap_or(1),
        memory_mib: memory_mib.unwrap_or(512),
        disk_size_mib,
        arch,
        pool,
        build_network_allowed_hosts: build_hosts,
        registry_auth_ref,
        bake_snapshot,
        profile,
        harness: None,
        auto_prewarm,
        prewarm_replicas,
        gpu_count: 0,
        dockerfile: dockerfile_spec,
    };

    Ok(ParsedTemplateBuild {
        template_id,
        alias,
        spec,
        pending_copy_uploads,
        timeout_ms,
        wait_for_ready,
    })
}

#[allow(clippy::too_many_lines)]
async fn cmd_template_build(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let ParsedTemplateBuild {
        template_id,
        alias,
        mut spec,
        pending_copy_uploads,
        timeout_ms,
        wait_for_ready,
    } = parse_template_build_args(globals, args)?;

    let client = globals.client()?;
    if !pending_copy_uploads.is_empty() {
        let mut uploaded_refs: BTreeMap<String, String> = BTreeMap::new();
        for (placeholder, local_path) in &pending_copy_uploads {
            let resp = client
                .post_file_stream("/v1/templates/blobs", local_path)
                .await
                .map_err(|e| {
                    format!("failed to upload --copy file {}: {e}", local_path.display())
                })?;
            let blob_ref = resp["blob_ref"]
                .as_str()
                .ok_or_else(|| {
                    format!(
                        "missing blob_ref from /v1/templates/blobs for {}",
                        local_path.display()
                    )
                })?
                .to_owned();
            uploaded_refs.insert(placeholder.clone(), blob_ref);
        }
        for step in &mut spec.steps {
            if let TemplateBuildStep::Copy {
                content_blob_ref: Some(blob_ref),
                ..
            } = step
                && let Some(resolved) = uploaded_refs.get(blob_ref.as_str())
            {
                *blob_ref = resolved.clone();
            }
        }
    }
    let mut payload = json!({
        "tenant": globals.tenant,
        "template_id": template_id,
        "spec": spec,
        "build": true,
    });
    if let Some(alias) = alias {
        payload["alias"] = json!(alias);
    }

    let initial_wait = if wait_for_ready {
        timeout_ms.min(DEFAULT_WAIT_MS)
    } else {
        0
    };
    let post_path = if initial_wait > 0 {
        format!("/v1/templates?wait_ms={initial_wait}")
    } else {
        "/v1/templates".to_owned()
    };
    let mut record: Value = client
        .post_json(&post_path, &payload)
        .await
        .map_err(|e| e.to_string())?;

    if wait_for_ready {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        while matches!(record["status"].as_str(), Some("pending" | "building")) {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(format!(
                    "timed out waiting for template {template_id} build after {timeout_ms}ms (status={})",
                    record["status"].as_str().unwrap_or("unknown")
                ));
            }
            let remaining = u64::try_from(deadline.saturating_duration_since(now).as_millis())
                .unwrap_or(DEFAULT_WAIT_MS)
                .clamp(100, DEFAULT_WAIT_MS);
            let get_path = format!(
                "/v1/templates/{template_id}?tenant={}&wait_ms={remaining}",
                globals.tenant
            );
            record = client
                .get_json(&get_path)
                .await
                .map_err(|e| e.to_string())?;
        }
    }

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
        );
    } else {
        let status = record["status"].as_str().unwrap_or("unknown");
        let version = record["version"].as_u64().unwrap_or(1);
        let digest = record["rootfs_digest"].as_str().unwrap_or("-");
        println!("template {template_id} v{version} status={status} rootfs={digest}");
    }

    if record["status"].as_str() == Some("failed") {
        let err = record["error"]
            .as_str()
            .unwrap_or("template build failed")
            .to_owned();
        return Err(err);
    }
    Ok(())
}

async fn cmd_template_ls(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    consume_common_flags(globals, args)?;
    let client = globals.client()?;
    let path = format!("/v1/templates?tenant={}", globals.tenant);
    let resp: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{:<20} {:<12} {:<10} {:<4} {:<28} {:<12} ROOTFS",
        "TEMPLATE", "ALIAS", "STATUS", "VER", "BASE IMAGE", "SNAPSHOT"
    );
    if let Some(list) = resp["templates"].as_array() {
        for tmpl in list {
            let snap = tmpl["golden_snapshot"]["checkpoint_id"]
                .as_str()
                .unwrap_or("-");
            let digest = tmpl["rootfs_digest"]
                .as_str()
                .map_or("-", |d| &d[..d.len().min(16)]);
            println!(
                "{:<20} {:<12} {:<10} {:<4} {:<28} {:<12} {}",
                tmpl["template_id"].as_str().unwrap_or("-"),
                tmpl["alias"].as_str().unwrap_or("-"),
                tmpl["status"].as_str().unwrap_or("-"),
                tmpl["version"].as_u64().unwrap_or(0),
                tmpl["spec"]["base_image"].as_str().unwrap_or("-"),
                snap,
                digest,
            );
        }
    }
    Ok(())
}

async fn cmd_template_inspect(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let template_id =
        parse_single_sandbox_arg(globals, args, "mabox template inspect <template-id>")?;
    let client = globals.client()?;
    let path = format!("/v1/templates/{template_id}?tenant={}", globals.tenant);
    let record: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_template_rm(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let template_id = parse_single_sandbox_arg(globals, args, "mabox template rm <template-id>")?;
    let client = globals.client()?;
    let path = format!("/v1/templates/{template_id}?tenant={}", globals.tenant);
    let deleted: Value = client.delete_json(&path).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&deleted).map_err(|e| e.to_string())?
        );
    } else {
        println!("deleted template {template_id}");
    }
    Ok(())
}

async fn cmd_template_prewarm(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut template_id: Option<String> = None;
    let mut pool: Option<String> = None;
    let mut target_nodes: Option<usize> = None;
    let mut all_nodes = false;
    let mut include_memory = true;
    let mut wait_ms: u64 = 0;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--pool" => pool = Some(take_value(args, &mut i, "--pool")?),
            "--nodes" | "--target-nodes" => {
                let raw = take_value(args, &mut i, "--nodes")?;
                target_nodes = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --nodes: {e}"))?,
                );
            }
            "--all-nodes" => {
                all_nodes = true;
                i += 1;
            }
            "--no-memory" => {
                include_memory = false;
                i += 1;
            }
            "--wait" => {
                wait_ms = 30_000;
                i += 1;
            }
            "--wait-ms" => {
                let raw = take_value(args, &mut i, "--wait-ms")?;
                wait_ms = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --wait-ms: {e}"))?;
            }
            other if !other.starts_with('-') && template_id.is_none() => {
                template_id = Some(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox template prewarm`: {other}"
                ));
            }
        }
    }
    let template_id = template_id.ok_or_else(|| {
        "usage: mabox template prewarm <ID> [--nodes N | --all-nodes] [--pool POOL] [--no-memory] [--wait | --wait-ms MS]"
            .to_owned()
    })?;
    let client = globals.client()?;
    let wait_q = if wait_ms > 0 {
        format!("&wait_ms={wait_ms}")
    } else {
        String::new()
    };
    let path = format!(
        "/v1/templates/{}/prewarm?tenant={}{wait_q}",
        percent_encode_query_value(&template_id),
        percent_encode_query_value(&globals.tenant),
    );
    let body = mabox_control::TemplatePrewarmRequest {
        tenant: Some(globals.tenant.clone()),
        pool,
        target_nodes,
        all_nodes,
        include_memory: Some(include_memory),
    };
    let resp: mabox_control::TemplatePrewarmResponse = client
        .post_json(&path, &body)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "template={} pool={} ready={} warm={}/{} dispatched={:?} chbl_homes={:?}",
            resp.template_id,
            resp.pool,
            resp.ready,
            resp.warm_nodes.len(),
            resp.total_pool_nodes,
            resp.dispatched_nodes,
            resp.chbl_home_order
        );
    }
    Ok(())
}

async fn cmd_template_prewarm_status(
    globals: &mut GlobalOpts,
    args: &[String],
) -> Result<(), String> {
    let mut template_id: Option<String> = None;
    let mut pool: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--pool" => pool = Some(take_value(args, &mut i, "--pool")?),
            other if !other.starts_with('-') && template_id.is_none() => {
                template_id = Some(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox template prewarm-status`: {other}"
                ));
            }
        }
    }
    let template_id = template_id
        .ok_or_else(|| "usage: mabox template prewarm-status <ID> [--pool POOL]".to_owned())?;
    let client = globals.client()?;
    let pool_q = pool
        .as_deref()
        .map_or_default(|p| format!("&pool={}", percent_encode_query_value(p)));
    let path = format!(
        "/v1/templates/{}/prewarm?tenant={}{pool_q}",
        percent_encode_query_value(&template_id),
        percent_encode_query_value(&globals.tenant),
    );
    let resp: mabox_control::TemplatePrewarmResponse =
        client.get_json(&path).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "template={} pool={} ready={} warm={}/{} desired_auto={} heat_15m={} chbl_homes={:?}",
            resp.template_id,
            resp.pool,
            resp.ready,
            resp.warm_nodes.len(),
            resp.total_pool_nodes,
            resp.desired_auto_replicas,
            resp.heat_launches_15m,
            resp.chbl_home_order
        );
    }
    Ok(())
}

fn parse_copy_flag(raw: &str) -> Result<(String, String), String> {
    let Some(split_pos) = raw.find(":/") else {
        return Err(format!(
            "invalid --copy {raw:?}; expected <local-file>:</guest/dest/path>"
        ));
    };
    let local = raw[..split_pos].trim();
    let guest = raw[split_pos + 1..].trim();
    if local.is_empty() || !guest.starts_with('/') {
        return Err(format!(
            "invalid --copy {raw:?}; expected <local-file>:</guest/dest/path>"
        ));
    }
    Ok((local.to_owned(), guest.to_owned()))
}

async fn cmd_inspect(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let sandbox_id = parse_single_sandbox_arg(globals, args, "mabox inspect <sandbox>")?;
    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &sandbox_id).await?;
    let record = get_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_cp(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other => {
                positional.push(other.to_owned());
                i += 1;
            }
        }
    }
    if positional.len() != 2 {
        return Err(
            "usage: mabox cp <local-file> <sandbox>:/guest/path  OR  mabox cp <sandbox>:/guest/path <local-file>"
                .to_owned(),
        );
    }
    let client = globals.client()?;
    let src = &positional[0];
    let dst = &positional[1];
    match (parse_remote_spec(src), parse_remote_spec(dst)) {
        (None, Some((sandbox_raw, guest_path))) => {
            let sandbox_owned = resolve_sandbox_ref(&client, &globals.tenant, sandbox_raw).await?;
            let sandbox = sandbox_owned.as_str();
            let bytes = fs::read(src).map_err(|e| format!("failed to read {src}: {e}"))?;
            let fs_route = format!(
                "/v1/sandboxes/{}/fs?tenant={}&path={}&create_parents=true",
                percent_encode_query_value(sandbox),
                percent_encode_query_value(&globals.tenant),
                percent_encode_query_value(guest_path),
            );
            match client
                .put_bytes_json::<Value>(&fs_route, "application/octet-stream", &bytes)
                .await
            {
                Ok(_) => {
                    println!("copied {} bytes -> {sandbox}:{guest_path}", bytes.len());
                    return Ok(());
                }
                Err(err) if should_fallback_to_shell_fs(&err) => {}
                Err(err) => return Err(err.to_string()),
            }
            let encoded = base64_encode(&bytes);
            let mut env_vars = BTreeMap::new();
            env_vars.insert("MABOX_CP_B64".to_owned(), encoded);
            let cmd = vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                r#"set -eu; mkdir -p "$(dirname "$1")"; printf "%s" "$MABOX_CP_B64" | base64 -d > "$1""#.to_owned(),
                "--".to_owned(),
                guest_path.to_owned(),
            ];
            let (exit_code, _, stderr) = run_exec_capture(
                &client,
                &globals.tenant,
                sandbox,
                &cmd,
                None,
                env_vars,
                Some(30_000),
            )
            .await?;
            if exit_code != 0 {
                return Err(format!(
                    "upload failed (exit={exit_code}): {}",
                    String::from_utf8_lossy(&stderr).trim()
                ));
            }
            println!("copied {} bytes -> {sandbox}:{guest_path}", bytes.len());
            Ok(())
        }
        (Some((sandbox_raw, guest_path)), None) => {
            let sandbox_owned = resolve_sandbox_ref(&client, &globals.tenant, sandbox_raw).await?;
            let sandbox = sandbox_owned.as_str();
            let fs_route = format!(
                "/v1/sandboxes/{}/fs?tenant={}&path={}",
                percent_encode_query_value(sandbox),
                percent_encode_query_value(&globals.tenant),
                percent_encode_query_value(guest_path),
            );
            let decoded = match client
                .get_bytes(&fs_route, "application/octet-stream")
                .await
            {
                Ok(bytes) => bytes,
                Err(err) if should_fallback_to_shell_fs(&err) => {
                    let cmd = vec![
                        "/bin/sh".to_owned(),
                        "-c".to_owned(),
                        r#"base64 "$1" | tr -d "\r\n""#.to_owned(),
                        "--".to_owned(),
                        guest_path.to_owned(),
                    ];
                    let (exit_code, stdout, stderr) = run_exec_capture(
                        &client,
                        &globals.tenant,
                        sandbox,
                        &cmd,
                        None,
                        BTreeMap::new(),
                        Some(30_000),
                    )
                    .await?;
                    if exit_code != 0 {
                        return Err(format!(
                            "download failed (exit={exit_code}): {}",
                            String::from_utf8_lossy(&stderr).trim()
                        ));
                    }
                    base64_decode(String::from_utf8_lossy(&stdout).trim())?
                }
                Err(err) => return Err(err.to_string()),
            };
            if let Some(parent) = std::path::Path::new(dst)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
            {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(dst, &decoded).map_err(|e| format!("failed to write {dst}: {e}"))?;
            println!("copied {} bytes -> {dst}", decoded.len());
            Ok(())
        }
        _ => Err("exactly one side of `mabox cp` must be `<sandbox>:/absolute/path`".to_owned()),
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_shell(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut sandbox_id: Option<String> = None;
    let mut shell_bin = "/bin/sh".to_owned();
    let mut shell_args: Vec<String> = Vec::new();
    let mut cwd: Option<String> = None;
    let mut state_dir = default_local_state_dir();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox shell <sandbox> [OPTIONS] [-- ARGS...]\n\nAttaches an interactive PTY shell to a running local sandbox (`apple-vz`, `firecracker`, `gvisor`, `crun`, `linux-ns`, `wsl`, or `container`).\n\n  --shell PATH      Guest shell executable (default /bin/sh)\n  --cwd DIR         Initial working directory inside guest\n  --state-dir PATH  Local `mabox dev` state directory (default ~/.mabox/state)"
                );
                return Ok(ExitCode::SUCCESS);
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--shell" => shell_bin = take_value(args, &mut i, "--shell")?,
            "--cwd" => cwd = Some(take_value(args, &mut i, "--cwd")?),
            "--state-dir" => state_dir = PathBuf::from(take_value(args, &mut i, "--state-dir")?),
            "--" => {
                shell_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox shell`: {other}")),
        }
    }
    let sandbox_id = sandbox_id.ok_or_else(|| {
        "usage: mabox shell <sandbox> [--shell /bin/sh] [--cwd /workspace] [--state-dir PATH]"
            .to_owned()
    })?;

    // Always verify sandbox state via the unified control-plane API first.
    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &sandbox_id).await?;
    let record = get_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    if record["observed"].as_str() != Some("Running") {
        return Err(format!(
            "sandbox {sandbox_id} is not Running (observed={})",
            record["observed"].as_str().unwrap_or("unknown")
        ));
    }

    let Some(meta) = read_local_node_metadata(&state_dir) else {
        return Err(format!(
            "interactive `mabox shell` could not find local node metadata under {} (pass `--state-dir` if `mabox dev` uses a custom state dir; for remote cloud nodes use `mabox exec <sandbox> -- <cmd>`)",
            state_dir.display()
        ));
    };
    if record["assigned_node"].as_str() != Some(meta.node_id.as_str()) {
        return Err(
            "interactive PTY attach targets sandboxes on the local `mabox dev` node; for remote nodes use `mabox exec <sandbox> -- <cmd>`"
                .to_owned(),
        );
    }

    match meta.runtime {
        RuntimeBackendKind::AppleVz
        | RuntimeBackendKind::Firecracker
        | RuntimeBackendKind::CloudHypervisor => {
            let vsock_socket =
                local_attach::resolve_local_vsock_socket(&state_dir, meta.runtime, &sandbox_id)
                    .ok_or_else(|| {
                        format!(
                            "could not locate VSOCK socket for sandbox {sandbox_id} under {}",
                            state_dir.display()
                        )
                    })?;
            local_attach::attach_vsock_pty(&vsock_socket, &shell_bin, &shell_args, cwd).await
        }
        RuntimeBackendKind::Container => {
            let engine = meta.container_engine.unwrap_or_else(|| "docker".to_owned());
            let sb = SandboxId::new(sandbox_id.clone()).map_err(|e| e.to_string())?;
            let runtime_helper = ContainerRuntime::new(
                ContainerRuntimeConfig::new(&engine, &state_dir).with_node_id(&meta.node_id),
            );
            let container_name = runtime_helper.container_name(&sb);

            let mut cmd = Command::new(&engine);
            cmd.arg("exec").arg("-it");
            if let Some(dir) = &cwd {
                cmd.arg("-w").arg(dir);
            }
            cmd.arg(&container_name).arg(&shell_bin).args(&shell_args);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to launch interactive shell via {engine}: {e}"))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::LinuxNamespace => {
            let rootfs = state_dir
                .join("linux-ns")
                .join("sandboxes")
                .join(&sandbox_id)
                .join("rootfs");
            if !rootfs.is_dir() {
                return Err(format!(
                    "linux-ns sandbox rootfs not found at {}",
                    rootfs.display()
                ));
            }
            let mut cmd = Command::new("unshare");
            cmd.args(["-U", "-r", "-m", "-p", "--fork", "chroot"])
                .arg(&rootfs)
                .arg(&shell_bin)
                .args(&shell_args);
            if let Some(dir) = &cwd {
                cmd.env("PWD", dir);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("failed to attach linux-ns shell: {e}"))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::Wsl => {
            let mut cmd = Command::new("wsl.exe");
            if let Ok(distro) = env::var("MABOX_WSL_DISTRO")
                && !distro.trim().is_empty()
            {
                cmd.arg("-d").arg(distro);
            }
            if let Some(dir) = &cwd {
                cmd.arg("--cd").arg(dir);
            }
            cmd.arg("--").arg(&shell_bin).args(&shell_args);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to attach WSL2 shell: {e}"))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::GVisor => {
            let runsc = resolve_runsc_binary_for_attach(meta.runtime_bin.as_deref());
            let mut cmd = Command::new(&runsc);
            cmd.arg("--root")
                .arg(state_dir.join("gvisor"))
                .arg("exec")
                .arg("-t");
            if let Some(dir) = &cwd {
                cmd.arg("--cwd").arg(dir);
            }
            cmd.arg(&sandbox_id).arg(&shell_bin).args(&shell_args);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to attach gVisor shell via {}: {e}", runsc.display()))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::Crun => {
            let crun = resolve_crun_binary_for_attach(meta.runtime_bin.as_deref());
            let mut cmd = Command::new(&crun);
            cmd.arg("--root")
                .arg(state_dir.join("crun/crun-state"))
                .arg("exec")
                .arg("-t");
            if let Some(dir) = &cwd {
                cmd.arg("--cwd").arg(dir);
            }
            cmd.arg(&sandbox_id).arg(&shell_bin).args(&shell_args);
            let status = cmd.status().map_err(|e| {
                format!(
                    "failed to attach crun shell via {}: {e}",
                    crun.display()
                )
            })?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::Isolate => Err(
            "interactive PTY shell is not supported on L0 `isolate` (wasmtime/workerd) functions; upgrade workload to container, gVisor, or micro_vm"
                .to_owned(),
        ),
        RuntimeBackendKind::InMemory => {
            Err("interactive PTY shell is not available on the `in-memory` test runtime".to_owned())
        }
    }
}

/// Normalizes an HTTP/HTTPS/WS/WSS endpoint URL into `(scheme, host, port, path)`
/// so `local-node.json`'s `endpoint` can be reliably matched against `--endpoint`
/// (treating `localhost` and `127.0.0.1` as equivalent loopback hosts).
fn normalize_endpoint_key(raw: &str) -> Option<(String, String, u16, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lc = match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => "http".to_owned(),
        "https" | "wss" => "https".to_owned(),
        other => other.to_owned(),
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
        None => (rest, String::new()),
    };
    let default_port: u16 = if scheme_lc == "https" { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (addr, tail) = bracketed.split_once(']')?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        (addr.to_ascii_lowercase(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() {
        return None;
    }
    let normalized_host = if host == "localhost" {
        "127.0.0.1".to_owned()
    } else {
        host
    };
    Some((scheme_lc, normalized_host, port, path))
}

/// Returns `true` when two control-plane endpoints refer to the same target server.
pub(crate) fn endpoints_match(a: &str, b: &str) -> bool {
    match (normalize_endpoint_key(a), normalize_endpoint_key(b)) {
        (Some(ka), Some(kb)) => ka == kb,
        _ => a.trim().trim_end_matches('/') == b.trim().trim_end_matches('/'),
    }
}

fn resolve_crun_binary_for_attach(meta_runtime_bin: Option<&str>) -> PathBuf {
    resolve_crun_binary_with(
        env::var_os("MABOX_CRUN_BIN").map(PathBuf::from),
        meta_runtime_bin,
        discover_crun_binary,
    )
}

fn resolve_crun_binary_with(
    env_override: Option<PathBuf>,
    meta_runtime_bin: Option<&str>,
    discover: impl FnOnce() -> Option<PathBuf>,
) -> PathBuf {
    if let Some(bin) = env_override.filter(|p| !p.as_os_str().is_empty()) {
        return bin;
    }
    if let Some(bin) = meta_runtime_bin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
    {
        return bin;
    }
    discover().unwrap_or_else(|| PathBuf::from("crun"))
}

fn resolve_runsc_binary_for_attach(meta_runtime_bin: Option<&str>) -> PathBuf {
    resolve_runsc_binary_with(
        env::var_os("MABOX_RUNSC_BIN").map(PathBuf::from),
        meta_runtime_bin,
    )
}

fn resolve_runsc_binary_with(
    env_override: Option<PathBuf>,
    meta_runtime_bin: Option<&str>,
) -> PathBuf {
    if let Some(bin) = env_override.filter(|p| !p.as_os_str().is_empty()) {
        return bin;
    }
    if let Some(bin) = meta_runtime_bin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
    {
        return bin;
    }
    PathBuf::from("runsc")
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_status_euid_is_non_root(status: &str) -> bool {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let euid = rest.split_whitespace().nth(1);
            return euid.is_some_and(|v| v != "0");
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
const fn privileged_state_needs_ws_bridge_with(
    runtime: RuntimeBackendKind,
    state_is_root_owned: bool,
    process_is_non_root: bool,
) -> bool {
    matches!(
        runtime,
        RuntimeBackendKind::Crun | RuntimeBackendKind::GVisor
    ) && state_is_root_owned
        && process_is_non_root
}

/// Returns `true` on Linux when the current process is non-root (`euid != 0`)
/// while `state_dir` is owned by root (`uid == 0`), so unprivileged `mabox pipe`
/// automatically bridges over the privileged `mabox dev` server's stdio WebSocket
/// instead of failing with `EACCES` on root-owned `crun`/`gvisor` state.
fn direct_privileged_state_needs_ws_bridge(runtime: RuntimeBackendKind, state_dir: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        let root_owned = fs::metadata(state_dir).is_ok_and(|m| m.uid() == 0);
        let non_root = fs::read_to_string("/proc/self/status")
            .is_ok_and(|s| parse_proc_status_euid_is_non_root(&s));
        privileged_state_needs_ws_bridge_with(runtime, root_owned, non_root)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (runtime, state_dir);
        false
    }
}

fn should_use_direct_local_pipe(
    meta: &dev_server::LocalNodeMetadata,
    endpoint: &str,
    assigned_node: Option<&str>,
    state_dir: &Path,
) -> bool {
    endpoints_match(&meta.endpoint, endpoint)
        && assigned_node == Some(meta.node_id.as_str())
        && !direct_privileged_state_needs_ws_bridge(meta.runtime, state_dir)
}

#[allow(clippy::too_many_lines)]
async fn cmd_pipe(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut sandbox_id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut state_dir = default_local_state_dir();
    let mut explicit_state_dir = false;
    let mut env_vars = BTreeMap::new();
    let mut command: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox pipe <sandbox> [--cwd DIR] [--env K=V]... [--state-dir PATH] -- <CMD...>\n\nBridges clean 3-pipe stdio (stdin/stdout/stderr) to a process inside a running sandbox."
                );
                return Ok(ExitCode::SUCCESS);
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--cwd" | "-w" => cwd = Some(take_value(args, &mut i, "--cwd")?),
            "--state-dir" => {
                state_dir = PathBuf::from(take_value(args, &mut i, "--state-dir")?);
                explicit_state_dir = true;
            }
            "--env" | "-e" => {
                let raw = take_value(args, &mut i, "--env")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env `{raw}`; expected KEY=VALUE"))?;
                env_vars.insert(k.to_owned(), v.to_owned());
            }
            "--" => {
                command.extend(args[i + 1..].iter().cloned());
                break;
            }
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox pipe`: {other}")),
        }
    }
    let sandbox_id = sandbox_id.ok_or_else(|| {
        "usage: mabox pipe <sandbox> [--cwd DIR] [--env K=V]... -- <CMD...>".to_owned()
    })?;
    let Some((program, prog_args)) = command.split_first() else {
        return Err("missing command after `--` for `mabox pipe`".to_owned());
    };

    let client = globals.client()?;
    let record = get_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    if record["observed"].as_str() != Some("Running") {
        return Err(format!(
            "sandbox {sandbox_id} is not Running (observed={})",
            record["observed"].as_str().unwrap_or("unknown")
        ));
    }

    let meta = if explicit_state_dir {
        let Some(meta) = read_local_node_metadata(&state_dir) else {
            return Err(format!(
                "`mabox pipe` could not find local node metadata under {}",
                state_dir.display()
            ));
        };
        if record["assigned_node"].as_str() != Some(meta.node_id.as_str()) {
            return Err("`mabox pipe` targets sandboxes on the local `mabox dev` node".to_owned());
        }
        meta
    } else {
        let matching_local = read_local_node_metadata(&state_dir).filter(|m| {
            should_use_direct_local_pipe(
                m,
                &globals.endpoint,
                record["assigned_node"].as_str(),
                &state_dir,
            )
        });
        if let Some(meta) = matching_local {
            meta
        } else {
            // Default `~/.mabox/state/local-node.json` is absent, targets a different
            // `--endpoint`, belongs to another node, or requires root privileges held
            // by `mabox dev`: transparently bridge over `/_mabox/agent/<sandbox>/stdio`.
            return acp_proxy::pipe_via_edge_stdio_ws(
                globals,
                &sandbox_id,
                program,
                prog_args,
                cwd.as_deref(),
                &env_vars,
            )
            .await;
        }
    };

    match meta.runtime {
        RuntimeBackendKind::AppleVz
        | RuntimeBackendKind::Firecracker
        | RuntimeBackendKind::CloudHypervisor => {
            let vsock_socket =
                local_attach::resolve_local_vsock_socket(&state_dir, meta.runtime, &sandbox_id)
                    .ok_or_else(|| {
                        format!(
                            "could not locate VSOCK socket for sandbox {sandbox_id} under {}",
                            state_dir.display()
                        )
                    })?;
            local_attach::attach_vsock_pipe(&vsock_socket, program, prog_args, cwd, env_vars).await
        }
        RuntimeBackendKind::Container => {
            let engine = meta.container_engine.unwrap_or_else(|| "docker".to_owned());
            let sb = SandboxId::new(sandbox_id.clone()).map_err(|e| e.to_string())?;
            let runtime_helper = ContainerRuntime::new(
                ContainerRuntimeConfig::new(&engine, &state_dir).with_node_id(&meta.node_id),
            );
            let container_name = runtime_helper.container_name(&sb);

            let mut cmd = Command::new(&engine);
            cmd.arg("exec").arg("-i");
            if let Some(dir) = &cwd {
                cmd.arg("-w").arg(dir);
            }
            for (k, v) in &env_vars {
                cmd.arg("-e").arg(format!("{k}={v}"));
            }
            cmd.arg(&container_name).arg(program).args(prog_args);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to pipe command via {engine}: {e}"))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::LinuxNamespace => {
            let rootfs = state_dir
                .join("linux-ns")
                .join("sandboxes")
                .join(&sandbox_id)
                .join("rootfs");
            if !rootfs.is_dir() {
                return Err(format!(
                    "linux-ns sandbox rootfs not found at {}",
                    rootfs.display()
                ));
            }
            let mut cmd = Command::new("unshare");
            cmd.args(["-U", "-r", "-m", "-p", "--fork", "chroot"])
                .arg(&rootfs);
            if let Some(dir) = &cwd {
                cmd.args(["/bin/sh", "-c", "cd \"$1\" && shift && exec \"$@\"", "--"])
                    .arg(dir)
                    .arg(program)
                    .args(prog_args);
            } else {
                cmd.arg(program).args(prog_args);
            }
            cmd.envs(&env_vars);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to pipe command via linux-ns: {e}"))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::GVisor => {
            let runsc = resolve_runsc_binary_for_attach(meta.runtime_bin.as_deref());
            let mut cmd = Command::new(&runsc);
            cmd.arg("--root").arg(state_dir.join("gvisor")).arg("exec");
            if let Some(dir) = &cwd {
                cmd.arg("--cwd").arg(dir);
            }
            for (k, v) in &env_vars {
                cmd.arg("--env").arg(format!("{k}={v}"));
            }
            cmd.arg(&sandbox_id).arg(program).args(prog_args);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to pipe command via {}: {e}", runsc.display()))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::Crun => {
            let crun = resolve_crun_binary_for_attach(meta.runtime_bin.as_deref());
            let mut cmd = Command::new(&crun);
            cmd.arg("--root")
                .arg(state_dir.join("crun/crun-state"))
                .arg("exec");
            if let Some(dir) = &cwd {
                cmd.arg("--cwd").arg(dir);
            }
            for (k, v) in &env_vars {
                cmd.arg("--env").arg(format!("{k}={v}"));
            }
            cmd.arg(&sandbox_id).arg(program).args(prog_args);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to pipe command via {}: {e}", crun.display()))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        RuntimeBackendKind::Wsl => {
            let distro = env::var("MABOX_WSL_DISTRO").ok();
            let mut cmd = Command::new("wsl.exe");
            cmd.args(build_wsl_pipe_args(
                distro.as_deref(),
                cwd.as_deref(),
                program,
                prog_args,
            ));
            cmd.envs(&env_vars);
            let status = cmd
                .status()
                .map_err(|e| format!("failed to pipe command via WSL2: {e}"))?;
            let code = u8::try_from(status.code().unwrap_or(1).clamp(0, 255)).unwrap_or(1);
            Ok(ExitCode::from(code))
        }
        other => Err(format!(
            "`mabox pipe` is not supported on the {other} runtime"
        )),
    }
}

fn build_wsl_pipe_args(
    distro: Option<&str>,
    cwd: Option<&str>,
    program: &str,
    prog_args: &[String],
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(d) = distro.map(str::trim).filter(|d| !d.is_empty()) {
        args.push("-d".to_owned());
        args.push(d.to_owned());
    }
    if let Some(dir) = cwd {
        args.push("--cd".to_owned());
        args.push(dir.to_owned());
    }
    args.push("--".to_owned());
    args.push(program.to_owned());
    args.extend(prog_args.iter().cloned());
    args
}

async fn cmd_port_forward(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut sandbox_id: Option<String> = None;
    let mut bind_raw = "127.0.0.1".to_owned();
    let mut state_dir = default_local_state_dir();
    let mut mappings = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox port-forward <sandbox> [LOCAL_PORT:]GUEST_PORT... [OPTIONS]\n\nForwards local host TCP ports into an air-gapped microVM over Virtio-VSOCK (port 1026) with zero guest NIC.\n\n  --bind IP         Local bind address (default 127.0.0.1)\n  --state-dir PATH  Local `mabox dev` state directory (default ~/.mabox/state)"
                );
                return Ok(());
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--bind" => bind_raw = take_value(args, &mut i, "--bind")?,
            "--state-dir" => state_dir = PathBuf::from(take_value(args, &mut i, "--state-dir")?),
            other if !other.starts_with('-') => {
                if sandbox_id.is_none() {
                    sandbox_id = Some(other.to_owned());
                } else {
                    mappings.push(local_attach::parse_port_mapping(other)?);
                }
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown argument for `mabox port-forward`: {other}"
                ));
            }
        }
    }
    let sandbox_id = sandbox_id.ok_or_else(|| {
        "usage: mabox port-forward <sandbox> [LOCAL_PORT:]GUEST_PORT... [--bind 127.0.0.1]"
            .to_owned()
    })?;
    if mappings.is_empty() {
        return Err("specify at least one [LOCAL_PORT:]GUEST_PORT mapping".to_owned());
    }
    let bind_ip: std::net::IpAddr = bind_raw
        .parse()
        .map_err(|_| format!("invalid --bind IP address: {bind_raw:?}"))?;

    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &sandbox_id).await?;
    let record = get_sandbox(&client, &globals.tenant, &sandbox_id).await?;
    if record["observed"].as_str() != Some("Running") {
        return Err(format!(
            "sandbox {sandbox_id} is not Running (observed={})",
            record["observed"].as_str().unwrap_or("unknown")
        ));
    }

    let Some(meta) = read_local_node_metadata(&state_dir) else {
        return Err(format!(
            "mabox port-forward could not find local node metadata under {} (pass --state-dir if custom)",
            state_dir.display()
        ));
    };
    if record["assigned_node"].as_str() != Some(meta.node_id.as_str()) {
        return Err(
            "mabox port-forward currently targets sandboxes on the local `mabox dev` node"
                .to_owned(),
        );
    }

    match meta.runtime {
        RuntimeBackendKind::AppleVz
        | RuntimeBackendKind::Firecracker
        | RuntimeBackendKind::CloudHypervisor => {
            let vsock_socket =
                local_attach::resolve_local_vsock_socket(&state_dir, meta.runtime, &sandbox_id)
                    .ok_or_else(|| {
                        format!(
                            "could not locate VSOCK socket for sandbox {sandbox_id} under {}",
                            state_dir.display()
                        )
                    })?;
            local_attach::run_vsock_port_forward(vsock_socket, bind_ip, &mappings).await
        }
        other => Err(format!(
            "mabox port-forward via Virtio-VSOCK ingress requires `apple-vz` or `firecracker` (current local runtime: {other})"
        )),
    }
}

#[allow(clippy::too_many_lines)]
fn parse_create_flags(
    globals: &mut GlobalOpts,
    args: &[String],
    allow_positional: bool,
) -> Result<(CreateFlags, Vec<String>), String> {
    let mut flags = CreateFlags::default();
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--id" => flags.sandbox_id = Some(take_value(args, &mut i, "--id")?),
            "--node" => flags.node_id = Some(take_value(args, &mut i, "--node")?),
            "--pool" => flags.pool = Some(take_value(args, &mut i, "--pool")?),
            "--template" | "-t" => flags.template = Some(take_value(args, &mut i, "--template")?),
            "--image" => flags.image_ref = take_value(args, &mut i, "--image")?,
            "--isolation" => {
                let raw = take_value(args, &mut i, "--isolation")?;
                flags.isolation_class = Some(
                    IsolationClass::parse(&raw).map_err(|e| format!("invalid --isolation: {e}"))?,
                );
            }
            "--profile" => flags.profile = Some(take_value(args, &mut i, "--profile")?),
            "--harness" => flags.harness = Some(take_value(args, &mut i, "--harness")?),
            "--ephemeral" => {
                flags.ephemeral = true;
                flags.checkpoint_durability = CheckpointDurability::LocalOnly;
                i += 1;
            }
            "--checkpoint-durability" => {
                let raw = take_value(args, &mut i, "--checkpoint-durability")?;
                flags.checkpoint_durability =
                    CheckpointDurability::parse(&raw).map_err(|e| e.to_string())?;
            }
            "--vcpu" => {
                let raw = take_value(args, &mut i, "--vcpu")?;
                flags.vcpu_count = raw
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --vcpu: {e}"))?;
            }
            "--memory" => {
                let raw = take_value(args, &mut i, "--memory")?;
                flags.memory_mib = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --memory: {e}"))?;
            }
            "--hard-ttl-ms" => {
                let raw = take_value(args, &mut i, "--hard-ttl-ms")?;
                flags.hard_ttl_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --hard-ttl-ms: {e}"))?,
                );
            }
            "--disk-size-mib" | "--disk-mib" => {
                let raw = take_value(args, &mut i, "--disk-size-mib")?;
                flags.disk_size_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --disk-size-mib: {e}"))?,
                );
            }
            "--lease-ttl-ms" => {
                let raw = take_value(args, &mut i, "--lease-ttl-ms")?;
                flags.lease_ttl_ms = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --lease-ttl-ms: {e}"))?,
                );
            }
            "--deny-network" => {
                flags.deny_network = true;
                i += 1;
            }
            "--allow-private-ips" => {
                flags.allow_private_ips = true;
                i += 1;
            }
            "--network-mode" => {
                let raw = take_value(args, &mut i, "--network-mode")?;
                flags.network_mode = NetworkMode::parse(&raw).map_err(|e| e.to_string())?;
            }
            "--tap-network" => {
                flags.network_mode = NetworkMode::Tap;
                i += 1;
            }
            "--net-rule" => {
                let raw = take_value(args, &mut i, "--net-rule")?;
                flags.net_rules.push(parse_net_rule_flag(&raw)?);
                flags.network_mode = NetworkMode::Tap;
            }
            "--allow-host" => {
                flags
                    .allowed_hosts
                    .push(take_value(args, &mut i, "--allow-host")?);
            }
            "--block-host" => {
                flags
                    .blocked_hosts
                    .push(take_value(args, &mut i, "--block-host")?);
            }
            "--secret" => {
                let raw = take_value(args, &mut i, "--secret")?;
                flags.secrets.push(parse_secret_flag(&raw)?);
            }
            "--pids-limit" => {
                let raw = take_value(args, &mut i, "--pids-limit")?;
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --pids-limit {raw:?}: {e}"))?;
                if parsed == 0 {
                    return Err("--pids-limit must be >= 1".to_owned());
                }
                flags.pids_limit = Some(parsed);
            }
            "--label" | "-l" => {
                let raw = take_value(args, &mut i, "--label")?;
                let (k, v) = parse_label_kv(&raw, "--label")?;
                flags.labels.insert(k, v);
            }
            "--mount" => {
                let raw = take_value(args, &mut i, "--mount")?;
                let idx = flags.mounts.len();
                flags
                    .mounts
                    .push(parse_mount_flag(&raw, MountKind::HostPath, idx)?);
            }
            "--shadow" => {
                let raw = take_value(args, &mut i, "--shadow")?;
                let idx = flags.mounts.len();
                flags
                    .mounts
                    .push(parse_mount_flag(&raw, MountKind::Shadow, idx)?);
            }
            "--hide" => {
                flags.shadow_hides.push(take_value(args, &mut i, "--hide")?);
            }
            "--memory-mount" => {
                let guest = take_value(args, &mut i, "--memory-mount")?;
                let idx = flags.mounts.len();
                flags.mounts.push(MountSpec {
                    name: format!("mem-{idx}"),
                    source: String::new(),
                    mount_path: guest,
                    read_only: false,
                    kind: MountKind::Memory,
                    write_mode: MountWriteMode::Ephemeral,
                    hide_paths: Vec::new(),
                    ..MountSpec::default()
                });
            }
            "--volume" | "-v" => {
                let raw = take_value(args, &mut i, "--volume")?;
                let idx = flags.mounts.len();
                flags.mounts.push(parse_volume_mount_flag(&raw, idx)?);
            }
            "--env" | "-e" => {
                let raw = take_value(args, &mut i, "--env")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env {raw:?}: expected KEY=VALUE"))?;
                flags.env_vars.insert(k.to_owned(), v.to_owned());
            }
            "--workdir" | "-w" => {
                flags.workdir = Some(take_value(args, &mut i, "--workdir")?);
            }
            "--service" => {
                flags.service_mode = true;
                i = i.saturating_add(1);
            }
            "--service-cmd" => {
                let raw = take_value(args, &mut i, "--service-cmd")?;
                flags.service_mode = true;
                flags.service_cmd = Some(vec!["/bin/sh".to_owned(), "-c".to_owned(), raw]);
            }
            "--service-port" => {
                let raw = take_value(args, &mut i, "--service-port")?;
                flags.service_port = Some(
                    raw.parse::<u16>()
                        .map_err(|e| format!("invalid --service-port {raw:?}: {e}"))?,
                );
            }
            "--publish" | "-p" => {
                flags
                    .publish_ports
                    .push(take_value(args, &mut i, "--publish")?);
            }
            "--autopause" | "--idle-ttl-ms" => {
                let raw = take_value(args, &mut i, "--autopause")?;
                flags.autopause_idle_ttl_ms = Some(parse_duration_ms(&raw)?);
            }
            "--autopause-grace-ms" => {
                let raw = take_value(args, &mut i, "--autopause-grace-ms")?;
                flags.autopause_grace_period_ms = Some(parse_duration_ms(&raw)?);
            }
            "--network" => {
                flags.private_network_id = Some(take_value(args, &mut i, "--network")?);
            }
            "--dns-name" => {
                flags.private_dns_name = Some(take_value(args, &mut i, "--dns-name")?);
            }
            other if allow_positional && !other.starts_with('-') => {
                positional.extend_from_slice(&args[i..]);
                break;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok((flags, positional))
}

fn parse_secret_flag(raw: &str) -> Result<SecretBinding, String> {
    let (env_name, rest) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid --secret {raw:?}; expected ENV=env://VAR@host1,host2"))?;
    let (secret_ref, hosts_csv) = rest.rsplit_once('@').ok_or_else(|| {
        format!("invalid --secret {raw:?}; expected ENV=scheme://ref@host1,host2")
    })?;
    let allowed_hosts: Vec<String> = hosts_csv
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if env_name.trim().is_empty() || secret_ref.trim().is_empty() || allowed_hosts.is_empty() {
        return Err(format!(
            "invalid --secret {raw:?}; expected ENV=scheme://ref@host1,host2"
        ));
    }
    Ok(SecretBinding {
        env_name: env_name.trim().to_owned(),
        placeholder: String::new(),
        allowed_hosts,
        secret_ref: secret_ref.trim().to_owned(),
    })
}

fn parse_mount_flag(raw: &str, kind: MountKind, idx: usize) -> Result<MountSpec, String> {
    // Support Windows drive letters like `C:\repo:/workspace:ro` by locating
    // the `:/` boundary between host path and absolute Linux guest mount path.
    let Some(split_pos) = raw.find(":/") else {
        return Err(format!(
            "invalid mount {raw:?}; expected <host-path>:</guest/path>[:ro]"
        ));
    };
    let source = raw[..split_pos].to_owned();
    let guest_and_mode = &raw[split_pos + 1..];
    let (mount_path, read_only) = if let Some(stripped) = guest_and_mode.strip_suffix(":ro") {
        (stripped.to_owned(), true)
    } else if let Some(stripped) = guest_and_mode.strip_suffix(":rw") {
        (stripped.to_owned(), false)
    } else {
        (guest_and_mode.to_owned(), false)
    };
    let write_mode = match (kind, read_only) {
        (_, true) => MountWriteMode::ReadOnly,
        (MountKind::Shadow, false) => MountWriteMode::Ephemeral,
        _ => MountWriteMode::ReadWrite,
    };
    Ok(MountSpec {
        name: format!("mount-{idx}"),
        source,
        mount_path,
        read_only,
        kind,
        write_mode,
        hide_paths: Vec::new(),
        ..MountSpec::default()
    })
}

fn parse_remote_spec(spec: &str) -> Option<(&str, &str)> {
    let idx = spec.find(":/")?;
    let sb = &spec[..idx];
    // Avoid mistaking a Windows drive letter (`C:/foo`) for a sandbox id.
    if sb.len() <= 1 || sb.contains('/') || sb.contains('\\') {
        return None;
    }
    Some((sb, &spec[idx + 1..]))
}

fn parse_single_sandbox_arg(
    globals: &mut GlobalOpts,
    args: &[String],
    usage: &str,
) -> Result<String, String> {
    let mut sandbox_id = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument {other:?}; usage: {usage}")),
        }
    }
    sandbox_id.ok_or_else(|| format!("usage: {usage}"))
}

fn consume_common_flags(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(())
}

async fn select_healthy_node(
    client: &ApiClient,
    vcpu: u8,
    memory_mib: u32,
) -> Result<String, String> {
    let nodes: Value = client
        .get_json("/v1/nodes")
        .await
        .map_err(|e| e.to_string())?;
    let req_cpu = u64::from(vcpu);
    let req_mem = u64::from(memory_mib);
    let mut candidates: Vec<(u64, u64, String)> = Vec::new();
    if let Some(list) = nodes["nodes"].as_array() {
        for node in list {
            let schedulable = node["schedulable"].as_bool().unwrap_or(false);
            let avail_cpu = node["available_cpu"].as_u64().unwrap_or(0);
            let avail_mem = node["available_memory_mib"].as_u64().unwrap_or(0);
            if schedulable
                && avail_cpu >= req_cpu
                && avail_mem >= req_mem
                && let Some(id) = node["id"].as_str()
            {
                candidates.push((avail_mem, avail_cpu, id.to_owned()));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
    candidates
        .into_iter()
        .next()
        .map(|(_, _, id)| id)
        .ok_or_else(|| {
            format!(
                "no schedulable mabox node has headroom for {vcpu} vCPU / {memory_mib} MiB (is `mabox dev` running?)"
            )
        })
}

pub(crate) async fn create_and_start_sandbox(
    client: &ApiClient,
    tenant: &str,
    flags: &CreateFlags,
) -> Result<Value, String> {
    let sandbox_id = flags.sandbox_id.clone().unwrap_or_else(|| next_id("sb"));
    let node_id = match (&flags.node_id, &flags.pool) {
        (Some(node), _) => node.clone(),
        (None, Some(_)) => "auto".to_owned(),
        (None, None) => select_healthy_node(client, flags.vcpu_count, flags.memory_mib).await?,
    };
    let policy = flags.build_policy();
    // Auto-create any named `MountKind::Volume` entries that do not exist yet
    // so `mabox create --volume pgdata:/var/lib/postgresql/data` works zero-config.
    for body in extract_volume_autocreate_bodies(tenant, &policy) {
        let _: Result<Value, _> = client.post_json("/v1/volumes", &body).await;
    }
    let mut spec = json!({
        "image_ref": flags.image_ref,
        "vcpu_count": flags.vcpu_count,
        "memory_mib": flags.memory_mib,
        "renewal_window_ms": flags.renewal_window_ms,
    });
    if let Some(disk_mib) = flags.disk_size_mib {
        spec["disk_size_mib"] = json!(disk_mib);
    }
    if let Some(hard_ttl) = flags.hard_ttl_ms {
        spec["hard_ttl_ms"] = json!(hard_ttl);
    }
    if let Some(lease_ttl) = flags.lease_ttl_ms {
        spec["lease_ttl_ms"] = json!(lease_ttl);
    }

    let mut policy_json = serde_json::to_value(&policy)
        .map_err(|err| format!("failed to serialize create policy: {err}"))?;
    if !policy.autopause.enabled
        && let Some(obj) = policy_json.as_object_mut()
    {
        // Omit unspecified default autopause so callers do not appear to
        // explicitly override server/profile defaults when no flag was passed.
        obj.remove("autopause");
    }
    let mut create_body = json!({
        "op": "create",
        "tenant": tenant,
        "sandbox": sandbox_id,
        "spec": spec,
        "policy": policy_json,
        "idempotency_key": next_id("create"),
        "now_unix_ms": unix_now_ms(),
    });
    if let Some(pool) = &flags.pool {
        create_body["pool"] = json!(pool);
    }
    if let Some(profile) = &flags.profile {
        create_body["profile"] = json!(profile);
    }
    if let Some(template) = &flags.template {
        create_body["template"] = json!(template);
    }
    if !flags.labels.is_empty() {
        create_body["labels"] = json!(flags.labels);
    }

    let created: Value = client
        .post_json("/v1/command", &create_body)
        .await
        .map_err(|e| e.to_string())?;
    let rev = created["sandbox"]["revision"].as_u64().unwrap_or(1);

    let assigned: Value = client
        .post_json(
            "/v1/command",
            &json!({
                "op": "assign",
                "tenant": tenant,
                "sandbox": sandbox_id,
                "node_id": node_id,
                "expected_revision": rev,
                "idempotency_key": next_id("assign"),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if !assigned["queued"].as_bool().unwrap_or(false) {
        let op_id = assigned["operation_id"]
            .as_str()
            .ok_or_else(|| "missing operation_id from assign".to_owned())?;
        wait_for_operation(client, op_id, READY_TIMEOUT_MS).await?;
    }
    wait_for_observed(client, tenant, &sandbox_id, "Running").await
}

#[allow(clippy::too_many_arguments)]
async fn execute_command(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    command: &[String],
    cwd: Option<String>,
    env_vars: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    json_output: bool,
) -> Result<ExitCode, String> {
    let (exit_code, stdout, stderr) = run_exec_capture(
        client, tenant, sandbox_id, command, cwd, env_vars, timeout_ms,
    )
    .await?;
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "exit_code": exit_code,
                "stdout": String::from_utf8_lossy(&stdout),
                "stderr": String::from_utf8_lossy(&stderr),
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        let mut out = io::stdout().lock();
        let _ = out.write_all(&stdout);
        let _ = out.flush();
        let mut err = io::stderr().lock();
        let _ = err.write_all(&stderr);
        let _ = err.flush();
    }
    let code = u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1);
    Ok(ExitCode::from(code))
}

#[allow(clippy::too_many_arguments)]
async fn submit_exec_request(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    command: &[String],
    cwd: Option<String>,
    env_vars: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    wait_ms: u64,
    direct: bool,
) -> Result<Value, String> {
    let program = &command[0];
    let args = &command[1..];

    let mut payload = json!({
        "tenant": tenant,
        "sandbox": sandbox_id,
        "idempotency_key": next_id("exec"),
        "request_id": ID_SEQ.fetch_add(1, Ordering::Relaxed),
        "program": program,
        "args": args,
        "cwd": cwd,
        "wait_ms": wait_ms,
    });
    if direct {
        payload["direct"] = json!(true);
    }
    if !env_vars.is_empty() {
        payload["env"] = json!(env_vars);
    }
    if let Some(limit) = timeout_ms {
        payload["timeout_ms"] = json!(limit);
    }

    client
        .post_json("/v1/exec", &payload)
        .await
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn execute_command_streaming(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    command: &[String],
    cwd: Option<String>,
    env_vars: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    json_output: bool,
) -> Result<ExitCode, String> {
    let resp = submit_exec_request(
        client, tenant, sandbox_id, command, cwd, env_vars, timeout_ms, 0, true,
    )
    .await?;
    if resp["phase"].as_str() == Some("Failed") {
        let msg = resp["error"]
            .as_str()
            .unwrap_or("sandbox exec failed")
            .to_owned();
        return Err(msg);
    }
    if resp["phase"].as_str() == Some("Succeeded")
        && let Some(result) = resp.get("result").filter(|v| !v.is_null())
    {
        let (exit_code, stdout, stderr) = extract_exec_result(result);
        if json_output {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "kind": "stdout",
                    "data": stdout,
                }))
                .map_err(|e| e.to_string())?
            );
            if !stderr.is_empty() {
                println!(
                    "{}",
                    serde_json::to_string(&json!({
                        "kind": "stderr",
                        "data": stderr,
                    }))
                    .map_err(|e| e.to_string())?
                );
            }
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "kind": "finished",
                    "exit_code": exit_code,
                }))
                .map_err(|e| e.to_string())?
            );
        } else {
            let mut out = io::stdout().lock();
            let _ = out.write_all(&stdout);
            let _ = out.flush();
            let mut err = io::stderr().lock();
            let _ = err.write_all(&stderr);
            let _ = err.flush();
        }
        let code = u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1);
        return Ok(ExitCode::from(code));
    }

    let op_id = resp["operation_id"]
        .as_str()
        .ok_or_else(|| "missing operation_id from /v1/exec".to_owned())?;
    let mut exit_code: Option<i32> = None;
    let mut stream_err: Option<String> = None;
    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(timeout_ms.unwrap_or(300_000).max(30_000));

    loop {
        let stream_path = format!(
            "/v1/exec/{}/stream?wait_ms={DEFAULT_WAIT_MS}&cancel_on_disconnect=true",
            percent_encode_query_value(op_id)
        );
        let mut terminal = false;
        client
            .get_ndjson::<Value>(&stream_path, |event| {
                if json_output && let Ok(line) = serde_json::to_string(&event) {
                    let mut out = io::stdout().lock();
                    let _ = writeln!(out, "{line}");
                    let _ = out.flush();
                }
                match event["kind"].as_str() {
                    Some("stdout") => {
                        if !json_output && let Some(arr) = event["data"].as_array() {
                            let bytes: Vec<u8> = arr
                                .iter()
                                .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok()))
                                .collect();
                            let mut out = io::stdout().lock();
                            let _ = out.write_all(&bytes);
                            let _ = out.flush();
                        }
                    }
                    Some("stderr") => {
                        if !json_output && let Some(arr) = event["data"].as_array() {
                            let bytes: Vec<u8> = arr
                                .iter()
                                .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok()))
                                .collect();
                            let mut err = io::stderr().lock();
                            let _ = err.write_all(&bytes);
                            let _ = err.flush();
                        }
                    }
                    Some("finished") => {
                        exit_code = event["exit_code"]
                            .as_i64()
                            .map(|c| i32::try_from(c).unwrap_or(-1));
                        terminal = true;
                    }
                    Some("error") => {
                        stream_err = event["error"].as_str().map(ToOwned::to_owned);
                        terminal = true;
                    }
                    _ => {}
                }
            })
            .await
            .map_err(|e| e.to_string())?;
        if let Some(err) = stream_err {
            return Err(err);
        }
        if let Some(code) = exit_code {
            let code = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
            return Ok(ExitCode::from(code));
        }
        if terminal || tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for exec {op_id}"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn should_fallback_to_shell_fs(err: &ApiError) -> bool {
    matches!(err.status, Some(405 | 501))
        || (err.status == Some(404) && !err.message.contains("sandbox not found"))
}

pub(crate) fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

pub(crate) async fn run_exec_capture(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    command: &[String],
    cwd: Option<String>,
    env_vars: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
    // Submit with `wait_ms=0` + `direct=true` and immediately attach to the
    // streaming endpoint with `cancel_on_disconnect=true` so hard client
    // disconnects (`kill -9`, Ctrl-C on `mabox wt exec` / `mabox exec`)
    // reliably cancel both the guest process and host `docker exec` child
    // without waiting for a long-poll `POST /v1/exec` window (Issue #301).
    let resp = submit_exec_request(
        client, tenant, sandbox_id, command, cwd, env_vars, timeout_ms, 0, true,
    )
    .await?;
    if resp["phase"].as_str() == Some("Failed") {
        let msg = resp["error"]
            .as_str()
            .unwrap_or("sandbox exec failed")
            .to_owned();
        return Err(msg);
    }
    if resp["phase"].as_str() == Some("Succeeded")
        && let Some(result) = resp.get("result").filter(|v| !v.is_null())
    {
        return Ok(extract_exec_result(result));
    }

    let op_id = resp["operation_id"]
        .as_str()
        .ok_or_else(|| "missing operation_id from /v1/exec".to_owned())?;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code: Option<i32> = None;
    let mut stream_err: Option<String> = None;

    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(timeout_ms.unwrap_or(60_000).max(30_000));
    loop {
        stdout.clear();
        stderr.clear();
        let stream_path = format!(
            "/v1/exec/{}/stream?wait_ms={DEFAULT_WAIT_MS}&cancel_on_disconnect=true",
            percent_encode_query_value(op_id)
        );
        let mut terminal = false;
        client
            .get_ndjson::<Value>(&stream_path, |event| match event["kind"].as_str() {
                Some("stdout") => {
                    if let Some(arr) = event["data"].as_array() {
                        stdout.extend(
                            arr.iter()
                                .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok())),
                        );
                    }
                }
                Some("stderr") => {
                    if let Some(arr) = event["data"].as_array() {
                        stderr.extend(
                            arr.iter()
                                .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok())),
                        );
                    }
                }
                Some("finished") => {
                    exit_code = event["exit_code"]
                        .as_i64()
                        .map(|c| i32::try_from(c).unwrap_or(-1));
                    terminal = true;
                }
                Some("error") => {
                    stream_err = event["error"].as_str().map(ToOwned::to_owned);
                    terminal = true;
                }
                _ => {}
            })
            .await
            .map_err(|e| e.to_string())?;
        if let Some(err) = stream_err {
            return Err(err);
        }
        if let Some(code) = exit_code {
            return Ok((code, stdout, stderr));
        }
        if terminal || tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for exec {op_id}"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn extract_exec_result(result: &Value) -> (i32, Vec<u8>, Vec<u8>) {
    let stdout = result["stdout"].as_array().map_or_default(|arr| {
        arr.iter()
            .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok()))
            .collect()
    });
    let stderr = result["stderr"].as_array().map_or_default(|arr| {
        arr.iter()
            .filter_map(|v| v.as_u64().and_then(|b| u8::try_from(b).ok()))
            .collect()
    });
    let exit_code = result["exit_code"]
        .as_i64()
        .and_then(|c| i32::try_from(c).ok())
        .unwrap_or(-1);
    (exit_code, stdout, stderr)
}

/// Resolves a user-supplied sandbox reference against a list of sandbox records
/// by exact sandbox ID, Docker container name (`mabox.docker.container_name`),
/// Docker container ID (exact or `>=6`-char prefix), Compose service name
/// (`mabox.compose.service`), or `PrivateMesh` DNS name.
///
/// Prefers active/paused sandboxes over stopped sandboxes and fails closed on
/// ambiguity.
fn resolve_sandbox_id_from_list(
    items: &[Value],
    name_or_id: &str,
) -> Result<Option<String>, String> {
    let needle = name_or_id.trim().trim_start_matches('/');
    if needle.is_empty() {
        return Ok(None);
    }
    let mut active_matches: Vec<String> = Vec::new();
    let mut stopped_matches: Vec<String> = Vec::new();

    for item in items {
        let Some(sb_id) = item.get("sandbox").and_then(Value::as_str) else {
            continue;
        };
        if sb_id == needle {
            return Ok(Some(sb_id.to_owned()));
        }
        let labels = item.pointer("/policy/labels").and_then(Value::as_object);
        let docker_name = labels
            .and_then(|l| l.get("mabox.docker.container_name"))
            .and_then(Value::as_str)
            .map(|s| s.trim_start_matches('/'));
        let docker_cid = labels
            .and_then(|l| l.get("mabox.docker.container_id"))
            .and_then(Value::as_str);
        let compose_svc = labels
            .and_then(|l| l.get("mabox.compose.service"))
            .and_then(Value::as_str);
        let private_dns = item
            .pointer("/policy/network/private_dns_name")
            .and_then(Value::as_str);

        let matched = docker_name == Some(needle)
            || docker_cid
                .is_some_and(|cid| cid == needle || (needle.len() >= 6 && cid.starts_with(needle)))
            || compose_svc == Some(needle)
            || private_dns == Some(needle);
        if !matched {
            continue;
        }
        let observed = item
            .get("observed")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if matches!(observed, "Stopped" | "Failed") {
            stopped_matches.push(sb_id.to_owned());
        } else {
            active_matches.push(sb_id.to_owned());
        }
    }

    match active_matches.len() {
        0 => match stopped_matches.len() {
            0 => Ok(None),
            1 => Ok(stopped_matches.into_iter().next()),
            _ => Err(format!(
                "ambiguous sandbox/container name {name_or_id:?}; matches stopped sandboxes: {}",
                stopped_matches.join(", ")
            )),
        },
        1 => Ok(active_matches.into_iter().next()),
        _ => Err(format!(
            "ambiguous sandbox/container name {name_or_id:?}; matches active sandboxes: {}",
            active_matches.join(", ")
        )),
    }
}

/// Resolves a CLI sandbox argument that may be either a canonical `mabox`
/// sandbox ID or a Docker container name / short container ID / Compose service name.
#[cfg_attr(mutants, mutants::skip)]
async fn resolve_sandbox_ref(
    client: &ApiClient,
    tenant: &str,
    name_or_id: &str,
) -> Result<String, String> {
    if get_sandbox(client, tenant, name_or_id).await.is_ok() {
        return Ok(name_or_id.to_owned());
    }
    let route = format!(
        "/v1/sandboxes?tenant={}&limit=500",
        percent_encode_query_value(tenant)
    );
    let Ok(list_resp) = client.get_json::<Value>(&route).await else {
        return Ok(name_or_id.to_owned());
    };
    let Some(items) = list_resp.get("sandboxes").and_then(Value::as_array) else {
        return Ok(name_or_id.to_owned());
    };
    match resolve_sandbox_id_from_list(items, name_or_id)? {
        Some(resolved) => Ok(resolved),
        None => Ok(name_or_id.to_owned()),
    }
}

async fn get_sandbox(client: &ApiClient, tenant: &str, sandbox_id: &str) -> Result<Value, String> {
    client
        .post_json(
            "/v1/command",
            &json!({
                "op": "get",
                "tenant": tenant,
                "sandbox": sandbox_id,
            }),
        )
        .await
        .map_err(|e| e.to_string())
}

pub(crate) async fn destroy_sandbox(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
) -> Result<Value, String> {
    let resolved = resolve_sandbox_ref(client, tenant, sandbox_id).await?;
    let sandbox_id = resolved.as_str();
    let latest = get_sandbox(client, tenant, sandbox_id).await?;
    if latest["observed"].as_str() == Some("Stopped") {
        return Ok(latest);
    }
    let rev = latest["revision"].as_u64().unwrap_or(0);
    let destroyed: Value = client
        .post_json(
            "/v1/command",
            &json!({
                "op": "destroy",
                "tenant": tenant,
                "sandbox": sandbox_id,
                "expected_revision": rev,
                "idempotency_key": next_id("destroy"),
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
    if let Some(op_id) = destroyed["operation_id"].as_str() {
        wait_for_operation(client, op_id, READY_TIMEOUT_MS).await?;
        return Ok(destroyed);
    }
    wait_for_observed(client, tenant, sandbox_id, "Stopped").await
}

async fn wait_for_operation(
    client: &ApiClient,
    operation_id: &str,
    timeout_ms: u64,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let remaining_ms = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis();
        let wait_ms = u64::try_from(remaining_ms)
            .unwrap_or(DEFAULT_WAIT_MS)
            .min(DEFAULT_WAIT_MS);
        let resp: Value = client
            .get_json(&format!("/v1/operation/{operation_id}?wait_ms={wait_ms}"))
            .await
            .map_err(|e| e.to_string())?;
        let phase = resp["operation"]["phase"].as_str().unwrap_or("Pending");
        if phase == "Succeeded" {
            return Ok(());
        }
        if phase == "Failed" {
            let err = resp["operation"]["error"]
                .as_str()
                .unwrap_or("operation failed")
                .to_owned();
            return Err(err);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for operation {operation_id} after {timeout_ms}ms"
            ));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_observed(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    expected: &str,
) -> Result<Value, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(READY_TIMEOUT_MS);
    loop {
        let record = get_sandbox(client, tenant, sandbox_id).await?;
        let observed = record["observed"].as_str().unwrap_or("Unknown");
        if observed == expected {
            return Ok(record);
        }
        if observed == "Failed" {
            return Err(format!(
                "sandbox {sandbox_id} entered Failed while waiting for {expected}"
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for sandbox {sandbox_id} to reach {expected} (observed={observed})"
            ));
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

fn next_id(prefix: &str) -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ms = unix_now_ms();
    format!("{prefix}-{ms:x}-{}-{seq}", std::process::id())
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(
            BASE64_ALPHABET[((triple >> 18) & 0x3f) as usize],
        ));
        out.push(char::from(
            BASE64_ALPHABET[((triple >> 12) & 0x3f) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(BASE64_ALPHABET[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64_ALPHABET[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 payload length".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let v0 = decode_b64_digit(chunk[0])?;
        let v1 = decode_b64_digit(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk[2] != b'=' {
            let v2 = decode_b64_digit(chunk[2])?;
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            if chunk[3] != b'=' {
                let v3 = decode_b64_digit(chunk[3])?;
                out.push(((v2 & 0x03) << 6) | v3);
            }
        }
    }
    Ok(out)
}

fn decode_b64_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 character: {byte}")),
    }
}

const MAIN_HELP: &str = "mabox — cloud-native & cross-platform local sandbox CLI

USAGE
  mabox [GLOBAL OPTIONS] <COMMAND> [ARGS]

GLOBAL OPTIONS
  --endpoint URL    Control plane endpoint (env: MABOX_ENDPOINT, default http://127.0.0.1:8080)
  --token TOKEN     Bearer API token or JWT (env: MABOX_CONTROL_API_TOKEN)
  --tenant TENANT   Tenant namespace (env: MABOX_TENANT, default default)
  --json            Emit raw JSON output
  -V, --version     Print CLI version and exit (also `mabox version`)
  -h, --help        Print help (works on every command and subcommand)

TLS / mTLS ENVIRONMENT
  MABOX_TLS_CA_FILE           Custom PEM CA bundle for HTTPS endpoints
  MABOX_TLS_CLIENT_CERT_FILE  Client PEM certificate for mutual TLS
  MABOX_TLS_CLIENT_KEY_FILE   Client PEM private key for mutual TLS

LOCAL SERVER & DIAGNOSTICS
  doctor            Check KVM/Firecracker, Apple VZ, gVisor, daemonless crun + EROFS, Linux namespaces, WSL2, and container fallback
  init              Build local Linux kernel/rootfs artifacts or install pinned static crun (`--runtime crun`)
  dev               Start single-process local sandbox server (cloud-identical HTTP API + SQLite/LocalFS CoW)

SANDBOX LIFECYCLE (IDENTICAL ON LOCAL & CLOUD)
  create | up       Create, assign, and wait for a sandbox (`--label K=V`, `--template`, `--isolation`, `--profile`)
  run               Run one command in an ephemeral sandbox (`--isolation`, `--stream`) and destroy it on exit
  exec              Execute a command in a running sandbox (`--stream`, `--detach`)
  kill              Send a POSIX signal to an active exec operation (`--signal SIGTERM|SIGINT|SIGKILL|...`)
  archive           Stream tar archives into/out of a sandbox (`archive upload|download`)
  pause             Pause a sandbox and commit a durable checkpoint
  resume            Resume a paused sandbox
  restore           Restore or roll back a sandbox (`--checkpoint ID`, `--mode memory|disk|auto`, `--vcpu`, `--memory-mib`, `--disk-size-mib`)
  fork              Fork a new sandbox from a checkpoint (`--checkpoint ID`, `--mode memory|disk|auto`, `--vcpu`, `--memory-mib`, `--disk-size-mib`)
  snapshot          List, inspect, and delete checkpoints with GC reclaim (`snapshot ls|inspect|rm`)
  key               Create, list, and revoke scoped multi-tenant API keys (`key create|ls|rm`)
  quotas            Inspect live tenant quota usage and configured ceilings
  rm | destroy      Destroy a sandbox
  ps | ls           List sandboxes with pagination & filters (`--status`, `--node`, `--label K=V`, `--limit`, `--cursor`, `--all`)
  ops | operations  List paginated operations (`--sandbox`, `--kind`, `--phase`, `--limit`, `--cursor`, `--all`)
  node | nodes      List, cordon, uncordon, and drain worker nodes (`node ls|cordon|uncordon|drain`)
  release           Register, list, and inspect immutable release manifests (`release register|ls|inspect`)
  rollout           Orchestrate progressive rollouts with SLO gates & rollback (`rollout start|ls|status|promote|pause|resume|rollback`)
  profiles          List workload trimming profiles
  template          Build, list, inspect, and remove dynamic OCI templates (`template build|ls|inspect|rm`)
  service | svc     Manage Serverless Services (`service deploy|ls|get|traffic|replicas|rm`)
  promote           Promote a sandbox to a Serverless Service (`promote <SANDBOX> --service <NAME> [--mode isolate|service] [--canary <PCT>]`)
  worktree | wt     Isolated Agent Worktrees (`wt init|fork|ls|exec|shell|pipe|preview|step|diff|merge|publish|rm|mcp|ui`)
  duck              Serverless DuckDB + DuckLake CLI (`duck status|lake|query|branch|pause|gc|info`)
  git               AI-First Executable Forge & GitHub Shadow Companion (`git mirror|run|attach|deploy|status`)
  inspect           Print full JSON record for one sandbox
  cp                Copy files between host and <sandbox>:/path
  shell             Attach interactive PTY shell (apple-vz, firecracker, gvisor, crun, linux-ns, wsl, container)
  pipe              Bridge clean 3-pipe stdio (stdin/stdout/stderr) into a running local sandbox
  acp               Run local stdio ACP proxy bridged cleanly over 3-pipe WS/VSOCK into a sandbox
  stdio             Run protocol-agnostic 3-pipe stdio passthrough into a sandbox (stream-json, app-server, rpc, MCP, LSP)
  port-forward | pf Forward local TCP ports into an air-gapped microVM over Virtio-VSOCK
  verify-attestation Verify a signed execution or checkpoint attestation offline (--keys-file) or online (--endpoint)";

#[derive(Debug, Eq, PartialEq)]
struct VerifyAttestationArgs {
    file: String,
    keys_file: Option<String>,
    endpoint: Option<String>,
    token: Option<String>,
    json: bool,
}

fn parse_verify_attestation_args(
    globals: &GlobalOpts,
    args: &[String],
) -> Result<Option<VerifyAttestationArgs>, String> {
    let mut file: Option<String> = None;
    let mut keys_file: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut token = globals.token.clone();
    let mut json = globals.json_output;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                println!(
                    "USAGE:\n  mabox verify-attestation --file <path> (--keys-file <path> | --endpoint <url>) [--token <token>] [--json]"
                );
                return Ok(None);
            }
            "--file" => {
                file = Some(take_value(args, &mut idx, "--file")?);
            }
            "--keys-file" => {
                keys_file = Some(take_value(args, &mut idx, "--keys-file")?);
            }
            "--endpoint" => {
                endpoint = Some(take_value(args, &mut idx, "--endpoint")?);
            }
            "--token" => {
                token = Some(take_value(args, &mut idx, "--token")?);
            }
            "--json" => {
                json = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "unknown verify-attestation option {other:?}; expected --file, --keys-file, --endpoint, --token, or --json"
                ));
            }
        }
    }
    let file =
        file.ok_or_else(|| "verify-attestation requires --file <path> (receipt JSON)".to_owned())?;
    if keys_file.is_some() && endpoint.is_some() {
        return Err(
            "verify-attestation accepts either --keys-file <path> OR --endpoint <url>, not both"
                .to_owned(),
        );
    }
    if keys_file.is_none() && endpoint.is_none() {
        return Err(
            "verify-attestation requires either --keys-file <path> (offline) or --endpoint <url> (online)"
                .to_owned(),
        );
    }
    Ok(Some(VerifyAttestationArgs {
        file,
        keys_file,
        endpoint,
        token,
        json,
    }))
}

fn parse_signed_attestation_bytes(
    raw: &[u8],
) -> Result<mabox_control::SignedExecutionAttestation, String> {
    if let Ok(direct) = serde_json::from_slice::<mabox_control::SignedExecutionAttestation>(raw) {
        return Ok(direct);
    }
    let val: Value = serde_json::from_slice(raw)
        .map_err(|err| format!("failed to parse attestation JSON file: {err}"))?;
    let candidate = val
        .get("attestation")
        .or_else(|| val.get("result").and_then(|r| r.get("attestation")))
        .or_else(|| val.get("checkpoint").and_then(|c| c.get("attestation")))
        .ok_or_else(|| {
            "JSON file is neither a SignedExecutionAttestation nor an API response containing an `attestation` field"
                .to_owned()
        })?;
    serde_json::from_value(candidate.clone())
        .map_err(|err| format!("invalid `attestation` object in JSON file: {err}"))
}

fn parse_attestation_key_set_bytes(raw: &[u8]) -> Result<mabox_control::AttestationKeySet, String> {
    let val: Value = serde_json::from_slice(raw)
        .map_err(|err| format!("failed to parse keys JSON file: {err}"))?;
    if val.get("keys").is_some() {
        serde_json::from_value(val).map_err(|err| format!("invalid AttestationKeySet JSON: {err}"))
    } else if val.get("public_key_base64").is_some() {
        let single: mabox_control::AttestationPublicKey = serde_json::from_value(val)
            .map_err(|err| format!("invalid AttestationPublicKey JSON: {err}"))?;
        let mut set = mabox_control::AttestationKeySet::default();
        set.upsert(single);
        Ok(set)
    } else {
        Err("keys JSON file must contain either `keys` (AttestationKeySet) or a single AttestationPublicKey object".to_owned())
    }
}

async fn cmd_verify_attestation(
    globals: &mut GlobalOpts,
    args: &[String],
) -> Result<ExitCode, String> {
    let Some(parsed) = parse_verify_attestation_args(globals, args)? else {
        return Ok(ExitCode::SUCCESS);
    };
    let receipt_raw = std::fs::read(&parsed.file)
        .map_err(|err| format!("failed to read attestation file {:?}: {err}", parsed.file))?;
    let signed = parse_signed_attestation_bytes(&receipt_raw)?;

    let key_set = if let Some(keys_path) = &parsed.keys_file {
        let keys_raw = std::fs::read(keys_path)
            .map_err(|err| format!("failed to read keys file {keys_path:?}: {err}"))?;
        parse_attestation_key_set_bytes(&keys_raw)?
    } else if let Some(endpoint) = &parsed.endpoint {
        let client =
            ApiClient::new(endpoint, parsed.token.clone()).map_err(|err| err.to_string())?;
        client
            .get_json::<mabox_control::AttestationKeySet>("/v1/attestations/public-keys")
            .await
            .map_err(|err| {
                format!("failed to fetch attestation public keys from {endpoint}: {err}")
            })?
    } else {
        return Err("either --keys-file or --endpoint is required".to_owned());
    };

    match mabox_control::verify_execution_attestation(&signed, &key_set) {
        Ok(()) => {
            if parsed.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "valid": true,
                        "key_id": signed.key_id,
                        "algorithm": signed.algorithm,
                        "kind": signed.payload.kind,
                        "tenant": signed.payload.tenant,
                        "sandbox_id": signed.payload.sandbox_id,
                        "node_id": signed.payload.node_id,
                        "isolation_class": signed.payload.isolation_class,
                        "payload_sha256": signed.payload_sha256,
                    })
                );
            } else {
                println!(
                    "VALID: {} attestation verified (key_id={}, node={}, sandbox={}, sha256={})",
                    signed.payload.kind,
                    signed.key_id,
                    signed.payload.node_id,
                    signed.payload.sandbox_id,
                    signed.payload_sha256
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            if parsed.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "valid": false,
                        "key_id": signed.key_id,
                        "payload_sha256": signed.payload_sha256,
                        "error": err.to_string(),
                    })
                );
            } else {
                eprintln!("INVALID: {err}");
            }
            Ok(ExitCode::from(1))
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct KeyCreateArgs {
    key_id: Option<String>,
    tenant: String,
    role: String,
    description: String,
    expires_in_secs: Option<u64>,
}

fn parse_net_rule_flag(raw: &str) -> Result<NetworkRule, String> {
    // Format: <egress|ingress>:<allow|deny>:<cidr>[:<proto>[:<port|start-end>]]
    // IPv6 CIDRs can be bracketed, e.g. egress:allow:[2001:db8::/32]:tcp:443
    let (dir_str, rest) = raw
        .split_once(':')
        .ok_or_else(|| format!("invalid --net-rule {raw:?}; expected <egress|ingress>:<allow|deny>:<cidr>[:<proto>[:<port|start-end>]]"))?;
    let (action_str, rest) = rest
        .split_once(':')
        .ok_or_else(|| format!("invalid --net-rule {raw:?}; expected <egress|ingress>:<allow|deny>:<cidr>[:<proto>[:<port|start-end>]]"))?;
    let direction = match dir_str.trim().to_ascii_lowercase().as_str() {
        "egress" | "out" => NetworkDirection::Egress,
        "ingress" | "in" => NetworkDirection::Ingress,
        other => {
            return Err(format!(
                "invalid --net-rule direction {other:?}; use egress or ingress"
            ));
        }
    };
    let action = match action_str.trim().to_ascii_lowercase().as_str() {
        "allow" | "accept" => NetworkAction::Allow,
        "deny" | "drop" => NetworkAction::Deny,
        other => {
            return Err(format!(
                "invalid --net-rule action {other:?}; use allow or deny"
            ));
        }
    };
    let (cidr, tail) = if let Some(after_bracket) = rest.strip_prefix('[') {
        let (ip6_cidr, after) = after_bracket
            .split_once(']')
            .ok_or_else(|| format!("unclosed '[' in --net-rule {raw:?}"))?;
        let remainder = after.strip_prefix(':').unwrap_or(after);
        (ip6_cidr.trim().to_owned(), remainder)
    } else {
        match rest.split_once(':') {
            Some((cidr_part, remainder)) => (cidr_part.trim().to_owned(), remainder),
            None => (rest.trim().to_owned(), ""),
        }
    };
    let (protocol, port_start, port_end) = if tail.is_empty() {
        ("any".to_owned(), 0, 0)
    } else if let Some((proto_part, port_part)) = tail.split_once(':') {
        let (start, end) = if port_part.trim().is_empty() {
            (0, 0)
        } else if let Some((s, e)) = port_part.split_once('-') {
            (
                s.trim()
                    .parse::<u16>()
                    .map_err(|err| format!("invalid port start in --net-rule {raw:?}: {err}"))?,
                e.trim()
                    .parse::<u16>()
                    .map_err(|err| format!("invalid port end in --net-rule {raw:?}: {err}"))?,
            )
        } else {
            let single = port_part
                .trim()
                .parse::<u16>()
                .map_err(|err| format!("invalid port in --net-rule {raw:?}: {err}"))?;
            (single, single)
        };
        (proto_part.trim().to_ascii_lowercase(), start, end)
    } else {
        (tail.trim().to_ascii_lowercase(), 0, 0)
    };
    let rule = NetworkRule {
        direction,
        action,
        cidr,
        port_start,
        port_end,
        protocol,
    };
    mabox_control::validate_network_rule(&rule).map_err(|e| e.to_string())?;
    Ok(rule)
}

#[derive(Debug, Eq, PartialEq)]
struct ServiceDeployArgs {
    service_id: String,
    tenant: String,
    pool: String,
    template_id: Option<String>,
    image_ref: Option<String>,
    revision_id: String,
    port: u16,
    publish_host_port: Option<u16>,
    domains: Vec<String>,
    auth_mode: String,
    isolation_min_class: String,
    vcpu_count: u8,
    memory_mib: u32,
    gpu_count: u8,
    min_replicas: u32,
    max_replicas: u32,
    target_concurrency: u32,
    hard_concurrency: u32,
    env_vars: BTreeMap<String, String>,
    volumes: Vec<MountSpec>,
}

#[allow(clippy::too_many_lines)]
fn parse_service_deploy_args(
    globals: &mut GlobalOpts,
    args: &[String],
) -> Result<ServiceDeployArgs, String> {
    let mut service_id: Option<String> = None;
    let mut tenant: Option<String> = None;
    let mut pool = "default".to_owned();
    let mut template_id: Option<String> = None;
    let mut image_ref: Option<String> = None;
    let mut revision_id: Option<String> = None;
    let mut port = 8080_u16;
    let mut publish_host_port: Option<u16> = None;
    let mut domains: Vec<String> = Vec::new();
    let mut auth_mode = "public".to_owned();
    let mut isolation_min_class = "micro_vm".to_owned();
    let mut vcpu_count = 1_u8;
    let mut memory_mib = 512_u32;
    let mut gpu_count = 0_u8;
    let mut min_replicas = 0_u32;
    let mut max_replicas = 10_u32;
    let mut target_concurrency = 50_u32;
    let mut hard_concurrency = 100_u32;
    let mut env_vars = BTreeMap::new();
    let mut volumes = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--tenant" => tenant = Some(take_value(args, &mut i, "--tenant")?),
            "--pool" => pool = take_value(args, &mut i, "--pool")?,
            "--template" | "-t" => template_id = Some(take_value(args, &mut i, "--template")?),
            "--image" | "--from" => image_ref = Some(take_value(args, &mut i, "--image")?),
            "--revision" | "-r" => revision_id = Some(take_value(args, &mut i, "--revision")?),
            "--port" | "-p" => {
                port = take_value(args, &mut i, "--port")?
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --port: {e}"))?;
            }
            "--publish-port" => {
                publish_host_port = Some(
                    take_value(args, &mut i, "--publish-port")?
                        .parse::<u16>()
                        .map_err(|e| format!("invalid --publish-port: {e}"))?,
                );
            }
            "--env" | "-e" => {
                let raw = take_value(args, &mut i, "--env")?;
                let (k, v) = raw
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --env {raw:?}: expected KEY=VALUE"))?;
                env_vars.insert(k.to_owned(), v.to_owned());
            }
            "--volume" | "-v" => {
                let raw = take_value(args, &mut i, "--volume")?;
                let idx = volumes.len();
                volumes.push(parse_volume_mount_flag(&raw, idx)?);
            }
            "--domain" | "-d" => domains.push(take_value(args, &mut i, "--domain")?),
            "--auth" => auth_mode = take_value(args, &mut i, "--auth")?,
            "--isolation" => isolation_min_class = take_value(args, &mut i, "--isolation")?,
            "--vcpu" => {
                vcpu_count = take_value(args, &mut i, "--vcpu")?
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --vcpu: {e}"))?;
            }
            "--memory" => {
                memory_mib = take_value(args, &mut i, "--memory")?
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --memory: {e}"))?;
            }
            "--gpu" => {
                gpu_count = take_value(args, &mut i, "--gpu")?
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --gpu: {e}"))?;
            }
            "--min-replicas" => {
                min_replicas = take_value(args, &mut i, "--min-replicas")?
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --min-replicas: {e}"))?;
            }
            "--max-replicas" => {
                max_replicas = take_value(args, &mut i, "--max-replicas")?
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --max-replicas: {e}"))?;
            }
            "--target-concurrency" => {
                target_concurrency = take_value(args, &mut i, "--target-concurrency")?
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --target-concurrency: {e}"))?;
            }
            "--hard-concurrency" => {
                hard_concurrency = take_value(args, &mut i, "--hard-concurrency")?
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --hard-concurrency: {e}"))?;
            }
            other if !other.starts_with('-') && service_id.is_none() => {
                service_id = Some(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown argument for `mabox service deploy`: {other}"
                ));
            }
        }
    }

    let service_id = service_id.ok_or_else(|| {
        "usage: mabox service deploy <SERVICE_ID> (--template <TPL> | --image <OCI_REF>) [--revision REV]"
            .to_owned()
    })?;
    if template_id.is_none() && image_ref.is_none() {
        return Err(
            "missing required flag --template <TEMPLATE_ID> or --image <OCI_REF>".to_owned(),
        );
    }
    let revision_id = revision_id.unwrap_or_else(|| "rev-1".to_owned());
    let hard_concurrency = hard_concurrency.max(target_concurrency);

    Ok(ServiceDeployArgs {
        service_id,
        tenant: tenant.unwrap_or_else(|| globals.tenant.clone()),
        pool,
        template_id,
        image_ref,
        revision_id,
        port,
        publish_host_port,
        domains,
        auth_mode,
        isolation_min_class,
        vcpu_count,
        memory_mib,
        gpu_count,
        min_replicas,
        max_replicas,
        target_concurrency,
        hard_concurrency,
        env_vars,
        volumes,
    })
}

fn parse_traffic_splits(raw_specs: &[String]) -> Result<Vec<(String, u8)>, String> {
    if raw_specs.is_empty() {
        return Err("provide one or more <revision>=<weight> targets summing to 100".to_owned());
    }
    let mut out = Vec::with_capacity(raw_specs.len());
    let mut total = 0_u16;
    for raw in raw_specs {
        let Some((rev, weight_str)) = raw.split_once('=') else {
            return Err(format!(
                "invalid traffic target {raw:?}; expected <revision>=<weight>"
            ));
        };
        let weight = weight_str
            .parse::<u8>()
            .map_err(|e| format!("invalid weight in {raw:?}: {e}"))?;
        total = total.saturating_add(u16::from(weight));
        out.push((rev.to_owned(), weight));
    }
    if total != 100 {
        return Err(format!("traffic weights must sum to 100, got {total}"));
    }
    Ok(out)
}

fn print_service_help() {
    println!(
        "mabox service — manage arbitrary-language Serverless Services (ADR-014)

USAGE
  mabox service deploy <SERVICE_ID> --template <TPL> [--revision REV] [--port 8080] [--domain HOST]...
                       [--isolation micro_vm|user_kernel|container|isolate] [--auth public|bearer_token|hmac_preview]
                       [--min-replicas 0] [--max-replicas 10] [--target-concurrency 50] [--hard-concurrency 100]
  mabox service ls [--tenant TENANT]
  mabox service get <SERVICE_ID> [--tenant TENANT]
  mabox service traffic <SERVICE_ID> <REV>=<WEIGHT>...
  mabox service replicas <SERVICE_ID> [--tenant TENANT]
  mabox service rm <SERVICE_ID> [--tenant TENANT]"
    );
}

#[derive(Debug, Eq, PartialEq)]
struct PromoteArgs {
    sandbox_id: String,
    service_id: String,
    tenant: String,
    mode: String,
    revision_id: Option<String>,
    canary_percent: Option<u8>,
    manifest_path: Option<String>,
    workdir: Option<String>,
    port: u16,
    domains: Vec<String>,
    pool: Option<String>,
    auth_mode: Option<String>,
    min_isolation: Option<String>,
    checkpoint_id: Option<String>,
    min_replicas: Option<u32>,
    max_replicas: Option<u32>,
    smoke_timeout_ms: Option<u64>,
    require_live_smoke: bool,
    wait_ms: Option<u64>,
}

fn print_promote_help() {
    println!(
        "mabox promote — promote a Sandbox to a Serverless Service (RFC-0003 §7)

USAGE
  mabox promote <SANDBOX_ID> --service <NAME> [OPTIONS]

OPTIONS
  --service, -s <NAME>       Target Serverless Service ID (required)
  --mode <isolate|service>   Promotion mode: `isolate` (L3->L0 distill, default) or `service` (same-tier O(1) checkpoint)
  --canary <0..=100>         Gradual canary traffic percentage (default: 100% atomic cutover)
  --manifest <PATH>          Relative output manifest path (default: .mabox/output/manifest.json)
  --workdir <PATH>           Guest working directory containing manifest (default: /workspace)
  --revision, -r <ID>        Explicit immutable revision ID (auto-generated when omitted)
  --port, -p <PORT>          HTTP service port (default: 8080)
  --domain, -d <HOST>        Custom domain binding (repeatable)
  --pool <POOL>              Target worker pool override
  --auth <MODE>              Service auth mode: public|bearer_token|hmac_preview
  --min-isolation <CLASS>    Minimum isolation class (e.g. micro_vm for L3-nested isolate hardening)
  --checkpoint <ID>          Existing Ready checkpoint ID to reuse or name for newly sealed checkpoint (mode=service)
  --min-replicas <N>         Minimum replicas (default: 0 Scale-to-Zero)
  --max-replicas <N>         Maximum replicas (default: 10)
  --smoke-timeout-ms <MS>    Bounded in-sandbox smoke check timeout in milliseconds
  --require-live-smoke       Fail closed if workerd/wasmtime binary is absent in sandbox
  --wait-ms <MS>             Maximum wait time for promotion completion
  --tenant <TENANT>          Tenant namespace override
  --json                     Emit raw JSON output"
    );
}

#[allow(clippy::too_many_lines)]
fn parse_promote_args(globals: &mut GlobalOpts, args: &[String]) -> Result<PromoteArgs, String> {
    let mut sandbox_id: Option<String> = None;
    let mut service_id: Option<String> = None;
    let mut tenant: Option<String> = None;
    let mut mode = "isolate".to_owned();
    let mut revision_id: Option<String> = None;
    let mut canary_percent: Option<u8> = None;
    let mut manifest_path: Option<String> = None;
    let mut workdir: Option<String> = None;
    let mut port = 8080_u16;
    let mut domains: Vec<String> = Vec::new();
    let mut pool: Option<String> = None;
    let mut auth_mode: Option<String> = None;
    let mut min_isolation: Option<String> = None;
    let mut checkpoint_id: Option<String> = None;
    let mut min_replicas: Option<u32> = None;
    let mut max_replicas: Option<u32> = None;
    let mut smoke_timeout_ms: Option<u64> = None;
    let mut require_live_smoke = false;
    let mut wait_ms: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--tenant" => tenant = Some(take_value(args, &mut i, "--tenant")?),
            "--service" | "-s" => service_id = Some(take_value(args, &mut i, "--service")?),
            "--mode" | "-m" => {
                let raw = take_value(args, &mut i, "--mode")?;
                let parsed = mabox_core::PromoteMode::parse(&raw).map_err(|e| e.to_string())?;
                parsed.as_str().clone_into(&mut mode);
            }
            "--canary" => {
                let pct = take_value(args, &mut i, "--canary")?
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --canary: {e}"))?;
                if pct > 100 {
                    return Err(format!("--canary must be 0..=100, got {pct}"));
                }
                canary_percent = Some(pct);
            }
            "--manifest" => {
                let raw = take_value(args, &mut i, "--manifest")?;
                let norm = mabox_core::validate_manifest_path(&raw).map_err(|e| e.to_string())?;
                manifest_path = Some(norm);
            }
            "--workdir" => workdir = Some(take_value(args, &mut i, "--workdir")?),
            "--revision" | "-r" => revision_id = Some(take_value(args, &mut i, "--revision")?),
            "--port" | "-p" => {
                port = take_value(args, &mut i, "--port")?
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --port: {e}"))?;
            }
            "--domain" | "-d" => domains.push(take_value(args, &mut i, "--domain")?),
            "--pool" => pool = Some(take_value(args, &mut i, "--pool")?),
            "--auth" => auth_mode = Some(take_value(args, &mut i, "--auth")?),
            "--min-isolation" => {
                min_isolation = Some(take_value(args, &mut i, "--min-isolation")?);
            }
            "--checkpoint" => checkpoint_id = Some(take_value(args, &mut i, "--checkpoint")?),
            "--min-replicas" => {
                min_replicas = Some(
                    take_value(args, &mut i, "--min-replicas")?
                        .parse::<u32>()
                        .map_err(|e| format!("invalid --min-replicas: {e}"))?,
                );
            }
            "--max-replicas" => {
                max_replicas = Some(
                    take_value(args, &mut i, "--max-replicas")?
                        .parse::<u32>()
                        .map_err(|e| format!("invalid --max-replicas: {e}"))?,
                );
            }
            "--smoke-timeout-ms" => {
                smoke_timeout_ms = Some(
                    take_value(args, &mut i, "--smoke-timeout-ms")?
                        .parse::<u64>()
                        .map_err(|e| format!("invalid --smoke-timeout-ms: {e}"))?,
                );
            }
            "--require-live-smoke" => {
                require_live_smoke = true;
                i += 1;
            }
            "--wait-ms" => {
                wait_ms = Some(
                    take_value(args, &mut i, "--wait-ms")?
                        .parse::<u64>()
                        .map_err(|e| format!("invalid --wait-ms: {e}"))?,
                );
            }
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
                i += 1;
            }
            other => {
                return Err(format!("unknown argument for `mabox promote`: {other}"));
            }
        }
    }

    let sandbox_id = sandbox_id.ok_or_else(|| {
        "usage: mabox promote <SANDBOX_ID> --service <NAME> [--mode isolate|service] [--canary <PCT>] [--manifest <PATH>]"
            .to_owned()
    })?;
    let service_id =
        service_id.ok_or_else(|| "missing required flag --service <NAME>".to_owned())?;

    Ok(PromoteArgs {
        sandbox_id,
        service_id,
        tenant: tenant.unwrap_or_else(|| globals.tenant.clone()),
        mode,
        revision_id,
        canary_percent,
        manifest_path,
        workdir,
        port,
        domains,
        pool,
        auth_mode,
        min_isolation,
        checkpoint_id,
        min_replicas,
        max_replicas,
        smoke_timeout_ms,
        require_live_smoke,
        wait_ms,
    })
}

async fn cmd_promote(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_promote_help();
        return Ok(());
    }
    let parsed = parse_promote_args(globals, args)?;
    let mut payload = serde_json::Map::new();
    payload.insert("tenant".to_owned(), json!(parsed.tenant));
    payload.insert("service_id".to_owned(), json!(parsed.service_id));
    payload.insert("mode".to_owned(), json!(parsed.mode));
    payload.insert("port".to_owned(), json!(parsed.port));
    if let Some(rev) = parsed.revision_id {
        payload.insert("revision_id".to_owned(), json!(rev));
    }
    if let Some(pct) = parsed.canary_percent {
        payload.insert("canary_percent".to_owned(), json!(pct));
    }
    if let Some(manifest) = parsed.manifest_path {
        payload.insert("manifest_path".to_owned(), json!(manifest));
    }
    if let Some(workdir) = parsed.workdir {
        payload.insert("workdir".to_owned(), json!(workdir));
    }
    if !parsed.domains.is_empty() {
        payload.insert("domains".to_owned(), json!(parsed.domains));
    }
    if let Some(pool) = parsed.pool {
        payload.insert("pool".to_owned(), json!(pool));
    }
    if let Some(auth) = parsed.auth_mode {
        payload.insert("auth_mode".to_owned(), json!(auth));
    }
    if let Some(min_iso) = parsed.min_isolation {
        payload.insert("min_isolation".to_owned(), json!(min_iso));
    }
    if let Some(cp) = parsed.checkpoint_id {
        payload.insert("checkpoint_id".to_owned(), json!(cp));
    }
    if parsed.min_replicas.is_some() || parsed.max_replicas.is_some() {
        let mut scaling = serde_json::Map::new();
        if let Some(min_r) = parsed.min_replicas {
            scaling.insert("min_replicas".to_owned(), json!(min_r));
        }
        if let Some(max_r) = parsed.max_replicas {
            scaling.insert("max_replicas".to_owned(), json!(max_r));
        }
        payload.insert("scaling".to_owned(), Value::Object(scaling));
    }
    if let Some(timeout) = parsed.smoke_timeout_ms {
        payload.insert("smoke_timeout_ms".to_owned(), json!(timeout));
    }
    if parsed.require_live_smoke {
        payload.insert("require_live_smoke".to_owned(), json!(true));
    }
    if let Some(wait_ms) = parsed.wait_ms {
        payload.insert("wait_ms".to_owned(), json!(wait_ms));
    }

    let path = format!("/v1/sandboxes/{}/promote", parsed.sandbox_id);
    let client = globals.client()?;
    let resp: Value = client
        .post_json(&path, &Value::Object(payload))
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        let svc = resp["service"]["service_id"].as_str().unwrap_or("-");
        let rev = resp["revision"]["revision_id"].as_str().unwrap_or("-");
        let mode = resp["mode"].as_str().unwrap_or(&parsed.mode);
        let route_ver = resp["service"]["route_version"].as_u64().unwrap_or(0);
        let traffic = resp["service"]["traffic"].as_array().map_or_default(|arr| {
            arr.iter()
                .map(|t| {
                    format!(
                        "{}={}%",
                        t["revision_id"].as_str().unwrap_or("?"),
                        t["weight"].as_u64().unwrap_or(0)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        });
        println!(
            "promoted sandbox {} -> service {} (mode={}, revision={}, route_version={}, traffic=[{}])",
            parsed.sandbox_id, svc, mode, rev, route_ver, traffic,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_service(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let Some((subcmd, sub_args)) = args.split_first() else {
        print_service_help();
        return Ok(());
    };
    if matches!(subcmd.as_str(), "-h" | "--help" | "help")
        || args_request_help_before_separator(sub_args)
    {
        print_service_help();
        return Ok(());
    }
    match subcmd.as_str() {
        "deploy" | "create" | "up" => {
            let parsed = parse_service_deploy_args(globals, sub_args)?;
            let client = globals.client()?;
            let resolved_template_id = if let Some(tid) = parsed.template_id.clone() {
                tid
            } else if let Some(image_ref) = parsed.image_ref.clone() {
                let tpl_id = format!("svc-{}-{}", parsed.service_id, parsed.revision_id);
                let mut steps = Vec::new();
                if !parsed.env_vars.is_empty() {
                    steps.push(TemplateBuildStep::Env {
                        vars: parsed.env_vars.clone(),
                    });
                }
                let spec = json!({
                    "base_image": image_ref,
                    "steps": steps,
                    "vcpu_count": parsed.vcpu_count,
                    "memory_mib": parsed.memory_mib,
                    "pool": parsed.pool,
                    "bake_snapshot": true,
                });
                let _: Value = client
                    .post_json(
                        &format!("/v1/templates?wait_ms={READY_TIMEOUT_MS}"),
                        &json!({
                            "tenant": parsed.tenant,
                            "template_id": tpl_id,
                            "spec": spec,
                        }),
                    )
                    .await
                    .map_err(|e| format!("failed to build OCI service template {tpl_id}: {e}"))?;
                tpl_id
            } else {
                return Err("missing --template or --image".to_owned());
            };
            for mount in &parsed.volumes {
                if let Some(vol_cfg) = &mount.volume {
                    let _: Result<Value, _> = client
                        .post_json(
                            "/v1/volumes",
                            &json!({
                                "tenant": parsed.tenant,
                                "volume_id": vol_cfg.volume_id,
                                "size_mib": vol_cfg.size_mib,
                            }),
                        )
                        .await;
                }
            }
            let payload = build_service_deploy_payload(&parsed, &resolved_template_id);
            let resp: Value = client
                .post_json("/v1/services", &payload)
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                let domains = resp["service"]["domains"].as_array().map_or_default(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                });
                println!(
                    "deployed service {} (revision={}, domains=[{}])",
                    resp["service"]["service_id"].as_str().unwrap_or("-"),
                    parsed.revision_id,
                    domains,
                );
            }
            Ok(())
        }
        "ls" | "list" => {
            let mut tenant_filter: Option<String> = None;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--endpoint" => globals.endpoint = take_value(sub_args, &mut i, "--endpoint")?,
                    "--token" => globals.token = Some(take_value(sub_args, &mut i, "--token")?),
                    "--tenant" => tenant_filter = Some(take_value(sub_args, &mut i, "--tenant")?),
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => {
                        return Err(format!("unknown argument for `mabox service ls`: {other}"));
                    }
                }
            }
            let path = match tenant_filter {
                Some(t) => format!("/v1/services?tenant={t}"),
                None => "/v1/services".to_owned(),
            };
            let client = globals.client()?;
            let resp: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else if let Some(list) = resp["services"].as_array() {
                for svc in list {
                    println!(
                        "{}\tpool={}\troute_v={}",
                        svc["service_id"].as_str().unwrap_or("-"),
                        svc["pool"].as_str().unwrap_or("default"),
                        svc["route_version"].as_u64().unwrap_or(1),
                    );
                }
            }
            Ok(())
        }
        "get" | "inspect" => {
            let Some((service_id, tail)) = sub_args.split_first() else {
                return Err("usage: mabox service get <SERVICE_ID> [--tenant TENANT]".to_owned());
            };
            let mut tenant = globals.tenant.clone();
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--endpoint" => globals.endpoint = take_value(tail, &mut i, "--endpoint")?,
                    "--token" => globals.token = Some(take_value(tail, &mut i, "--token")?),
                    "--tenant" => tenant = take_value(tail, &mut i, "--tenant")?,
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => {
                        return Err(format!("unknown argument for `mabox service get`: {other}"));
                    }
                }
            }
            let client = globals.client()?;
            let resp: Value = client
                .get_json(&format!("/v1/services/{service_id}?tenant={tenant}"))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "traffic" => {
            let Some((service_id, tail)) = sub_args.split_first() else {
                return Err(
                    "usage: mabox service traffic <SERVICE_ID> <REV>=<WEIGHT>...".to_owned(),
                );
            };
            let mut tenant = globals.tenant.clone();
            let mut raw_specs = Vec::new();
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--endpoint" => globals.endpoint = take_value(tail, &mut i, "--endpoint")?,
                    "--token" => globals.token = Some(take_value(tail, &mut i, "--token")?),
                    "--tenant" => tenant = take_value(tail, &mut i, "--tenant")?,
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => {
                        raw_specs.push(other.to_owned());
                        i += 1;
                    }
                }
            }
            let splits = parse_traffic_splits(&raw_specs)?;
            let traffic: Vec<Value> = splits
                .into_iter()
                .map(
                    |(revision_id, weight)| json!({ "revision_id": revision_id, "weight": weight }),
                )
                .collect();
            let client = globals.client()?;
            let resp: Value = client
                .post_json(
                    &format!("/v1/services/{service_id}/traffic"),
                    &json!({ "tenant": tenant, "traffic": traffic }),
                )
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "replicas" => {
            let Some((service_id, tail)) = sub_args.split_first() else {
                return Err(
                    "usage: mabox service replicas <SERVICE_ID> [--tenant TENANT]".to_owned(),
                );
            };
            let mut tenant = globals.tenant.clone();
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--endpoint" => globals.endpoint = take_value(tail, &mut i, "--endpoint")?,
                    "--token" => globals.token = Some(take_value(tail, &mut i, "--token")?),
                    "--tenant" => tenant = take_value(tail, &mut i, "--tenant")?,
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unknown argument for `mabox service replicas`: {other}"
                        ));
                    }
                }
            }
            let client = globals.client()?;
            let resp: Value = client
                .get_json(&format!(
                    "/v1/services/{service_id}/replicas?tenant={tenant}"
                ))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "rm" | "delete" => {
            let Some((service_id, tail)) = sub_args.split_first() else {
                return Err("usage: mabox service rm <SERVICE_ID> [--tenant TENANT]".to_owned());
            };
            let mut tenant = globals.tenant.clone();
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--endpoint" => globals.endpoint = take_value(tail, &mut i, "--endpoint")?,
                    "--token" => globals.token = Some(take_value(tail, &mut i, "--token")?),
                    "--tenant" => tenant = take_value(tail, &mut i, "--tenant")?,
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => {
                        return Err(format!("unknown argument for `mabox service rm`: {other}"));
                    }
                }
            }
            let client = globals.client()?;
            let resp: Value = client
                .delete_json(&format!("/v1/services/{service_id}?tenant={tenant}"))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print_service_help();
            Ok(())
        }
        other => Err(format!(
            "unknown service subcommand {other:?}; use `deploy`, `ls`, `get`, `traffic`, `replicas`, or `rm`"
        )),
    }
}

fn parse_key_create_args(
    globals: &mut GlobalOpts,
    args: &[String],
) -> Result<KeyCreateArgs, String> {
    let mut key_id: Option<String> = None;
    let mut tenant: Option<String> = None;
    let mut role: Option<String> = None;
    let mut description = String::new();
    let mut expires_in_secs: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--tenant" => tenant = Some(take_value(args, &mut i, "--tenant")?),
            "--role" => role = Some(take_value(args, &mut i, "--role")?),
            "--id" | "--key-id" => key_id = Some(take_value(args, &mut i, "--id")?),
            "--description" | "--desc" => {
                description = take_value(args, &mut i, "--description")?;
            }
            "--expires-in-secs" | "--ttl-secs" => {
                let raw = take_value(args, &mut i, "--expires-in-secs")?;
                expires_in_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --expires-in-secs: {e}"))?,
                );
            }
            other => return Err(format!("unknown argument for `mabox key create`: {other}")),
        }
    }
    let role = role.unwrap_or_else(|| "tenant".to_owned());
    let resolved_tenant = tenant.unwrap_or_else(|| {
        if role.eq_ignore_ascii_case("admin") {
            "*".to_owned()
        } else {
            globals.tenant.clone()
        }
    });
    Ok(KeyCreateArgs {
        key_id,
        tenant: resolved_tenant,
        role,
        description,
        expires_in_secs,
    })
}

async fn cmd_key(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let Some((subcmd, rest)) = args.split_first() else {
        print_key_help();
        return Ok(());
    };
    if matches!(subcmd.as_str(), "-h" | "--help" | "help")
        || args_request_help_before_separator(rest)
    {
        print_key_help();
        return Ok(());
    }
    match subcmd.as_str() {
        "create" => cmd_key_create(globals, rest).await,
        "ls" | "list" => cmd_key_ls(globals, rest).await,
        "rm" | "revoke" | "delete" => cmd_key_rm(globals, rest).await,
        other => Err(format!(
            "unknown key subcommand {other:?}; use `create`, `ls`, or `rm`"
        )),
    }
}

fn print_key_help() {
    println!(
        "mabox key — manage multi-tenant scoped RBAC API keys (admin only)

USAGE
  mabox key create [--tenant TENANT] [--role admin|tenant|builder|readonly] [--id KEY_ID] [--description TEXT] [--expires-in-secs SECS]
  mabox key ls [--tenant TENANT]
  mabox key rm <KEY_ID>"
    );
}

async fn cmd_key_create(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let parsed = parse_key_create_args(globals, args)?;
    let mut payload = json!({
        "tenant": parsed.tenant,
        "role": parsed.role,
        "description": parsed.description,
    });
    if let Some(key_id) = parsed.key_id {
        payload["key_id"] = json!(key_id);
    }
    if let Some(expires_in_secs) = parsed.expires_in_secs {
        payload["expires_in_secs"] = json!(expires_in_secs);
    }
    let client = globals.client()?;
    let created: Value = client
        .post_json("/v1/keys", &payload)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&created).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "created API key {} (tenant={}, role={})",
            created["key"]["key_id"].as_str().unwrap_or("-"),
            created["key"]["tenant"].as_str().unwrap_or("-"),
            created["key"]["role"].as_str().unwrap_or("-"),
        );
        println!(
            "token (shown once): {}",
            created["plaintext_token"].as_str().unwrap_or("-")
        );
    }
    Ok(())
}

async fn cmd_key_ls(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut tenant_filter: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => tenant_filter = Some(take_value(args, &mut i, "--tenant")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox key ls`: {other}")),
        }
    }
    let client = globals.client()?;
    let path = match tenant_filter {
        Some(t) => format!("/v1/keys?tenant={t}"),
        None => "/v1/keys".to_owned(),
    };
    let resp: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "{:<24} {:<16} {:<12} {:<10} DESCRIPTION",
        "KEY_ID", "TENANT", "ROLE", "STATUS"
    );
    if let Some(list) = resp["keys"].as_array() {
        for key in list {
            let status = if key["revoked"].as_bool().unwrap_or(false) {
                "revoked"
            } else {
                "active"
            };
            println!(
                "{:<24} {:<16} {:<12} {:<10} {}",
                key["key_id"].as_str().unwrap_or("-"),
                key["tenant"].as_str().unwrap_or("-"),
                key["role"].as_str().unwrap_or("-"),
                status,
                key["description"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

async fn cmd_key_rm(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut key_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && key_id.is_none() => {
                key_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox key rm`: {other}")),
        }
    }
    let Some(key_id) = key_id else {
        return Err("usage: mabox key rm <KEY_ID>".to_owned());
    };
    let client = globals.client()?;
    let resp: Value = client
        .delete_json(&format!("/v1/keys/{key_id}"))
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!("revoked API key {key_id}");
    }
    Ok(())
}

async fn cmd_quotas(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other => return Err(format!("unknown argument for `mabox quotas`: {other}")),
        }
    }
    let client = globals.client()?;
    let resp: Value = client
        .get_json(&format!("/v1/quotas?tenant={}", globals.tenant))
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let tenant = resp["tenant"].as_str().unwrap_or(&globals.tenant);
    let usage = &resp["usage"];
    let limits = &resp["limits"];
    let fmt_opt = |v: &Value| {
        v.as_u64()
            .map_or_else(|| "unlimited".to_owned(), |n| n.to_string())
    };
    println!("Tenant quotas for {tenant}");
    println!(
        "  active_sandboxes:   {} / {}",
        usage["active_sandboxes"].as_u64().unwrap_or(0),
        fmt_opt(&limits["max_sandboxes"])
    );
    println!(
        "  allocated_disk_mib: {} / {}",
        usage["allocated_disk_mib"].as_u64().unwrap_or(0),
        fmt_opt(&limits["max_disk_mib"])
    );
    println!(
        "  concurrent_builds:  {} / {}",
        usage["concurrent_builds"].as_u64().unwrap_or(0),
        fmt_opt(&limits["max_concurrent_builds"])
    );
    println!(
        "  storage_bytes:      {} / {}",
        usage["storage_bytes"].as_u64().unwrap_or(0),
        fmt_opt(&limits["max_storage_bytes"])
    );
    println!(
        "  egress_bytes:       {} / {} (window={}ms)",
        usage["egress_bytes"].as_u64().unwrap_or(0),
        fmt_opt(&limits["max_egress_bytes"]),
        limits["egress_window_ms"].as_u64().unwrap_or(0)
    );
    println!(
        "  rate_limit_rps:     {} (burst={})",
        fmt_opt(&limits["rate_limit_rps"]),
        fmt_opt(&limits["rate_limit_burst"])
    );
    Ok(())
}

fn extract_volume_autocreate_bodies(tenant: &str, policy: &SandboxPolicy) -> Vec<Value> {
    policy
        .mounts
        .iter()
        .filter(|m| m.kind == MountKind::Volume)
        .filter_map(|m| m.volume.as_ref())
        .map(|vol_cfg| {
            json!({
                "tenant": tenant,
                "volume_id": vol_cfg.volume_id,
                "size_mib": vol_cfg.size_mib,
            })
        })
        .collect()
}

fn build_service_deploy_payload(parsed: &ServiceDeployArgs, resolved_template_id: &str) -> Value {
    let mut labels = BTreeMap::new();
    labels.insert("mabox.run_oci_entrypoint".to_owned(), "true".to_owned());
    if let Some(host_port) = parsed.publish_host_port {
        labels.insert("mabox.service_host_port".to_owned(), host_port.to_string());
        labels.insert(
            "mabox.publish_ports".to_owned(),
            format!("{host_port}:{}", parsed.port),
        );
    }
    json!({
        "tenant": parsed.tenant,
        "service_id": parsed.service_id,
        "pool": parsed.pool,
        "domains": parsed.domains,
        "auth_mode": parsed.auth_mode,
        "default_isolation": {
            "min_class": parsed.isolation_min_class,
        },
        "revision": {
            "revision_id": parsed.revision_id,
            "template_id": resolved_template_id,
            "port": parsed.port,
            "vcpu_count": parsed.vcpu_count,
            "memory_mib": parsed.memory_mib,
            "policy": {
                "gpu_count": parsed.gpu_count,
                "template_env": parsed.env_vars,
                "mounts": parsed.volumes,
                "labels": labels,
                "isolation": {
                    "min_class": parsed.isolation_min_class,
                },
            },
            "scaling": {
                "min_replicas": parsed.min_replicas,
                "max_replicas": parsed.max_replicas,
                "target_concurrency": parsed.target_concurrency,
                "hard_concurrency": parsed.hard_concurrency,
            },
        },
    })
}

/// Parses `--volume <name>:<mount_path>[:ro|:rw|:size=<MiB>]`.
pub(crate) fn parse_volume_mount_flag(raw: &str, idx: usize) -> Result<MountSpec, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 2 {
        return Err(format!(
            "invalid --volume {raw:?}: expected <volume_id>:<mount_path>[:ro|:size=<MiB>]"
        ));
    }
    let volume_id = parts[0].trim();
    let mount_path = parts[1].trim();
    if volume_id.is_empty() || !mount_path.starts_with('/') {
        return Err(format!(
            "invalid --volume {raw:?}: volume_id must be non-empty and mount_path must start with '/'"
        ));
    }
    let mut read_only = false;
    let mut size_mib = mabox_control::DEFAULT_VOLUME_SIZE_MIB;
    for opt in &parts[2..] {
        let opt = opt.trim();
        if opt.is_empty() || opt == "rw" {
            continue;
        }
        if opt == "ro" {
            read_only = true;
        } else if let Some(sz) = opt.strip_prefix("size=") {
            size_mib = sz
                .parse::<u64>()
                .map_err(|e| format!("invalid volume size {sz:?}: {e}"))?;
        } else {
            return Err(format!(
                "unknown --volume option {opt:?} in {raw:?}; expected ro, rw, or size=<MiB>"
            ));
        }
    }
    Ok(MountSpec {
        name: format!("vol-{idx}"),
        source: volume_id.to_owned(),
        mount_path: mount_path.to_owned(),
        read_only,
        kind: MountKind::Volume,
        write_mode: if read_only {
            MountWriteMode::ReadOnly
        } else {
            MountWriteMode::ReadWrite
        },
        volume: Some(mabox_control::VolumeMountConfig {
            volume_id: volume_id.to_owned(),
            driver: mabox_core::fsm::volume::VolumeDriverKind::BlockUblk,
            size_mib,
            epoch: 0,
            durable_lsn: 0,
            shared_posix: None,
            forked_from: None,
        }),
        ..MountSpec::default()
    })
}

/// Parses a duration such as `"5000"`, `"60s"`, `"5m"`, or `"1h"` into milliseconds.
pub(crate) fn parse_duration_ms(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        ms.parse::<u64>()
            .map_err(|e| format!("invalid duration {raw:?}: {e}"))
    } else if let Some(s) = trimmed.strip_suffix('s') {
        s.parse::<u64>()
            .map(|v| v.saturating_mul(1_000))
            .map_err(|e| format!("invalid duration {raw:?}: {e}"))
    } else if let Some(m) = trimmed.strip_suffix('m') {
        m.parse::<u64>()
            .map(|v| v.saturating_mul(60_000))
            .map_err(|e| format!("invalid duration {raw:?}: {e}"))
    } else if let Some(h) = trimmed.strip_suffix('h') {
        h.parse::<u64>()
            .map(|v| v.saturating_mul(3_600_000))
            .map_err(|e| format!("invalid duration {raw:?}: {e}"))
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("invalid duration {raw:?}: {e}"))
    }
}

#[derive(Debug, Eq, PartialEq)]
enum VolumeAction {
    Help,
    Create {
        volume_id: String,
        size_mib: Option<u64>,
    },
    List,
    Get {
        volume_id: String,
    },
    Remove {
        volume_id: String,
    },
}

fn parse_volume_args(globals: &mut GlobalOpts, args: &[String]) -> Result<VolumeAction, String> {
    let Some((subcmd, sub_args)) = args.split_first() else {
        return Ok(VolumeAction::Help);
    };
    match subcmd.as_str() {
        "create" => {
            let mut name: Option<String> = None;
            let mut size_mib: Option<u64> = None;
            let mut iter = sub_args.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--size-mib" | "--size" => {
                        let raw = iter
                            .next()
                            .ok_or_else(|| "missing value for --size-mib".to_owned())?;
                        size_mib = Some(
                            raw.parse::<u64>()
                                .map_err(|e| format!("invalid --size-mib: {e}"))?,
                        );
                    }
                    "--tenant" => {
                        let tenant_val = iter
                            .next()
                            .ok_or_else(|| "missing value for --tenant".to_owned())?;
                        globals.tenant.clone_from(tenant_val);
                    }
                    "--json" => globals.json_output = true,
                    other if !other.starts_with('-') && name.is_none() => {
                        name = Some(other.to_owned());
                    }
                    other => {
                        return Err(format!(
                            "unknown argument for `mabox volume create`: {other}"
                        ));
                    }
                }
            }
            let volume_id =
                name.ok_or_else(|| "usage: mabox volume create <NAME> [--size-mib N]".to_owned())?;
            Ok(VolumeAction::Create {
                volume_id,
                size_mib,
            })
        }
        "ls" | "list" => Ok(VolumeAction::List),
        "get" | "inspect" => {
            let volume_id = sub_args
                .first()
                .ok_or_else(|| "usage: mabox volume get <NAME>".to_owned())?
                .clone();
            Ok(VolumeAction::Get { volume_id })
        }
        "rm" | "delete" => {
            let volume_id = sub_args
                .first()
                .ok_or_else(|| "usage: mabox volume rm <NAME>".to_owned())?
                .clone();
            Ok(VolumeAction::Remove { volume_id })
        }
        other => Err(format!("unknown `mabox volume` subcommand: {other}")),
    }
}

fn format_volume_list_rows(resp: &Value) -> Vec<String> {
    let mut rows = vec![format!(
        "{:<28} {:<10} {:<10} ATTACHED",
        "VOLUME", "SIZE_MIB", "PHASE"
    )];
    if let Some(items) = resp["volumes"].as_array() {
        for vol in items {
            let attached = vol["attachments"].as_array().map_or_default(|a| {
                a.iter()
                    .filter_map(|x| x["sandbox_id"].as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            });
            rows.push(format!(
                "{:<28} {:<10} {:<10} {}",
                vol["volume_id"].as_str().unwrap_or("-"),
                vol["size_mib"].as_u64().unwrap_or(0),
                vol["phase"].as_str().unwrap_or("-"),
                if attached.is_empty() { "-" } else { &attached },
            ));
        }
    }
    rows
}

async fn cmd_volume(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    match parse_volume_args(globals, args)? {
        VolumeAction::Help => {
            println!(
                "Usage:\n  mabox volume create <NAME> [--size-mib N]\n  mabox volume ls\n  mabox volume get <NAME>\n  mabox volume rm <NAME>"
            );
            Ok(())
        }
        VolumeAction::Create {
            volume_id,
            size_mib,
        } => {
            let client = globals.client()?;
            let mut body = json!({
                "tenant": globals.tenant,
                "volume_id": volume_id,
            });
            if let Some(sz) = size_mib {
                body["size_mib"] = json!(sz);
            }
            let resp: Value = client
                .post_json("/v1/volumes", &body)
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "created volume {} ({} MiB)",
                    resp["volume"]["volume_id"].as_str().unwrap_or(&volume_id),
                    resp["volume"]["size_mib"].as_u64().unwrap_or(0)
                );
            }
            Ok(())
        }
        VolumeAction::List => {
            let client = globals.client()?;
            let resp: Value = client
                .get_json(&format!("/v1/volumes?tenant={}", globals.tenant))
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                for row in format_volume_list_rows(&resp) {
                    println!("{row}");
                }
            }
            Ok(())
        }
        VolumeAction::Get { volume_id } => {
            let client = globals.client()?;
            let resp: Value = client
                .get_json(&format!(
                    "/v1/volumes/{volume_id}?tenant={}",
                    globals.tenant
                ))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        VolumeAction::Remove { volume_id } => {
            let client = globals.client()?;
            let resp: Value = client
                .delete_json(&format!(
                    "/v1/volumes/{volume_id}?tenant={}",
                    globals.tenant
                ))
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("deleted volume {volume_id}");
            }
            Ok(())
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum NetworkCliAction {
    Help,
    Create { network_id: String },
    List,
    Endpoints { network_id: String },
    Remove { network_id: String },
}

fn parse_network_args(args: &[String]) -> Result<NetworkCliAction, String> {
    let Some((subcmd, sub_args)) = args.split_first() else {
        return Ok(NetworkCliAction::Help);
    };
    match subcmd.as_str() {
        "create" => {
            let network_id = sub_args
                .first()
                .ok_or_else(|| "usage: mabox network create <NAME>".to_owned())?
                .clone();
            Ok(NetworkCliAction::Create { network_id })
        }
        "ls" | "list" => Ok(NetworkCliAction::List),
        "endpoints" | "ep" => {
            let network_id = sub_args
                .first()
                .ok_or_else(|| "usage: mabox network endpoints <NAME>".to_owned())?
                .clone();
            Ok(NetworkCliAction::Endpoints { network_id })
        }
        "rm" | "delete" => {
            let network_id = sub_args
                .first()
                .ok_or_else(|| "usage: mabox network rm <NAME>".to_owned())?
                .clone();
            Ok(NetworkCliAction::Remove { network_id })
        }
        other => Err(format!("unknown `mabox network` subcommand: {other}")),
    }
}

fn format_network_list_rows(resp: &Value) -> Vec<String> {
    let mut rows = vec![format!("{:<28} {:<18} IPV6_PREFIX", "NETWORK", "IPV4_CIDR")];
    if let Some(items) = resp["networks"].as_array() {
        for net in items {
            rows.push(format!(
                "{:<28} {:<18} {}",
                net["network_id"].as_str().unwrap_or("-"),
                net["ipv4_cidr"].as_str().unwrap_or("-"),
                net["ipv6_prefix"].as_str().unwrap_or("-"),
            ));
        }
    }
    rows
}

async fn cmd_network(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let action = parse_network_args(args)?;
    if action == NetworkCliAction::Help {
        println!(
            "Usage:\n  mabox network create <NAME>\n  mabox network ls\n  mabox network endpoints <NAME>\n  mabox network rm <NAME>"
        );
        return Ok(());
    }
    let client = globals.client()?;
    match action {
        NetworkCliAction::Help => Ok(()),
        NetworkCliAction::Create { network_id } => {
            let resp: Value = client
                .post_json(
                    "/v1/networks",
                    &json!({
                        "tenant": globals.tenant,
                        "network_id": network_id,
                    }),
                )
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "created private network {} ({})",
                    resp["network"]["network_id"]
                        .as_str()
                        .unwrap_or(&network_id),
                    resp["network"]["ipv4_cidr"].as_str().unwrap_or("-"),
                );
            }
            Ok(())
        }
        NetworkCliAction::List => {
            let resp: Value = client
                .get_json(&format!("/v1/networks?tenant={}", globals.tenant))
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                for row in format_network_list_rows(&resp) {
                    println!("{row}");
                }
            }
            Ok(())
        }
        NetworkCliAction::Endpoints { network_id } => {
            let resp: Value = client
                .get_json(&format!(
                    "/v1/networks/{network_id}/endpoints?tenant={}",
                    globals.tenant
                ))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        NetworkCliAction::Remove { network_id } => {
            let resp: Value = client
                .delete_json(&format!(
                    "/v1/networks/{network_id}?tenant={}",
                    globals.tenant
                ))
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("deleted network {network_id}");
            }
            Ok(())
        }
    }
}

fn parse_logs_args(globals: &mut GlobalOpts, args: &[String]) -> Result<(String, u32), String> {
    let mut sandbox_id: Option<String> = None;
    let mut tail_bytes: u32 = 65_536;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--tail" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing value for --tail".to_owned())?;
                tail_bytes = raw
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --tail: {e}"))?;
            }
            "--json" => globals.json_output = true,
            other if !other.starts_with('-') && sandbox_id.is_none() => {
                sandbox_id = Some(other.to_owned());
            }
            other => return Err(format!("unknown argument for `mabox logs`: {other}")),
        }
    }
    let sandbox_id =
        sandbox_id.ok_or_else(|| "usage: mabox logs <SANDBOX_ID> [--tail BYTES]".to_owned())?;
    Ok((sandbox_id, tail_bytes))
}

async fn cmd_logs(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let (sandbox_id, tail_bytes) = parse_logs_args(globals, args)?;
    let client = globals.client()?;
    let sandbox_id = resolve_sandbox_ref(&client, &globals.tenant, &sandbox_id).await?;
    let resp: Value = client
        .get_json(&format!(
            "/_mabox/agent/{sandbox_id}/logs?tail={tail_bytes}"
        ))
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else if let Some(logs) = resp["logs"].as_str() {
        print!("{logs}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_binary_payloads() {
        for payload in [b"".as_slice(), b"a", b"ab", b"abc", b"\x00\xffhello\nworld"] {
            let enc = base64_encode(payload);
            let dec = base64_decode(&enc).expect("decode");
            assert_eq!(dec, payload);
        }
    }

    #[test]
    fn parses_secret_and_mount_flags_including_windows_drive_paths() {
        let secret =
            parse_secret_flag("GITHUB_TOKEN=env://GH_TOKEN@api.github.com,uploads.github.com")
                .expect("secret");
        assert_eq!(secret.env_name, "GITHUB_TOKEN");
        assert_eq!(secret.secret_ref, "env://GH_TOKEN");
        assert_eq!(
            secret.allowed_hosts,
            vec!["api.github.com".to_owned(), "uploads.github.com".to_owned()]
        );

        let unix_mount = parse_mount_flag("/tmp/repo:/workspace:ro", MountKind::HostPath, 0)
            .expect("unix mount");
        assert_eq!(unix_mount.source, "/tmp/repo");
        assert_eq!(unix_mount.mount_path, "/workspace");
        assert!(unix_mount.read_only);

        let win_mount = parse_mount_flag(r"C:\Users\dev\repo:/workspace", MountKind::Shadow, 1)
            .expect("windows mount");
        assert_eq!(win_mount.source, r"C:\Users\dev\repo");
        assert_eq!(win_mount.mount_path, "/workspace");
        assert_eq!(win_mount.write_mode, MountWriteMode::Ephemeral);

        assert_eq!(
            parse_remote_spec("sb-1:/etc/hosts"),
            Some(("sb-1", "/etc/hosts"))
        );
        assert_eq!(parse_remote_spec("C:/Users/dev/a.txt"), None);
    }

    #[test]
    fn parses_template_create_flag_and_copy_flag() {
        let mut globals = GlobalOpts::from_env();
        let args = vec![
            "--template".to_owned(),
            "py-data-science".to_owned(),
            "--disk-size-mib".to_owned(),
            "4096".to_owned(),
            "--shadow".to_owned(),
            "/tmp/repo:/data:ro".to_owned(),
            "--deny-network".to_owned(),
        ];
        let (flags, positional) = parse_create_flags(&mut globals, &args, false).expect("parse");
        assert_eq!(flags.template.as_deref(), Some("py-data-science"));
        assert_eq!(flags.disk_size_mib, Some(4096));
        assert_eq!(flags.mounts.len(), 1);
        assert_eq!(flags.mounts[0].kind, MountKind::Shadow);
        assert_eq!(flags.mounts[0].source, "/tmp/repo");
        assert_eq!(flags.mounts[0].mount_path, "/data");
        assert!(flags.mounts[0].read_only);
        assert!(flags.deny_network);
        assert_eq!(positional.len(), 0);

        let (local, dest) = parse_copy_flag("./app.py:/workspace/app.py").expect("copy");
        assert_eq!(local, "./app.py");
        assert_eq!(dest, "/workspace/app.py");
        assert!(parse_copy_flag("bad-no-colon").is_err());

        let (sb, cp) = parse_two_positional_args(
            &mut globals,
            &["sb-1".to_owned(), "cp-01".to_owned(), "--json".to_owned()],
            "mabox snapshot inspect <sandbox> <checkpoint-id>",
        )
        .expect("two args");
        assert_eq!(sb, "sb-1");
        assert_eq!(cp, "cp-01");
        assert!(globals.json_output);
    }

    #[test]
    fn parses_key_create_flags() {
        let mut globals = GlobalOpts::from_env();
        let parsed = parse_key_create_args(
            &mut globals,
            &[
                "--tenant".to_owned(),
                "acme".to_owned(),
                "--role".to_owned(),
                "builder".to_owned(),
                "--id".to_owned(),
                "ci-builder-1".to_owned(),
                "--description".to_owned(),
                "CI template builder".to_owned(),
                "--expires-in-secs".to_owned(),
                "3600".to_owned(),
                "--json".to_owned(),
            ],
        )
        .expect("parse key create args");
        assert_eq!(parsed.tenant, "acme");
        assert_eq!(parsed.role, "builder");
        assert_eq!(parsed.key_id.as_deref(), Some("ci-builder-1"));
        assert_eq!(parsed.description, "CI template builder");
        assert_eq!(parsed.expires_in_secs, Some(3600));
        assert!(globals.json_output);
    }

    #[test]
    fn parses_template_build_preset_defaults_and_overrides() {
        let mut globals = GlobalOpts::from_env();
        let default_rust =
            parse_template_build_args(&mut globals, &["--preset".to_owned(), "rust".to_owned()])
                .expect("rust preset");
        assert_eq!(default_rust.template_id, "rust-dev");
        assert_eq!(default_rust.spec.base_image, "rust:1.100-slim");
        assert_eq!(default_rust.spec.vcpu_count, 4);
        assert_eq!(default_rust.spec.memory_mib, 4096);
        assert_eq!(default_rust.spec.disk_size_mib, Some(8192));
        assert!(
            default_rust
                .spec
                .build_network_allowed_hosts
                .iter()
                .any(|h| h == "deb.debian.org")
        );
        assert!(default_rust.spec.steps.iter().any(|step| matches!(
            step,
            TemplateBuildStep::Run { cmd, .. } if cmd.contains("e2fsprogs") && cmd.contains("lld")
        )));

        let custom_rust = parse_template_build_args(
            &mut globals,
            &[
                "mabox-rust".to_owned(),
                "--preset".to_owned(),
                "rust".to_owned(),
                "--vcpu".to_owned(),
                "8".to_owned(),
                "--memory".to_owned(),
                "8192".to_owned(),
                "--run".to_owned(),
                "cargo install sccache".to_owned(),
            ],
        )
        .expect("custom rust preset");
        assert_eq!(custom_rust.template_id, "mabox-rust");
        assert_eq!(custom_rust.spec.vcpu_count, 8);
        assert_eq!(custom_rust.spec.memory_mib, 8192);
        assert!(custom_rust.spec.steps.iter().any(|step| matches!(
            step,
            TemplateBuildStep::Run { cmd, .. } if cmd == "cargo install sccache"
        )));

        let electron_preset = parse_template_build_args(
            &mut globals,
            &["--preset".to_owned(), "electron".to_owned()],
        )
        .expect("electron preset");
        assert_eq!(electron_preset.template_id, "electron-dev");
        assert_eq!(electron_preset.spec.base_image, "node:22-bookworm-slim");
        assert_eq!(electron_preset.spec.vcpu_count, 4);
        assert_eq!(electron_preset.spec.memory_mib, 4096);
        assert_eq!(electron_preset.spec.disk_size_mib, Some(8192));
        assert!(electron_preset.spec.steps.iter().any(|step| matches!(
            step,
            TemplateBuildStep::Run { cmd, .. }
                if cmd.contains("xvfb") && cmd.contains("libgtk-3-0") && cmd.contains("corepack enable")
        )));
        assert!(electron_preset.spec.steps.iter().any(|step| matches!(
            step,
            TemplateBuildStep::Env { vars }
                if vars.get("DISPLAY").map(String::as_str) == Some(":99")
                    && vars.get("ELECTRON_DISABLE_SANDBOX").map(String::as_str) == Some("1")
        )));

        assert!(
            parse_template_build_args(&mut globals, &["--preset".to_owned(), "bogus".to_owned()])
                .is_err()
        );

        let incremental = parse_template_build_args(
            &mut globals,
            &[
                "app-v2".to_owned(),
                "--base-template".to_owned(),
                "app-v1".to_owned(),
                "--run".to_owned(),
                "pip install httpx".to_owned(),
                "--allow-build-host".to_owned(),
                "pypi.org".to_owned(),
            ],
        )
        .expect("incremental template build args");
        assert_eq!(incremental.template_id, "app-v2");
        assert_eq!(incremental.spec.base_template_id.as_deref(), Some("app-v1"));
        assert_eq!(incremental.spec.base_image, "");
        assert_eq!(
            incremental.spec.build_network_allowed_hosts,
            vec!["pypi.org".to_owned()]
        );
        assert!(incremental.spec.validate().is_ok());
    }

    #[test]
    fn parses_tap_network_mode_and_l3_cidr_rules() {
        let mut globals = GlobalOpts::from_env();
        let args = vec![
            "--network-mode".to_owned(),
            "tap".to_owned(),
            "--net-rule".to_owned(),
            "egress:allow:140.82.112.0/20:tcp:22".to_owned(),
            "--net-rule".to_owned(),
            "ingress:allow:[2001:db8::/32]:tcp:8000-8080".to_owned(),
            "--net-rule".to_owned(),
            "egress:deny:169.254.169.254/32".to_owned(),
        ];
        let (flags, _) = parse_create_flags(&mut globals, &args, false).expect("parse tap flags");
        let policy = flags.build_policy();
        assert_eq!(policy.network.mode, NetworkMode::Tap);
        assert_eq!(policy.network.default_egress, NetworkAction::Deny);
        assert_eq!(policy.network.rules.len(), 3);
        assert_eq!(policy.network.rules[0].cidr, "140.82.112.0/20");
        assert_eq!(policy.network.rules[0].port_start, 22);
        assert_eq!(policy.network.rules[1].cidr, "2001:db8::/32");
        assert_eq!(policy.network.rules[1].port_start, 8000);
        assert_eq!(policy.network.rules[1].port_end, 8080);
        assert_eq!(policy.network.rules[2].action, NetworkAction::Deny);
        assert!(parse_net_rule_flag("egress:allow:bad-cidr:tcp:22").is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parses_exec_stream_detach_kill_and_archive_flags() {
        let mut globals = GlobalOpts::from_env();
        let exec_stream = parse_exec_args(
            &mut globals,
            &[
                "sb-1".to_owned(),
                "--stream".to_owned(),
                "--cwd".to_owned(),
                "/workspace".to_owned(),
                "-e".to_owned(),
                "FOO=bar".to_owned(),
                "--".to_owned(),
                "pytest".to_owned(),
                "-q".to_owned(),
            ],
        )
        .expect("parse exec --stream");
        assert_eq!(exec_stream.sandbox_id, "sb-1");
        assert!(exec_stream.stream);
        assert!(!exec_stream.detach);
        assert_eq!(exec_stream.cwd.as_deref(), Some("/workspace"));
        assert_eq!(
            exec_stream.env_vars.get("FOO").map(String::as_str),
            Some("bar")
        );
        assert_eq!(
            exec_stream.command,
            vec!["pytest".to_owned(), "-q".to_owned()]
        );

        let exec_detach = parse_exec_args(
            &mut globals,
            &[
                "sb-1".to_owned(),
                "--detach".to_owned(),
                "--".to_owned(),
                "sleep".to_owned(),
                "30".to_owned(),
            ],
        )
        .expect("parse exec --detach");
        assert!(exec_detach.detach);
        assert!(!exec_detach.stream);

        assert!(
            parse_exec_args(
                &mut globals,
                &[
                    "sb-1".to_owned(),
                    "--stream".to_owned(),
                    "--detach".to_owned(),
                    "--".to_owned(),
                    "true".to_owned(),
                ],
            )
            .is_err()
        );

        let kill_default = parse_kill_args(&mut globals, &["op-123".to_owned()]).expect("kill");
        assert_eq!(kill_default.operation_id, "op-123");
        assert_eq!(kill_default.signal, ExecSignal::Terminate);

        let kill_sig = parse_kill_args(
            &mut globals,
            &[
                "op-456".to_owned(),
                "--signal".to_owned(),
                "SIGKILL".to_owned(),
                "--wait-ms".to_owned(),
                "2000".to_owned(),
            ],
        )
        .expect("kill SIGKILL");
        assert_eq!(kill_sig.signal, ExecSignal::Kill);
        assert_eq!(kill_sig.wait_ms, 2000);
        assert!(
            parse_kill_args(
                &mut globals,
                &[
                    "op-456".to_owned(),
                    "--signal".to_owned(),
                    "SIGBOGUS".to_owned()
                ]
            )
            .is_err()
        );

        let upload = parse_archive_args(
            &mut globals,
            &[
                "upload".to_owned(),
                "sb-1".to_owned(),
                "./src".to_owned(),
                "/workspace".to_owned(),
                "--create-parents".to_owned(),
                "--max-bytes".to_owned(),
                "4096".to_owned(),
            ],
        )
        .expect("archive upload");
        assert_eq!(
            upload,
            ArchiveCmdArgs::Upload {
                sandbox_id: "sb-1".to_owned(),
                local_path: PathBuf::from("./src"),
                remote_dir: "/workspace".to_owned(),
                create_parents: true,
                max_bytes: Some(4096),
                raw: false,
            }
        );

        let download = parse_archive_args(
            &mut globals,
            &[
                "download".to_owned(),
                "sb-1".to_owned(),
                "/workspace".to_owned(),
                "./out.tar".to_owned(),
            ],
        )
        .expect("archive download");
        assert_eq!(
            download,
            ArchiveCmdArgs::Download {
                sandbox_id: "sb-1".to_owned(),
                remote_path: "/workspace".to_owned(),
                local_dest: PathBuf::from("./out.tar"),
                max_bytes: None,
                raw: false,
            }
        );
    }

    #[test]
    fn local_tar_round_trip_and_zip_slip_rejection() {
        let base = env::temp_dir().join(format!(
            "mabox-cli-tar-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        fs::create_dir_all(src_dir.join("nested")).expect("mkdir");
        fs::write(src_dir.join("nested/hello.txt"), b"hello tar").expect("write");

        let tar_bytes = build_local_tar(&src_dir, false).expect("build tar");
        let extracted = extract_tar_safely(&tar_bytes, &dst_dir).expect("extract tar");
        assert!(extracted >= 2);
        assert_eq!(
            fs::read(dst_dir.join("nested/hello.txt")).expect("read"),
            b"hello tar"
        );

        // Craft a raw Zip-Slip tar header with `../escape.txt` and ensure rejection.
        let mut evil_buf = Vec::new();
        {
            let mut header = tar::Header::new_gnu();
            let path_bytes = b"../escape.txt";
            header.as_gnu_mut().expect("gnu").name[..path_bytes.len()].copy_from_slice(path_bytes);
            header.set_size(4);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            evil_buf.extend_from_slice(header.as_bytes());
            evil_buf.extend_from_slice(b"evil");
            evil_buf.resize(evil_buf.len() + (512 - 4), 0);
            evil_buf.resize(evil_buf.len() + 1024, 0);
        }
        let err = extract_tar_safely(&evil_buf, &dst_dir).expect_err("must reject Zip-Slip");
        assert!(
            err.contains("Zip-Slip") || err.contains("unsafe"),
            "got {err}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_parses_labels_ps_filters_and_ops_flags() {
        let mut globals = GlobalOpts {
            endpoint: "http://127.0.0.1:8080".to_owned(),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        let (create_flags, _) = parse_create_flags(
            &mut globals,
            &[
                "--label".to_owned(),
                "env=prod".to_owned(),
                "-l".to_owned(),
                "team=infra".to_owned(),
            ],
            false,
        )
        .expect("parse create labels");
        assert_eq!(
            create_flags.labels.get("env").map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            create_flags.labels.get("team").map(String::as_str),
            Some("infra")
        );
        let policy = create_flags.build_policy();
        assert_eq!(policy.labels.get("env").map(String::as_str), Some("prod"));

        let ps_flags = parse_ps_flags(
            &mut globals,
            &[
                "--status".to_owned(),
                "running".to_owned(),
                "--node".to_owned(),
                "kvm-1".to_owned(),
                "--label".to_owned(),
                "env=prod".to_owned(),
                "--limit".to_owned(),
                "25".to_owned(),
                "--cursor".to_owned(),
                "cur-1".to_owned(),
            ],
        )
        .expect("parse ps flags");
        assert_eq!(ps_flags.status.as_deref(), Some("running"));
        assert_eq!(ps_flags.node.as_deref(), Some("kvm-1"));
        assert_eq!(ps_flags.limit, Some(25));
        let ps_query = build_sandboxes_query(&globals, &ps_flags, ps_flags.cursor.as_deref());
        assert!(ps_query.starts_with("/v1/sandboxes?"));
        assert!(ps_query.contains("tenant=acme"));
        assert!(ps_query.contains("status=running"));
        assert!(ps_query.contains("node=kvm-1"));
        assert!(ps_query.contains("label=env%3Dprod"));
        assert!(ps_query.contains("limit=25"));
        assert!(ps_query.contains("cursor=cur-1"));

        let ops_flags = parse_ops_flags(
            &mut globals,
            &[
                "--sandbox".to_owned(),
                "sb-9".to_owned(),
                "--kind".to_owned(),
                "exec".to_owned(),
                "--phase".to_owned(),
                "succeeded".to_owned(),
                "--limit".to_owned(),
                "10".to_owned(),
                "--all".to_owned(),
            ],
        )
        .expect("parse ops flags");
        assert!(ops_flags.all_pages);
        let ops_query = build_operations_query(&globals, &ops_flags, None);
        assert!(ops_query.starts_with("/v1/operations?"));
        assert!(ops_query.contains("sandbox=sb-9"));
        assert!(ops_query.contains("kind=exec"));
        assert!(ops_query.contains("phase=succeeded"));
        assert!(ops_query.contains("limit=10"));
    }

    #[test]
    fn parses_pool_and_auto_apple_flags() {
        let mut globals = GlobalOpts::from_env();
        let (create_flags, _) = parse_create_flags(
            &mut globals,
            &[
                "--pool".to_owned(),
                "macos-arm64".to_owned(),
                "--image".to_owned(),
                "macos".to_owned(),
            ],
            false,
        )
        .expect("parse create pool flags");
        assert_eq!(create_flags.pool.as_deref(), Some("macos-arm64"));
        assert_eq!(create_flags.image_ref, "macos");
        assert_eq!(create_flags.build_policy().pool, "macos-arm64");

        let exec_args = parse_exec_args(
            &mut globals,
            &[
                "sb-linux-1".to_owned(),
                "--auto-apple".to_owned(),
                "--macos-pool".to_owned(),
                "mac-baremetal".to_owned(),
                "--macos-image".to_owned(),
                "macos://xcode-16".to_owned(),
                "--workspace".to_owned(),
                "/workspace".to_owned(),
                "--macos-workspace".to_owned(),
                "/Users/ci/work".to_owned(),
                "--".to_owned(),
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "pnpm test && xcodebuild -version".to_owned(),
            ],
        )
        .expect("parse exec auto-apple args");
        assert!(exec_args.auto_apple.enabled);
        assert_eq!(exec_args.auto_apple.macos_pool, "mac-baremetal");
        assert_eq!(exec_args.auto_apple.macos_image_ref, "macos://xcode-16");
        assert_eq!(
            exec_args.auto_apple.workspace_dir.as_deref(),
            Some("/workspace")
        );
        assert_eq!(
            exec_args.auto_apple.macos_workspace_dir.as_deref(),
            Some("/Users/ci/work")
        );

        assert!(
            parse_exec_args(
                &mut globals,
                &[
                    "sb-linux-1".to_owned(),
                    "--auto-apple".to_owned(),
                    "--detach".to_owned(),
                    "--".to_owned(),
                    "echo".to_owned(),
                    "hi".to_owned(),
                ],
            )
            .is_err()
        );
    }

    #[test]
    fn parses_service_deploy_and_traffic_flags() {
        let mut globals = GlobalOpts::from_env();
        let parsed = parse_service_deploy_args(
            &mut globals,
            &[
                "payments".to_owned(),
                "--template".to_owned(),
                "tpl-pay".to_owned(),
                "--revision".to_owned(),
                "rev-2".to_owned(),
                "--port".to_owned(),
                "9000".to_owned(),
                "--domain".to_owned(),
                "pay.example.com".to_owned(),
                "--isolation".to_owned(),
                "user_kernel".to_owned(),
                "--min-replicas".to_owned(),
                "1".to_owned(),
                "--max-replicas".to_owned(),
                "8".to_owned(),
                "--target-concurrency".to_owned(),
                "25".to_owned(),
                "--hard-concurrency".to_owned(),
                "50".to_owned(),
                "--gpu".to_owned(),
                "1".to_owned(),
            ],
        )
        .expect("parse service deploy");
        assert_eq!(parsed.service_id, "payments");
        assert_eq!(parsed.template_id.as_deref(), Some("tpl-pay"));
        assert_eq!(parsed.revision_id, "rev-2");
        assert_eq!(parsed.port, 9000);
        assert_eq!(parsed.domains, vec!["pay.example.com"]);
        assert_eq!(parsed.isolation_min_class, "user_kernel");
        assert_eq!(parsed.gpu_count, 1);
        assert_eq!(parsed.target_concurrency, 25);
        assert_eq!(parsed.hard_concurrency, 50);

        let splits = parse_traffic_splits(&["rev-1=75".to_owned(), "rev-2=25".to_owned()])
            .expect("valid split");
        assert_eq!(
            splits,
            vec![("rev-1".to_owned(), 75), ("rev-2".to_owned(), 25)]
        );
        assert!(parse_traffic_splits(&["rev-1=60".to_owned(), "rev-2=20".to_owned()]).is_err());
    }

    #[test]
    fn parse_create_flags_supports_ephemeral_and_checkpoint_durability() {
        let mut globals = GlobalOpts::from_env();
        let (ephemeral_flags, _) = parse_create_flags(
            &mut globals,
            &[
                "--profile".to_owned(),
                "rl".to_owned(),
                "--ephemeral".to_owned(),
            ],
            false,
        )
        .expect("parse ephemeral flags");
        let policy = ephemeral_flags.build_policy();
        assert_eq!(policy.profile.as_deref(), Some("rl"));
        assert!(policy.ephemeral);
        assert_eq!(
            policy.checkpoint_durability,
            CheckpointDurability::LocalOnly
        );

        let (local_only_flags, _) = parse_create_flags(
            &mut globals,
            &[
                "--checkpoint-durability".to_owned(),
                "local_only".to_owned(),
            ],
            false,
        )
        .expect("parse local_only flags");
        let local_policy = local_only_flags.build_policy();
        assert!(!local_policy.ephemeral);
        assert_eq!(
            local_policy.checkpoint_durability,
            CheckpointDurability::LocalOnly
        );

        assert!(
            parse_create_flags(
                &mut globals,
                &["--checkpoint-durability".to_owned(), "invalid".to_owned()],
                false,
            )
            .is_err()
        );

        let (iso_flags, _) = parse_create_flags(
            &mut globals,
            &["--isolation".to_owned(), "user_kernel".to_owned()],
            false,
        )
        .expect("parse --isolation user_kernel");
        assert_eq!(
            iso_flags.build_policy().isolation.min_class,
            IsolationClass::UserKernel
        );
        let (crun_flags, _) = parse_create_flags(
            &mut globals,
            &["--isolation".to_owned(), "container".to_owned()],
            false,
        )
        .expect("parse --isolation container");
        assert_eq!(
            crun_flags.build_policy().isolation.min_class,
            IsolationClass::Container
        );
        assert!(
            parse_create_flags(
                &mut globals,
                &["--isolation".to_owned(), "bogus-tier".to_owned()],
                false,
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_tar_safely_rejects_symlink_ancestor_before_creating_dirs() {
        use std::os::unix::fs::symlink;

        let base = env::temp_dir().join(format!(
            "mabox-cli-tar-ancestor-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let outside = base.join("outside");
        let dest = base.join("dest");
        fs::create_dir_all(&outside).expect("create outside");
        fs::create_dir_all(&dest).expect("create dest");
        symlink(&outside, dest.join("escape")).expect("create escaping symlink");

        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(4);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "escape/nested/pwn.txt", &b"evil"[..])
                .expect("append");
            builder.finish().expect("finish");
        }

        let err = extract_tar_safely(&tar_bytes, &dest).expect_err("must reject symlink ancestor");
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert!(
            !outside.join("nested").exists(),
            "must not create any directories outside dest before rejecting symlink"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn verify_attestation_cli_succeeds_offline_and_online_and_rejects_tamper() {
        let dir = env::temp_dir().join(format!(
            "mabox-cli-verify-attest-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");

        let signer = mabox_control::AttestationSigner::generate_ephemeral("node-cli-1", 1_000)
            .expect("signer");
        let receipt = signer
            .sign_payload(mabox_control::ExecutionAttestationPayload {
                schema_version: mabox_control::ATTESTATION_SCHEMA_VERSION,
                kind: mabox_control::AttestationKind::Exec,
                tenant: "acme".to_owned(),
                sandbox_id: "sb-cli-1".to_owned(),
                node_id: "node-cli-1".to_owned(),
                isolation_class: "micro_vm".to_owned(),
                template_digest: Some("cas:tmpl".to_owned()),
                harness_digest: None,
                input_checkpoint_id: None,
                output_checkpoint_id: None,
                command_digest: Some(mabox_control::compute_command_digest(
                    "echo",
                    &["ok".to_owned()],
                    Some("/"),
                )),
                exit_code: Some(0),
                oom_killed: false,
                egress_hosts_observed: vec!["api.github.com".to_owned()],
                started_at_unix_ms: 1_000,
                finished_at_unix_ms: 1_100,
            })
            .expect("sign");

        let mut key_set = mabox_control::AttestationKeySet::default();
        key_set.upsert(signer.public_key());

        let receipt_path = dir.join("receipt.json");
        let wrapped_path = dir.join("wrapped.json");
        let tampered_path = dir.join("tampered.json");
        let keys_path = dir.join("keys.json");
        let empty_keys_path = dir.join("empty-keys.json");

        fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
        fs::write(
            &wrapped_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "operation_id": "op-1",
                "phase": "Succeeded",
                "result": { "attestation": &receipt }
            }))
            .unwrap(),
        )
        .unwrap();
        let mut tampered = receipt.clone();
        tampered.payload.exit_code = Some(1);
        fs::write(
            &tampered_path,
            serde_json::to_vec_pretty(&tampered).unwrap(),
        )
        .unwrap();
        fs::write(&keys_path, serde_json::to_vec_pretty(&key_set).unwrap()).unwrap();
        fs::write(
            &empty_keys_path,
            serde_json::to_vec_pretty(&mabox_control::AttestationKeySet::default()).unwrap(),
        )
        .unwrap();

        let mut globals = GlobalOpts::from_env();

        // 1. Offline verification with raw SignedExecutionAttestation succeeds (exit 0).
        let ok_code = cmd_verify_attestation(
            &mut globals,
            &[
                "--file".to_owned(),
                receipt_path.display().to_string(),
                "--keys-file".to_owned(),
                keys_path.display().to_string(),
            ],
        )
        .await
        .expect("offline verify");
        assert_eq!(ok_code, ExitCode::SUCCESS);

        // 2. Offline verification with wrapped API exec response succeeds (exit 0).
        let wrapped_code = cmd_verify_attestation(
            &mut globals,
            &[
                "--file".to_owned(),
                wrapped_path.display().to_string(),
                "--keys-file".to_owned(),
                keys_path.display().to_string(),
                "--json".to_owned(),
            ],
        )
        .await
        .expect("wrapped offline verify");
        assert_eq!(wrapped_code, ExitCode::SUCCESS);

        // 3. Tampered receipt fails deterministically (exit 1).
        let bad_code = cmd_verify_attestation(
            &mut globals,
            &[
                "--file".to_owned(),
                tampered_path.display().to_string(),
                "--keys-file".to_owned(),
                keys_path.display().to_string(),
            ],
        )
        .await
        .expect("tampered verify");
        assert_eq!(bad_code, ExitCode::from(1));

        // 4. Unknown key_id fails deterministically (exit 1).
        let unknown_code = cmd_verify_attestation(
            &mut globals,
            &[
                "--file".to_owned(),
                receipt_path.display().to_string(),
                "--keys-file".to_owned(),
                empty_keys_path.display().to_string(),
            ],
        )
        .await
        .expect("unknown key verify");
        assert_eq!(unknown_code, ExitCode::from(1));

        // 5. Online verification via `--endpoint` against a live ControlServer succeeds (exit 0).
        let db_path = dir.join("control.db");
        let server = std::sync::Arc::new(
            mabox_control::http_server::ControlServer::open_local_sqlite(&db_path)
                .expect("open local sqlite control server"),
        );
        server.register_attestation_public_key(signer.public_key());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test control server");
        let addr = listener.local_addr().expect("local addr");
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let serve_task = tokio::spawn(async move {
            let _ = mabox_control::http_server::serve_on_listener_with_shutdown(
                server,
                listener,
                shutdown_rx,
            )
            .await;
        });

        let online_code = cmd_verify_attestation(
            &mut globals,
            &[
                "--file".to_owned(),
                receipt_path.display().to_string(),
                "--endpoint".to_owned(),
                format!("http://{addr}"),
            ],
        )
        .await
        .expect("online verify");
        assert_eq!(online_code, ExitCode::SUCCESS);

        let _ = shutdown_tx.send(true);
        let _ = serve_task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_promote_args_covers_isolate_service_canary_manifest_and_validation() {
        let mut globals = GlobalOpts::from_env();
        let isolate = parse_promote_args(
            &mut globals,
            &[
                "sb-web-1".to_owned(),
                "--service".to_owned(),
                "shop-edge".to_owned(),
                "--mode".to_owned(),
                "isolate".to_owned(),
                "--canary".to_owned(),
                "15".to_owned(),
                "--manifest".to_owned(),
                ".mabox/output/manifest.json".to_owned(),
                "--min-isolation".to_owned(),
                "micro_vm".to_owned(),
                "--require-live-smoke".to_owned(),
            ],
        )
        .expect("parse isolate promote args");
        assert_eq!(isolate.sandbox_id, "sb-web-1");
        assert_eq!(isolate.service_id, "shop-edge");
        assert_eq!(isolate.mode, "isolate");
        assert_eq!(isolate.canary_percent, Some(15));
        assert_eq!(
            isolate.manifest_path.as_deref(),
            Some(".mabox/output/manifest.json")
        );
        assert_eq!(isolate.min_isolation.as_deref(), Some("micro_vm"));
        assert!(isolate.require_live_smoke);

        let svc = parse_promote_args(
            &mut globals,
            &[
                "sb-ml-1".to_owned(),
                "-s".to_owned(),
                "ml-api".to_owned(),
                "--mode".to_owned(),
                "service".to_owned(),
                "--checkpoint".to_owned(),
                "cp-prod-1".to_owned(),
                "--min-replicas".to_owned(),
                "0".to_owned(),
            ],
        )
        .expect("parse service promote args");
        assert_eq!(svc.mode, "service");
        assert_eq!(svc.checkpoint_id.as_deref(), Some("cp-prod-1"));
        assert_eq!(svc.min_replicas, Some(0));

        // Reject invalid canary > 100, traversal manifest, invalid mode, or missing --service.
        assert!(
            parse_promote_args(
                &mut globals,
                &[
                    "sb-1".to_owned(),
                    "--service".to_owned(),
                    "app".to_owned(),
                    "--canary".to_owned(),
                    "101".to_owned(),
                ],
            )
            .is_err()
        );
        assert!(
            parse_promote_args(
                &mut globals,
                &[
                    "sb-1".to_owned(),
                    "--service".to_owned(),
                    "app".to_owned(),
                    "--manifest".to_owned(),
                    "../escape.json".to_owned(),
                ],
            )
            .is_err()
        );
        assert!(
            parse_promote_args(
                &mut globals,
                &[
                    "sb-1".to_owned(),
                    "--service".to_owned(),
                    "app".to_owned(),
                    "--mode".to_owned(),
                    "invalid".to_owned(),
                ],
            )
            .is_err()
        );
        assert!(parse_promote_args(&mut globals, &["sb-1".to_owned()]).is_err());
    }

    #[test]
    fn template_build_copy_spills_large_files_to_blob_uploads() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-cli-copy-spill-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let small = dir.join("small.txt");
        let large = dir.join("large.bin");
        std::fs::write(&small, b"hello").expect("write small");
        std::fs::write(&large, vec![0x42_u8; 96 * 1024]).expect("write large");

        let mut globals = GlobalOpts {
            endpoint: "http://127.0.0.1:8080".to_owned(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        let parsed = parse_template_build_args(
            &mut globals,
            &[
                "big-copy-tmpl".to_owned(),
                "--from".to_owned(),
                "alpine:3.20".to_owned(),
                "--copy".to_owned(),
                format!("{}:/tmp/small.txt", small.display()),
                "--copy".to_owned(),
                format!("{}:/tmp/large.bin", large.display()),
            ],
        )
        .expect("parse template build args");

        assert_eq!(parsed.spec.steps.len(), 2);
        match &parsed.spec.steps[0] {
            TemplateBuildStep::Copy {
                dest,
                content_base64,
                content_blob_ref,
                ..
            } => {
                assert_eq!(dest, "/tmp/small.txt");
                assert_ne!(content_base64, "");
                assert!(content_blob_ref.is_none());
            }
            other => panic!("expected inline Copy step, got {other:?}"),
        }
        match &parsed.spec.steps[1] {
            TemplateBuildStep::Copy {
                dest,
                content_base64,
                content_blob_ref,
                ..
            } => {
                assert_eq!(dest, "/tmp/large.bin");
                assert_eq!(content_base64, "");
                assert_eq!(content_blob_ref.as_deref(), Some("local-upload://0"));
            }
            other => panic!("expected blob-spilled Copy step, got {other:?}"),
        }
        assert_eq!(parsed.pending_copy_uploads.len(), 1);
        assert_eq!(parsed.pending_copy_uploads[0].1, large);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn closed_loopback_endpoint() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn help_detection_and_new_create_flags_work_across_subcommands() {
        assert!(!args_request_help_before_separator(&[]));
        assert!(args_request_help_before_separator(&["--help".to_owned()]));
        assert!(args_request_help_before_separator(&["-h".to_owned()]));
        assert!(args_request_help_before_separator(&[
            "fork".to_owned(),
            "-h".to_owned()
        ]));
        assert!(args_request_help_before_separator(&[
            "-h".to_owned(),
            "--".to_owned()
        ]));
        assert!(!args_request_help_before_separator(&[
            "foo".to_owned(),
            "bar".to_owned()
        ]));
        // `--help` AFTER `--` belongs to the guest command, never the CLI!
        assert!(!args_request_help_before_separator(&[
            "sb-1".to_owned(),
            "--".to_owned(),
            "ls".to_owned(),
            "--help".to_owned(),
        ]));
        assert!(!args_request_help_before_separator(&[
            "--".to_owned(),
            "-h".to_owned(),
        ]));

        let mut globals = GlobalOpts {
            endpoint: "http://127.0.0.1:8080".to_owned(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        let (flags, _) = parse_create_flags(
            &mut globals,
            &["--pids-limit".to_owned(), "2048".to_owned()],
            false,
        )
        .expect("parse create flags");
        let policy = flags.build_policy();
        assert_eq!(policy.pids_limit, Some(2048));

        let zero_err = parse_create_flags(
            &mut globals,
            &["--pids-limit".to_owned(), "0".to_owned()],
            false,
        )
        .expect_err("--pids-limit 0 must be rejected");
        assert!(zero_err.contains("pids-limit"), "got: {zero_err}");
    }

    #[test]
    fn version_help_and_doctor_formatters_cover_all_branches() {
        assert!(MAIN_HELP.contains("--version"));
        assert!(MAIN_HELP.contains("pipe"));
        assert!(MAIN_HELP.contains("duck"));

        assert!(version_wants_json(true, &[]));
        assert!(version_wants_json(false, &["--json".to_owned()]));
        assert!(!version_wants_json(false, &[]));
        assert!(!version_wants_json(false, &["--other".to_owned()]));

        let plain = format_version(false).expect("plain version");
        assert_eq!(plain, format!("mabox {}", env!("CARGO_PKG_VERSION")));
        let rendered_json = format_version(true).expect("json version");
        let parsed: Value = serde_json::from_str(&rendered_json).expect("valid version json");
        assert_eq!(parsed["name"], "mabox");
        assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));

        let run_help = format_create_or_run_help("run");
        assert!(run_help.starts_with("Usage: mabox run [OPTIONS] -- <CMD...>"));
        assert!(!run_help.contains("Create, assign, and wait"));
        let create_help = format_create_or_run_help("create");
        assert!(create_help.starts_with("Usage: mabox create [OPTIONS]"));
        assert!(create_help.contains("Create, assign, and wait"));
        let up_help = format_create_or_run_help("up");
        assert!(up_help.starts_with("Usage: mabox up [OPTIONS]"));

        let ready_gvisor = mabox_node::GVisorCapabilities {
            supported: true,
            available: true,
            binary: Some(PathBuf::from("/usr/bin/runsc")),
            version: Some("2025.01".to_owned()),
            nvproxy_available: true,
            ..mabox_node::GVisorCapabilities::default()
        };
        let ready_text = format_gvisor_doctor_status("linux", &ready_gvisor, true);
        assert!(
            ready_text.contains("ready (version=2025.01 binary=/usr/bin/runsc")
                && ready_text.contains("mkfs_erofs=true nvproxy=true"),
            "got: {ready_text}"
        );
        let unavail_gvisor = mabox_node::GVisorCapabilities::default();
        let linux_unavail = format_gvisor_doctor_status("linux", &unavail_gvisor, false);
        assert!(
            linux_unavail.contains("setup-worker-gvisor.sh"),
            "linux unavailable gVisor must include install script hint: {linux_unavail}"
        );
        let macos_unavail = format_gvisor_doctor_status("macos", &unavail_gvisor, false);
        assert!(
            !macos_unavail.contains("setup-worker-gvisor.sh")
                && macos_unavail.contains("Linux-only"),
            "non-linux unavailable gVisor must not show linux install script: {macos_unavail}"
        );

        let mut crun_caps = mabox_node::CrunCapabilities::default();
        assert_eq!(
            format_crun_doctor_diagnostics(&crun_caps),
            Vec::<String>::new()
        );
        crun_caps.docker_forward_posture =
            mabox_node::engine_kit::DockerForwardPosture::DropWithoutDockerUserChain;
        let no_du = format_crun_doctor_diagnostics(&crun_caps);
        assert_eq!(no_du.len(), 1);
        assert!(no_du[0].contains("without `DOCKER-USER`"));
        crun_caps.docker_forward_posture =
            mabox_node::engine_kit::DockerForwardPosture::DropNeedsDockerUserPassthrough;
        let with_du = format_crun_doctor_diagnostics(&crun_caps);
        assert_eq!(with_du.len(), 1);
        assert!(with_du[0].contains("DOCKER-USER"));
        crun_caps.docker_forward_posture =
            mabox_node::engine_kit::DockerForwardPosture::DropWithPassthrough;
        assert_eq!(
            format_crun_doctor_diagnostics(&crun_caps),
            Vec::<String>::new()
        );
        crun_caps.userns_default_state_dir_warning =
            Some("ancestor /home/u has mode 0700".to_owned());
        let warn_lines = format_crun_doctor_diagnostics(&crun_caps);
        assert_eq!(warn_lines.len(), 1);
        assert!(warn_lines[0].contains("0700"));

        // Verify cmd_dev rejects unknown runtime (ensuring CLI arg validation executes).
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let bad_dev = rt.block_on(cmd_dev(&[
            "--runtime".to_owned(),
            "nonexistent-rt".to_owned(),
        ]));
        assert!(bad_dev.is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn template_build_copy_thresholds_and_unix_mode_boundaries() {
        assert_eq!(INLINE_TEMPLATE_COPY_MAX_BYTES, 65_536);
        assert_eq!(INLINE_TEMPLATE_COPY_TOTAL_MAX_BYTES, 262_144);

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-cli-copy-bounds-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // Directory as --copy source must fail closed (`!meta.is_file()`).
        let sub_dir = dir.join("subdir");
        std::fs::create_dir_all(&sub_dir).expect("mkdir subdir");
        let mut globals = GlobalOpts {
            endpoint: closed_loopback_endpoint(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        let dir_err = parse_template_build_args(
            &mut globals,
            &[
                "dir-copy".to_owned(),
                "--from".to_owned(),
                "alpine:3.20".to_owned(),
                "--copy".to_owned(),
                format!("{}:/tmp/d", sub_dir.display()),
            ],
        )
        .err()
        .expect("directory --copy source must fail");
        assert!(dir_err.contains("not a regular file"), "got: {dir_err}");

        // Exact 64 KiB boundary x 4 = exact 256 KiB total: all 4 inline; 5th 1-byte file spills.
        let chunk_64k = dir.join("exact64k.bin");
        let tiny_1b = dir.join("tiny.txt");
        let over_64k = dir.join("over64k.bin");
        std::fs::write(&chunk_64k, vec![0x11_u8; 64 * 1024]).expect("write 64k");
        std::fs::write(&tiny_1b, b"x").expect("write 1b");
        std::fs::write(&over_64k, vec![0x22_u8; 64 * 1024 + 1]).expect("write 64k+1");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&chunk_64k, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644");
            std::fs::set_permissions(&tiny_1b, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }

        let mut args = vec![
            "bounds-tmpl".to_owned(),
            "--from".to_owned(),
            "alpine:3.20".to_owned(),
        ];
        for idx in 0..4 {
            args.push("--copy".to_owned());
            args.push(format!("{}:/opt/c{idx}.bin", chunk_64k.display()));
        }
        args.push("--copy".to_owned());
        args.push(format!("{}:/opt/tiny.sh", tiny_1b.display()));

        let parsed = parse_template_build_args(&mut globals, &args).expect("parse 4x64k + 1b");
        assert_eq!(parsed.spec.steps.len(), 5);
        for (idx, step) in parsed.spec.steps.iter().enumerate().take(4) {
            match step {
                TemplateBuildStep::Copy {
                    content_base64,
                    content_blob_ref,
                    mode,
                    ..
                } => {
                    assert!(!content_base64.is_empty(), "step {idx} must be inlined");
                    assert!(content_blob_ref.is_none(), "step {idx} must not spill");
                    #[cfg(unix)]
                    assert_eq!(*mode, None, "0o644 non-executable file must have mode=None");
                }
                other => panic!("expected Copy step at {idx}, got {other:?}"),
            }
        }
        match &parsed.spec.steps[4] {
            TemplateBuildStep::Copy {
                content_base64,
                content_blob_ref,
                mode,
                ..
            } => {
                assert_eq!(content_base64, "");
                assert_eq!(content_blob_ref.as_deref(), Some("local-upload://0"));
                #[cfg(unix)]
                assert_eq!(
                    *mode,
                    Some(0o755),
                    "0o755 executable file must preserve exact 0o755 bits"
                );
            }
            other => panic!("expected spilled Copy step at 4, got {other:?}"),
        }
        assert_eq!(parsed.pending_copy_uploads.len(), 1);

        // Single file of 64 KiB + 1 byte (under 256 KiB total) must still spill.
        let single_over = parse_template_build_args(
            &mut globals,
            &[
                "over64k-tmpl".to_owned(),
                "--from".to_owned(),
                "alpine:3.20".to_owned(),
                "--copy".to_owned(),
                format!("{}:/opt/over.bin", over_64k.display()),
            ],
        )
        .expect("parse 64k+1");
        assert_eq!(single_over.pending_copy_uploads.len(), 1);
        match &single_over.spec.steps[0] {
            TemplateBuildStep::Copy {
                content_blob_ref, ..
            } => assert_eq!(content_blob_ref.as_deref(), Some("local-upload://0")),
            other => panic!("expected spilled Copy step, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cmd_template_build_streams_spilled_copy_blobs_and_submits_resolved_spec() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mabox-cli-tpl-build-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let big = dir.join("big.bin");
        let big_payload = vec![0x5A_u8; 96 * 1024];
        std::fs::write(&big, &big_payload).expect("write big");

        // Invalid args must fail before hitting network.
        let mut bad_globals = GlobalOpts {
            endpoint: closed_loopback_endpoint(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        assert!(
            cmd_template_build(&mut bad_globals, &["--unknown-flag".to_owned()])
                .await
                .is_err()
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen_requests = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
        let seen_clone = Arc::clone(&seen_requests);
        let expected_blob_len = big_payload.len();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok(Ok((mut sock, _))) =
                    tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
                else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 8192];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_secs(2), sock.read(&mut tmp)).await
                    else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                        header_end = Some(pos + 4);
                    }
                    if let Some(body_start) = header_end
                        && buf.len() - body_start >= content_len
                    {
                        break;
                    }
                }
                let Some(body_start) = header_end else {
                    break;
                };
                let first_line = String::from_utf8_lossy(&buf[..body_start])
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                let body = buf[body_start..body_start + content_len].to_vec();
                seen_clone
                    .lock()
                    .expect("lock")
                    .push((first_line.clone(), body));
                let resp_body = if first_line.contains("/v1/templates/blobs") {
                    format!(r#"{{"blob_ref":"blob://deadbeef","size_bytes":{expected_blob_len}}}"#)
                } else {
                    r#"{"status":"ready","version":1,"rootfs_digest":"sha256:abc"}"#.to_owned()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut globals = GlobalOpts {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        cmd_template_build(
            &mut globals,
            &[
                "tpl-blob".to_owned(),
                "--from".to_owned(),
                "alpine:3.20".to_owned(),
                "--copy".to_owned(),
                format!("{}:/opt/big.bin", big.display()),
            ],
        )
        .await
        .expect("cmd_template_build must succeed");

        let recorded = seen_requests.lock().expect("lock").clone();
        server.abort();
        assert_eq!(
            recorded.len(),
            2,
            "expected blob upload + template create POSTs, got {}",
            recorded.len()
        );
        assert!(
            recorded[0].0.starts_with("POST /v1/templates/blobs "),
            "first request must upload blob: {}",
            recorded[0].0
        );
        assert_eq!(recorded[0].1, big_payload);
        assert!(
            recorded[1].0.starts_with("POST /v1/templates"),
            "second request must create template: {}",
            recorded[1].0
        );
        let tpl_req: Value = serde_json::from_slice(&recorded[1].1).expect("parse template JSON");
        assert_eq!(
            tpl_req["spec"]["steps"][0]["content_blob_ref"],
            json!("blob://deadbeef")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn execute_command_streaming_sends_cancel_on_disconnect_and_returns_exit_code() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let stream_req_line = Arc::new(Mutex::new(Option::<String>::None));
        let stream_req_clone = Arc::clone(&stream_req_line);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok(Ok((mut sock, _))) =
                    tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
                else {
                    break;
                };
                let mut buf = [0_u8; 4096];
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await
                else {
                    break;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default().to_owned();
                let resp = if first_line.starts_with("POST /v1/exec") {
                    let body = r#"{"operation_id":"op-stream-42","phase":"Running"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    *stream_req_clone.lock().expect("lock") = Some(first_line);
                    let body = "{\"kind\":\"finished\",\"exit_code\":42}\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client =
            ApiClient::new(&format!("http://127.0.0.1:{}", addr.port()), None).expect("api client");
        let code = execute_command_streaming(
            &client,
            "default",
            "sb-stream",
            &["sh".to_owned(), "-c".to_owned(), "exit 42".to_owned()],
            None,
            BTreeMap::new(),
            Some(2_000),
            false,
        )
        .await
        .expect("execute_command_streaming must return exit code");
        server.abort();

        assert_eq!(code, ExitCode::from(42));
        let path_line = stream_req_line
            .lock()
            .expect("lock")
            .clone()
            .expect("stream endpoint must be requested");
        assert!(
            path_line.contains("cancel_on_disconnect=true"),
            "stream path must pass cancel_on_disconnect=true: {path_line}"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn subcommand_dispatchers_handle_help_and_reject_unknown_subcommands() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let ep = closed_loopback_endpoint();
        let mut globals = GlobalOpts {
            endpoint: ep.clone(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };

        // Top-level dispatch_cli rejects unknown command.
        assert!(
            dispatch_cli(&[
                "--endpoint".to_owned(),
                ep.clone(),
                "nonexistent-cmd".to_owned(),
            ])
            .await
            .is_err()
        );

        // cmd_snapshot: help, subcommand --help, and unknown subcommand rejection.
        assert!(
            cmd_snapshot(&mut globals, &["--help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_snapshot(&mut globals, &["ls".to_owned(), "--help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_snapshot(&mut globals, &["bogus".to_owned()])
                .await
                .is_err()
        );

        // cmd_nodes: help arm, drain arm (usage error vs unknown), and unknown rejection.
        assert!(cmd_nodes(&mut globals, &["help".to_owned()]).await.is_ok());
        assert!(
            cmd_nodes(&mut globals, &["--help".to_owned()])
                .await
                .is_ok()
        );
        let drain_err = cmd_nodes(&mut globals, &["drain".to_owned()])
            .await
            .expect_err("node drain without node id must fail with usage");
        assert!(
            drain_err.contains("usage: mabox node drain"),
            "got: {drain_err}"
        );
        let node_err = cmd_nodes(&mut globals, &["bogus".to_owned()])
            .await
            .expect_err("unknown node subcommand must fail");
        assert!(
            node_err.contains("unknown `node` subcommand"),
            "got: {node_err}"
        );

        // cmd_release, cmd_rollout, cmd_template, cmd_service, cmd_key.
        assert!(
            cmd_release(&mut globals, &["help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_release(&mut globals, &["bogus".to_owned()])
                .await
                .is_err()
        );

        assert!(
            cmd_rollout(&mut globals, &["help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_rollout(&mut globals, &["bogus".to_owned()])
                .await
                .is_err()
        );

        assert!(
            cmd_template(&mut globals, &["--help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_template(&mut globals, &["build".to_owned(), "--help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_template(&mut globals, &["bogus".to_owned()])
                .await
                .is_err()
        );

        assert!(
            cmd_service(&mut globals, &["--help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_service(&mut globals, &["deploy".to_owned(), "--help".to_owned()])
                .await
                .is_ok()
        );
        assert!(
            cmd_service(&mut globals, &["bogus".to_owned()])
                .await
                .is_err()
        );

        assert!(cmd_key(&mut globals, &["--help".to_owned()]).await.is_ok());
        assert!(
            cmd_key(&mut globals, &["create".to_owned(), "--help".to_owned()])
                .await
                .is_ok()
        );
        assert!(cmd_key(&mut globals, &["bogus".to_owned()]).await.is_err());

        // cmd_pipe: unknown flag rejection + LinuxNamespace missing-rootfs check + WSL arg builder.
        assert!(
            cmd_pipe(&mut globals, &["--unknown-flag".to_owned()])
                .await
                .is_err()
        );
        assert_eq!(
            build_wsl_pipe_args(
                Some("Ubuntu-24.04"),
                Some("/repo"),
                "sh",
                &["-c".to_owned(), "echo hi".to_owned()],
            ),
            vec![
                "-d",
                "Ubuntu-24.04",
                "--cd",
                "/repo",
                "--",
                "sh",
                "-c",
                "echo hi"
            ]
        );
        assert_eq!(
            build_wsl_pipe_args(Some("   "), None, "sh", &[]),
            vec!["--", "sh"]
        );
        assert_eq!(build_wsl_pipe_args(None, None, "sh", &[]), vec!["--", "sh"]);

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let state_dir =
            std::env::temp_dir().join(format!("mabox-cli-pipe-lns-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&state_dir).expect("mkdir state_dir");
        let meta = crate::dev_server::LocalNodeMetadata {
            node_id: "local-lns-node".to_owned(),
            runtime: RuntimeBackendKind::LinuxNamespace,
            endpoint: "http://127.0.0.1:0".to_owned(),
            store: LocalStoreKind::Sqlite,
            container_engine: None,
            runtime_bin: None,
        };
        std::fs::write(
            state_dir.join("local-node.json"),
            serde_json::to_vec(&meta).expect("serialize meta"),
        )
        .expect("write local-node.json");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
            else {
                return;
            };
            let mut buf = [0_u8; 2048];
            let _ = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
            let body = r#"{"observed":"Running","assigned_node":"local-lns-node"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let mut pipe_globals = GlobalOpts {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        let pipe_err = cmd_pipe(
            &mut pipe_globals,
            &[
                "sb-missing-rootfs".to_owned(),
                "--state-dir".to_owned(),
                state_dir.display().to_string(),
                "--".to_owned(),
                "/bin/true".to_owned(),
            ],
        )
        .await
        .expect_err("missing linux-ns rootfs must return Err");
        server.abort();
        assert!(
            pipe_err.contains("linux-ns sandbox rootfs not found"),
            "expected missing rootfs error, got: {pipe_err}"
        );
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[tokio::test]
    async fn cli_version_and_subcommand_help_succeed_with_zero_exit() {
        let ep = closed_loopback_endpoint();
        for invocation in [
            vec!["--version"],
            vec!["-V"],
            vec!["version"],
            vec!["--json", "version"],
            vec!["version", "--json"],
            vec!["doctor", "--help"],
            vec!["create", "--help"],
            vec!["run", "--help"],
            vec!["exec", "--help"],
            vec!["template", "build", "--help"],
            vec!["wt", "fork", "--help"],
            vec!["wt", "pipe", "--help"],
            vec!["wt", "exec", "--help"],
            vec!["duck", "--duck-endpoint", &ep, "query", "--help"],
            vec!["git", "--git-endpoint", &ep, "mirror", "ls", "--help"],
            vec!["snapshot", "ls", "--help"],
            vec!["node", "drain", "--help"],
            vec!["release", "ls", "--help"],
            vec!["rollout", "status", "--help"],
            vec!["service", "deploy", "--help"],
            vec!["key", "create", "--help"],
        ] {
            let mut owned = vec!["--endpoint".to_owned(), ep.clone()];
            owned.extend(invocation.iter().map(|s| (*s).to_owned()));
            let code = dispatch_cli(&owned)
                .await
                .unwrap_or_else(|e| panic!("invocation {invocation:?} failed: {e}"));
            assert_eq!(code, ExitCode::SUCCESS, "invocation {invocation:?}");
        }
    }

    #[test]
    fn resolve_crun_install_target_and_fallback_note_cover_overrides_and_defaults() {
        let (url, sha) =
            resolve_crun_install_target("x86_64", None, None).expect("pinned x86_64 target");
        assert!(url.contains(PINNED_CRUN_VERSION));
        assert_eq!(sha.as_deref(), pinned_crun_sha256("x86_64"));

        let (custom_url, custom_sha) =
            resolve_crun_install_target("x86_64", Some("https://mirror.example/crun"), None)
                .expect("custom url without sha");
        assert_eq!(custom_url, "https://mirror.example/crun");
        assert_eq!(
            custom_sha, None,
            "custom --url without --sha256 must not inherit pinned upstream SHA-256"
        );

        let (both_url, both_sha) = resolve_crun_install_target(
            "x86_64",
            Some("https://mirror.example/crun"),
            Some("deadbeef"),
        )
        .expect("custom url + sha");
        assert_eq!(both_url, "https://mirror.example/crun");
        assert_eq!(both_sha.as_deref(), Some("deadbeef"));

        assert!(resolve_crun_install_target("riscv64", None, None).is_err());

        assert!(crun_init_erofs_fallback_note(false).is_some_and(|s| s.contains("EROFS")));
        assert!(crun_init_erofs_fallback_note(true).is_none());
    }

    #[tokio::test]
    async fn cli_command_entrypoints_reject_unknown_flags_and_init_crun_respects_force() {
        assert!(cmd_init(&["--unknown-flag".to_owned()]).await.is_err());
        assert!(cmd_dev(&["--unknown-flag".to_owned()]).await.is_err());
        let mut globals = GlobalOpts::from_env();
        assert!(
            cmd_shell(&mut globals, &["--unknown-flag".to_owned()])
                .await
                .is_err()
        );

        let dir = env::temp_dir().join(format!("mabox-init-crun-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir init-crun test dir");

        #[cfg(not(target_os = "linux"))]
        {
            assert!(
                init_crun_runtime(&dir, None, None, false).await.is_err(),
                "init_crun_runtime must reject non-Linux hosts"
            );
        }

        #[cfg(target_os = "linux")]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::TcpListener;

            let dest = dir.join("crun");
            fs::write(&dest, b"existing-crun").expect("seed existing crun");
            // Existing binary with force=false must skip network download cleanly.
            init_crun_runtime(&dir, Some("http://127.0.0.1:1/unreachable"), None, false)
                .await
                .expect("existing crun without --force must succeed");
            assert_eq!(fs::read(&dest).expect("read existing"), b"existing-crun");

            // Local HTTP server for force=true overwrite + checksum mismatch rejection.
            let payload = b"#!/bin/sh\necho fresh-crun\n".to_vec();
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind local crun server");
            let addr = listener.local_addr().expect("local addr");
            let server_payload = payload.clone();
            let server = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut stream, _) = listener.accept().await.expect("accept");
                    let mut req_buf = [0_u8; 512];
                    let _ = stream.read(&mut req_buf).await;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        server_payload.len()
                    );
                    stream.write_all(hdr.as_bytes()).await.expect("write hdr");
                    stream.write_all(&server_payload).await.expect("write body");
                }
            });

            let url = format!("http://{addr}/crun");
            init_crun_runtime(&dir, Some(&url), None, true)
                .await
                .expect("force=true must overwrite existing crun binary");
            assert_eq!(fs::read(&dest).expect("read overwritten"), payload);

            fs::remove_file(&dest).expect("remove crun");
            let mismatch = init_crun_runtime(&dir, Some(&url), Some(&"0".repeat(64)), false).await;
            assert!(mismatch.is_err(), "SHA-256 mismatch must fail closed");
            assert!(!dest.exists());

            server.await.expect("server join");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn run_exec_capture_sends_direct_cancel_on_disconnect_and_dedupes_reconnect() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let post_body = Arc::new(Mutex::new(String::new()));
        let stream_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let post_body_srv = Arc::clone(&post_body);
        let stream_lines_srv = Arc::clone(&stream_lines);

        let server = tokio::spawn(async move {
            let mut stream_calls = 0_usize;
            for _ in 0..3 {
                let Ok(Ok((mut sock, _))) =
                    tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
                else {
                    break;
                };
                let mut buf = [0_u8; 4096];
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await
                else {
                    break;
                };
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = req.lines().next().unwrap_or_default().to_owned();
                let resp = if first_line.starts_with("POST /v1/exec") {
                    if let Some((_, b)) = req.split_once("\r\n\r\n") {
                        *post_body_srv.lock().expect("lock") = b.to_owned();
                    }
                    let body = r#"{"operation_id":"op-cap-9","phase":"Running"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    stream_lines_srv.lock().expect("lock").push(first_line);
                    stream_calls += 1;
                    // First stream call returns partial stdout+stderr without finished (simulating wait_ms expiry);
                    // second stream call replays chunk 1 + chunk 2 + finished(7).
                    let body = if stream_calls == 1 {
                        "{\"kind\":\"stdout\",\"data\":[71,79,10]}\n{\"kind\":\"stderr\",\"data\":[69,82,82]}\n"
                    } else {
                        "{\"kind\":\"stdout\",\"data\":[71,79,10]}\n{\"kind\":\"stderr\",\"data\":[69,82,82]}\n{\"kind\":\"finished\",\"exit_code\":7}\n"
                    };
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client =
            ApiClient::new(&format!("http://127.0.0.1:{}", addr.port()), None).expect("api client");
        let (code, stdout, stderr) = run_exec_capture(
            &client,
            "default",
            "sb-wt",
            &["sh".to_owned(), "-c".to_owned(), "echo GO".to_owned()],
            None,
            BTreeMap::new(),
            Some(5_000),
        )
        .await
        .expect("run_exec_capture must succeed");
        server.abort();

        assert_eq!(code, 7);
        assert_eq!(
            stdout, b"GO\n",
            "reconnect must not duplicate stdout chunks"
        );
        assert_eq!(stderr, b"ERR", "reconnect must not duplicate stderr chunks");

        let parsed_post: Value =
            serde_json::from_str(&post_body.lock().expect("lock")).expect("parse post json");
        assert_eq!(parsed_post["wait_ms"], json!(0));
        assert_eq!(parsed_post["direct"], json!(true));

        {
            let streams = stream_lines.lock().expect("lock");
            assert_eq!(streams.len(), 2);
            for line in streams.iter() {
                assert!(
                    line.contains("cancel_on_disconnect=true"),
                    "run_exec_capture stream must pass cancel_on_disconnect=true: {line}"
                );
            }
        }

        // Also verify direct=false omits the `"direct"` field on POST /v1/exec.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.expect("bind 2");
        let addr2 = listener2.local_addr().expect("addr 2");
        let detach_body = Arc::new(Mutex::new(String::new()));
        let detach_body_srv = Arc::clone(&detach_body);
        let server2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.expect("accept 2");
            let mut buf = [0_u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some((_, b)) = req.split_once("\r\n\r\n") {
                *detach_body_srv.lock().expect("lock") = b.to_owned();
            }
            let body = r#"{"operation_id":"op-detach-1","phase":"Queued"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
        let client2 =
            ApiClient::new(&format!("http://127.0.0.1:{}", addr2.port()), None).expect("client 2");
        let _ = submit_exec_request(
            &client2,
            "default",
            "sb-wt",
            &["true".to_owned()],
            None,
            BTreeMap::new(),
            None,
            0,
            false,
        )
        .await
        .expect("submit direct=false");
        server2.await.expect("server2");
        let parsed_detach: Value =
            serde_json::from_str(&detach_body.lock().expect("lock")).expect("parse detach json");
        assert!(parsed_detach.get("direct").is_none());
    }

    #[test]
    fn endpoints_match_and_crun_attach_binary_priority() {
        assert!(endpoints_match(
            "http://127.0.0.1:18199",
            "http://127.0.0.1:18199/"
        ));
        assert!(endpoints_match(
            "http://localhost:18199",
            "http://127.0.0.1:18199"
        ));
        assert!(endpoints_match("ws://127.0.0.1", "http://127.0.0.1:80/"));
        assert!(endpoints_match(
            "https://api.mabox.dev",
            "wss://API.MABOX.DEV:443/"
        ));
        assert!(endpoints_match(
            "http://127.0.0.1:8080/prefix/",
            "http://127.0.0.1:8080/prefix"
        ));
        assert!(!endpoints_match(
            "http://127.0.0.1:8080/a",
            "http://127.0.0.1:8080/b"
        ));
        assert!(endpoints_match("http://[::1]:18199", "http://[::1]:18199/"));
        assert!(endpoints_match("http://[::1]", "http://[::1]:80"));
        assert!(endpoints_match("https://[::1]", "https://[::1]:443"));
        assert!(!endpoints_match(
            "http://127.0.0.1:18200",
            "http://127.0.0.1:18199"
        ));
        assert!(!endpoints_match(
            "http://127.0.0.1:18199",
            "https://127.0.0.1:18199"
        ));
        assert!(!endpoints_match(
            "ftp://example.com:21",
            "http://example.com:21"
        ));
        assert!(!endpoints_match("http:///a", "http:///b"));
        assert!(endpoints_match("plain-endpoint/", "plain-endpoint"));
        assert!(!endpoints_match("plain-a", "plain-b"));

        // 1. MABOX_CRUN_BIN overrides metadata and discovery; empty env falls through.
        assert_eq!(
            resolve_crun_binary_with(Some(PathBuf::from("/env/crun")), Some("/meta/crun"), || {
                Some(PathBuf::from("/disc/crun"))
            },),
            PathBuf::from("/env/crun")
        );
        assert_eq!(
            resolve_crun_binary_with(
                Some(PathBuf::from("")),
                Some("/home/ubuntu/.mabox/artifacts/crun"),
                || Some(PathBuf::from("/disc/crun")),
            ),
            PathBuf::from("/home/ubuntu/.mabox/artifacts/crun")
        );
        // 2. local-node.json runtime_bin overrides discovery; blank meta falls through.
        assert_eq!(
            resolve_crun_binary_with(None, Some("   "), || Some(PathBuf::from("/disc/crun"))),
            PathBuf::from("/disc/crun")
        );
        // 3. Bare "crun" fallback when everything is absent.
        assert_eq!(
            resolve_crun_binary_with(None, None, || None),
            PathBuf::from("crun")
        );
        // Exercise attach wrappers directly so they cannot degrade to empty PathBuf.
        let crun_attached = resolve_crun_binary_for_attach(Some("/meta/crun"));
        assert!(!crun_attached.as_os_str().is_empty());
        if env::var_os("MABOX_CRUN_BIN").is_none() {
            assert_eq!(crun_attached, PathBuf::from("/meta/crun"));
        }
        let runsc_attached = resolve_runsc_binary_for_attach(Some("/meta/runsc"));
        assert!(!runsc_attached.as_os_str().is_empty());
        if env::var_os("MABOX_RUNSC_BIN").is_none() {
            assert_eq!(runsc_attached, PathBuf::from("/meta/runsc"));
        }
    }

    #[test]
    fn runsc_attach_and_privileged_ws_fallback_predicates() {
        // runsc attach priority.
        assert_eq!(
            resolve_runsc_binary_with(Some(PathBuf::from("/env/runsc")), Some("/meta/runsc")),
            PathBuf::from("/env/runsc")
        );
        assert_eq!(
            resolve_runsc_binary_with(Some(PathBuf::from("")), Some("/meta/runsc")),
            PathBuf::from("/meta/runsc")
        );
        assert_eq!(
            resolve_runsc_binary_with(None, Some("   ")),
            PathBuf::from("runsc")
        );
        assert_eq!(
            resolve_runsc_binary_with(None, None),
            PathBuf::from("runsc")
        );

        // Linux euid + privileged state_dir WS fallback predicate.
        assert!(parse_proc_status_euid_is_non_root(
            "Name:\tmabox\nUid:\t1000\t1000\t1000\t1000\n"
        ));
        assert!(!parse_proc_status_euid_is_non_root(
            "Name:\tmabox\nUid:\t0\t0\t0\t0\n"
        ));
        assert!(!parse_proc_status_euid_is_non_root("Name:\tmabox\n"));
        assert!(privileged_state_needs_ws_bridge_with(
            RuntimeBackendKind::Crun,
            true,
            true
        ));
        assert!(privileged_state_needs_ws_bridge_with(
            RuntimeBackendKind::GVisor,
            true,
            true
        ));
        assert!(!privileged_state_needs_ws_bridge_with(
            RuntimeBackendKind::Container,
            true,
            true
        ));
        assert!(!privileged_state_needs_ws_bridge_with(
            RuntimeBackendKind::Crun,
            false,
            true
        ));
        assert!(!privileged_state_needs_ws_bridge_with(
            RuntimeBackendKind::Crun,
            true,
            false
        ));
    }

    #[test]
    fn should_use_direct_local_pipe_evaluates_endpoint_node_and_privilege_guards() {
        let local_dir =
            std::env::temp_dir().join(format!("mabox-pipe-owner-check-{}", std::process::id()));
        let _ = fs::create_dir_all(&local_dir);
        let container_meta = dev_server::LocalNodeMetadata {
            endpoint: "http://127.0.0.1:18199".to_owned(),
            node_id: "local-dev".to_owned(),
            runtime: RuntimeBackendKind::Container,
            store: LocalStoreKind::default(),
            container_engine: Some("docker".to_owned()),
            runtime_bin: None,
        };
        assert!(should_use_direct_local_pipe(
            &container_meta,
            "http://127.0.0.1:18199",
            Some("local-dev"),
            &local_dir,
        ));
        assert!(!should_use_direct_local_pipe(
            &container_meta,
            "http://127.0.0.1:18200",
            Some("local-dev"),
            &local_dir,
        ));
        assert!(!should_use_direct_local_pipe(
            &container_meta,
            "http://127.0.0.1:18199",
            Some("other-node"),
            &local_dir,
        ));
        assert!(!should_use_direct_local_pipe(
            &container_meta,
            "http://127.0.0.1:18199",
            None,
            &local_dir,
        ));

        #[cfg(target_os = "linux")]
        {
            assert!(!direct_privileged_state_needs_ws_bridge(
                RuntimeBackendKind::Container,
                Path::new("/"),
            ));
            let non_root = fs::read_to_string("/proc/self/status")
                .is_ok_and(|s| parse_proc_status_euid_is_non_root(&s));
            if non_root {
                assert!(direct_privileged_state_needs_ws_bridge(
                    RuntimeBackendKind::Crun,
                    Path::new("/"),
                ));
                assert!(!direct_privileged_state_needs_ws_bridge(
                    RuntimeBackendKind::Crun,
                    &local_dir,
                ));
                let crun_meta = dev_server::LocalNodeMetadata {
                    endpoint: "http://127.0.0.1:18199".to_owned(),
                    node_id: "local-dev".to_owned(),
                    runtime: RuntimeBackendKind::Crun,
                    store: LocalStoreKind::default(),
                    container_engine: None,
                    runtime_bin: Some("/usr/bin/crun".to_owned()),
                };
                assert!(should_use_direct_local_pipe(
                    &crun_meta,
                    "http://127.0.0.1:18199",
                    Some("local-dev"),
                    &local_dir,
                ));
                assert!(!should_use_direct_local_pipe(
                    &crun_meta,
                    "http://127.0.0.1:18199",
                    Some("local-dev"),
                    Path::new("/"),
                ));
            }
        }
        let _ = fs::remove_dir_all(&local_dir);
    }

    #[tokio::test]
    async fn cmd_exec_rejects_invalid_arguments() {
        let mut globals = GlobalOpts {
            endpoint: "http://127.0.0.1:1".to_owned(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        let err = cmd_exec(&mut globals, &["--not-a-real-exec-flag".to_owned()])
            .await
            .expect_err("cmd_exec must reject invalid args");
        assert!(!err.is_empty(), "cmd_exec error message must be non-empty");
    }

    #[tokio::test]
    async fn cmd_pipe_falls_back_to_stdio_websocket_when_endpoint_differs_from_default_state() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured_ws_req = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let captured_ws_srv = std::sync::Arc::clone(&captured_ws_req);

        let server = tokio::spawn(async move {
            // Request 1: POST /v1/command (get sandbox) -> Running.
            let (mut sock1, _) = listener.accept().await.expect("accept 1");
            let mut buf = [0_u8; 2048];
            let _ = sock1.read(&mut buf).await;
            let body = r#"{"observed":"Running","assigned_node":"local-dev"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock1.write_all(resp.as_bytes()).await;

            // Request 2: GET /_mabox/agent/sb-ws-fallback/stdio (WebSocket upgrade).
            let (mut sock2, _) = listener.accept().await.expect("accept 2");
            let n = sock2.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            *captured_ws_srv.lock().expect("lock") = req;
            // Reject with 501 JSON so cmd_pipe returns promptly without reading stdin.
            let err_body = r#"{"error":"ws fallback reached"}"#;
            let resp2 = format!(
                "HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            let _ = sock2.write_all(resp2.as_bytes()).await;
        });

        let mut globals = GlobalOpts {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        let err = cmd_pipe(
            &mut globals,
            &[
                "sb-ws-fallback".to_owned(),
                "--cwd".to_owned(),
                "/repo".to_owned(),
                "--".to_owned(),
                "cat".to_owned(),
            ],
        )
        .await
        .expect_err("501 response must propagate error");
        server.await.expect("server join");

        let ws_req = captured_ws_req.lock().expect("lock").clone();
        assert!(
            ws_req.starts_with("GET /_mabox/agent/sb-ws-fallback/stdio?program=cat&cwd=%2Frepo "),
            "expected WS fallback to /_mabox/agent/sb-ws-fallback/stdio, got req={ws_req:?} err={err}"
        );
        assert!(
            ws_req.contains("X-Mabox-Tenant: acme\r\n"),
            "WS fallback must forward X-Mabox-Tenant header: {ws_req:?}"
        );
    }

    #[tokio::test]
    async fn cmd_fork_validates_count_calls_live_fork_rest_and_formats_output_issue_312() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Pure output formatter covers both non-empty `sandboxes` array and single `sandbox` fallback.
        let fanout_lines = format_fork_output(&json!({
            "fork_source": "live",
            "checkpoint_ms": 15,
            "fork_ms": 22,
            "sandboxes": [{"sandbox": "c-0"}, {"sandbox": "c-1"}]
        }));
        assert_eq!(
            fanout_lines,
            vec![
                "c-0  (source=live, checkpoint=15ms, fork=22ms)".to_owned(),
                "c-1  (source=live, checkpoint=15ms, fork=22ms)".to_owned(),
            ]
        );
        let fallback_lines = format_fork_output(&json!({
            "fork_source": "checkpoint",
            "checkpoint_ms": 0,
            "fork_ms": 9,
            "sandboxes": [],
            "sandbox": {"sandbox": "c-solo"}
        }));
        assert_eq!(
            fallback_lines,
            vec!["c-solo  (source=checkpoint, checkpoint=0ms, fork=9ms)".to_owned()]
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let captured_srv = std::sync::Arc::clone(&captured);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let body = if raw.starts_with("POST /v1/sandboxes/") {
                    *captured_srv.lock().expect("lock") = raw;
                    r#"{"fork_source":"live","checkpoint_ms":12,"fork_ms":18,"sandbox":{"sandbox":"c-0"},"sandboxes":[{"sandbox":"c-0"},{"sandbox":"c-1"}]}"#
                } else {
                    r#"{"sandbox":"sb-parent","revision":1,"observed":"Running"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                if !captured_srv.lock().expect("lock").is_empty() {
                    break;
                }
            }
        });

        let mut globals = GlobalOpts {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };

        // `--count 0` must be rejected.
        let zero_err = cmd_fork(
            &mut globals,
            &["sb-parent".to_owned(), "--count".to_owned(), "0".to_owned()],
        )
        .await
        .expect_err("--count 0 must fail");
        assert!(zero_err.contains("--count must be >= 1"));

        // `--count 2` hits POST /v1/sandboxes/sb-parent/fork?tenant=acme with count=2.
        cmd_fork(
            &mut globals,
            &[
                "sb-parent".to_owned(),
                "--count".to_owned(),
                "2".to_owned(),
                "--id".to_owned(),
                "c".to_owned(),
            ],
        )
        .await
        .expect("cmd_fork should succeed");
        server.await.expect("server join");

        let req = captured.lock().expect("lock").clone();
        assert!(
            req.starts_with("POST /v1/sandboxes/sb-parent/fork?tenant=acme "),
            "unexpected request: {req}"
        );
        assert!(req.contains("\"count\":2"), "missing count=2: {req}");
        assert!(
            req.contains("\"child_sandbox\":\"c\""),
            "missing child_sandbox: {req}"
        );
    }

    #[tokio::test]
    async fn cmd_port_forward_requires_sandbox_and_port_mapping() {
        let mut globals = GlobalOpts::from_env();
        let err = cmd_port_forward(&mut globals, &[])
            .await
            .expect_err("missing sandbox arg must fail");
        assert!(err.contains("mabox port-forward"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn volume_mount_flag_duration_and_create_policy_flags_are_strict() {
        // parse_volume_mount_flag
        let rw = parse_volume_mount_flag("pgdata:/var/lib/postgresql/data", 2).expect("rw vol");
        assert_eq!(rw.name, "vol-2");
        assert_eq!(rw.source, "pgdata");
        assert_eq!(rw.mount_path, "/var/lib/postgresql/data");
        assert!(!rw.read_only);
        assert_eq!(rw.kind, MountKind::Volume);
        assert_eq!(rw.write_mode, MountWriteMode::ReadWrite);
        let vcfg = rw.volume.as_ref().expect("vol cfg");
        assert_eq!(vcfg.volume_id, "pgdata");
        assert_eq!(vcfg.size_mib, mabox_control::DEFAULT_VOLUME_SIZE_MIB);

        let ro = parse_volume_mount_flag("data:/mnt/data::rw:ro:size=256", 0).expect("ro vol");
        assert!(ro.read_only);
        assert_eq!(ro.write_mode, MountWriteMode::ReadOnly);
        assert_eq!(ro.volume.as_ref().expect("ro cfg").size_mib, 256);

        assert!(parse_volume_mount_flag("only-one-part", 0).is_err());
        assert!(parse_volume_mount_flag(":/abs", 0).is_err());
        assert!(parse_volume_mount_flag("vol:relative", 0).is_err());
        assert!(parse_volume_mount_flag("vol:/abs:size=bad", 0).is_err());
        assert!(parse_volume_mount_flag("vol:/abs:unknown", 0).is_err());

        // parse_duration_ms
        assert_eq!(parse_duration_ms("250ms").expect("ms"), 250);
        assert_eq!(parse_duration_ms("12s").expect("s"), 12_000);
        assert_eq!(parse_duration_ms("3m").expect("m"), 180_000);
        assert_eq!(parse_duration_ms("2h").expect("h"), 7_200_000);
        assert_eq!(parse_duration_ms("42").expect("raw"), 42);
        assert!(parse_duration_ms("bad").is_err());

        // parse_create_flags + CreateFlags::build_policy
        let mut globals = GlobalOpts::from_env();
        let (flags, _) = parse_create_flags(
            &mut globals,
            &[
                "--volume".to_owned(),
                "pg:/data:size=128".to_owned(),
                "--env".to_owned(),
                "FOO=bar".to_owned(),
                "--workdir".to_owned(),
                "/app".to_owned(),
                "--pids-limit".to_owned(),
                "64".to_owned(),
                "--checkpoint-durability".to_owned(),
                "local_only".to_owned(),
                "--service".to_owned(),
                "--service-cmd".to_owned(),
                "echo hi".to_owned(),
                "--service-port".to_owned(),
                "5432".to_owned(),
                "--publish".to_owned(),
                "15432:5432".to_owned(),
                "--autopause".to_owned(),
                "30s".to_owned(),
                "--autopause-grace-ms".to_owned(),
                "2500".to_owned(),
                "--label".to_owned(),
                "env=dev".to_owned(),
            ],
            false,
        )
        .expect("parse create flags");
        let pol = flags.build_policy();
        assert_eq!(pol.pids_limit, Some(64));
        assert_eq!(pol.checkpoint_durability, CheckpointDurability::LocalOnly);
        assert_eq!(pol.template_env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(pol.template_workdir.as_deref(), Some("/app"));
        assert_eq!(
            pol.labels
                .get("mabox.run_oci_entrypoint")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(
            pol.labels.get("mabox.service_cmd").map(String::as_str),
            Some(r#"["/bin/sh","-c","echo hi"]"#)
        );
        assert_eq!(
            pol.labels.get("mabox.service_port").map(String::as_str),
            Some("5432")
        );
        assert_eq!(
            pol.labels.get("mabox.publish_ports").map(String::as_str),
            Some("15432:5432")
        );
        assert_eq!(pol.labels.get("env").map(String::as_str), Some("dev"));
        assert!(pol.autopause.enabled);
        assert_eq!(pol.autopause.idle_ttl_ms, 30_000);
        assert_eq!(pol.autopause.grace_period_ms, 2_500);

        // Zero autopause disables autopause (`idle_ttl_ms > 0` boundary).
        let zero_flags = CreateFlags {
            autopause_idle_ttl_ms: Some(0),
            ..CreateFlags::default()
        };
        let zero_pol = zero_flags.build_policy();
        assert!(!zero_pol.autopause.enabled);
        assert_eq!(zero_pol.autopause.grace_period_ms, 5_000);

        // extract_volume_autocreate_bodies filters strictly to MountKind::Volume with Some(volume).
        let mut mixed_pol = pol;
        mixed_pol.mounts.push(MountSpec {
            name: "hp".to_owned(),
            kind: MountKind::HostPath,
            source: "/tmp".to_owned(),
            mount_path: "/mnt".to_owned(),
            ..MountSpec::default()
        });
        mixed_pol.mounts.push(MountSpec {
            name: "vol-none".to_owned(),
            kind: MountKind::Volume,
            mount_path: "/empty".to_owned(),
            volume: None,
            ..MountSpec::default()
        });
        let bodies = extract_volume_autocreate_bodies("acme", &mixed_pol);
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["volume_id"], "pg");
        assert_eq!(bodies[0]["size_mib"], 128);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn service_deploy_volume_and_logs_parsers_are_strict() {
        let mut globals = GlobalOpts::from_env();
        let parsed = parse_service_deploy_args(
            &mut globals,
            &[
                "pg-svc".to_owned(),
                "--image".to_owned(),
                "postgres:16".to_owned(),
                "--port".to_owned(),
                "5432".to_owned(),
                "--publish-port".to_owned(),
                "15432".to_owned(),
                "--env".to_owned(),
                "POSTGRES_PASSWORD=dev".to_owned(),
                "--volume".to_owned(),
                "pgdata:/var/lib/postgresql/data:size=512".to_owned(),
            ],
        )
        .expect("parse service deploy --image");
        assert_eq!(parsed.template_id, None);
        assert_eq!(parsed.image_ref.as_deref(), Some("postgres:16"));
        assert_eq!(parsed.publish_host_port, Some(15432));
        let payload = build_service_deploy_payload(&parsed, "svc-pg-svc-rev-1");
        assert_eq!(payload["revision"]["template_id"], "svc-pg-svc-rev-1");
        assert_eq!(
            payload["revision"]["policy"]["labels"]["mabox.run_oci_entrypoint"],
            "true"
        );
        assert_eq!(
            payload["revision"]["policy"]["labels"]["mabox.publish_ports"],
            "15432:5432"
        );
        assert_eq!(
            payload["revision"]["policy"]["template_env"]["POSTGRES_PASSWORD"],
            "dev"
        );
        assert_eq!(
            payload["revision"]["policy"]["mounts"][0]["source"],
            "pgdata"
        );

        // Missing both --template and --image must fail.
        assert!(parse_service_deploy_args(&mut globals, &["pg-svc".to_owned()]).is_err());

        // parse_volume_args
        assert_eq!(
            parse_volume_args(&mut globals, &[]).expect("empty help"),
            VolumeAction::Help
        );
        assert_eq!(
            parse_volume_args(
                &mut globals,
                &[
                    "create".to_owned(),
                    "v1".to_owned(),
                    "--size-mib".to_owned(),
                    "256".to_owned(),
                    "--tenant".to_owned(),
                    "acme".to_owned(),
                    "--json".to_owned(),
                ],
            )
            .expect("create"),
            VolumeAction::Create {
                volume_id: "v1".to_owned(),
                size_mib: Some(256),
            }
        );
        assert_eq!(globals.tenant, "acme");
        assert!(globals.json_output);
        assert!(parse_volume_args(&mut globals, &["create".to_owned()]).is_err());
        assert!(
            parse_volume_args(&mut globals, &["create".to_owned(), "--bogus".to_owned()]).is_err()
        );
        assert!(
            parse_volume_args(
                &mut globals,
                &["create".to_owned(), "v1".to_owned(), "v2".to_owned()],
            )
            .is_err()
        );
        assert_eq!(
            parse_volume_args(&mut globals, &["ls".to_owned()]).expect("ls"),
            VolumeAction::List
        );
        assert_eq!(
            parse_volume_args(&mut globals, &["get".to_owned(), "v1".to_owned()]).expect("get"),
            VolumeAction::Get {
                volume_id: "v1".to_owned(),
            }
        );
        assert_eq!(
            parse_volume_args(&mut globals, &["rm".to_owned(), "v1".to_owned()]).expect("rm"),
            VolumeAction::Remove {
                volume_id: "v1".to_owned(),
            }
        );
        assert!(parse_volume_args(&mut globals, &["bogus".to_owned()]).is_err());

        // format_volume_list_rows
        let rows = format_volume_list_rows(&json!({
            "volumes": [
                {
                    "volume_id": "v1",
                    "size_mib": 128,
                    "phase": "attached",
                    "attachments": [{"sandbox_id": "sb-1"}]
                },
                {
                    "volume_id": "v2",
                    "size_mib": 64,
                    "phase": "available",
                    "attachments": []
                }
            ]
        }));
        assert_eq!(rows.len(), 3);
        assert!(rows[1].contains("v1") && rows[1].contains("sb-1"));
        assert!(rows[2].contains("v2") && rows[2].ends_with('-'));

        // parse_logs_args
        let mut lg = GlobalOpts::from_env();
        let (sb, tail) = parse_logs_args(
            &mut lg,
            &[
                "sb-9".to_owned(),
                "--tail".to_owned(),
                "1024".to_owned(),
                "--json".to_owned(),
            ],
        )
        .expect("logs");
        assert_eq!(sb, "sb-9");
        assert_eq!(tail, 1024);
        assert!(lg.json_output);
        assert!(parse_logs_args(&mut lg, &[]).is_err());
        assert!(parse_logs_args(&mut lg, &["--unknown".to_owned()]).is_err());
        assert!(parse_logs_args(&mut lg, &["sb-1".to_owned(), "sb-2".to_owned()]).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cmd_volume_cmd_logs_cmd_service_and_create_sandbox_http_paths() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Help succeeds without touching network; invalid subcommand fails.
        let mut bad_globals = GlobalOpts {
            endpoint: "http://127.0.0.1:1".to_owned(),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        cmd_volume(&mut bad_globals, &[])
            .await
            .expect("volume help succeeds offline");
        assert!(
            cmd_volume(&mut bad_globals, &["bogus".to_owned()])
                .await
                .is_err()
        );
        assert!(cmd_logs(&mut bad_globals, &[]).await.is_err());
        assert!(
            cmd_service(&mut bad_globals, &["deploy".to_owned()])
                .await
                .is_err()
        );

        // Start a tiny multi-request loopback HTTP server to exercise cmd_volume,
        // cmd_logs, cmd_service (--image + --env + --volume), and create_and_start_sandbox.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let reqs_bg = std::sync::Arc::clone(&requests);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = req.lines().next().unwrap_or_default().to_owned();
                reqs_bg.lock().expect("lock").push(req.clone());
                let body = if first_line.starts_with("GET /v1/nodes") {
                    r#"{"nodes":[{"id":"node-1","schedulable":true,"available_cpu":4,"available_memory_mib":4096}]}"#
                } else if first_line.starts_with("POST /v1/command") {
                    r#"{"operation_id":"op-1","id":"sb-1","observed":"Running","revision":2,"sandbox":{"id":"sb-1","revision":2,"observed":"Running"}}"#
                } else if first_line.starts_with("GET /v1/operation/") {
                    r#"{"operation":{"phase":"Succeeded"},"sandbox":{"id":"sb-1","revision":2,"observed":"Running"}}"#
                } else if first_line.starts_with("GET /v1/sandboxes/") {
                    r#"{"id":"sb-1","observed":"Running","revision":2,"sandbox":{"id":"sb-1","observed":"Running","revision":2}}"#
                } else if first_line.starts_with("GET /_mabox/agent/") {
                    r#"{"sandbox":"sb-1","state":"Running","logs":"hello\n"}"#
                } else if first_line.starts_with("POST /v1/volumes") {
                    r#"{"volume":{"volume_id":"v1","size_mib":64}}"#
                } else if first_line.starts_with("POST /v1/templates") {
                    r#"{"template":{"template_id":"svc-pg-rev-1"}}"#
                } else if first_line.starts_with("POST /v1/services") {
                    r#"{"service":{"service_id":"pg","domains":[]}}"#
                } else {
                    r#"{"volumes":[]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut globals = GlobalOpts {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        cmd_volume(
            &mut globals,
            &[
                "create".to_owned(),
                "v1".to_owned(),
                "--size-mib".to_owned(),
                "64".to_owned(),
            ],
        )
        .await
        .expect("volume create");
        cmd_logs(
            &mut globals,
            &["sb-1".to_owned(), "--tail".to_owned(), "128".to_owned()],
        )
        .await
        .expect("logs");
        cmd_service(
            &mut globals,
            &[
                "deploy".to_owned(),
                "pg".to_owned(),
                "--image".to_owned(),
                "postgres:16".to_owned(),
                "--env".to_owned(),
                "PG=1".to_owned(),
                "--volume".to_owned(),
                "v1:/data".to_owned(),
            ],
        )
        .await
        .expect("service deploy with --image and --env");

        let client = globals.client().expect("client");
        let create_flags = CreateFlags {
            sandbox_id: Some("sb-1".to_owned()),
            mounts: vec![parse_volume_mount_flag("v1:/data", 0).expect("vol")],
            ..CreateFlags::default()
        };
        let created = create_and_start_sandbox(&client, "acme", &create_flags)
            .await
            .expect("create_and_start_sandbox");
        assert_eq!(created["id"], "sb-1");

        // Verify dispatch_cli returns Err on unknown command (kills Ok(Default::default()) mutant).
        assert!(
            dispatch_cli(&["--unknown-nonexistent-cmd".to_owned()])
                .await
                .is_err()
        );

        server.abort();
        let captured = requests.lock().expect("lock").clone();
        assert!(
            captured
                .iter()
                .any(|r| r.contains("POST /v1/templates") && r.contains("\"PG\":\"1\"")),
            "expected template build with env step, captured: {captured:?}"
        );
        assert!(
            captured
                .iter()
                .any(|r| r.contains("POST /v1/volumes") && r.contains("\"volume_id\":\"v1\"")),
            "expected volume create request, captured: {captured:?}"
        );
        assert!(
            captured
                .iter()
                .any(|r| r.contains("GET /_mabox/agent/sb-1/logs?tail=128")),
            "expected logs request"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn private_network_cli_flags_parsing_formatting_and_http_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. parse_create_flags + CreateFlags::build_policy with --network / --dns-name
        let mut parse_globals = GlobalOpts {
            endpoint: "http://127.0.0.1:1".to_owned(),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        let (flags, pos) = parse_create_flags(
            &mut parse_globals,
            &[
                "--network".to_owned(),
                "stack-net".to_owned(),
                "--dns-name".to_owned(),
                "api".to_owned(),
                "echo".to_owned(),
            ],
            true,
        )
        .expect("parse network flags");
        assert_eq!(flags.private_network_id.as_deref(), Some("stack-net"));
        assert_eq!(flags.private_dns_name.as_deref(), Some("api"));
        assert_eq!(pos, vec!["echo".to_owned()]);

        // Each field independently enables the custom NetworkPolicy branch (kills || -> &&).
        let only_net = CreateFlags {
            private_network_id: Some("net-a".to_owned()),
            ..CreateFlags::default()
        }
        .build_policy();
        assert_eq!(
            only_net.network.private_network_id.as_deref(),
            Some("net-a")
        );
        assert_eq!(only_net.network.private_dns_name, None);

        let only_dns = CreateFlags {
            private_dns_name: Some("worker".to_owned()),
            ..CreateFlags::default()
        }
        .build_policy();
        assert_eq!(only_dns.network.private_network_id, None);
        assert_eq!(only_dns.network.private_dns_name.as_deref(), Some("worker"));

        // 2. parse_network_args + format_network_list_rows
        assert_eq!(
            parse_network_args(&[]).expect("help"),
            NetworkCliAction::Help
        );
        assert_eq!(
            parse_network_args(&["create".to_owned(), "dev".to_owned()]).expect("create"),
            NetworkCliAction::Create {
                network_id: "dev".to_owned(),
            }
        );
        assert!(parse_network_args(&["create".to_owned()]).is_err());
        assert_eq!(
            parse_network_args(&["ls".to_owned()]).expect("ls"),
            NetworkCliAction::List
        );
        assert_eq!(
            parse_network_args(&["list".to_owned()]).expect("list"),
            NetworkCliAction::List
        );
        assert_eq!(
            parse_network_args(&["endpoints".to_owned(), "dev".to_owned()]).expect("ep"),
            NetworkCliAction::Endpoints {
                network_id: "dev".to_owned(),
            }
        );
        assert_eq!(
            parse_network_args(&["ep".to_owned(), "dev".to_owned()]).expect("ep alias"),
            NetworkCliAction::Endpoints {
                network_id: "dev".to_owned(),
            }
        );
        assert!(parse_network_args(&["endpoints".to_owned()]).is_err());
        assert_eq!(
            parse_network_args(&["rm".to_owned(), "dev".to_owned()]).expect("rm"),
            NetworkCliAction::Remove {
                network_id: "dev".to_owned(),
            }
        );
        assert_eq!(
            parse_network_args(&["delete".to_owned(), "dev".to_owned()]).expect("delete"),
            NetworkCliAction::Remove {
                network_id: "dev".to_owned(),
            }
        );
        assert!(parse_network_args(&["rm".to_owned()]).is_err());
        assert!(parse_network_args(&["bogus".to_owned()]).is_err());

        let rows = format_network_list_rows(&json!({
            "networks": [
                {
                    "network_id": "app-net",
                    "ipv4_cidr": "100.64.0.0/16",
                    "ipv6_prefix": "fdaa::/48"
                }
            ]
        }));
        assert_eq!(rows.len(), 2);
        assert!(rows[0].contains("NETWORK") && rows[0].contains("IPV4_CIDR"));
        assert!(
            rows[1].contains("app-net")
                && rows[1].contains("100.64.0.0/16")
                && rows[1].contains("fdaa::/48")
        );

        // 3. cmd_network help succeeds offline, invalid subcommand fails (kills Ok(()) and == -> !=).
        let mut offline_globals = GlobalOpts {
            endpoint: "http://127.0.0.1:1".to_owned(),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        cmd_network(&mut offline_globals, &[])
            .await
            .expect("help offline");
        assert!(
            cmd_network(&mut offline_globals, &["unknown".to_owned()])
                .await
                .is_err()
        );
        assert!(
            cmd_network(&mut offline_globals, &["ls".to_owned()])
                .await
                .is_err()
        );

        // 4. Live loopback HTTP round-trip for create / ls / endpoints / rm + dispatch_cli
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_bg = std::sync::Arc::clone(&seen);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0_u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first = req.lines().next().unwrap_or_default().to_owned();
                seen_bg.lock().expect("lock").push(first.clone());
                let body = if first.starts_with("POST /v1/networks") {
                    r#"{"network":{"network_id":"dev","ipv4_cidr":"100.64.0.0/16"}}"#
                } else if first.starts_with("GET /v1/networks/dev/endpoints") {
                    r#"{"endpoints":[]}"#
                } else if first.starts_with("GET /v1/networks") {
                    r#"{"networks":[{"network_id":"dev","ipv4_cidr":"100.64.0.0/16","ipv6_prefix":"fdaa::/48"}]}"#
                } else {
                    r#"{"deleted":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut globals = GlobalOpts {
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        cmd_network(&mut globals, &["create".to_owned(), "dev".to_owned()])
            .await
            .expect("net create");
        cmd_network(&mut globals, &["ls".to_owned()])
            .await
            .expect("net ls");
        cmd_network(&mut globals, &["endpoints".to_owned(), "dev".to_owned()])
            .await
            .expect("net endpoints");
        cmd_network(&mut globals, &["rm".to_owned(), "dev".to_owned()])
            .await
            .expect("net rm");

        // dispatch_cli routes "network" -> cmd_network (and rejects invalid subcommand)
        assert!(
            dispatch_cli(&["network".to_owned(), "bogus".to_owned()])
                .await
                .is_err()
        );

        server.abort();
        let captured = seen.lock().expect("lock").clone();
        assert!(captured.iter().any(|l| l.starts_with("POST /v1/networks")));
        assert!(
            captured
                .iter()
                .any(|l| l.starts_with("GET /v1/networks?tenant=acme"))
        );
        assert!(
            captured
                .iter()
                .any(|l| l.starts_with("GET /v1/networks/dev/endpoints?tenant=acme"))
        );
        assert!(
            captured
                .iter()
                .any(|l| l.starts_with("DELETE /v1/networks/dev?tenant=acme"))
        );
    }

    #[test]
    fn parse_template_build_args_supports_dockerfile_native_and_buildkit() {
        let dir =
            std::env::temp_dir().join(format!("mabox-cli-df-build-args-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("app.txt"), "hello").expect("write app");
        let df_path = dir.join("Dockerfile");
        fs::write(
            &df_path,
            "ARG TAG=3.20\nFROM alpine:${TAG} AS base\nCOPY app.txt /app.txt\nRUN echo ok\n",
        )
        .expect("write df");

        let mut globals = GlobalOpts {
            endpoint: "http://127.0.0.1:1".to_owned(),
            token: None,
            tenant: "acme".to_owned(),
            json_output: false,
        };
        let native = parse_template_build_args(
            &mut globals,
            &[
                "my-tmpl".to_owned(),
                "-f".to_owned(),
                df_path.display().to_string(),
                "--context".to_owned(),
                dir.display().to_string(),
                "--target".to_owned(),
                "base".to_owned(),
                "--build-arg".to_owned(),
                "TAG=3.21".to_owned(),
                "--build-engine".to_owned(),
                "native".to_owned(),
                "--run".to_owned(),
                "echo extra".to_owned(),
            ],
        )
        .expect("native dockerfile build");
        assert_eq!(native.template_id, "my-tmpl");
        assert_eq!(native.spec.base_image, "alpine:3.21");
        assert!(native.spec.dockerfile.is_none());
        assert!(native.spec.steps.len() >= 3);

        let buildkit = parse_template_build_args(
            &mut globals,
            &[
                "bk-tmpl".to_owned(),
                "--dockerfile".to_owned(),
                df_path.display().to_string(),
                "--build-engine".to_owned(),
                "buildkit".to_owned(),
                "--build-arg".to_owned(),
                "TAG=3.21".to_owned(),
            ],
        )
        .expect("buildkit dockerfile build");
        assert_eq!(buildkit.spec.base_image, "");
        let bk_spec = buildkit.spec.dockerfile.expect("dockerfile spec");
        assert!(bk_spec.content.contains("FROM alpine"));
        assert_eq!(
            bk_spec.context_ref.as_deref(),
            Some(
                fs::canonicalize(&dir)
                    .expect("canon dir")
                    .display()
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(
            bk_spec.build_args.get("TAG").map(String::as_str),
            Some("3.21")
        );

        // Invalid --build-arg and missing Dockerfile return Err.
        assert!(
            parse_template_build_args(
                &mut globals,
                &[
                    "bad".to_owned(),
                    "--build-arg".to_owned(),
                    "NO_EQUALS".to_owned(),
                ]
            )
            .is_err()
        );
        assert!(
            parse_template_build_args(
                &mut globals,
                &[
                    "bad".to_owned(),
                    "-f".to_owned(),
                    dir.join("missing.df").display().to_string(),
                ]
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn resolve_sandbox_id_from_list_and_docker_shim_flags_cover_all_edges() {
        let items = vec![
            json!({
                "sandbox": "dkr-deadbeef0001",
                "observed": "Stopped",
                "policy": {
                    "labels": {
                        "mabox.docker.container_id": "deadbeef0001aaaaaaaaaaaaaaaaaaaa",
                        "mabox.docker.container_name": "/pg-dev"
                    }
                }
            }),
            json!({
                "sandbox": "dkr-cafebabe0002",
                "observed": "Running",
                "policy": {
                    "labels": {
                        "mabox.docker.container_id": "cafebabe0002bbbbbbbbbbbbbbbbbbbb",
                        "mabox.docker.container_name": "pg-dev"
                    }
                }
            }),
            json!({
                "sandbox": "compose-app-web",
                "observed": "Running",
                "policy": {
                    "labels": {
                        "mabox.compose.service": "web"
                    },
                    "network": {
                        "private_dns_name": "mesh-web"
                    }
                }
            }),
            json!({
                "sandbox": "stopped-only",
                "observed": "Failed",
                "policy": {
                    "labels": {
                        "mabox.docker.container_name": "old-job"
                    }
                }
            }),
        ];

        assert_eq!(
            resolve_sandbox_id_from_list(&items, " / ").expect("empty"),
            None
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "compose-app-web").expect("exact id"),
            Some("compose-app-web".to_owned())
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "/pg-dev").expect("resolve name"),
            Some("dkr-cafebabe0002".to_owned())
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "cafeba").expect("6-char prefix"),
            Some("dkr-cafebabe0002".to_owned())
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "cafeb").expect("5-char too short"),
            None
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "cafebabe0002bbbbbbbbbbbbbbbbbbbb")
                .expect("exact cid"),
            Some("dkr-cafebabe0002".to_owned())
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "web").expect("resolve compose"),
            Some("compose-app-web".to_owned())
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "mesh-web").expect("resolve dns"),
            Some("compose-app-web".to_owned())
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "old-job").expect("stopped fallback"),
            Some("stopped-only".to_owned())
        );
        assert_eq!(
            resolve_sandbox_id_from_list(&items, "missing").expect("none"),
            None
        );

        let dup_active = vec![
            json!({
                "sandbox": "dkr-1",
                "observed": "Running",
                "policy": { "labels": { "mabox.docker.container_name": "api" } }
            }),
            json!({
                "sandbox": "dkr-2",
                "observed": "Running",
                "policy": { "labels": { "mabox.docker.container_name": "api" } }
            }),
        ];
        assert!(resolve_sandbox_id_from_list(&dup_active, "api").is_err());

        let dup_stopped = vec![
            json!({
                "sandbox": "dkr-1",
                "observed": "Stopped",
                "policy": { "labels": { "mabox.docker.container_name": "old" } }
            }),
            json!({
                "sandbox": "dkr-2",
                "observed": "Failed",
                "policy": { "labels": { "mabox.docker.container_name": "old" } }
            }),
        ];
        assert!(resolve_sandbox_id_from_list(&dup_stopped, "old").is_err());

        // docker-shim arg builder and dev --docker-sock / --use-context flag helpers
        assert_eq!(build_docker_shim_dev_args(&[]), vec!["--docker-sock"]);
        assert_eq!(
            build_docker_shim_dev_args(&[
                "--sock".to_owned(),
                "/tmp/a.sock".to_owned(),
                "--use-context".to_owned(),
            ]),
            vec!["--docker-sock", "/tmp/a.sock", "--use-context"]
        );
        assert_eq!(
            build_docker_shim_dev_args(&["--docker-sock".to_owned(), "/tmp/b.sock".to_owned()]),
            vec!["--docker-sock", "/tmp/b.sock"]
        );

        let mut opts = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            PathBuf::from("/tmp/s"),
            "n1".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Lsm,
        );
        let sock_val = "/tmp/x.sock".to_owned();
        assert!(apply_dev_docker_sock_flag(Some(&sock_val), &mut opts));
        assert_eq!(opts.docker_sock, Some(PathBuf::from("/tmp/x.sock")));
        assert_eq!(
            opts.docker_context_mode,
            dev_server::DockerContextMode::Register
        );

        apply_dev_use_context_flag(&mut opts);
        assert_eq!(opts.docker_sock, Some(PathBuf::from("/tmp/x.sock")));
        assert_eq!(
            opts.docker_context_mode,
            dev_server::DockerContextMode::RegisterAndUse
        );

        // --docker-sock with no path arg preserves RegisterAndUse and uses default path.
        let next_flag = "--quiet".to_owned();
        assert!(!apply_dev_docker_sock_flag(Some(&next_flag), &mut opts));
        assert_eq!(
            opts.docker_sock,
            Some(docker_api::default_docker_sock_path())
        );
        assert_eq!(
            opts.docker_context_mode,
            dev_server::DockerContextMode::RegisterAndUse
        );

        // --use-context alone populates default docker_sock.
        let mut opts2 = DevServerOptions::local_defaults(
            "127.0.0.1:0".to_owned(),
            PathBuf::from("/tmp/s"),
            "n1".to_owned(),
            RuntimeSelection::InMemory,
            LocalStoreKind::Lsm,
        );
        apply_dev_use_context_flag(&mut opts2);
        assert_eq!(
            opts2.docker_sock,
            Some(docker_api::default_docker_sock_path())
        );
    }

    #[tokio::test]
    async fn cmd_dev_accepts_docker_sock_and_use_context_before_help() {
        cmd_dev(&[
            "--addr".to_owned(),
            "not-a-valid-addr".to_owned(),
            "--docker-sock".to_owned(),
            "--help".to_owned(),
        ])
        .await
        .expect("--docker-sock --help");
        cmd_dev(&[
            "--addr".to_owned(),
            "not-a-valid-addr".to_owned(),
            "--docker-sock".to_owned(),
            "/tmp/mb-test.sock".to_owned(),
            "--help".to_owned(),
        ])
        .await
        .expect("--docker-sock <path> --help");
        cmd_dev(&[
            "--addr".to_owned(),
            "not-a-valid-addr".to_owned(),
            "--use-context".to_owned(),
            "--help".to_owned(),
        ])
        .await
        .expect("--use-context --help");
        assert!(cmd_dev(&["--bogus-unknown-flag".to_owned()]).await.is_err());

        // Exercise fail-closed CLI validation guards for commands wired to resolve_sandbox_ref.
        let mut g = GlobalOpts {
            endpoint: "http://127.0.0.1:1".to_owned(),
            token: None,
            tenant: "default".to_owned(),
            json_output: false,
        };
        assert!(cmd_pause(&mut g, &[]).await.is_err());
        assert!(cmd_resume(&mut g, &[]).await.is_err());
        assert!(cmd_restore(&mut g, &[]).await.is_err());
        assert!(cmd_inspect(&mut g, &[]).await.is_err());
        assert!(cmd_cp(&mut g, &[]).await.is_err());
        let cp_up_err = cmd_cp(
            &mut g,
            &[
                "/nonexistent/mabox/cp/src".to_owned(),
                "sb-1:/guest/dst".to_owned(),
            ],
        )
        .await
        .expect_err("upload missing file must fail");
        assert!(cp_up_err.contains("failed to read"), "{cp_up_err}");
        let cp_down_err = cmd_cp(
            &mut g,
            &["sb-1:/guest/src".to_owned(), "/tmp/mabox-cp-dst".to_owned()],
        )
        .await
        .expect_err("download from unreachable endpoint must fail");
        assert!(
            !cp_down_err.contains("exactly one side"),
            "must enter download arm: {cp_down_err}"
        );
        assert!(cmd_shell(&mut g, &[]).await.is_err());
        let bad_client = g.client().expect("client");
        assert!(
            destroy_sandbox(&bad_client, "default", "sb-1")
                .await
                .is_err()
        );
        let migrate_help = dispatch_cli(&["migrate".to_owned(), "--help".to_owned()])
            .await
            .expect("dispatch migrate --help");
        assert_eq!(migrate_help, ExitCode::SUCCESS);
        let migrate_err = dispatch_cli(&["migrate".to_owned(), "sb-1".to_owned()])
            .await
            .expect_err("dispatch migrate without --to must fail");
        assert!(migrate_err.contains("--to"), "{migrate_err}");
    }
}
