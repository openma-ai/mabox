//! Declarative multi-service orchestration (`mabox compose`) over `PrivateMesh`
//! + `MountKind::Volume` + `StartServiceProcess` + `CoW` full-stack snapshots/forks.
//!
//! Uses a safe, zero-dependency pure-Rust YAML subset parser (preserving
//! `deny.toml` and `--locked` without pulling deprecated `unsafe-libyaml`).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use mabox_control::{MountSpec, MountWriteMode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{
    CreateFlags, GlobalOpts, READY_TIMEOUT_MS, create_and_start_sandbox,
    dockerfile::{parse_dockerfile, transpile_dockerfile_native},
    http_client::ApiClient,
    next_id, parse_duration_ms, parse_volume_mount_flag, take_value, unix_now_ms,
    wait_for_operation,
};

/// Parsed `compose.yaml` / `docker-compose.yml` project model.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ComposeFile {
    pub project_name: Option<String>,
    pub services: BTreeMap<String, ComposeService>,
    pub volumes: BTreeSet<String>,
}

/// One service entry in a Compose file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ComposeService {
    pub image: Option<String>,
    pub build: Option<ComposeBuildSpec>,
    pub entrypoint: Option<Vec<String>>,
    pub command: Option<Vec<String>>,
    pub environment: BTreeMap<String, String>,
    pub env_files: Vec<String>,
    pub ports: Vec<String>,
    pub volumes: Vec<String>,
    pub depends_on: BTreeMap<String, DependsOnCondition>,
    pub healthcheck: Option<ComposeHealthcheck>,
    pub working_dir: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub autopause_idle_ttl_ms: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ComposeBuildSpec {
    pub context: String,
    pub dockerfile: String,
    pub target: Option<String>,
    pub args: BTreeMap<String, String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum DependsOnCondition {
    #[default]
    ServiceStarted,
    ServiceHealthy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ComposeHealthcheck {
    pub test: Vec<String>,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub retries: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ComposeStackSnapshotManifest {
    project: String,
    snapshot_name: String,
    network_id: String,
    created_unix_ms: u64,
    services: BTreeMap<String, ComposeServiceSnapshotEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ComposeServiceSnapshotEntry {
    sandbox_id: String,
    checkpoint_id: String,
    dns_name: String,
    publish_ports: Vec<String>,
}

fn parse_compose_logs_args(args: &[String]) -> Result<(Option<String>, u32), String> {
    let mut target_service: Option<String> = None;
    let mut tail_bytes: u32 = 32_768;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tail" => {
                tail_bytes = take_value(args, &mut i, "--tail")?
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --tail: {e}"))?;
            }
            other if !other.starts_with('-') && target_service.is_none() => {
                target_service = Some(other.to_owned());
                i = i.saturating_add(1);
            }
            other => {
                return Err(format!(
                    "unknown argument for `mabox compose logs`: {other}"
                ));
            }
        }
    }
    Ok((target_service, tail_bytes))
}

fn parse_compose_fork_args(args: &[String]) -> Result<(String, Option<String>), String> {
    let mut snap_name: Option<String> = None;
    let mut new_project: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--as" | "--to" => new_project = Some(take_value(args, &mut i, "--as")?),
            other if !other.starts_with('-') && snap_name.is_none() => {
                snap_name = Some(other.to_owned());
                i = i.saturating_add(1);
            }
            other => {
                return Err(format!(
                    "unknown argument for `mabox compose fork`: {other}"
                ));
            }
        }
    }
    let snap_name = snap_name
        .ok_or_else(|| "usage: mabox compose fork <SNAPSHOT_NAME> --as <NEW_PROJECT>".to_owned())?;
    Ok((snap_name, new_project))
}

fn build_compose_exec_forwarded_args(
    project: &str,
    args: &[String],
) -> Result<Vec<String>, String> {
    let Some((svc_name, cmd_args)) = args.split_first() else {
        return Err("usage: mabox compose exec <SERVICE> <COMMAND...>".to_owned());
    };
    if cmd_args.is_empty() {
        return Err("usage: mabox compose exec <SERVICE> <COMMAND...>".to_owned());
    }
    let sandbox_id = compose_sandbox_id(project, svc_name);
    let mut forwarded = Vec::with_capacity(cmd_args.len().saturating_add(2));
    forwarded.push(sandbox_id);
    forwarded.push("--".to_owned());
    forwarded.extend(cmd_args.iter().cloned());
    Ok(forwarded)
}

fn parse_env_file_contents(contents: &str, out: &mut BTreeMap<String, String>) {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            out.insert(k.trim().to_owned(), strip_quotes(v.trim()));
        }
    }
}

fn build_compose_service_cmd(
    entrypoint: Option<&[String]>,
    command: Option<&[String]>,
) -> Option<Vec<String>> {
    if let Some(ep) = entrypoint {
        let mut full = ep.to_vec();
        if let Some(cmd) = command {
            full.extend(cmd.iter().cloned());
        }
        Some(full)
    } else {
        command.map(<[String]>::to_vec)
    }
}

fn format_healthcheck_command(test: &[String]) -> String {
    match test {
        [first, rest @ ..] if first == "CMD-SHELL" || first == "CMD" => rest.join(" "),
        all => all.join(" "),
    }
}

/// Entrypoint for `mabox compose [-f FILE] [-p PROJECT] <up|down|ps|logs|exec|snapshot|fork>`.
// Live CLI/HTTP orchestration shell; all YAML parsing, DAG ordering, peer synthesis,
// volume mapping, and subcommand arg parsing are verified in pure unit tests.
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
pub(crate) async fn cmd_compose(
    globals: &mut GlobalOpts,
    args: &[String],
) -> Result<ExitCode, String> {
    let mut file_path: Option<PathBuf> = None;
    let mut project_override: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-f" | "--file" => file_path = Some(PathBuf::from(take_value(args, &mut i, "-f")?)),
            "-p" | "--project-name" => {
                project_override = Some(take_value(args, &mut i, "-p")?);
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i = i.saturating_add(1);
            }
            "-h" | "--help" | "help" => {
                print_compose_help();
                return Ok(ExitCode::SUCCESS);
            }
            _ => break,
        }
    }

    let Some((subcmd, sub_args)) = args[i..].split_first() else {
        print_compose_help();
        return Ok(ExitCode::SUCCESS);
    };

    let compose_path = resolve_compose_file(file_path.as_deref())?;
    let base_dir = compose_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let raw_yaml = fs::read_to_string(&compose_path)
        .map_err(|e| format!("failed to read {}: {e}", compose_path.display()))?;
    let compose = parse_compose_yaml(&raw_yaml)?;
    let project = project_override
        .or_else(|| compose.project_name.clone())
        .unwrap_or_else(|| default_project_name(&base_dir));

    match subcmd.as_str() {
        "up" => {
            compose_up(globals, &project, &base_dir, &compose, sub_args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "down" => {
            compose_down(globals, &project, &compose, sub_args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "ps" => {
            compose_ps(globals, &project, &compose).await?;
            Ok(ExitCode::SUCCESS)
        }
        "logs" => {
            compose_logs(globals, &project, &compose, sub_args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "exec" => compose_exec(globals, &project, sub_args).await,
        "snapshot" | "checkpoint" => {
            compose_snapshot(globals, &project, &compose, sub_args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "fork" => {
            compose_fork(globals, &project, &compose, sub_args).await?;
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!(
            "unknown `mabox compose` subcommand {other:?}; run `mabox compose --help`"
        )),
    }
}

#[cfg_attr(mutants, mutants::skip)]
fn print_compose_help() {
    println!(
        "\
Usage:
  mabox compose [-f compose.yaml] [-p PROJECT] <COMMAND>

Commands:
  up [-d] [--build]          Start all services in DAG order on a shared PrivateMesh
  down [-v]                  Stop/destroy stack sandboxes (and remove volumes with -v)
  ps                         List stack services and status
  logs [SERVICE] [--tail N]  Show service logs
  exec <SERVICE> <CMD...>    Run a command inside a running compose service
  snapshot <NAME>            Snapshot all services + CoW volumes as a stack checkpoint
  fork <NAME> --as <PROJ>    Fork an entire stack (PrivateMesh + VMs + CoW volumes)"
    );
}

#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
async fn compose_up(
    globals: &GlobalOpts,
    project: &str,
    base_dir: &Path,
    compose: &ComposeFile,
    _args: &[String],
) -> Result<(), String> {
    let order = topological_service_order(&compose.services)?;
    let client = globals.client()?;
    let network_id = format!("compose-{project}");

    // 1. Provision shared PrivateMesh network for the project.
    let _: Result<Value, _> = client
        .post_json(
            "/v1/networks",
            &json!({
                "tenant": globals.tenant,
                "network_id": network_id,
            }),
        )
        .await;

    // 2. Provision declared named volumes.
    for vol_name in &compose.volumes {
        let qualified = qualify_volume_name(project, vol_name);
        let _: Result<Value, _> = client
            .post_json(
                "/v1/volumes",
                &json!({
                    "tenant": globals.tenant,
                    "volume_id": qualified,
                }),
            )
            .await;
    }

    // 3. Start services in DAG order; each service receives a per-service
    //    `MABOX_MESH_PEERS` list excluding itself and any peer port that would
    //    collide with its own listening port on Linux loopback/wildcard bind.
    let mut started = Vec::new();
    for svc_name in &order {
        let svc = &compose.services[svc_name];
        let sandbox_id = compose_sandbox_id(project, svc_name);

        // Wait for `service_healthy` dependencies first.
        for (dep_name, cond) in &svc.depends_on {
            if *cond == DependsOnCondition::ServiceHealthy
                && let Some(dep_svc) = compose.services.get(dep_name)
                && let Some(hc) = &dep_svc.healthcheck
            {
                let dep_sb = compose_sandbox_id(project, dep_name);
                wait_for_service_health(&client, &globals.tenant, &dep_sb, hc).await?;
            }
        }

        let mut flags = CreateFlags {
            sandbox_id: Some(sandbox_id.clone()),
            private_network_id: Some(network_id.clone()),
            private_dns_name: Some(svc_name.clone()),
            service_mode: true,
            workdir: svc.working_dir.clone(),
            autopause_idle_ttl_ms: svc.autopause_idle_ttl_ms,
            ..CreateFlags::default()
        };

        // Build or pull image.
        if let Some(build_spec) = &svc.build {
            let ctx_dir = base_dir.join(&build_spec.context);
            let df_path = ctx_dir.join(&build_spec.dockerfile);
            let df_content = fs::read_to_string(&df_path).map_err(|e| {
                format!(
                    "compose service {svc_name}: failed to read Dockerfile {}: {e}",
                    df_path.display()
                )
            })?;
            let parsed_df = parse_dockerfile(&df_content)?;
            let transpiled = transpile_dockerfile_native(
                &parsed_df,
                &ctx_dir,
                build_spec.target.as_deref(),
                &build_spec.args,
            )?;
            let tpl_id = format!("compose-{project}-{svc_name}");
            let _: Value = client
                .post_json(
                    &format!("/v1/templates?wait_ms={READY_TIMEOUT_MS}"),
                    &json!({
                        "tenant": globals.tenant,
                        "template_id": tpl_id,
                        "spec": {
                            "base_image": transpiled.base_image,
                            "steps": transpiled.steps,
                            "vcpu_count": flags.vcpu_count,
                            "memory_mib": flags.memory_mib,
                            "bake_snapshot": true,
                        },
                    }),
                )
                .await
                .map_err(|e| format!("failed building compose service {svc_name}: {e}"))?;
            flags.template = Some(tpl_id);
        } else if let Some(image) = &svc.image {
            flags.image_ref = image.clone();
        } else {
            return Err(format!(
                "compose service {svc_name:?} must specify either `image` or `build`"
            ));
        }

        // Load env_file entries first, then explicit environment overrides.
        for ef in &svc.env_files {
            let ef_path = base_dir.join(ef);
            if let Ok(contents) = fs::read_to_string(&ef_path) {
                parse_env_file_contents(&contents, &mut flags.env_vars);
            }
        }
        for (k, v) in &svc.environment {
            flags.env_vars.insert(k.clone(), v.clone());
        }
        let mesh_peers_env =
            build_compose_mesh_peers_env_for_service(&compose.services, Some(svc_name));
        if !mesh_peers_env.is_empty() {
            flags
                .env_vars
                .insert("MABOX_MESH_PEERS".to_owned(), mesh_peers_env);
        }

        // Compose entrypoint/command overrides.
        flags.service_cmd =
            build_compose_service_cmd(svc.entrypoint.as_deref(), svc.command.as_deref());

        // Publish ports & primary service port.
        flags.publish_ports = svc.ports.clone();
        if let Some(first_spec) = svc.ports.first().and_then(|raw| {
            crate::dev_ingress::parse_publish_ports(raw)
                .into_iter()
                .next()
        }) {
            flags.service_port = Some(first_spec.guest_port);
        }

        // Mounts (named volumes vs host bind mounts).
        for (idx, raw_vol) in svc.volumes.iter().enumerate() {
            let mount = parse_compose_volume_spec(project, base_dir, raw_vol, idx)?;
            flags.mounts.push(mount);
        }

        flags.labels = svc.labels.clone();
        flags
            .labels
            .insert("mabox.compose.project".to_owned(), project.to_owned());
        flags
            .labels
            .insert("mabox.compose.service".to_owned(), svc_name.clone());

        let record = create_and_start_sandbox(&client, &globals.tenant, &flags).await?;
        started.push(json!({
            "service": svc_name,
            "sandbox": sandbox_id,
            "observed": record["observed"],
            "ports": svc.ports,
        }));
        if !globals.json_output {
            println!("started {svc_name} (sandbox={sandbox_id})");
        }
    }

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "project": project,
                "network_id": network_id,
                "services": started,
            }))
            .map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

#[cfg_attr(mutants, mutants::skip)]
async fn compose_down(
    globals: &GlobalOpts,
    project: &str,
    compose: &ComposeFile,
    args: &[String],
) -> Result<(), String> {
    let remove_volumes = args.iter().any(|a| a == "-v" || a == "--volumes");
    let client = globals.client()?;
    let mut order = topological_service_order(&compose.services)?;
    order.reverse();

    for svc_name in &order {
        let sandbox_id = compose_sandbox_id(project, svc_name);
        if let Ok(state) = client
            .post_json::<_, Value>(
                "/v1/command",
                &json!({
                    "op": "get",
                    "tenant": globals.tenant,
                    "sandbox": sandbox_id,
                }),
            )
            .await
        {
            let rev = state["revision"].as_u64().unwrap_or(1);
            let resp = client
                .post_json::<_, Value>(
                    "/v1/command",
                    &json!({
                        "op": "destroy",
                        "tenant": globals.tenant,
                        "sandbox": sandbox_id,
                        "expected_revision": rev,
                        "idempotency_key": next_id("compose-down"),
                    }),
                )
                .await;
            if let Ok(val) = resp
                && let Some(op_id) = val["operation_id"].as_str()
            {
                let _ = wait_for_operation(&client, op_id, READY_TIMEOUT_MS).await;
            }
            if !globals.json_output {
                println!("stopped {svc_name} (sandbox={sandbox_id})");
            }
        }
    }

    if remove_volumes {
        for vol in &compose.volumes {
            let qualified = qualify_volume_name(project, vol);
            let _ = client
                .delete_json::<Value>(&format!(
                    "/v1/volumes/{qualified}?tenant={}",
                    globals.tenant
                ))
                .await;
        }
    }

    let network_id = format!("compose-{project}");
    let _ = client
        .delete_json::<Value>(&format!(
            "/v1/networks/{network_id}?tenant={}",
            globals.tenant
        ))
        .await;
    Ok(())
}

#[cfg_attr(mutants, mutants::skip)]
async fn compose_ps(
    globals: &GlobalOpts,
    project: &str,
    compose: &ComposeFile,
) -> Result<(), String> {
    let client = globals.client()?;
    let mut rows = Vec::new();
    for svc_name in compose.services.keys() {
        let sandbox_id = compose_sandbox_id(project, svc_name);
        let state = client
            .post_json::<_, Value>(
                "/v1/command",
                &json!({
                    "op": "get",
                    "tenant": globals.tenant,
                    "sandbox": sandbox_id,
                }),
            )
            .await
            .ok();
        let observed = state
            .as_ref()
            .and_then(|s| s["observed"].as_str())
            .unwrap_or("NotCreated");
        rows.push(json!({
            "service": svc_name,
            "sandbox": sandbox_id,
            "state": observed,
            "ports": compose.services[svc_name].ports,
        }));
    }
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "project": project, "services": rows }))
                .map_err(|e| e.to_string())?
        );
    } else {
        println!("{:<18} {:<30} {:<12} PORTS", "SERVICE", "SANDBOX", "STATE");
        for row in &rows {
            let ports = row["ports"].as_array().map_or_default(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            });
            println!(
                "{:<18} {:<30} {:<12} {}",
                row["service"].as_str().unwrap_or("-"),
                row["sandbox"].as_str().unwrap_or("-"),
                row["state"].as_str().unwrap_or("-"),
                if ports.is_empty() { "-" } else { &ports },
            );
        }
    }
    Ok(())
}

#[cfg_attr(mutants, mutants::skip)]
async fn compose_logs(
    globals: &GlobalOpts,
    project: &str,
    compose: &ComposeFile,
    args: &[String],
) -> Result<(), String> {
    let (target_service, tail_bytes) = parse_compose_logs_args(args)?;
    let client = globals.client()?;
    let services: Vec<String> = match target_service {
        Some(s) => vec![s],
        None => compose.services.keys().cloned().collect(),
    };
    for svc_name in services {
        let sandbox_id = compose_sandbox_id(project, &svc_name);
        if let Ok(resp) = client
            .get_json::<Value>(&format!(
                "/_mabox/agent/{sandbox_id}/logs?tail={tail_bytes}"
            ))
            .await
            && let Some(text) = resp["logs"].as_str()
        {
            for line in text.lines() {
                println!("{svc_name} | {line}");
            }
        }
    }
    Ok(())
}

#[cfg_attr(mutants, mutants::skip)]
async fn compose_exec(
    globals: &mut GlobalOpts,
    project: &str,
    args: &[String],
) -> Result<ExitCode, String> {
    let forwarded = build_compose_exec_forwarded_args(project, args)?;
    crate::cmd_exec(globals, &forwarded).await
}

#[cfg_attr(mutants, mutants::skip)]
async fn compose_snapshot(
    globals: &GlobalOpts,
    project: &str,
    compose: &ComposeFile,
    args: &[String],
) -> Result<(), String> {
    let snap_name = args
        .first()
        .ok_or_else(|| "usage: mabox compose snapshot <SNAPSHOT_NAME>".to_owned())?;
    let client = globals.client()?;
    let mut entries = BTreeMap::new();
    for (svc_name, svc) in &compose.services {
        let sandbox_id = compose_sandbox_id(project, svc_name);
        let state: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "get",
                    "tenant": globals.tenant,
                    "sandbox": sandbox_id,
                }),
            )
            .await
            .map_err(|e| format!("compose snapshot: service {svc_name} not found: {e}"))?;
        let rev = state["revision"].as_u64().unwrap_or(1);
        let cp_id = format!("compose-{snap_name}-{svc_name}");
        let resp: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "snapshot",
                    "tenant": globals.tenant,
                    "sandbox": sandbox_id,
                    "checkpoint_id": cp_id,
                    "expected_revision": rev,
                    "idempotency_key": next_id("compose-snap"),
                }),
            )
            .await
            .map_err(|e| format!("failed snapshotting {svc_name}: {e}"))?;
        if let Some(op_id) = resp["operation_id"].as_str() {
            wait_for_operation(&client, op_id, READY_TIMEOUT_MS).await?;
        }
        entries.insert(
            svc_name.clone(),
            ComposeServiceSnapshotEntry {
                sandbox_id,
                checkpoint_id: cp_id,
                dns_name: svc_name.clone(),
                publish_ports: svc.ports.clone(),
            },
        );
    }

    let manifest = ComposeStackSnapshotManifest {
        project: project.to_owned(),
        snapshot_name: snap_name.clone(),
        network_id: format!("compose-{project}"),
        created_unix_ms: unix_now_ms(),
        services: entries,
    };
    let manifest_path = compose_snapshot_manifest_path(project, snap_name);
    if let Some(parent) = manifest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating snapshot dir: {e}"))?;
    }
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("failed writing compose snapshot manifest: {e}"))?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "snapshotted compose stack {project} as {snap_name} ({} services)",
            manifest.services.len()
        );
    }
    Ok(())
}

#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
async fn compose_fork(
    globals: &GlobalOpts,
    project: &str,
    _compose: &ComposeFile,
    args: &[String],
) -> Result<(), String> {
    let (snap_name, new_project) = parse_compose_fork_args(args)?;
    let target_project = new_project.unwrap_or_else(|| format!("{project}-{snap_name}"));
    let manifest_path = compose_snapshot_manifest_path(project, &snap_name);
    let manifest: ComposeStackSnapshotManifest =
        serde_json::from_slice(&fs::read(&manifest_path).map_err(|e| {
            format!(
                "compose snapshot {snap_name:?} not found at {}: {e}",
                manifest_path.display()
            )
        })?)
        .map_err(|e| format!("corrupt compose snapshot manifest: {e}"))?;

    let client = globals.client()?;
    let target_network = format!("compose-{target_project}");
    let _: Result<Value, _> = client
        .post_json(
            "/v1/networks",
            &json!({
                "tenant": globals.tenant,
                "network_id": target_network,
            }),
        )
        .await;

    let mut forked = Vec::new();
    for (svc_name, entry) in &manifest.services {
        let child_sb = compose_sandbox_id(&target_project, svc_name);
        let resp: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "fork",
                    "source_tenant": globals.tenant,
                    "source_sandbox": entry.sandbox_id,
                    "child_tenant": globals.tenant,
                    "child_sandbox": child_sb,
                    "checkpoint_id": entry.checkpoint_id,
                    "idempotency_key": next_id("compose-fork"),
                    "now_unix_ms": unix_now_ms(),
                }),
            )
            .await
            .map_err(|e| format!("failed forking compose service {svc_name}: {e}"))?;
        let rev = resp["sandbox"]["revision"].as_u64().unwrap_or(1);
        let assign: Value = client
            .post_json(
                "/v1/command",
                &json!({
                    "op": "assign",
                    "tenant": globals.tenant,
                    "sandbox": child_sb,
                    "node_id": "auto",
                    "expected_revision": rev,
                    "idempotency_key": next_id("compose-fork-assign"),
                }),
            )
            .await
            .map_err(|e| format!("failed assigning forked service {svc_name}: {e}"))?;
        if let Some(op_id) = assign["operation_id"].as_str() {
            wait_for_operation(&client, op_id, READY_TIMEOUT_MS).await?;
        }
        forked.push(json!({
            "service": svc_name,
            "sandbox": child_sb,
            "from_checkpoint": entry.checkpoint_id,
        }));
        if !globals.json_output {
            println!("forked {svc_name} -> {child_sb}");
        }
    }
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "source_project": project,
                "target_project": target_project,
                "network_id": target_network,
                "services": forked,
            }))
            .map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

#[cfg_attr(mutants, mutants::skip)]
async fn wait_for_service_health(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    hc: &ComposeHealthcheck,
) -> Result<(), String> {
    let attempts = hc.retries.max(1);
    let interval = Duration::from_millis(hc.interval_ms.clamp(250, 30_000));
    let cmd_str = format_healthcheck_command(&hc.test);
    if cmd_str.trim().is_empty() {
        return Ok(());
    }
    for attempt in 1..=attempts {
        let started = Instant::now();
        let res = client
            .post_json::<_, Value>(
                "/v1/exec",
                &json!({
                    "tenant": tenant,
                    "sandbox": sandbox_id,
                    "idempotency_key": next_id("compose-hc"),
                    "request_id": unix_now_ms(),
                    "program": "/bin/sh",
                    "args": ["-c", cmd_str],
                    "timeout_ms": hc.timeout_ms,
                    "wait_ms": hc.timeout_ms.clamp(1_000, 30_000),
                }),
            )
            .await;
        if let Ok(val) = res
            && val.get("result").unwrap_or(&val)["exit_code"].as_i64() == Some(0)
        {
            return Ok(());
        }
        if attempt < attempts {
            let remaining = interval.saturating_sub(started.elapsed());
            if !remaining.is_zero() {
                tokio::time::sleep(remaining).await;
            }
        }
    }
    Err(format!(
        "compose healthcheck for sandbox {sandbox_id} did not become healthy after {attempts} attempts"
    ))
}

fn sanitize_compose_ident(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn compose_sandbox_id(project: &str, service: &str) -> String {
    format!(
        "{}-{}",
        sanitize_compose_ident(project),
        sanitize_compose_ident(service)
    )
}

fn qualify_volume_name(project: &str, vol: &str) -> String {
    format!(
        "{}-{}",
        sanitize_compose_ident(project),
        sanitize_compose_ident(vol)
    )
}

fn compose_snapshot_manifest_path(project: &str, snap_name: &str) -> PathBuf {
    crate::dev_server::default_local_state_dir()
        .join("compose-snapshots")
        .join(project)
        .join(format!("{snap_name}.json"))
}

fn default_project_name(dir: &Path) -> String {
    fs::canonicalize(dir)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "mabox".to_owned())
}

fn resolve_compose_file_in(explicit: Option<&Path>, search_dir: &Path) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    for candidate in [
        "compose.yaml",
        "compose.yml",
        "docker-compose.yml",
        "docker-compose.yaml",
    ] {
        let p = search_dir.join(candidate);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(
        "no compose.yaml / docker-compose.yml found in current directory (pass -f <FILE>)"
            .to_owned(),
    )
}

#[cfg_attr(mutants, mutants::skip)]
fn resolve_compose_file(explicit: Option<&Path>) -> Result<PathBuf, String> {
    resolve_compose_file_in(explicit, Path::new("."))
}

fn parse_compose_volume_spec(
    project: &str,
    base_dir: &Path,
    raw: &str,
    idx: usize,
) -> Result<MountSpec, String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 2 {
        return Err(format!("invalid compose volume mount {raw:?}"));
    }
    let src = parts[0].trim();
    let dst = parts[1].trim();
    let read_only = parts
        .get(2)
        .is_some_and(|opts| opts.split(',').any(|o| o.trim() == "ro"));

    if src.starts_with('.') || src.starts_with('/') || src.starts_with('~') {
        let resolved = if src.starts_with('/') {
            PathBuf::from(src)
        } else {
            base_dir.join(src)
        };
        Ok(MountSpec {
            name: format!("bind-{idx}"),
            source: resolved.display().to_string(),
            mount_path: dst.to_owned(),
            read_only,
            write_mode: if read_only {
                MountWriteMode::ReadOnly
            } else {
                MountWriteMode::ReadWrite
            },
            ..MountSpec::default()
        })
    } else {
        let qualified = qualify_volume_name(project, src);
        let spec_str = if read_only {
            format!("{qualified}:{dst}:ro")
        } else {
            format!("{qualified}:{dst}")
        };
        parse_volume_mount_flag(&spec_str, idx)
    }
}

fn mesh_peer_ipv4_octets(idx: usize) -> (u8, u8) {
    let octet = u8::try_from((idx % 250).saturating_add(2)).unwrap_or(2);
    let hi = u8::try_from((idx / 250) % 255).unwrap_or(0);
    (hi, octet)
}

/// Resolves a compose service's listening ports plus whether they came solely
/// from the generic `8080` fallback (rather than explicit `ports:` or a
/// well-known middleware image/name).
fn resolve_compose_service_ports(svc_name: &str, svc: &ComposeService) -> (BTreeSet<u16>, bool) {
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    for raw in &svc.ports {
        for spec in crate::dev_ingress::parse_publish_ports(raw) {
            ports.insert(spec.guest_port);
        }
    }
    if !ports.is_empty() {
        return (ports, false);
    }
    let img = svc
        .image
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if img.contains("postgres") || svc_name.contains("postgres") || svc_name == "db" {
        ports.insert(5432);
        (ports, false)
    } else if img.contains("redis") || svc_name.contains("redis") {
        ports.insert(6379);
        (ports, false)
    } else if img.contains("mysql") || img.contains("mariadb") {
        ports.insert(3306);
        (ports, false)
    } else if img.contains("minio") {
        ports.insert(9000);
        (ports, false)
    } else {
        ports.insert(8080);
        (ports, true)
    }
}

/// Builds deterministic `MABOX_MESH_PEERS` (`<svc>:<port>@127.240.0.<idx>,...`)
/// covering peer services' declared ports (and well-known middleware defaults
/// for Postgres/Redis/MySQL/MinIO/HTTP when `ports:` is omitted).
///
/// When `self_service` is `Some(name)`:
/// - Excludes `name` itself so `mabox-guest-agent` never binds a loopback
///   `vsock:1030` forwarder on the service's own listening port (which causes
///   `bind(0.0.0.0:<port>)` to fail with `EADDRINUSE` on Linux).
/// - Excludes peer ports that collide with `name`'s own explicit or well-known
///   middleware listening ports, preventing sibling forwarders from stealing
///   the service's wildcard bind port.
#[must_use]
pub(crate) fn build_compose_mesh_peers_env_for_service(
    services: &BTreeMap<String, ComposeService>,
    self_service: Option<&str>,
) -> String {
    let self_owned_ports: BTreeSet<u16> = self_service
        .and_then(|name| {
            let svc = services.get(name)?;
            let (ports, is_fallback) = resolve_compose_service_ports(name, svc);
            (!is_fallback).then_some(ports)
        })
        .unwrap_or_default();

    let mut entries = Vec::new();
    for (idx, (svc_name, svc)) in services.iter().enumerate() {
        if self_service.is_some_and(|me| me == svc_name) {
            continue;
        }
        let (hi, octet) = mesh_peer_ipv4_octets(idx);
        let ip = format!("127.240.{hi}.{octet}");
        let (ports, _) = resolve_compose_service_ports(svc_name, svc);
        for port in ports {
            if !self_owned_ports.contains(&port) {
                entries.push(format!("{svc_name}:{port}@{ip}"));
            }
        }
    }
    entries.join(",")
}

/// Computes a deterministic topological startup order over `depends_on`,
/// failing closed on unknown dependencies or cycles.
pub(crate) fn topological_service_order(
    services: &BTreeMap<String, ComposeService>,
) -> Result<Vec<String>, String> {
    let graph: BTreeMap<String, Vec<String>> = services
        .iter()
        .map(|(name, svc)| (name.clone(), svc.depends_on.keys().cloned().collect()))
        .collect();
    mabox_core::fsm::compose_mesh::evaluate_compose_topological_order(&graph)
        .map_err(|err| err.to_string())
}

/// Parses a Compose YAML document into [`ComposeFile`].
#[allow(clippy::too_many_lines)]
pub(crate) fn parse_compose_yaml(raw: &str) -> Result<ComposeFile, String> {
    let root = parse_yaml_subset_to_json(raw)?;
    let obj = root
        .as_object()
        .ok_or_else(|| "compose file root must be a YAML mapping".to_owned())?;
    let project_name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let mut volumes = BTreeSet::new();
    if let Some(vol_map) = obj.get("volumes").and_then(Value::as_object) {
        for k in vol_map.keys() {
            volumes.insert(k.clone());
        }
    }

    let services_obj = obj
        .get("services")
        .and_then(Value::as_object)
        .ok_or_else(|| "compose file missing `services:` mapping".to_owned())?;

    let mut services = BTreeMap::new();
    for (svc_name, svc_val) in services_obj {
        let Some(svc_map) = svc_val.as_object() else {
            return Err(format!("compose service {svc_name:?} must be a mapping"));
        };
        let mut svc = ComposeService {
            image: svc_map
                .get("image")
                .and_then(Value::as_str)
                .map(interpolate_env_vars),
            working_dir: svc_map
                .get("working_dir")
                .and_then(Value::as_str)
                .map(interpolate_env_vars),
            ..ComposeService::default()
        };

        if let Some(build_val) = svc_map.get("build") {
            svc.build = Some(parse_compose_build(build_val)?);
        }
        if let Some(ep) = svc_map.get("entrypoint") {
            svc.entrypoint = Some(parse_string_or_vec(ep));
        }
        if let Some(cmd) = svc_map.get("command") {
            svc.command = Some(parse_string_or_vec(cmd));
        }
        if let Some(env_val) = svc_map.get("environment") {
            parse_env_map_or_list(env_val, &mut svc.environment);
        }
        if let Some(ef_val) = svc_map.get("env_file") {
            svc.env_files = parse_string_or_vec(ef_val);
        }
        if let Some(ports_val) = svc_map.get("ports").and_then(Value::as_array) {
            for p in ports_val {
                if let Some(s) = value_as_scalar_string(p) {
                    svc.ports.push(interpolate_env_vars(&s));
                }
            }
        }
        if let Some(vols_val) = svc_map.get("volumes").and_then(Value::as_array) {
            for v in vols_val {
                if let Some(s) = value_as_scalar_string(v) {
                    let expanded = interpolate_env_vars(&s);
                    if let Some((src, _)) = expanded.split_once(':')
                        && !src.starts_with('.')
                        && !src.starts_with('/')
                        && !src.starts_with('~')
                    {
                        volumes.insert(src.to_owned());
                    }
                    svc.volumes.push(expanded);
                }
            }
        }
        if let Some(dep_val) = svc_map.get("depends_on") {
            match dep_val {
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(dep) = item.as_str() {
                            svc.depends_on
                                .insert(dep.to_owned(), DependsOnCondition::ServiceStarted);
                        }
                    }
                }
                Value::Object(map) => {
                    for (dep, cfg) in map {
                        let cond = match cfg.get("condition").and_then(Value::as_str) {
                            Some("service_healthy") => DependsOnCondition::ServiceHealthy,
                            _ => DependsOnCondition::ServiceStarted,
                        };
                        svc.depends_on.insert(dep.clone(), cond);
                    }
                }
                _ => {}
            }
        }
        if let Some(hc_map) = svc_map.get("healthcheck").and_then(Value::as_object) {
            let test = hc_map
                .get("test")
                .map_or_else(Vec::new, parse_string_or_vec);
            let interval_ms = hc_map
                .get("interval")
                .and_then(Value::as_str)
                .and_then(|s| parse_duration_ms(s).ok())
                .unwrap_or(2_000);
            let timeout_ms = hc_map
                .get("timeout")
                .and_then(Value::as_str)
                .and_then(|s| parse_duration_ms(s).ok())
                .unwrap_or(5_000);
            let retries = hc_map
                .get("retries")
                .and_then(Value::as_u64)
                .and_then(|r| u32::try_from(r).ok())
                .unwrap_or(15);
            if !test.is_empty() {
                svc.healthcheck = Some(ComposeHealthcheck {
                    test,
                    interval_ms,
                    timeout_ms,
                    retries,
                });
            }
        }
        if let Some(lbl_val) = svc_map.get("labels") {
            parse_env_map_or_list(lbl_val, &mut svc.labels);
        }
        if let Some(ap_raw) = svc.labels.get("mabox.autopause").cloned()
            && let Ok(ms) = parse_duration_ms(&ap_raw)
        {
            svc.autopause_idle_ttl_ms = Some(ms);
        }
        services.insert(svc_name.clone(), svc);
    }

    Ok(ComposeFile {
        project_name,
        services,
        volumes,
    })
}

fn parse_compose_build(val: &Value) -> Result<ComposeBuildSpec, String> {
    match val {
        Value::String(ctx) => Ok(ComposeBuildSpec {
            context: interpolate_env_vars(ctx),
            dockerfile: "Dockerfile".to_owned(),
            target: None,
            args: BTreeMap::new(),
        }),
        Value::Object(map) => {
            let context = map
                .get("context")
                .and_then(Value::as_str)
                .map_or_else(|| ".".to_owned(), interpolate_env_vars);
            let dockerfile = map
                .get("dockerfile")
                .and_then(Value::as_str)
                .map_or_else(|| "Dockerfile".to_owned(), interpolate_env_vars);
            let target = map
                .get("target")
                .and_then(Value::as_str)
                .map(interpolate_env_vars);
            let mut args = BTreeMap::new();
            if let Some(a) = map.get("args") {
                parse_env_map_or_list(a, &mut args);
            }
            Ok(ComposeBuildSpec {
                context,
                dockerfile,
                target,
                args,
            })
        }
        _ => Err("compose `build:` must be a string path or mapping".to_owned()),
    }
}

fn parse_string_or_vec(val: &Value) -> Vec<String> {
    match val {
        Value::String(s) => vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            interpolate_env_vars(s),
        ],
        Value::Array(arr) => arr
            .iter()
            .filter_map(value_as_scalar_string)
            .map(|s| interpolate_env_vars(&s))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_env_map_or_list(val: &Value, out: &mut BTreeMap<String, String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let s = value_as_scalar_string(v).unwrap_or_default();
                out.insert(k.clone(), interpolate_env_vars(&s));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = value_as_scalar_string(item) {
                    if let Some((k, v)) = s.split_once('=') {
                        out.insert(k.trim().to_owned(), interpolate_env_vars(v));
                    } else if let Ok(env_v) = env::var(s.trim()) {
                        out.insert(s.trim().to_owned(), env_v);
                    }
                }
            }
        }
        _ => {}
    }
}

fn value_as_scalar_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => Some(String::new()),
        _ => None,
    }
}

fn interpolate_env_vars_with<F>(input: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$'
            && chars.get(i.saturating_add(1)) == Some(&'{')
            && let Some(end) = chars[i.saturating_add(2)..].iter().position(|c| *c == '}')
        {
            let expr_start = i.saturating_add(2);
            let expr_end = expr_start.saturating_add(end);
            let expr: String = chars[expr_start..expr_end].iter().collect();
            if let Some((name, def)) = expr.split_once(":-") {
                let val = lookup(name)
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| def.to_owned());
                out.push_str(&val);
            } else if let Some((name, def)) = expr.split_once('-') {
                let val = lookup(name).unwrap_or_else(|| def.to_owned());
                out.push_str(&val);
            } else if let Some(val) = lookup(&expr) {
                out.push_str(&val);
            }
            i = expr_end.saturating_add(1);
            continue;
        }
        out.push(chars[i]);
        i = i.saturating_add(1);
    }
    out
}

fn interpolate_env_vars(input: &str) -> String {
    interpolate_env_vars_with(input, |k| env::var(k).ok())
}

fn strip_quotes(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() >= 2
        && ((b[0] == b'"' && b[b.len() - 1] == b'"') || (b[0] == b'\'' && b[b.len() - 1] == b'\''))
    {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency pure-Rust YAML 1.2 subset parser -> serde_json::Value
// Supports: indent-based mappings & sequences, inline flow arrays `[...]`,
// inline flow objects `{...}`, quoted/unquoted scalars, booleans, ints, comments.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct YamlLine<'a> {
    indent: usize,
    text: &'a str,
}

/// Parses a Compose-compatible YAML subset into [`serde_json::Value`].
pub(crate) fn parse_yaml_subset_to_json(raw: &str) -> Result<Value, String> {
    let mut lines = Vec::new();
    for line in raw.lines() {
        let stripped = strip_yaml_comment(line);
        let trimmed_end = stripped.trim_end();
        let trimmed = trimmed_end.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = trimmed_end.bytes().take_while(|b| *b == b' ').count();
        lines.push(YamlLine {
            indent,
            text: &trimmed_end[indent..],
        });
    }
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let mut pos = 0;
    parse_yaml_block(&lines, &mut pos, lines[0].indent)
}

fn parse_yaml_block(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    min_indent: usize,
) -> Result<Value, String> {
    if *pos >= lines.len() {
        return Ok(Value::Null);
    }
    if lines[*pos].text.starts_with("- ") || lines[*pos].text == "-" {
        parse_yaml_seq(lines, pos, min_indent)
    } else {
        parse_yaml_map(lines, pos, min_indent)
    }
}

fn parse_yaml_seq(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    seq_indent: usize,
) -> Result<Value, String> {
    let mut arr = Vec::new();
    while let Some(line) = lines.get(*pos) {
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            return Err(format!("unexpected YAML indentation near {:?}", line.text));
        }
        let Some(rest) = line.text.strip_prefix('-') else {
            break;
        };
        let rest = rest.trim_start();
        *pos = pos.saturating_add(1);
        if rest.is_empty() {
            if let Some(next) = lines.get(*pos)
                && next.indent > seq_indent
            {
                arr.push(parse_yaml_block(lines, pos, next.indent)?);
            } else {
                arr.push(Value::Null);
            }
        } else if let Some((k, v)) = split_yaml_mapping_kv(rest) {
            let mut obj = Map::new();
            let item_indent = seq_indent.saturating_add(2);
            let val = if v.is_empty() {
                if let Some(next) = lines.get(*pos)
                    && next.indent > item_indent
                {
                    parse_yaml_block(lines, pos, next.indent)?
                } else {
                    Value::Null
                }
            } else {
                parse_yaml_scalar(v)?
            };
            obj.insert(k, val);
            // Parse any sibling keys indented under this sequence item.
            if let Some(next) = lines.get(*pos)
                && next.indent >= item_indent
            {
                let sub_indent = next.indent;
                if let Value::Object(extra) = parse_yaml_map(lines, pos, sub_indent)? {
                    for (ek, ev) in extra {
                        obj.insert(ek, ev);
                    }
                }
            }
            arr.push(Value::Object(obj));
        } else {
            arr.push(parse_yaml_scalar(rest)?);
        }
    }
    Ok(Value::Array(arr))
}

fn parse_yaml_map(
    lines: &[YamlLine<'_>],
    pos: &mut usize,
    map_indent: usize,
) -> Result<Value, String> {
    let mut map = Map::new();
    while let Some(line) = lines.get(*pos) {
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err(format!("unexpected YAML indentation near {:?}", line.text));
        }
        if line.text.starts_with("- ") || line.text == "-" {
            break;
        }
        let Some((key, val_part)) = split_yaml_mapping_kv(line.text) else {
            return Err(format!("expected YAML 'key: value' near {:?}", line.text));
        };
        *pos = pos.saturating_add(1);
        let value = if val_part.is_empty() {
            if let Some(next) = lines.get(*pos)
                && next.indent > map_indent
            {
                parse_yaml_block(lines, pos, next.indent)?
            } else if let Some(next) = lines.get(*pos)
                && next.indent == map_indent
                && (next.text.starts_with("- ") || next.text == "-")
            {
                parse_yaml_seq(lines, pos, map_indent)?
            } else {
                Value::Null
            }
        } else {
            parse_yaml_scalar(val_part)?
        };
        map.insert(key, value);
    }
    Ok(Value::Object(map))
}

fn split_yaml_mapping_kv(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let next_is_sep =
                    matches!(bytes.get(idx.saturating_add(1)), None | Some(b' ' | b'\t'));
                if next_is_sep {
                    let key = strip_quotes(text[..idx].trim());
                    let val = text[idx.saturating_add(1)..].trim();
                    return Some((key, val));
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_yaml_scalar(raw: &str) -> Result<Value, String> {
    let s = raw.trim();
    if s.is_empty() || s == "null" || s == "~" {
        return Ok(Value::Null);
    }
    if s.starts_with('[') && s.ends_with(']') {
        if let Ok(json_val) = serde_json::from_str::<Value>(s) {
            return Ok(json_val);
        }
        let inner = &s[1..s.len() - 1];
        let items = split_flow_items(inner)
            .into_iter()
            .filter(|i| !i.is_empty())
            .map(parse_yaml_scalar)
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Value::Array(items));
    }
    if s.starts_with('{') && s.ends_with('}') {
        if let Ok(json_val) = serde_json::from_str::<Value>(s) {
            return Ok(json_val);
        }
        let inner = &s[1..s.len() - 1];
        let mut obj = Map::new();
        for item in split_flow_items(inner) {
            if let Some((k, v)) = split_yaml_mapping_kv(item) {
                obj.insert(k, parse_yaml_scalar(v)?);
            }
        }
        return Ok(Value::Object(obj));
    }
    if let Some(unquoted) = s
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            s.strip_prefix('\'')
                .and_then(|rest| rest.strip_suffix('\''))
        })
    {
        return Ok(Value::String(unquoted.to_owned()));
    }
    if s == "true" {
        return Ok(Value::Bool(true));
    }
    if s == "false" {
        return Ok(Value::Bool(false));
    }
    if let Ok(i) = s.parse::<i64>() {
        return Ok(Value::Number(i.into()));
    }
    Ok(Value::String(s.to_owned()))
}

fn split_flow_items(inner: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    for (idx, b) in inner.bytes().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'[' | b'{' if !in_single && !in_double => depth = depth.saturating_add(1),
            b']' | b'}' if !in_single && !in_double => depth = depth.saturating_sub(1),
            b',' if !in_single && !in_double && depth == 0 => {
                items.push(inner[start..idx].trim());
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    if let Some(tail) = inner.get(start..).map(str::trim)
        && !tail.is_empty()
    {
        items.push(tail);
    }
    items
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (idx == 0 || bytes[idx - 1].is_ascii_whitespace()) =>
            {
                return &line[..idx];
            }
            _ => {}
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_control::MountKind;

    #[test]
    fn parses_real_compose_stack_and_orders_dag() {
        let yaml = r#"
---
# Full stack fixture
name: demo
services:
  app:
    build:
      context: ./app
      dockerfile: Dockerfile.prod
      target: release
      args:
        FOO: bar
    working_dir: /srv/app
    entrypoint: ["/usr/bin/env"]
    command: "node server.js"
    env_file: .env
    ports:
      - "8080:8080"
    environment:
      DATABASE_URL: postgres://postgres:secret@postgres:5432/app
      REDIS_URL: redis://redis:6379
    labels:
      mabox.autopause: 30s
    volumes:
      - ./src:/srv/app/src:ro
      - uploads:/srv/app/uploads
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_started
  postgres:
    image: postgres:16-alpine
    environment:
      - POSTGRES_PASSWORD=secret
      - POSTGRES_DB=app
    volumes:
      - pgdata:/var/lib/postgresql/data
    ports:
      - "5432:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 2s
      timeout: 5s
      retries: 10
  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"
volumes:
  pgdata:
...
"#;
        let parsed = parse_compose_yaml(yaml).expect("parse compose");
        assert_eq!(parsed.project_name.as_deref(), Some("demo"));
        assert!(parsed.volumes.contains("pgdata"));
        assert!(parsed.volumes.contains("uploads"));
        assert!(!parsed.volumes.contains("./src"));
        let order = topological_service_order(&parsed.services).expect("topo order");
        let pos_app = order.iter().position(|s| s == "app").expect("app");
        let pos_pg = order.iter().position(|s| s == "postgres").expect("pg");
        let pos_redis = order.iter().position(|s| s == "redis").expect("redis");
        assert!(pos_pg < pos_app && pos_redis < pos_app);

        let app = &parsed.services["app"];
        let build = app.build.as_ref().expect("build");
        assert_eq!(build.context, "./app");
        assert_eq!(build.dockerfile, "Dockerfile.prod");
        assert_eq!(build.target.as_deref(), Some("release"));
        assert_eq!(build.args.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(app.working_dir.as_deref(), Some("/srv/app"));
        assert_eq!(app.autopause_idle_ttl_ms, Some(30_000));
        assert_eq!(app.env_files, vec!["/bin/sh", "-c", ".env"]);
        assert_eq!(
            app.depends_on.get("postgres"),
            Some(&DependsOnCondition::ServiceHealthy)
        );
        assert_eq!(
            app.depends_on.get("redis"),
            Some(&DependsOnCondition::ServiceStarted)
        );

        let pg = &parsed.services["postgres"];
        assert_eq!(pg.image.as_deref(), Some("postgres:16-alpine"));
        assert_eq!(
            pg.environment.get("POSTGRES_PASSWORD").map(String::as_str),
            Some("secret")
        );
        let hc = pg.healthcheck.as_ref().expect("healthcheck");
        assert_eq!(hc.interval_ms, 2_000);
        assert_eq!(hc.timeout_ms, 5_000);
        assert_eq!(hc.retries, 10);

        let mesh_peers = build_compose_mesh_peers_env_for_service(&parsed.services, None);
        assert!(mesh_peers.contains("postgres:5432@127.240.0."));
        assert!(mesh_peers.contains("redis:6379@127.240.0."));
        assert!(mesh_peers.contains("app:8080@127.240.0."));
        // Per-service peers exclude self so the service can bind 0.0.0.0:<own_port>.
        let app_peers = build_compose_mesh_peers_env_for_service(&parsed.services, Some("app"));
        assert!(!app_peers.contains("app:"));
        assert!(app_peers.contains("postgres:5432@127.240.0."));
        assert!(app_peers.contains("redis:6379@127.240.0."));
    }

    #[test]
    fn rejects_compose_dependency_cycle() {
        let yaml = r"
services:
  a:
    image: alpine:3.20
    depends_on: [b]
  b:
    image: alpine:3.20
    depends_on: [a]
";
        let parsed = parse_compose_yaml(yaml).expect("parse");
        let err = topological_service_order(&parsed.services).expect_err("must detect cycle");
        assert!(err.contains("cycle"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn compose_helpers_and_yaml_parser_cover_all_edges() {
        // CLI helpers
        assert_eq!(
            parse_compose_logs_args(&["api".to_owned(), "--tail".to_owned(), "256".to_owned()])
                .expect("logs args"),
            (Some("api".to_owned()), 256)
        );
        assert!(parse_compose_logs_args(&["--tail".to_owned(), "bad".to_owned()]).is_err());
        assert!(parse_compose_logs_args(&["--bogus".to_owned()]).is_err());
        assert!(parse_compose_logs_args(&["a".to_owned(), "b".to_owned()]).is_err());

        assert_eq!(
            parse_compose_fork_args(&["s1".to_owned(), "--as".to_owned(), "proj2".to_owned()])
                .expect("fork args"),
            ("s1".to_owned(), Some("proj2".to_owned()))
        );
        assert_eq!(
            parse_compose_fork_args(&["--to".to_owned(), "p2".to_owned(), "s2".to_owned()])
                .expect("fork --to"),
            ("s2".to_owned(), Some("p2".to_owned()))
        );
        assert!(parse_compose_fork_args(&[]).is_err());
        assert!(parse_compose_fork_args(&["--bogus".to_owned()]).is_err());

        assert_eq!(
            build_compose_exec_forwarded_args(
                "My_App",
                &["web_1".to_owned(), "echo".to_owned(), "hi".to_owned()]
            )
            .expect("exec args"),
            vec!["my-app-web-1", "--", "echo", "hi"]
        );
        assert!(build_compose_exec_forwarded_args("app", &[]).is_err());
        assert!(build_compose_exec_forwarded_args("app", &["web".to_owned()]).is_err());

        // env_file + command + healthcheck helpers
        let mut env_map = BTreeMap::new();
        parse_env_file_contents(
            "\n# COMMENTED=1\nFOO=\"bar\"\nBAZ='qux'\nNOEQ\nPLAIN=123\n",
            &mut env_map,
        );
        assert_eq!(env_map.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(env_map.get("BAZ").map(String::as_str), Some("qux"));
        assert_eq!(env_map.get("PLAIN").map(String::as_str), Some("123"));
        assert_eq!(env_map.len(), 3);

        assert_eq!(
            build_compose_service_cmd(Some(&["/ep".to_owned()]), Some(&["arg".to_owned()])),
            Some(vec!["/ep".to_owned(), "arg".to_owned()])
        );
        assert_eq!(
            build_compose_service_cmd(Some(&["/ep".to_owned()]), None),
            Some(vec!["/ep".to_owned()])
        );
        assert_eq!(
            build_compose_service_cmd(None, Some(&["cmd".to_owned()])),
            Some(vec!["cmd".to_owned()])
        );
        assert_eq!(build_compose_service_cmd(None, None), None);

        assert_eq!(
            format_healthcheck_command(&["CMD-SHELL".to_owned(), "true".to_owned()]),
            "true"
        );
        assert_eq!(
            format_healthcheck_command(&["CMD".to_owned(), "pg_isready".to_owned()]),
            "pg_isready"
        );
        assert_eq!(
            format_healthcheck_command(&["curl".to_owned(), "-f".to_owned()]),
            "curl -f"
        );

        // Identifiers, paths, project names, file resolution
        assert_eq!(compose_sandbox_id("My_App", "db.1"), "my-app-db-1");
        assert_eq!(qualify_volume_name("My_App", "pg_data"), "my-app-pg-data");
        assert!(
            compose_snapshot_manifest_path("proj", "s1")
                .ends_with(Path::new("compose-snapshots").join("proj").join("s1.json"))
        );

        let dir = env::temp_dir().join(format!("mabox-compose-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        assert!(default_project_name(&dir).starts_with("mabox-compose-unit-"));
        assert_eq!(
            default_project_name(Path::new("/nonexistent/mabox/path/xyz")),
            "mabox"
        );
        assert!(resolve_compose_file_in(None, &dir).is_err());
        let explicit = Path::new("/tmp/custom.yaml");
        assert_eq!(
            resolve_compose_file_in(Some(explicit), &dir).expect("explicit"),
            explicit
        );
        let cfile = dir.join("docker-compose.yml");
        fs::write(&cfile, "services: {}\n").expect("write compose");
        assert_eq!(resolve_compose_file_in(None, &dir).expect("auto"), cfile);
        let _ = fs::remove_dir_all(&dir);

        // Volume spec parsing (relative, absolute, tilde, named rw/ro, invalid)
        let base = Path::new("/work/app");
        assert!(parse_compose_volume_spec("p", base, "bad", 0).is_err());
        let rel = parse_compose_volume_spec("p", base, "./src:/app:ro", 0).expect("rel");
        assert_eq!(rel.name, "bind-0");
        assert_eq!(rel.mount_path, "/app");
        assert_eq!(rel.kind, MountKind::HostPath);
        assert!(rel.read_only);
        assert_eq!(rel.write_mode, MountWriteMode::ReadOnly);
        assert_eq!(PathBuf::from(&rel.source), base.join("./src"));
        let abs = parse_compose_volume_spec("p", base, "/host/data:/data", 1).expect("abs");
        assert_eq!(abs.source, "/host/data");
        assert!(!abs.read_only);
        assert_eq!(abs.write_mode, MountWriteMode::ReadWrite);
        let tilde = parse_compose_volume_spec("p", base, "~/cfg:/cfg", 2).expect("tilde");
        assert_eq!(tilde.kind, MountKind::HostPath);
        let named_ro =
            parse_compose_volume_spec("p", base, "pgdata:/var/lib/pg:ro", 3).expect("ro");
        assert_eq!(named_ro.kind, MountKind::Volume);
        assert!(named_ro.read_only);
        let named_writable =
            parse_compose_volume_spec("p", base, "pgdata:/var/lib/pg", 4).expect("rw");
        assert_eq!(named_writable.kind, MountKind::Volume);
        assert!(!named_writable.read_only);

        // Mesh peer octet arithmetic & middleware port defaults
        assert_eq!(mesh_peer_ipv4_octets(0), (0, 2));
        assert_eq!(mesh_peer_ipv4_octets(1), (0, 3));
        assert_eq!(mesh_peer_ipv4_octets(250), (1, 2));
        assert_eq!(mesh_peer_ipv4_octets(251), (1, 3));

        let mut svcs = BTreeMap::new();
        svcs.insert(
            "db".to_owned(),
            ComposeService {
                image: Some("custom:1".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "pg_by_img".to_owned(),
            ComposeService {
                image: Some("postgres:16".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "postgres_by_name".to_owned(),
            ComposeService {
                image: Some("custom:1".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "cache".to_owned(),
            ComposeService {
                image: Some("redis:7".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "redis_by_name".to_owned(),
            ComposeService {
                image: Some("custom:1".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "sql".to_owned(),
            ComposeService {
                image: Some("mariadb:11".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "mysql_img".to_owned(),
            ComposeService {
                image: Some("mysql:8".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "s3".to_owned(),
            ComposeService {
                image: Some("minio/minio".to_owned()),
                ..ComposeService::default()
            },
        );
        svcs.insert(
            "web".to_owned(),
            ComposeService {
                image: Some("nginx:alpine".to_owned()),
                ..ComposeService::default()
            },
        );
        let peers = build_compose_mesh_peers_env_for_service(&svcs, None);
        assert!(peers.contains("db:5432@127.240.0."));
        assert!(peers.contains("pg_by_img:5432@127.240.0."));
        assert!(peers.contains("postgres_by_name:5432@127.240.0."));
        assert!(peers.contains("cache:6379@127.240.0."));
        assert!(peers.contains("redis_by_name:6379@127.240.0."));
        assert!(peers.contains("sql:3306@127.240.0."));
        assert!(peers.contains("mysql_img:3306@127.240.0."));
        assert!(peers.contains("s3:9000@127.240.0."));
        assert!(peers.contains("web:8080@127.240.0."));

        // Per-service self & colliding-port exclusion for every well-known middleware
        // class and explicit vs fallback HTTP port.
        let db_peers = build_compose_mesh_peers_env_for_service(&svcs, Some("db"));
        assert!(!db_peers.contains("db:5432"));
        assert!(!db_peers.contains("pg_by_img:5432"));
        assert!(db_peers.contains("cache:6379@127.240.0."));
        let cache_peers = build_compose_mesh_peers_env_for_service(&svcs, Some("cache"));
        assert!(!cache_peers.contains(":6379@"));
        assert!(cache_peers.contains("db:5432@127.240.0."));
        let sql_peers = build_compose_mesh_peers_env_for_service(&svcs, Some("sql"));
        assert!(!sql_peers.contains(":3306@"));
        assert!(sql_peers.contains("db:5432@127.240.0."));
        let mut s3_pair = BTreeMap::new();
        s3_pair.insert(
            "s3a".to_owned(),
            ComposeService {
                image: Some("minio/minio".to_owned()),
                ..ComposeService::default()
            },
        );
        s3_pair.insert(
            "s3b".to_owned(),
            ComposeService {
                image: Some("minio/minio".to_owned()),
                ..ComposeService::default()
            },
        );
        assert_eq!(
            build_compose_mesh_peers_env_for_service(&s3_pair, Some("s3a")),
            ""
        );

        let mut http_pair = BTreeMap::new();
        http_pair.insert(
            "backend".to_owned(),
            ComposeService {
                image: Some("default".to_owned()),
                ports: vec!["18491:8080".to_owned()],
                ..ComposeService::default()
            },
        );
        http_pair.insert(
            "frontend".to_owned(),
            ComposeService {
                image: Some("default".to_owned()),
                ..ComposeService::default()
            },
        );
        // `backend` explicitly owns port 8080 -> must NOT receive `frontend:8080` fallback.
        assert_eq!(
            build_compose_mesh_peers_env_for_service(&http_pair, Some("backend")),
            ""
        );
        // `frontend` has no explicit ports (fallback only) -> MUST still receive `backend:8080`.
        assert_eq!(
            build_compose_mesh_peers_env_for_service(&http_pair, Some("frontend")),
            "backend:8080@127.240.0.2"
        );

        // interpolate_env_vars_with edges
        let lookup = |k: &str| match k {
            "SET" => Some("val".to_owned()),
            "EMPTY" => Some(String::new()),
            _ => None,
        };
        assert_eq!(interpolate_env_vars_with("a-${SET}-b", lookup), "a-val-b");
        assert_eq!(interpolate_env_vars_with("${MISSING:-fb}", lookup), "fb");
        assert_eq!(interpolate_env_vars_with("${EMPTY:-fb}", lookup), "fb");
        assert_eq!(interpolate_env_vars_with("${EMPTY-fb}", lookup), "");
        assert_eq!(interpolate_env_vars_with("${MISSING-fb}", lookup), "fb");
        assert_eq!(interpolate_env_vars_with("${MISSING}", lookup), "");
        assert_eq!(
            interpolate_env_vars_with("$plain ${unclosed", lookup),
            "$plain ${unclosed"
        );
        assert_eq!(strip_quotes("'abc'"), "abc");
        assert_eq!(strip_quotes("x"), "x");
        assert_eq!(strip_quotes("\"unclosed"), "\"unclosed");
        assert_eq!(strip_quotes("unopened\""), "unopened\"");
        assert_eq!(strip_quotes("'unclosed"), "'unclosed");
        assert_eq!(strip_quotes("unopened'"), "unopened'");

        // YAML subset parser edges: empty, comments, flow arrays/objects (unquoted & nested),
        // booleans, numbers, null, ~, quoted strings & keys with # and :, block seq of maps, same-indent seq.
        assert_eq!(parse_yaml_subset_to_json("").expect("empty"), json!({}));
        let complex = parse_yaml_subset_to_json(
            r#"
flag_t: true # trailing comment
flag_f: false
num: 42
nil1: null
nil2: ~
empty_mid:
next_key: 9
quoted: "a: b # not comment"
squote: 'c: d # also kept'
"k: 1": "it's" # real comment after double quote containing apostrophe
'k: 2': 'say "hi' # real comment after single quote containing one double quote
"it's: k3": foo# bar
'say "hi: k4': "42"
squoted_bool: 'true'
unclosed_arr: "[unclosed"
unopened_arr: "unopened]"
unclosed_obj: "{unclosed"
unopened_obj: "unopened}"
raw_unclosed_arr: [unclosed
raw_unopened_arr: unopened]
raw_unclosed_obj: {unclosed
raw_unopened_obj: unopened}
raw_unclosed_dq: "unclosed
raw_unopened_dq: unopened"
raw_unclosed_sq: 'unclosed
raw_unopened_sq: unopened'
flow_arr: [alpha, [nested, "x],y", 'z],w', tail], {k: v}, "a,b", 'c,d', "a'b,c", 'x"y,z', "[not,nested]", '[also,not]']
flow_obj: {x: true, y: 7}
same_indent:
- one
- two
items:
  - parent:
      child: 1
  - empty_top:
    sibling: 2
  - name: first
    nested:
      a: 1
    empty_child:
  -
    deep: yes
  -
  - tail
"#,
        )
        .expect("complex yaml");
        assert_eq!(complex["flag_t"], json!(true));
        assert_eq!(complex["flag_f"], json!(false));
        assert_eq!(complex["num"], json!(42));
        assert_eq!(complex["nil1"], json!(null));
        assert_eq!(complex["nil2"], json!(null));
        assert_eq!(complex["empty_mid"], json!(null));
        assert_eq!(complex["next_key"], json!(9));
        assert_eq!(complex["quoted"], json!("a: b # not comment"));
        assert_eq!(complex["squote"], json!("c: d # also kept"));
        assert_eq!(complex["k: 1"], json!("it's"));
        assert_eq!(complex["k: 2"], json!("say \"hi"));
        assert_eq!(complex["it's: k3"], json!("foo# bar"));
        assert_eq!(complex["say \"hi: k4"], json!("42"));
        assert_eq!(complex["squoted_bool"], json!("true"));
        assert_eq!(complex["raw_unclosed_arr"], json!("[unclosed"));
        assert_eq!(complex["raw_unopened_arr"], json!("unopened]"));
        assert_eq!(complex["raw_unclosed_obj"], json!("{unclosed"));
        assert_eq!(complex["raw_unopened_obj"], json!("unopened}"));
        assert_eq!(complex["raw_unclosed_dq"], json!("\"unclosed"));
        assert_eq!(complex["raw_unopened_dq"], json!("unopened\""));
        assert_eq!(complex["raw_unclosed_sq"], json!("'unclosed"));
        assert_eq!(complex["raw_unopened_sq"], json!("unopened'"));
        assert_eq!(
            complex["flow_arr"],
            json!([
                "alpha",
                ["nested", "x],y", "z],w", "tail"],
                {"k": "v"},
                "a,b",
                "c,d",
                "a'b,c",
                "x\"y,z",
                "[not,nested]",
                "[also,not]"
            ])
        );
        assert_eq!(complex["flow_obj"], json!({"x": true, "y": 7}));
        assert_eq!(complex["same_indent"], json!(["one", "two"]));
        assert_eq!(complex["items"][0]["parent"]["child"], json!(1));
        assert_eq!(complex["items"][1]["empty_top"], json!(null));
        assert_eq!(complex["items"][1]["sibling"], json!(2));
        assert_eq!(complex["items"][2]["name"], json!("first"));
        assert_eq!(complex["items"][2]["nested"]["a"], json!(1));
        assert_eq!(complex["items"][2]["empty_child"], json!(null));
        assert_eq!(complex["items"][3]["deep"], json!("yes"));
        assert_eq!(complex["items"][4], json!(null));
        assert_eq!(complex["items"][5], json!("tail"));

        // Map termination on same-indent sequence item (`- ` or `-`)
        assert_eq!(
            parse_yaml_subset_to_json("a: 1\n- b\n").expect("map before seq"),
            json!({"a": 1})
        );
        assert_eq!(
            parse_yaml_subset_to_json("a: 1\n-\n").expect("map before bare dash"),
            json!({"a": 1})
        );

        // YAML error guards & compose validation errors
        assert!(parse_yaml_subset_to_json("a: 1\n  b: 2\n").is_err());
        assert!(parse_yaml_subset_to_json("- a\n  - b\n").is_err());
        assert!(parse_yaml_subset_to_json("not_a_kv\n").is_err());
        assert!(parse_compose_yaml("- a\n- b\n").is_err());
        assert!(parse_compose_yaml("name: x\n").is_err());
        assert!(parse_compose_yaml("services:\n  bad: 123\n").is_err());
        assert!(parse_compose_build(&json!(123)).is_err());
        assert_eq!(
            parse_compose_build(&json!("./ctx"))
                .expect("str build")
                .dockerfile,
            "Dockerfile"
        );
        assert_eq!(parse_string_or_vec(&json!(123)), Vec::<String>::new());
        assert_eq!(value_as_scalar_string(&json!([1])), None);
        assert_eq!(value_as_scalar_string(&json!(42)).as_deref(), Some("42"));
        assert_eq!(
            value_as_scalar_string(&json!(true)).as_deref(),
            Some("true")
        );
        assert_eq!(value_as_scalar_string(&json!(null)).as_deref(), Some(""));
    }
}
