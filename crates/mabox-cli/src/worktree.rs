//! CLI frontend for Isolated Agent Worktrees (`mabox worktree` / `mabox wt`).
//!
//! Bridges `crates/mabox-workspace` onto `mabox-cli`'s existing HTTP/HTTPS
//! [`ApiClient`], interactive PTY `shell`, and VSOCK `port-forward`.

use std::collections::BTreeMap;
use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use mabox_workspace::{
    BoxFuture, CreateSandboxRequest, DiffOptions, EngineSettings, ExecOutput, ExecRequest,
    ForkOptions, ForkSandboxRequest, InitOptions, MergeStatus, PublishMode, PublishOptions,
    RefreshBaseOptions, SandboxInfo, SecretSpec, StorageBackend, TemplateInfo,
    WorkspaceControlClient, WorkspaceEngine, WorkspaceError, WorkspaceMountSpec, WorkspacePreset,
    is_local_endpoint,
};
use serde_json::{Value, json};

use crate::http_client::ApiClient;
use crate::{
    GlobalOpts, READY_TIMEOUT_MS, base64_decode, base64_encode, cmd_pipe, cmd_port_forward,
    cmd_shell, get_sandbox, next_id, parse_secret_flag, run_exec_capture, select_healthy_node,
    take_value, unix_now_ms, wait_for_observed, wait_for_operation,
};

/// Adapter implementing [`WorkspaceControlClient`] over `mabox-cli`'s
/// existing [`ApiClient`] (public HTTP/HTTPS API only).
#[derive(Clone)]
pub struct CliWorkspaceClient {
    api: ApiClient,
}

impl CliWorkspaceClient {
    #[must_use]
    pub fn new(api: ApiClient) -> Self {
        Self { api }
    }
}

fn map_err(err: impl std::fmt::Display) -> WorkspaceError {
    WorkspaceError::ControlPlane(err.to_string())
}

fn parse_sandbox_info(val: &Value) -> SandboxInfo {
    SandboxInfo {
        tenant: val["tenant"].as_str().unwrap_or("default").to_owned(),
        sandbox: val["sandbox"].as_str().unwrap_or_default().to_owned(),
        observed: val["observed"].as_str().unwrap_or("Unknown").to_owned(),
        revision: val["revision"].as_u64().unwrap_or(0),
        assigned_node: val["assigned_node"].as_str().map(ToOwned::to_owned),
        checkpoint_id: val["checkpoint"]["checkpoint_id"]
            .as_str()
            .map(ToOwned::to_owned),
    }
}

impl WorkspaceControlClient for CliWorkspaceClient {
    fn healthz(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let res: Result<Value, _> = self.api.get_json("/healthz").await;
            Ok(res.is_ok())
        })
    }

    fn list_sandboxes<'a>(&'a self, tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
        Box::pin(async move {
            let state: Value = self.api.get_json("/v1/state").await.map_err(map_err)?;
            let mut out = Vec::new();
            if let Some(list) = state["sandboxes"].as_array() {
                for item in list {
                    let info = parse_sandbox_info(item);
                    if info.tenant == tenant {
                        out.push(info);
                    }
                }
            }
            Ok(out)
        })
    }

    fn get_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, Option<SandboxInfo>> {
        Box::pin(async move {
            let res: Result<Value, _> = self
                .api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "get",
                        "tenant": tenant,
                        "sandbox": sandbox_id,
                    }),
                )
                .await;
            match res {
                Ok(val) => Ok(Some(parse_sandbox_info(&val))),
                Err(err) if err.status == Some(404) => Ok(None),
                Err(err) => Err(map_err(err)),
            }
        })
    }

    #[allow(clippy::too_many_lines)]
    fn create_and_start_sandbox(
        &self,
        request: CreateSandboxRequest,
    ) -> BoxFuture<'_, SandboxInfo> {
        Box::pin(async move {
            let node_id = select_healthy_node(&self.api, request.vcpu_count, request.memory_mib)
                .await
                .map_err(map_err)?;

            let default_egress = if request.allowed_hosts.is_empty() && request.allow_private_ips {
                "Allow"
            } else {
                "Deny"
            };
            let autopause = if request.idle_evict_secs > 0 {
                json!({
                    "enabled": true,
                    "idle_ttl_ms": request.idle_evict_secs.saturating_mul(1000),
                    "grace_period_ms": 5_000,
                })
            } else {
                json!({
                    "enabled": false,
                    "idle_ttl_ms": 0,
                    "grace_period_ms": 0,
                })
            };

            let mounts: Vec<Value> = request
                .mounts
                .iter()
                .map(|m| {
                    json!({
                        "name": m.name,
                        "source": m.source,
                        "mount_path": m.mount_path,
                        "read_only": m.read_only,
                        "kind": m.kind,
                        "write_mode": m.write_mode,
                        "hide_paths": m.hide_paths,
                    })
                })
                .collect();

            let secrets: Vec<Value> = request
                .secrets
                .iter()
                .map(|s| {
                    let mut obj = json!({
                        "env_name": s.env_name,
                        "allowed_hosts": s.allowed_hosts,
                        "secret_ref": s.secret_ref,
                    });
                    if let Some(ph) = &s.placeholder {
                        obj["placeholder"] = json!(ph);
                    }
                    obj
                })
                .collect();

            let mut policy = json!({
                "pool": "",
                "autopause": autopause,
                "network": {
                    "default_ingress": "Deny",
                    "default_egress": default_egress,
                    "rules": [],
                    "allowed_hosts": request.allowed_hosts,
                    "blocked_hosts": [],
                    "allow_private_ips": request.allow_private_ips,
                },
                "vaults": [],
                "mounts": mounts,
                "secrets": secrets,
            });
            if let Some(min_class) = &request.isolation_class {
                policy["isolation"] = json!({ "min_class": min_class });
            }

            let mut create_body = json!({
                "op": "create",
                "tenant": request.tenant,
                "sandbox": request.sandbox_id,
                "spec": {
                    "image_ref": request.image_ref,
                    "vcpu_count": request.vcpu_count,
                    "memory_mib": request.memory_mib,
                    "renewal_window_ms": 30_000,
                },
                "policy": policy,
                "idempotency_key": next_id("wt-create"),
                "now_unix_ms": unix_now_ms(),
            });
            if let Some(tmpl) = &request.template {
                create_body["template"] = json!(tmpl);
            }

            let created: Value = self
                .api
                .post_json("/v1/command", &create_body)
                .await
                .map_err(map_err)?;
            let rev = created["sandbox"]["revision"].as_u64().unwrap_or(1);

            let assigned: Value = self
                .api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "assign",
                        "tenant": request.tenant,
                        "sandbox": request.sandbox_id,
                        "node_id": node_id,
                        "expected_revision": rev,
                        "idempotency_key": next_id("wt-assign"),
                    }),
                )
                .await
                .map_err(map_err)?;
            let op_id = assigned["operation_id"]
                .as_str()
                .ok_or_else(|| map_err("missing operation_id from assign"))?;
            wait_for_operation(&self.api, op_id, READY_TIMEOUT_MS)
                .await
                .map_err(map_err)?;
            let running =
                wait_for_observed(&self.api, &request.tenant, &request.sandbox_id, "Running")
                    .await
                    .map_err(map_err)?;
            Ok(parse_sandbox_info(&running))
        })
    }

    fn exec(&self, request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
        Box::pin(async move {
            let (exit_code, stdout, stderr) = run_exec_capture(
                &self.api,
                &request.tenant,
                &request.sandbox_id,
                &request.command,
                request.cwd,
                request.env,
                request.timeout_ms,
            )
            .await
            .map_err(map_err)?;
            Ok(ExecOutput {
                exit_code,
                stdout,
                stderr,
            })
        })
    }

    fn pause_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        Box::pin(async move {
            let latest = get_sandbox(&self.api, tenant, sandbox_id)
                .await
                .map_err(map_err)?;
            let rev = latest["revision"].as_u64().unwrap_or(0);
            let resp: Value = self
                .api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "pause",
                        "tenant": tenant,
                        "sandbox": sandbox_id,
                        "expected_revision": rev,
                        "idempotency_key": next_id("wt-pause"),
                        "checkpoint_id": checkpoint_id,
                    }),
                )
                .await
                .map_err(map_err)?;
            let op_id = resp["operation_id"]
                .as_str()
                .ok_or_else(|| map_err("missing operation_id from pause"))?;
            wait_for_operation(&self.api, op_id, READY_TIMEOUT_MS)
                .await
                .map_err(map_err)?;
            let paused = wait_for_observed(&self.api, tenant, sandbox_id, "Paused")
                .await
                .map_err(map_err)?;
            Ok(parse_sandbox_info(&paused))
        })
    }

    fn resume_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        Box::pin(async move {
            let latest = get_sandbox(&self.api, tenant, sandbox_id)
                .await
                .map_err(map_err)?;
            let rev = latest["revision"].as_u64().unwrap_or(0);
            let resp: Value = self
                .api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "resume",
                        "tenant": tenant,
                        "sandbox": sandbox_id,
                        "expected_revision": rev,
                        "idempotency_key": next_id("wt-resume"),
                    }),
                )
                .await
                .map_err(map_err)?;
            let op_id = resp["operation_id"]
                .as_str()
                .ok_or_else(|| map_err("missing operation_id from resume"))?;
            wait_for_operation(&self.api, op_id, READY_TIMEOUT_MS)
                .await
                .map_err(map_err)?;
            let running = wait_for_observed(&self.api, tenant, sandbox_id, "Running")
                .await
                .map_err(map_err)?;
            Ok(parse_sandbox_info(&running))
        })
    }

    fn fork_sandbox(&self, request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
        Box::pin(async move {
            let parent = get_sandbox(&self.api, &request.tenant, &request.source_sandbox)
                .await
                .map_err(map_err)?;
            let target_node = match parent["assigned_node"].as_str().map(ToOwned::to_owned) {
                Some(node) => node,
                None => select_healthy_node(&self.api, 1, 256)
                    .await
                    .map_err(map_err)?,
            };

            let mut body = json!({
                "op": "fork",
                "source_tenant": request.tenant,
                "source_sandbox": request.source_sandbox,
                "child_tenant": request.tenant,
                "child_sandbox": request.child_sandbox,
                "checkpoint_id": request.checkpoint_id,
                "idempotency_key": next_id("wt-fork"),
                "now_unix_ms": unix_now_ms(),
            });
            if let Some(policy) = request.policy_override {
                body["policy_override"] = policy;
            }

            let forked: Value = self
                .api
                .post_json("/v1/command", &body)
                .await
                .map_err(map_err)?;
            let child_rev = forked["sandbox"]["revision"].as_u64().unwrap_or(1);

            let assigned: Value = self
                .api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "assign",
                        "tenant": request.tenant,
                        "sandbox": request.child_sandbox,
                        "node_id": target_node,
                        "expected_revision": child_rev,
                        "idempotency_key": next_id("wt-fork-assign"),
                    }),
                )
                .await
                .map_err(map_err)?;
            let op_id = assigned["operation_id"]
                .as_str()
                .ok_or_else(|| map_err("missing operation_id from fork assign"))?;
            wait_for_operation(&self.api, op_id, READY_TIMEOUT_MS)
                .await
                .map_err(map_err)?;
            let running = wait_for_observed(
                &self.api,
                &request.tenant,
                &request.child_sandbox,
                "Running",
            )
            .await
            .map_err(map_err)?;
            Ok(parse_sandbox_info(&running))
        })
    }

    fn restore_sandbox<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        checkpoint_id: &'a str,
    ) -> BoxFuture<'a, SandboxInfo> {
        Box::pin(async move {
            let latest = get_sandbox(&self.api, tenant, sandbox_id)
                .await
                .map_err(map_err)?;
            let rev = latest["revision"].as_u64().unwrap_or(0);
            let target_node = match latest["assigned_node"].as_str().map(ToOwned::to_owned) {
                Some(node) => node,
                None => select_healthy_node(&self.api, 1, 256)
                    .await
                    .map_err(map_err)?,
            };
            let resp: Value = self
                .api
                .post_json(
                    "/v1/command",
                    &json!({
                        "op": "restore",
                        "tenant": tenant,
                        "sandbox": sandbox_id,
                        "node_id": target_node,
                        "expected_revision": rev,
                        "checkpoint_id": checkpoint_id,
                        "idempotency_key": next_id("wt-restore"),
                    }),
                )
                .await
                .map_err(map_err)?;
            let op_id = resp["operation_id"]
                .as_str()
                .ok_or_else(|| map_err("missing operation_id from restore"))?;
            wait_for_operation(&self.api, op_id, READY_TIMEOUT_MS)
                .await
                .map_err(map_err)?;
            let running = wait_for_observed(&self.api, tenant, sandbox_id, "Running")
                .await
                .map_err(map_err)?;
            Ok(parse_sandbox_info(&running))
        })
    }

    fn destroy_sandbox<'a>(&'a self, tenant: &'a str, sandbox_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = crate::destroy_sandbox(&self.api, tenant, sandbox_id)
                .await
                .map_err(map_err)?;
            Ok(())
        })
    }

    fn write_guest_file<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            // Keep each base64 env payload well below Linux MAX_ARG_STRLEN
            // (128 KiB): 48 KiB raw encodes to 64 KiB base64.
            const CHUNK_RAW_BYTES: usize = 48 * 1024;

            if bytes.len() <= CHUNK_RAW_BYTES {
                let encoded = base64_encode(bytes);
                let mut env_vars = BTreeMap::new();
                env_vars.insert("MABOX_CP_B64".to_owned(), encoded);
                let cmd = vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    r#"set -eu; mkdir -p "$(dirname "$1")"; printf "%s" "$MABOX_CP_B64" | base64 -d > "$1""#
                        .to_owned(),
                    "--".to_owned(),
                    guest_path.to_owned(),
                ];
                let (exit_code, _, stderr) = run_exec_capture(
                    &self.api,
                    tenant,
                    sandbox_id,
                    &cmd,
                    None,
                    env_vars,
                    Some(30_000),
                )
                .await
                .map_err(map_err)?;
                if exit_code != 0 {
                    return Err(WorkspaceError::ExecFailed(format!(
                        "write_guest_file `{guest_path}` failed (exit={exit_code}): {}",
                        String::from_utf8_lossy(&stderr).trim()
                    )));
                }
                return Ok(());
            }

            let tmp_path = format!("{guest_path}.mabox-tmp-{}", next_id("cp"));
            let total_chunks = bytes.chunks(CHUNK_RAW_BYTES).len();
            for (idx, chunk) in bytes.chunks(CHUNK_RAW_BYTES).enumerate() {
                let encoded = base64_encode(chunk);
                let mut env_vars = BTreeMap::new();
                env_vars.insert("MABOX_CP_B64".to_owned(), encoded);
                let script = if idx == 0 {
                    r#"set -eu; mkdir -p "$(dirname "$1")"; printf "%s" "$MABOX_CP_B64" | base64 -d > "$2""#
                } else if idx + 1 == total_chunks {
                    r#"set -eu; printf "%s" "$MABOX_CP_B64" | base64 -d >> "$2"; mv -f "$2" "$1""#
                } else {
                    r#"set -eu; printf "%s" "$MABOX_CP_B64" | base64 -d >> "$2""#
                };
                let cmd = vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    script.to_owned(),
                    "--".to_owned(),
                    guest_path.to_owned(),
                    tmp_path.clone(),
                ];
                let (exit_code, _, stderr) = run_exec_capture(
                    &self.api,
                    tenant,
                    sandbox_id,
                    &cmd,
                    None,
                    env_vars,
                    Some(30_000),
                )
                .await
                .map_err(map_err)?;
                if exit_code != 0 {
                    return Err(WorkspaceError::ExecFailed(format!(
                        "write_guest_file `{guest_path}` chunk {idx}/{total_chunks} failed (exit={exit_code}): {}",
                        String::from_utf8_lossy(&stderr).trim()
                    )));
                }
            }
            Ok(())
        })
    }

    fn read_guest_file<'a>(
        &'a self,
        tenant: &'a str,
        sandbox_id: &'a str,
        guest_path: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let cmd = vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                r#"base64 "$1" | tr -d "\r\n""#.to_owned(),
                "--".to_owned(),
                guest_path.to_owned(),
            ];
            let (exit_code, stdout, stderr) = run_exec_capture(
                &self.api,
                tenant,
                sandbox_id,
                &cmd,
                None,
                BTreeMap::new(),
                Some(30_000),
            )
            .await
            .map_err(map_err)?;
            if exit_code != 0 {
                return Err(WorkspaceError::ExecFailed(format!(
                    "read_guest_file `{guest_path}` failed (exit={exit_code}): {}",
                    String::from_utf8_lossy(&stderr).trim()
                )));
            }
            base64_decode(String::from_utf8_lossy(&stdout).trim()).map_err(map_err)
        })
    }

    fn get_template<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
    ) -> BoxFuture<'a, Option<TemplateInfo>> {
        Box::pin(async move {
            let path = format!("/v1/templates/{template_id}?tenant={tenant}");
            let res: Result<Value, _> = self.api.get_json(&path).await;
            match res {
                Ok(val) => {
                    let has_start_cmd = val["spec"]["steps"].as_array().is_some_and(|steps| {
                        steps.iter().any(|s| {
                            s.get("StartCmd").is_some() || s["kind"].as_str() == Some("start_cmd")
                        })
                    });
                    Ok(Some(TemplateInfo {
                        template_id: val["template_id"]
                            .as_str()
                            .unwrap_or(template_id)
                            .to_owned(),
                        version: val["version"].as_u64().unwrap_or(1),
                        status: val["status"].as_str().unwrap_or("unknown").to_owned(),
                        has_start_cmd,
                        spec: val["spec"].clone(),
                    }))
                }
                Err(err) if err.status == Some(404) => Ok(None),
                Err(err) => Err(map_err(err)),
            }
        })
    }

    fn rebuild_template<'a>(
        &'a self,
        tenant: &'a str,
        template_id: &'a str,
        spec: Value,
    ) -> BoxFuture<'a, TemplateInfo> {
        Box::pin(async move {
            let payload = json!({
                "tenant": tenant,
                "template_id": template_id,
                "spec": spec,
                "build": true,
            });
            let mut record: Value = self
                .api
                .post_json("/v1/templates?wait_ms=15000", &payload)
                .await
                .map_err(map_err)?;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
            while matches!(record["status"].as_str(), Some("pending" | "building")) {
                if tokio::time::Instant::now() >= deadline {
                    return Err(map_err(format!(
                        "timed out waiting for template `{template_id}` refresh"
                    )));
                }
                let path = format!("/v1/templates/{template_id}?tenant={tenant}&wait_ms=15000");
                record = self.api.get_json(&path).await.map_err(map_err)?;
            }
            if record["status"].as_str() == Some("failed") {
                return Err(map_err(
                    record["error"]
                        .as_str()
                        .unwrap_or("template refresh failed"),
                ));
            }
            Ok(TemplateInfo {
                template_id: record["template_id"]
                    .as_str()
                    .unwrap_or(template_id)
                    .to_owned(),
                version: record["version"].as_u64().unwrap_or(1),
                status: record["status"].as_str().unwrap_or("ready").to_owned(),
                has_start_cmd: false,
                spec: record["spec"].clone(),
            })
        })
    }
}

pub(crate) fn build_engine(
    globals: &GlobalOpts,
    start_dir: Option<&PathBuf>,
) -> Result<WorkspaceEngine<CliWorkspaceClient>, String> {
    let dir = match start_dir {
        Some(p) => p.clone(),
        None => env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?,
    };
    let settings = EngineSettings::discover(&dir, &globals.endpoint, &globals.tenant)
        .map_err(|e| e.to_string())?;
    let api = globals.client()?;
    Ok(WorkspaceEngine::new(CliWorkspaceClient::new(api), settings))
}

/// Entrypoint for `mabox worktree` / `mabox wt`.
#[allow(clippy::too_many_lines)]
pub async fn cmd_worktree(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let Some((subcmd, rest)) = args.split_first() else {
        println!("{WORKTREE_HELP}");
        return Ok(ExitCode::SUCCESS);
    };

    if !matches!(subcmd.as_str(), "mcp" | "ui" | "watch")
        && crate::args_request_help_before_separator(rest)
    {
        println!("{}", worktree_subcommand_help(subcmd.as_str()));
        return Ok(ExitCode::SUCCESS);
    }

    match subcmd.as_str() {
        "-h" | "--help" | "help" => {
            println!("{WORKTREE_HELP}");
            Ok(ExitCode::SUCCESS)
        }
        "init" => {
            cmd_wt_init(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "fork" | "create" => cmd_wt_fork(globals, rest).await,
        "ls" | "list" | "ps" => {
            cmd_wt_ls(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "exec" => cmd_wt_exec(globals, rest).await,
        "shell" => cmd_wt_shell(globals, rest).await,
        "pipe" => cmd_wt_pipe(globals, rest).await,
        "preview" => {
            cmd_wt_preview(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "step" | "commit" => {
            cmd_wt_step(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "log" => {
            cmd_wt_log(globals, rest)?;
            Ok(ExitCode::SUCCESS)
        }
        "rollback" => {
            cmd_wt_rollback(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "diff" => {
            cmd_wt_diff(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "merge" => cmd_wt_merge(globals, rest).await,
        "publish" => {
            cmd_wt_publish(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "sync" => cmd_wt_sync(globals, rest).await,
        "rm" | "remove" | "delete" => {
            cmd_wt_rm(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "refresh" => {
            cmd_wt_refresh(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "refresh-base" => {
            cmd_wt_refresh_base(globals, rest).await?;
            Ok(ExitCode::SUCCESS)
        }
        "mcp" => crate::wt_mcp::cmd_wt_mcp(globals, rest).await,
        "ui" | "watch" => crate::wt_tui::cmd_wt_tui(globals, rest).await,
        other => Err(format!(
            "unknown subcommand `mabox worktree {other}`; run `mabox wt --help`"
        )),
    }
}

const WORKTREE_HELP: &str = "mabox worktree (alias: wt) — Isolated Agent Worktrees over microVMs + Git

USAGE
  mabox wt <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS
  init [DIR]                Initialize .mabox/workspace.toml (--preset auto|node|electron|rust|python, --dry-run, --no-warmup, --prepare-base)
  fork <NAME>               Create an isolated worktree (--base working-tree|HEAD|origin/main|<ref> | --from <WT>, --isolation CLASS)
  ls [--all-projects]       List worktrees and live sandbox status
  exec <NAME> -- <CMD...>   Run a command inside <NAME> (auto-materializes VM on first exec)
  shell <NAME>              Attach an interactive PTY shell inside <NAME> at /repo
  pipe <NAME> -- <CMD...>   Bridge clean 3-pipe stdio (stdin/stdout/stderr) to a process inside <NAME>
  preview <NAME> <H:G>      Forward host port H -> guest port G (local) or mint preview URL (cloud)
  step <NAME> -m <MSG>      Record a lightweight Git step savepoint (--vm to also capture VM checkpoint)
  log <NAME>                Show step history for <NAME>
  rollback <NAME>           Rewind code to previous step (--step REF) or full VM state (--vm CP_ID)
  diff <NAME>               Inspect validated clean source diff (--base REF, --stat, --name-only)
  merge <DST> <SRC>         Git 3-way merge <SRC> into <DST>'s warm VM (--verify runs test_cmd)
  publish <NAME>            Promote validated changes (--mode branch|working-tree|patch, --branch B)
  sync <NAME>               Sync newer host/remote commits (--from HEAD|origin/main) into warm VM
  rm <NAME>                 Destroy worktree and clean frozen base (--all, --force)
  refresh                   Re-bake warm OCI template Golden Snapshot (--template ID)
  refresh-base              Build or incrementally git-fetch update shared base.ext4 (--base REF, --fetch, --force)
  mcp [--repo PATH]         Start thin JSON-RPC 2.0 MCP server over stdio exposing all wt_* tools
  ui | watch [--once]       Launch lightweight interactive TUI dashboard for parallel agent worktrees";

fn worktree_subcommand_help(subcmd: &str) -> &'static str {
    match subcmd {
        "init" => {
            "Usage: mabox wt init [DIR] [--preset auto|node|electron|rust|python] [--storage-backend auto|block-ext4|overlayfs|cloud-template] [--template ID] [--dry-run] [--no-warmup] [--prepare-base]\n\nInitialize `.mabox/workspace.toml` for the current Git repository."
        }
        "fork" | "create" => {
            "Usage: mabox wt fork <NAME> [OPTIONS]\n\nCreate an isolated agent worktree.\n\nOPTIONS\n  --base working-tree|HEAD|origin/main|<REF>   Base repository state (default: workspace.toml)\n  --from <WORKTREE>                            Fork from an existing worktree\n  --fetch                                      Fetch remote base ref before forking\n  --template ID                                Override sandbox template\n  --vcpu N                                     Guest vCPU count\n  --memory MIB                                 Guest memory MiB\n  --allow-host HOST                            Allow L7 egress host (repeatable)\n  --allow-private-ips                          Allow RFC1918/private egress (IMDS always blocked)\n  --secret ENV=ref@host1,host2                 Placeholder-injected egress secret\n  --hide PATTERN                               Hide relative paths inside shadow mount\n  --eager                                      Materialize sandbox immediately instead of lazily\n  --exec CMD                                   Execute an initial shell command after fork"
        }
        "ls" | "list" | "ps" => {
            "Usage: mabox wt ls [--all-projects] [--json]\n\nList active and staged worktrees with live sandbox status."
        }
        "exec" => {
            "Usage: mabox wt exec <NAME> [--cwd PATH] [--env K=V]... [--timeout-ms MS] [--stream] -- <CMD...>\n\nRun a command inside worktree <NAME> (auto-materializes sandbox on first exec)."
        }
        "shell" => {
            "Usage: mabox wt shell <NAME> [--shell /bin/sh] [--cwd PATH] [--state-dir PATH]\n\nAttach an interactive PTY shell inside worktree <NAME>."
        }
        "pipe" => {
            "Usage: mabox wt pipe <NAME> [--cwd PATH] [--env K=V]... [--state-dir PATH] -- <CMD...>\n\nBridge clean 3-pipe stdio (stdin/stdout/stderr) to a process inside <NAME>."
        }
        "preview" => {
            "Usage: mabox wt preview <NAME> <HOST_PORT:GUEST_PORT> [--bind 127.0.0.1]\n\nForward a local TCP port into <NAME> (local) or mint a preview URL (cloud)."
        }
        "step" | "commit" => {
            "Usage: mabox wt step <NAME> -m <MESSAGE> [--vm]\n\nRecord a lightweight Git step savepoint (and optional VM checkpoint with --vm)."
        }
        "log" => {
            "Usage: mabox wt log <NAME> [--json]\n\nShow saved step history for worktree <NAME>."
        }
        "rollback" => {
            "Usage: mabox wt rollback <NAME> [--step REF] [--vm CHECKPOINT_ID]\n\nRewind worktree code to a previous step or full VM checkpoint."
        }
        "diff" => {
            "Usage: mabox wt diff <NAME> [--base REF] [--stat] [--name-only]\n\nInspect the validated clean source diff produced by worktree <NAME>."
        }
        "merge" => {
            "Usage: mabox wt merge <DST> <SRC> [--verify]\n\nPerform a Git 3-way merge of <SRC> into <DST>'s warm sandbox."
        }
        "publish" => {
            "Usage: mabox wt publish <NAME> [--mode branch|working-tree|patch] [--branch NAME] [--force]\n\nPromote validated changes from <NAME> back to the host repository."
        }
        "sync" => {
            "Usage: mabox wt sync <NAME> [--from HEAD|origin/main|<REF>] [--fetch]\n\nSync newer host or remote commits into worktree <NAME>."
        }
        "rm" | "remove" | "delete" => {
            "Usage: mabox wt rm <NAME> [--all] [--force]\n\nDestroy worktree(s) and clean up local frozen bases and sandboxes."
        }
        "refresh" => {
            "Usage: mabox wt refresh [--template ID]\n\nRe-bake the warm OCI template Golden Snapshot configured for this workspace."
        }
        "refresh-base" => {
            "Usage: mabox wt refresh-base [--base REF] [--fetch] [--force]\n\nBuild or incrementally update the shared `base.ext4` block disk."
        }
        _ => WORKTREE_HELP,
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_wt_init(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut dir: Option<PathBuf> = None;
    let mut opts = InitOptions::default();
    let mut prepare_base = false;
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
            "--preset" => {
                let raw = take_value(args, &mut i, "--preset")?;
                opts.preset = Some(WorkspacePreset::parse(&raw).map_err(|e| e.to_string())?);
            }
            "--template" => opts.template = Some(take_value(args, &mut i, "--template")?),
            "--test-cmd" => opts.test_cmd = Some(take_value(args, &mut i, "--test-cmd")?),
            "--default-base" => {
                opts.default_base = Some(take_value(args, &mut i, "--default-base")?);
            }
            "--publish-prefix" => {
                opts.publish_branch_prefix = Some(take_value(args, &mut i, "--publish-prefix")?);
            }
            "--idle-evict-secs" => {
                let raw = take_value(args, &mut i, "--idle-evict-secs")?;
                opts.idle_evict_secs = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --idle-evict-secs: {e}"))?,
                );
            }
            "--storage-backend" => {
                let raw = take_value(args, &mut i, "--storage-backend")?;
                opts.storage_backend =
                    Some(StorageBackend::parse(&raw).map_err(|e| e.to_string())?);
            }
            "--vcpu" => {
                let raw = take_value(args, &mut i, "--vcpu")?;
                opts.vcpu = Some(
                    raw.parse::<u8>()
                        .map_err(|e| format!("invalid --vcpu: {e}"))?,
                );
            }
            "--memory" => {
                let raw = take_value(args, &mut i, "--memory")?;
                opts.memory_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --memory: {e}"))?,
                );
            }
            "--base-exclude" => {
                opts.base_exclude
                    .push(take_value(args, &mut i, "--base-exclude")?);
            }
            "--base-warmup" => {
                opts.base_warmup_cmd = Some(take_value(args, &mut i, "--base-warmup")?);
            }
            "--no-warmup" => {
                opts.no_warmup = true;
                i = i.saturating_add(1);
            }
            "--dry-run" => {
                opts.dry_run = true;
                i = i.saturating_add(1);
            }
            "--prepare-base" => {
                prepare_base = true;
                i += 1;
            }
            "--hide" => opts.extra_hide.push(take_value(args, &mut i, "--hide")?),
            "--allow-host" => {
                opts.allow_hosts
                    .push(take_value(args, &mut i, "--allow-host")?);
            }
            other if !other.starts_with('-') && dir.is_none() => {
                dir = Some(PathBuf::from(other));
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt init`: {other}")),
        }
    }

    let dry_run = opts.dry_run;
    let engine = build_engine(globals, dir.as_ref())?;
    let res = engine.init(opts).map_err(|e| e.to_string())?;
    let base_res = if prepare_base && !dry_run {
        Some(
            engine
                .refresh_base(RefreshBaseOptions::default())
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    if globals.json_output {
        if let Some(base) = base_res {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "init": res,
                    "base": base,
                }))
                .map_err(|e| e.to_string())?
            );
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
            );
        }
    } else if dry_run {
        if let Some(preset) = &res.resolved_preset {
            println!(
                "# dry-run preview for {} (preset={}, signals=[{}])",
                res.config_path.display(),
                preset.preset.as_str(),
                preset.detected_signals.join(", ")
            );
        } else {
            println!("# dry-run preview for {}", res.config_path.display());
        }
        if let Some(toml) = &res.rendered_toml {
            print!("{toml}");
        }
    } else {
        let preset_suffix = res
            .resolved_preset
            .as_ref()
            .map_or_else(String::new, |p| format!(", preset={}", p.preset.as_str()));
        println!(
            "initialized worktree config at {} (default_base={}, publish_prefix={}, storage_backend={}{preset_suffix})",
            res.config_path.display(),
            res.config.default_base,
            res.config.publish_branch_prefix,
            res.config.runtime.storage_backend.as_str()
        );
        if res.config.template.is_none()
            && let Some(preset) = &res.resolved_preset
        {
            println!(
                "tip: for full {} toolchain inside Linux guest, build template once (`mabox template build --preset {}`) and pass `--template {}`",
                preset.preset.as_str(),
                preset.preset.as_str(),
                preset.recommended_template
            );
        }
        if let Some(base) = base_res {
            if let Some(path) = &base.base_disk_path {
                println!(
                    "prepared base.ext4 at {} (commit={})",
                    path.display(),
                    &base.checked_out_commit[..base.checked_out_commit.len().min(12)]
                );
            } else {
                println!(
                    "storage backend resolved to {} (no base.ext4 disk needed)",
                    base.backend.as_str()
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_wt_fork(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut name: Option<String> = None;
    let mut opts = ForkOptions::new("");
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
            "--base" => opts.base = Some(take_value(args, &mut i, "--base")?),
            "--fetch" => {
                opts.fetch = true;
                i += 1;
            }
            "--from" => opts.from_worktree = Some(take_value(args, &mut i, "--from")?),
            "--template" => opts.template = Some(take_value(args, &mut i, "--template")?),
            "--allow-host" => {
                opts.allow_hosts
                    .push(take_value(args, &mut i, "--allow-host")?);
            }
            "--allow-private-ips" => {
                opts.allow_private_ips = Some(true);
                i += 1;
            }
            "--mount" => {
                let raw = take_value(args, &mut i, "--mount")?;
                let parts: Vec<&str> = raw.split(':').collect();
                if parts.len() < 2 || parts.len() > 3 || parts[0].is_empty() || parts[1].is_empty()
                {
                    return Err(format!(
                        "invalid --mount `{raw}`; expected HOST_PATH:GUEST_PATH[:ro|rw]"
                    ));
                }
                let read_only = match parts.get(2).copied() {
                    None | Some("rw") => false,
                    Some("ro") => true,
                    Some(mode) => {
                        return Err(format!(
                            "invalid --mount mode `{mode}`; expected `ro` or `rw`"
                        ));
                    }
                };
                let idx = opts.extra_mounts.len();
                opts.extra_mounts.push(WorkspaceMountSpec {
                    name: format!("extra-{idx}"),
                    source: parts[0].to_owned(),
                    mount_path: parts[1].to_owned(),
                    read_only,
                    kind: "host_path".to_owned(),
                    write_mode: if read_only {
                        "read_only".to_owned()
                    } else {
                        "read_write".to_owned()
                    },
                    hide_paths: Vec::new(),
                });
            }
            "--hide" => opts.extra_hide.push(take_value(args, &mut i, "--hide")?),
            "--no-hide-defaults" => {
                opts.include_default_hides = false;
                i += 1;
            }
            "--secret" => {
                let raw = take_value(args, &mut i, "--secret")?;
                let parsed = parse_secret_flag(&raw)?;
                opts.secrets.insert(
                    parsed.env_name,
                    SecretSpec {
                        secret_ref: parsed.secret_ref,
                        hosts: parsed.allowed_hosts,
                        placeholder: (!parsed.placeholder.is_empty()).then_some(parsed.placeholder),
                    },
                );
            }
            "--vcpu" => {
                let raw = take_value(args, &mut i, "--vcpu")?;
                opts.vcpu_count = Some(
                    raw.parse::<u8>()
                        .map_err(|e| format!("invalid --vcpu: {e}"))?,
                );
            }
            "--memory" => {
                let raw = take_value(args, &mut i, "--memory")?;
                opts.memory_mib = Some(
                    raw.parse::<u32>()
                        .map_err(|e| format!("invalid --memory: {e}"))?,
                );
            }
            "--isolation" => {
                let raw = take_value(args, &mut i, "--isolation")?;
                let parsed = mabox_core::IsolationClass::parse(&raw)
                    .map_err(|e| format!("invalid --isolation: {e}"))?;
                opts.isolation_class = Some(parsed.as_str().to_owned());
            }
            "--eager" => {
                opts.eager = true;
                i += 1;
            }
            "--exec" => {
                let cmd = take_value(args, &mut i, "--exec")?;
                opts.initial_exec = Some(vec!["/bin/sh".to_owned(), "-lc".to_owned(), cmd]);
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt fork`: {other}")),
        }
    }

    let name = name.ok_or_else(|| {
        "usage: mabox wt fork <NAME> [--base working-tree|HEAD|origin/main|<ref>] [--from <WT>] [--isolation micro_vm|user_kernel|container|isolate]"
            .to_owned()
    })?;
    opts.name = name;

    let engine = build_engine(globals, None)?;
    let res = engine.fork(opts).await.map_err(|e| e.to_string())?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "forked worktree `{}` (state={:?}, base={}, commit={})",
            res.worktree.name,
            res.worktree.state,
            res.worktree.base_spec,
            &res.worktree.base_commit[..res.worktree.base_commit.len().min(12)]
        );
        if let Some(out) = &res.initial_exec_output {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(&out.stdout);
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(&out.stderr);
        }
    }

    if let Some(out) = res.initial_exec_output {
        let code = u8::try_from(out.exit_code.clamp(0, 255)).unwrap_or(1);
        return Ok(ExitCode::from(code));
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_wt_ls(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut all_projects = false;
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
            "--all-projects" => {
                all_projects = true;
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt ls`: {other}")),
        }
    }

    let engine = build_engine(globals, None)?;
    let list = engine.list(all_projects).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    println!(
        "{:<18} {:<10} {:<16} {:<6} {:<26} SANDBOX",
        "WORKTREE", "STATE", "BASE", "STEPS", "PARENT"
    );
    for item in list {
        println!(
            "{:<18} {:<10} {:<16} {:<6} {:<26} {}",
            item.name,
            format!("{:?}", item.state).to_ascii_lowercase(),
            item.base_spec,
            item.step_count,
            item.parent_worktree.as_deref().unwrap_or("-"),
            item.sandbox_id.as_deref().unwrap_or("(deferred)")
        );
    }
    Ok(())
}

async fn cmd_wt_exec(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut name: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut env_vars = BTreeMap::new();
    let mut timeout_ms: Option<u64> = None;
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
            other if name.is_none() && !other.starts_with('-') => {
                name = Some(other.to_owned());
                i += 1;
            }
            _ => {
                command.extend_from_slice(&args[i..]);
                break;
            }
        }
    }

    let name =
        name.ok_or_else(|| "usage: mabox wt exec <NAME> [OPTIONS] -- <CMD...>".to_owned())?;
    if command.is_empty() {
        return Err("missing command for `mabox wt exec`".to_owned());
    }

    let engine = build_engine(globals, None)?;
    let out = engine
        .exec(&name, &command, cwd, env_vars, timeout_ms)
        .await
        .map_err(|e| e.to_string())?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "exit_code": out.exit_code,
                "stdout": out.stdout_lossy(),
                "stderr": out.stderr_lossy(),
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(&out.stdout);
        let _ = stdout.flush();
        let mut stderr = io::stderr().lock();
        let _ = stderr.write_all(&out.stderr);
        let _ = stderr.flush();
    }

    let code = u8::try_from(out.exit_code.clamp(0, 255)).unwrap_or(1);
    Ok(ExitCode::from(code))
}

async fn cmd_wt_shell(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut name: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut state_dir: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox wt shell <NAME> [--cwd PATH] [--state-dir PATH]\n\nOpen an interactive PTY shell inside a worktree sandbox."
                );
                return Ok(ExitCode::SUCCESS);
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--cwd" | "-w" => cwd = Some(take_value(args, &mut i, "--cwd")?),
            "--state-dir" => state_dir = Some(take_value(args, &mut i, "--state-dir")?),
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt shell`: {other}")),
        }
    }
    let name = name
        .ok_or_else(|| "usage: mabox wt shell <NAME> [--cwd PATH] [--state-dir PATH]".to_owned())?;
    let engine = build_engine(globals, None)?;
    let record = engine
        .get_worktree(&name, true)
        .await
        .map_err(|e| e.to_string())?;
    let sb_id = record
        .sandbox_id
        .ok_or_else(|| format!("worktree `{name}` has no running sandbox"))?;
    let effective_cwd = cwd.unwrap_or(record.mount_path);
    let mut forward_args = vec![sb_id, "--cwd".to_owned(), effective_cwd];
    if let Some(dir) = state_dir {
        forward_args.push("--state-dir".to_owned());
        forward_args.push(dir);
    }
    cmd_shell(globals, &forward_args).await
}

async fn cmd_wt_pipe(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut name: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut state_dir: Option<String> = None;
    let mut env_args: Vec<String> = Vec::new();
    let mut command: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox wt pipe <NAME> [--cwd PATH] [--env K=V]... [--state-dir PATH] -- <CMD...>\n\nBridge clean 3-pipe stdio (stdin/stdout/stderr) into a worktree sandbox."
                );
                return Ok(ExitCode::SUCCESS);
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--cwd" | "-w" => cwd = Some(take_value(args, &mut i, "--cwd")?),
            "--state-dir" => state_dir = Some(take_value(args, &mut i, "--state-dir")?),
            "--env" | "-e" => {
                let raw = take_value(args, &mut i, "--env")?;
                env_args.push("--env".to_owned());
                env_args.push(raw);
            }
            "--" => {
                command.extend(args[i + 1..].iter().cloned());
                break;
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt pipe`: {other}")),
        }
    }
    let name = name.ok_or_else(|| {
        "usage: mabox wt pipe <NAME> [--cwd PATH] [--env K=V]... [--state-dir PATH] -- <CMD...>"
            .to_owned()
    })?;
    if command.is_empty() {
        return Err("missing command after `--` for `mabox wt pipe`".to_owned());
    }
    let engine = build_engine(globals, None)?;
    let record = engine
        .get_worktree(&name, true)
        .await
        .map_err(|e| e.to_string())?;
    let sb_id = record
        .sandbox_id
        .ok_or_else(|| format!("worktree `{name}` has no running sandbox"))?;
    let effective_cwd = cwd.unwrap_or(record.mount_path);
    let mut forward_args = vec![sb_id, "--cwd".to_owned(), effective_cwd];
    if let Some(dir) = state_dir {
        forward_args.push("--state-dir".to_owned());
        forward_args.push(dir);
    }
    forward_args.extend(env_args);
    forward_args.push("--".to_owned());
    forward_args.extend(command);
    cmd_pipe(globals, &forward_args).await
}

async fn cmd_wt_preview(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut port_spec: Option<String> = None;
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
                if name.is_none() {
                    name = Some(other.to_owned());
                } else if port_spec.is_none() {
                    port_spec = Some(other.to_owned());
                } else {
                    return Err(format!(
                        "unexpected argument `{other}` for `mabox wt preview`"
                    ));
                }
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt preview`: {other}")),
        }
    }
    let name = name.ok_or_else(|| {
        "usage: mabox wt preview <NAME> <HOST_PORT:GUEST_PORT | GUEST_PORT>".to_owned()
    })?;
    let port_spec = port_spec.ok_or_else(|| {
        "usage: mabox wt preview <NAME> <HOST_PORT:GUEST_PORT | GUEST_PORT>".to_owned()
    })?;

    let engine = build_engine(globals, None)?;
    let record = engine
        .get_worktree(&name, true)
        .await
        .map_err(|e| e.to_string())?;
    let sb_id = record
        .sandbox_id
        .ok_or_else(|| format!("worktree `{name}` has no running sandbox"))?;

    if is_local_endpoint(&globals.endpoint) {
        let forward_args = vec![sb_id, port_spec];
        return cmd_port_forward(globals, &forward_args).await;
    }

    let guest_port: u16 = port_spec
        .rsplit(':')
        .next()
        .unwrap_or(&port_spec)
        .parse()
        .map_err(|e| format!("invalid port `{port_spec}`: {e}"))?;
    let client = globals.client()?;
    let resp: Value = client
        .post_json(
            "/v1/sandboxes/preview-url",
            &json!({
                "tenant": globals.tenant,
                "sandbox": sb_id,
                "guest_port": guest_port,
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
        println!("{}", resp["url"].as_str().unwrap_or("-"));
    }
    Ok(())
}

async fn cmd_wt_step(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut message: Option<String> = None;
    let mut vm_checkpoint = false;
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
            "-m" | "--message" => message = Some(take_value(args, &mut i, "--message")?),
            "--vm" => {
                vm_checkpoint = true;
                i += 1;
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt step`: {other}")),
        }
    }
    let name = name.ok_or_else(|| "usage: mabox wt step <NAME> -m <MESSAGE> [--vm]".to_owned())?;
    let message = message.unwrap_or_else(|| "worktree step".to_owned());

    let engine = build_engine(globals, None)?;
    let step = engine
        .step(&name, &message, vm_checkpoint)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&step).map_err(|e| e.to_string())?
        );
    } else if let Some(cp) = &step.vm_checkpoint_id {
        println!(
            "step #{} recorded at {} (vm_checkpoint={cp}): {}",
            step.step_index,
            &step.commit_sha[..step.commit_sha.len().min(12)],
            step.message
        );
    } else {
        println!(
            "step #{} recorded at {}: {}",
            step.step_index,
            &step.commit_sha[..step.commit_sha.len().min(12)],
            step.message
        );
    }
    Ok(())
}

fn cmd_wt_log(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut limit: Option<usize> = None;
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
            "--limit" | "-n" => {
                let raw = take_value(args, &mut i, "--limit")?;
                limit = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --limit: {e}"))?,
                );
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt log`: {other}")),
        }
    }
    let name = name.ok_or_else(|| "usage: mabox wt log <NAME> [--limit N]".to_owned())?;
    let engine = build_engine(globals, None)?;
    let steps = engine.log(&name, limit).map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&steps).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    for step in steps {
        let short = &step.commit_sha[..step.commit_sha.len().min(12)];
        let vm = step.vm_checkpoint_id.as_deref().unwrap_or("-");
        println!(
            "#{:<4} {short}  vm={vm:<22} {}",
            step.step_index, step.message
        );
    }
    Ok(())
}

async fn cmd_wt_rollback(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut step_ref: Option<String> = None;
    let mut vm_checkpoint_id: Option<String> = None;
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
            "--step" => step_ref = Some(take_value(args, &mut i, "--step")?),
            "--vm" => vm_checkpoint_id = Some(take_value(args, &mut i, "--vm")?),
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt rollback`: {other}")),
        }
    }
    let name = name.ok_or_else(|| {
        "usage: mabox wt rollback <NAME> [--step REF | --vm CHECKPOINT_ID]".to_owned()
    })?;
    let engine = build_engine(globals, None)?;
    let target = engine
        .rollback(&name, step_ref.as_deref(), vm_checkpoint_id.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "worktree": name,
                "restored_to": target,
                "mode": if vm_checkpoint_id.is_some() { "vm" } else { "code" },
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!("rolled back `{name}` to {target}");
    }
    Ok(())
}

async fn cmd_wt_diff(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut base: Option<String> = None;
    let mut stat_only = false;
    let mut name_only = false;
    let mut max_patch_bytes: Option<usize> = None;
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
            "--base" => base = Some(take_value(args, &mut i, "--base")?),
            "--stat" => {
                stat_only = true;
                i += 1;
            }
            "--name-only" => {
                name_only = true;
                i += 1;
            }
            "--max-patch-bytes" => {
                let raw = take_value(args, &mut i, "--max-patch-bytes")?;
                max_patch_bytes = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --max-patch-bytes: {e}"))?,
                );
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt diff`: {other}")),
        }
    }
    let name = name.ok_or_else(|| {
        "usage: mabox wt diff <NAME> [--base REF] [--stat] [--name-only]".to_owned()
    })?;
    let engine = build_engine(globals, None)?;
    let res = engine
        .diff(
            &name,
            DiffOptions {
                base,
                max_patch_bytes,
            },
        )
        .await
        .map_err(|e| e.to_string())?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else if name_only {
        for p in &res.summary.added {
            println!("{p}");
        }
        for p in &res.summary.modified {
            println!("{p}");
        }
        for p in &res.summary.deleted {
            println!("{p}");
        }
        for (_, to) in &res.summary.renamed {
            println!("{to}");
        }
    } else if stat_only {
        println!(
            "{} file(s) changed, {} insertion(s)(+), {} deletion(s)(-) [{} bytes]",
            res.summary.files_changed,
            res.summary.insertions,
            res.summary.deletions,
            res.summary.patch_bytes
        );
        for p in &res.summary.added {
            println!("  A {p}");
        }
        for p in &res.summary.modified {
            println!("  M {p}");
        }
        for p in &res.summary.deleted {
            println!("  D {p}");
        }
        for (from, to) in &res.summary.renamed {
            println!("  R {from} -> {to}");
        }
    } else {
        print!("{}", res.patch);
    }
    Ok(())
}

async fn cmd_wt_merge(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut target: Option<String> = None;
    let mut source: Option<String> = None;
    let mut verify = false;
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
            "--verify" => {
                verify = true;
                i += 1;
            }
            other if !other.starts_with('-') => {
                if target.is_none() {
                    target = Some(other.to_owned());
                } else if source.is_none() {
                    source = Some(other.to_owned());
                } else {
                    return Err(format!(
                        "unexpected argument `{other}` for `mabox wt merge`"
                    ));
                }
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt merge`: {other}")),
        }
    }
    let (Some(target), Some(source)) = (target, source) else {
        return Err("usage: mabox wt merge <TARGET> <SOURCE> [--verify]".to_owned());
    };

    let engine = build_engine(globals, None)?;
    let res = engine
        .merge(&target, &source, verify)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else {
        match res.status {
            MergeStatus::Clean => {
                println!(
                    "merged `{source}` into `{target}` cleanly (step={})",
                    res.step_commit.as_deref().unwrap_or("-")
                );
            }
            MergeStatus::Conflict => {
                eprintln!("merge conflict merging `{source}` into `{target}`:");
                for path in &res.conflicts {
                    eprintln!("  conflict: {path}");
                }
            }
            MergeStatus::VerifyFailed => {
                eprintln!(
                    "merged `{source}` into `{target}`, but verification failed (exit={})",
                    res.verify_exit_code.unwrap_or(1)
                );
                if let Some(output) = &res.verify_output {
                    eprintln!("{output}");
                }
            }
        }
    }
    match res.status {
        MergeStatus::Clean => Ok(ExitCode::SUCCESS),
        MergeStatus::Conflict => Ok(ExitCode::from(2)),
        MergeStatus::VerifyFailed => Ok(ExitCode::from(3)),
    }
}

async fn cmd_wt_publish(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut name: Option<String> = None;
    let mut opts = PublishOptions::default();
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
            "--mode" => {
                let raw = take_value(args, &mut i, "--mode")?;
                opts.mode = match raw.as_str() {
                    "branch" => PublishMode::Branch,
                    "working-tree" | "worktree" => PublishMode::WorkingTree,
                    "patch" => PublishMode::Patch,
                    other => {
                        return Err(format!(
                            "unsupported --mode `{other}`; use branch, working-tree, or patch"
                        ));
                    }
                };
            }
            "--branch" => opts.branch = Some(take_value(args, &mut i, "--branch")?),
            "-m" | "--message" => opts.message = Some(take_value(args, &mut i, "--message")?),
            "--verify" => {
                opts.verify = true;
                i += 1;
            }
            "--force" => {
                opts.force = true;
                i += 1;
            }
            "--max-patch-bytes" => {
                let raw = take_value(args, &mut i, "--max-patch-bytes")?;
                opts.max_patch_bytes = Some(
                    raw.parse::<usize>()
                        .map_err(|e| format!("invalid --max-patch-bytes: {e}"))?,
                );
            }
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt publish`: {other}")),
        }
    }
    let name = name.ok_or_else(|| {
        "usage: mabox wt publish <NAME> [--mode branch|working-tree|patch] [--branch B] [--verify] [--force]".to_owned()
    })?;

    let engine = build_engine(globals, None)?;
    let res = engine
        .publish(&name, opts)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else {
        match res.mode {
            PublishMode::Branch => {
                if let Some(b) = &res.branch {
                    println!(
                        "published `{name}` -> branch `{}` ({}, {} file(s))",
                        b.branch,
                        &b.commit_sha[..b.commit_sha.len().min(12)],
                        b.summary.files_changed
                    );
                }
            }
            PublishMode::WorkingTree => {
                println!(
                    "applied `{name}` to host working tree ({} file(s), +{} -{})",
                    res.summary.files_changed, res.summary.insertions, res.summary.deletions
                );
            }
            PublishMode::Patch => {
                if let Some(patch) = &res.patch {
                    print!("{patch}");
                }
            }
        }
    }
    Ok(())
}

async fn cmd_wt_sync(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let mut name: Option<String> = None;
    let mut from_ref = "HEAD".to_owned();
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
            "--from" => from_ref = take_value(args, &mut i, "--from")?,
            other if !other.starts_with('-') && name.is_none() => {
                name = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt sync`: {other}")),
        }
    }
    let name =
        name.ok_or_else(|| "usage: mabox wt sync <NAME> [--from HEAD|origin/main]".to_owned())?;
    let engine = build_engine(globals, None)?;
    let res = engine
        .sync(&name, &from_ref)
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else if res.status == MergeStatus::Clean {
        println!("synced `{name}` from `{from_ref}` cleanly");
    } else {
        eprintln!("sync conflict updating `{name}` from `{from_ref}`:");
        for path in &res.conflicts {
            eprintln!("  conflict: {path}");
        }
    }
    if res.status == MergeStatus::Clean {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(2))
    }
}

async fn cmd_wt_rm(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut names: Vec<String> = Vec::new();
    let mut remove_all = false;
    let mut force = false;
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
            "--all" => {
                remove_all = true;
                i += 1;
            }
            "--force" | "-f" => {
                force = true;
                i += 1;
            }
            other if !other.starts_with('-') => {
                names.push(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox wt rm`: {other}")),
        }
    }

    let engine = build_engine(globals, None)?;
    if remove_all {
        let all = engine.list(false).await.map_err(|e| e.to_string())?;
        names = all.into_iter().map(|w| w.name).collect();
    } else if names.is_empty() {
        return Err("usage: mabox wt rm <NAME>... [--all] [--force]".to_owned());
    }

    let mut removed = Vec::new();
    for name in &names {
        engine
            .remove(name, force)
            .await
            .map_err(|e| e.to_string())?;
        removed.push(name.clone());
    }

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "removed": removed }))
                .map_err(|e| e.to_string())?
        );
    } else {
        for name in &removed {
            println!("removed worktree `{name}`");
        }
    }
    Ok(())
}

async fn cmd_wt_refresh(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut template: Option<String> = None;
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
            "--template" => template = Some(take_value(args, &mut i, "--template")?),
            other => return Err(format!("unknown option for `mabox wt refresh`: {other}")),
        }
    }
    let engine = build_engine(globals, None)?;
    let info = engine
        .refresh(template.as_deref())
        .await
        .map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "refreshed template `{}` v{} (status={})",
            info.template_id, info.version, info.status
        );
    }
    Ok(())
}

async fn cmd_wt_refresh_base(globals: &mut GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut opts = RefreshBaseOptions::default();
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
            "--base" => opts.target_ref = Some(take_value(args, &mut i, "--base")?),
            "--fetch" => {
                opts.fetch = true;
                i += 1;
            }
            "--force" => {
                opts.force_rebuild = true;
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox wt refresh-base`: {other}"
                ));
            }
        }
    }
    let engine = build_engine(globals, None)?;
    let res = engine.refresh_base(opts).await.map_err(|e| e.to_string())?;
    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else if let Some(path) = &res.base_disk_path {
        let action = if res.rebuilt {
            "built"
        } else if res.incremental_updated {
            "incrementally updated"
        } else {
            "up-to-date"
        };
        println!(
            "base.ext4 {action} at {} (commit={}, synced_commits={})",
            path.display(),
            &res.checked_out_commit[..res.checked_out_commit.len().min(12)],
            res.synced_commits
        );
    } else {
        println!(
            "storage backend resolved to {} (no base.ext4 disk needed)",
            res.backend.as_str()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cmd_wt_fork_rejects_unknown_flag() {
        let mut globals = GlobalOpts::from_env();
        assert!(
            cmd_wt_fork(&mut globals, &["--unknown-flag".to_owned()])
                .await
                .is_err()
        );
    }

    #[test]
    fn worktree_subcommand_help_covers_every_subcommand_and_fallback() {
        let cases = [
            ("init", "Usage: mabox wt init "),
            ("fork", "Usage: mabox wt fork "),
            ("create", "Usage: mabox wt fork "),
            ("ls", "Usage: mabox wt ls "),
            ("list", "Usage: mabox wt ls "),
            ("ps", "Usage: mabox wt ls "),
            ("exec", "Usage: mabox wt exec "),
            ("shell", "Usage: mabox wt shell "),
            ("pipe", "Usage: mabox wt pipe "),
            ("preview", "Usage: mabox wt preview "),
            ("step", "Usage: mabox wt step "),
            ("commit", "Usage: mabox wt step "),
            ("log", "Usage: mabox wt log "),
            ("rollback", "Usage: mabox wt rollback "),
            ("diff", "Usage: mabox wt diff "),
            ("merge", "Usage: mabox wt merge "),
            ("publish", "Usage: mabox wt publish "),
            ("sync", "Usage: mabox wt sync "),
            ("rm", "Usage: mabox wt rm "),
            ("remove", "Usage: mabox wt rm "),
            ("delete", "Usage: mabox wt rm "),
            ("refresh", "Usage: mabox wt refresh ["),
            ("refresh-base", "Usage: mabox wt refresh-base "),
        ];
        for (subcmd, expected_prefix) in cases {
            let help = worktree_subcommand_help(subcmd);
            assert_ne!(
                help, WORKTREE_HELP,
                "subcommand {subcmd:?} must return specific usage, not generic fallback"
            );
            assert!(
                help.starts_with(expected_prefix),
                "subcommand {subcmd:?} help mismatch: {help}"
            );
        }
        assert_eq!(worktree_subcommand_help("unknown-subcmd"), WORKTREE_HELP);
    }

    #[tokio::test]
    async fn cmd_worktree_handles_help_and_rejects_unknown_subcommand() {
        let mut globals = GlobalOpts::from_env();
        let err = cmd_worktree(&mut globals, &["nonexistent-subcmd".to_owned()])
            .await
            .expect_err("unknown wt subcommand must return Err");
        assert!(err.contains("unknown subcommand"), "got: {err}");

        assert_eq!(
            cmd_worktree(&mut globals, &["fork".to_owned(), "--help".to_owned()])
                .await
                .expect("wt fork --help"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_worktree(&mut globals, &["--help".to_owned()])
                .await
                .expect("wt --help"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_wt_pipe(&mut globals, &["--help".to_owned()])
                .await
                .expect("wt pipe --help"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            cmd_wt_shell(&mut globals, &["--help".to_owned()])
                .await
                .expect("wt shell --help"),
            ExitCode::SUCCESS
        );
        let err_shell_missing_name = cmd_wt_shell(
            &mut globals,
            &["--state-dir".to_owned(), "/tmp/custom-state".to_owned()],
        )
        .await
        .expect_err("wt shell without name must reject cleanly after parsing --state-dir");
        assert!(
            err_shell_missing_name.contains("usage: mabox wt shell"),
            "expected usage error after --state-dir, got: {err_shell_missing_name}"
        );
        let err_missing_cmd = cmd_wt_pipe(
            &mut globals,
            &[
                "demo".to_owned(),
                "--state-dir".to_owned(),
                "/tmp/custom-state".to_owned(),
            ],
        )
        .await
        .expect_err("wt pipe without command must reject cleanly after parsing --state-dir");
        assert!(
            err_missing_cmd.contains("missing command"),
            "expected missing command error after --state-dir, got: {err_missing_cmd}"
        );
    }
}
