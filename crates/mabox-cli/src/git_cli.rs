//! Thin CLI dispatch for `mabox git` (RFC-0003 §9.3).
//!
//! Communicates exclusively with `mabox-git-server` over HTTP
//! (`MABOX_GIT_ENDPOINT`, default `http://127.0.0.1:8090`), keeping all `mabox`
//! core crates 100% git-agnostic, and bridges `mabox git attach <mr>` directly
//! into `mabox acp` (`crate::acp_proxy::cmd_acp`) for instant human takeover.

use std::env;
use std::path::Path;
use std::process::ExitCode;

use serde_json::{Value, json};

use crate::http_client::ApiClient;
use crate::{GlobalOpts, acp_proxy, take_value};

const DEFAULT_GIT_ENDPOINT: &str = "http://127.0.0.1:8090";

fn resolve_git_endpoint(override_url: Option<&str>) -> String {
    if let Some(url) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
        return url.to_owned();
    }
    env::var("MABOX_GIT_ENDPOINT")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_GIT_ENDPOINT.to_owned())
}

fn resolve_git_grant(override_grant: Option<&str>) -> Option<String> {
    if let Some(g) = override_grant.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(g.to_owned());
    }
    env::var("MABOX_GIT_GRANT")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn git_client(
    endpoint: &str,
    token: Option<String>,
    grant: Option<&str>,
) -> Result<ApiClient, String> {
    let client = ApiClient::new(endpoint, token).map_err(|e| e.to_string())?;
    Ok(match grant.map(str::trim).filter(|s| !s.is_empty()) {
        Some(g) => client.with_header("X-Mabox-Grant", g),
        None => client,
    })
}

fn percent_encode_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn print_git_help() {
    println!(
        "mabox git — AI-First Executable Forge & GitHub Shadow Companion CLI (RFC-0003)\n\n\
         USAGE\n\
           mabox git [--git-endpoint URL] [--grant GRANT_ID] <SUBCOMMAND> [OPTIONS]\n\n\
         ENVIRONMENT\n\
           MABOX_GIT_ENDPOINT    mabox-git-server HTTP endpoint (default {DEFAULT_GIT_ENDPOINT})\n\
           MABOX_GIT_GRANT       Scoped RFC-0004 Grant ID sent as X-Mabox-Grant\n\n\
         SUBCOMMANDS\n\
           status                                       Check mabox-git-server health, mirrors, and active changes\n\
           space <add|ls|bake> [OPTIONS]                Manage standalone cloud-native Living Repo Spaces (zero GitHub dependency)\n\
           intent <create|ls|get|claim|sub> [OPTIONS]   Manage first-class RFC-0004 Intents (GitHub-free)\n\
           grant <issue|get|attenuate> [OPTIONS]        Issue, inspect, and monotonically attenuate ZSP Grants\n\
           mirror add <owner/repo> [OPTIONS]            Register a GitHub shadow mirror (`--sync bidirectional|pull_only`, `--branch`, `--local`, `--no-bake`)\n\
           mirror ls                                    List mirrored GitHub repositories & active Golden Snapshots\n\
           run <issue> --harnesses <h1,h2,...> [OPTS]   Fan out N parallel harness attempts on the warm main Golden Snapshot (`--repo`, `--verify`, `--solve-cmd`, `--verify-cmd`, `--pr`)\n\
           verify <mr> [OPTIONS]                        Run independent cross-verification & attestation check (`--verify-cmd`, `--verifier`)\n\
           review <mr> [OPTIONS]                        Record critique/approval/takeover diff (`--decision approve|request_changes|comment|reject`, `--comment`)\n\
           decision <ls|create|resolve> [OPTIONS]       Inspect, escalate, or resolve NeedsDecision gates (Human grant required)\n\
           guard <get|set> <owner/repo> [OPTIONS]       Inspect or configure declarative CommitGuard policies\n\
           attach <mr> [ACP OPTIONS] [-- <cmd...>]      Bridge directly into `mabox acp` 3-pipe WSS for instant human takeover\n\
           deploy <mr> [OPTIONS]                        Promote verified change (`--prod`, `--canary <pct>`, `--mode auto|isolate|service`, `--domain`)\n\
           merge <mr> [OPTIONS]                         Enqueue change into Speculative CoW Merge Queue (`--verify-cmd`, `--json`)\n\
           dataset <export|policy|opt-in> [OPTIONS]     Manage fail-closed RLVR/DPO/SFT opt-in gates and export trajectories"
    );
}

/// Entrypoint for `mabox git <subcommand>`.
pub(crate) async fn cmd_git(
    globals: &mut GlobalOpts,
    raw_args: &[String],
) -> Result<ExitCode, String> {
    let mut endpoint_override: Option<String> = None;
    let mut grant_override: Option<String> = None;
    let mut idx = 0;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "--git-endpoint" => {
                endpoint_override = Some(take_value(raw_args, &mut idx, "--git-endpoint")?);
            }
            "--grant" => {
                grant_override = Some(take_value(raw_args, &mut idx, "--grant")?);
            }
            "--json" => {
                globals.json_output = true;
                idx += 1;
            }
            _ => break,
        }
    }

    let rest = &raw_args[idx..];
    let Some((subcmd, args)) = rest.split_first() else {
        print_git_help();
        return Ok(ExitCode::SUCCESS);
    };

    let endpoint = resolve_git_endpoint(endpoint_override.as_deref());
    let grant = resolve_git_grant(grant_override.as_deref());

    match subcmd.as_str() {
        "-h" | "--help" | "help" => {
            print_git_help();
            Ok(ExitCode::SUCCESS)
        }
        "status" => {
            cmd_git_status(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "space" => {
            cmd_git_space(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "intent" => {
            cmd_git_intent(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "grant" => {
            cmd_git_grant(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "mirror" => {
            cmd_git_mirror(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "run" => {
            cmd_git_run(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "verify" => {
            cmd_git_verify(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "review" => {
            cmd_git_review(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "decision" => {
            cmd_git_decision(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "guard" => {
            cmd_git_guard(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "attach" => cmd_git_attach(globals, &endpoint, grant.as_deref(), args).await,
        "deploy" => {
            cmd_git_deploy(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "merge" => {
            cmd_git_merge(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        "dataset" => {
            cmd_git_dataset(globals, &endpoint, grant.as_deref(), args).await?;
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!(
            "unknown `mabox git` subcommand {other:?}; run `mabox git --help`"
        )),
    }
}

async fn cmd_git_status(
    globals: &GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("Usage: mabox git status [--json]");
        return Ok(());
    }
    let json_flag = globals.json_output || args.iter().any(|a| a == "--json");
    let client = git_client(endpoint, globals.token.clone(), grant)?;
    let health: Value = client
        .get_json("/healthz")
        .await
        .map_err(|e| e.to_string())?;
    let mirrors: Value = client
        .get_json("/v1/mirrors")
        .await
        .map_err(|e| e.to_string())?;
    let changes: Value = client
        .get_json("/v1/changes")
        .await
        .map_err(|e| e.to_string())?;

    if json_flag {
        let out = json!({
            "endpoint": endpoint,
            "health": health,
            "mirrors": mirrors["mirrors"],
            "changes": changes["changes"],
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mirror_count = mirrors["mirrors"].as_array().map_or(0, Vec::len);
    let change_count = changes["changes"].as_array().map_or(0, Vec::len);
    println!(
        "mabox-git-server: {endpoint} ({})",
        health["status"].as_str().unwrap_or("unknown")
    );
    println!(
        "  mabox endpoint: {}",
        health["mabox_endpoint"].as_str().unwrap_or("-")
    );
    println!("  mirrors:        {mirror_count}");
    println!("  changes:        {change_count}");
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_mirror(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox git mirror <add|ls> [OPTIONS]");
        return Ok(());
    };
    let client = git_client(endpoint, globals.token.clone(), grant)?;

    match action.as_str() {
        "ls" | "list" => {
            let json_flag = globals.json_output || sub_args.iter().any(|a| a == "--json");
            let resp: Value = client
                .get_json("/v1/mirrors")
                .await
                .map_err(|e| e.to_string())?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            let mirrors = resp["mirrors"].as_array().map_or(&[][..], Vec::as_slice);
            if mirrors.is_empty() {
                println!(
                    "No GitHub mirrors registered (add one with `mabox git mirror add <owner/repo>`)."
                );
                return Ok(());
            }
            for m in mirrors {
                println!(
                    "{:<32} sync={:<13} branch={:<8} template={}",
                    m["repo_id"].as_str().unwrap_or("-"),
                    m["sync_mode"].as_str().unwrap_or("-"),
                    m["default_branch"].as_str().unwrap_or("main"),
                    m["current_main_template_id"]
                        .as_str()
                        .unwrap_or("<unbaked>"),
                );
            }
            Ok(())
        }
        "add" => {
            let mut repo: Option<String> = None;
            let mut sync_mode = "bidirectional".to_owned();
            let mut branch: Option<String> = None;
            let mut bake_now = true;
            let mut local_only = false;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "-h" | "--help" => {
                        println!(
                            "Usage: mabox git mirror add <owner/repo> [--sync bidirectional|pull_only] [--branch main] [--local] [--no-bake]"
                        );
                        return Ok(());
                    }
                    "--sync" => sync_mode = take_value(sub_args, &mut i, "--sync")?,
                    "--branch" => branch = Some(take_value(sub_args, &mut i, "--branch")?),
                    "--local" => {
                        local_only = true;
                        i += 1;
                    }
                    "--no-bake" => {
                        bake_now = false;
                        i += 1;
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && repo.is_none() => {
                        repo = Some(other.to_owned());
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unknown option for `mabox git mirror add`: {other}"
                        ));
                    }
                }
            }
            let repo = repo.ok_or_else(|| {
                "missing repository slug; usage: `mabox git mirror add <owner/repo>`".to_owned()
            })?;
            let payload = json!({
                "repo": repo,
                "sync_mode": sync_mode,
                "default_branch": branch,
                "bake_now": bake_now,
                "local_only": local_only,
            });
            let resp: Value = client
                .post_json("/v1/mirrors", &payload)
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "mirrored {} (sync={}, template={})",
                    resp.pointer("/mirror/repo_id")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    resp.pointer("/mirror/sync_mode")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    resp.pointer("/mirror/current_main_template_id")
                        .and_then(Value::as_str)
                        .unwrap_or("<unbaked>"),
                );
            }
            Ok(())
        }
        other => Err(format!(
            "unknown `mabox git mirror` action {other:?} (expected `add` or `ls`)"
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_space(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox git space <add|ls|bake> [OPTIONS]");
        return Ok(());
    };
    let client = git_client(endpoint, globals.token.clone(), grant)?;

    match action.as_str() {
        "ls" | "list" => {
            let json_flag = globals.json_output || sub_args.iter().any(|a| a == "--json");
            let resp: Value = client
                .get_json("/v1/spaces")
                .await
                .map_err(|e| e.to_string())?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            let spaces = resp["spaces"].as_array().map_or(&[][..], Vec::as_slice);
            if spaces.is_empty() {
                println!("No Spaces registered (add one with `mabox git space add <owner/repo>`).");
                return Ok(());
            }
            for s in spaces {
                println!(
                    "{:<32} branch={:<8} template={}",
                    s["repo_id"].as_str().unwrap_or("-"),
                    s["default_branch"].as_str().unwrap_or("main"),
                    s["current_main_template_id"]
                        .as_str()
                        .unwrap_or("<unbaked>"),
                );
            }
            Ok(())
        }
        "add" => {
            let mut repo: Option<String> = None;
            let mut branch: Option<String> = None;
            let mut bake_now = true;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "-h" | "--help" => {
                        println!(
                            "Usage: mabox git space add <owner/repo> [--branch main] [--no-bake] [--json]"
                        );
                        return Ok(());
                    }
                    "--branch" => branch = Some(take_value(sub_args, &mut i, "--branch")?),
                    "--no-bake" => {
                        bake_now = false;
                        i += 1;
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && repo.is_none() => {
                        repo = Some(other.to_owned());
                        i += 1;
                    }
                    other => {
                        return Err(format!("unknown option for `mabox git space add`: {other}"));
                    }
                }
            }
            let repo = repo.ok_or_else(|| {
                "missing space slug; usage: `mabox git space add <owner/repo>`".to_owned()
            })?;
            let payload = json!({
                "repo": repo,
                "default_branch": branch,
                "bake_now": bake_now,
                "local_only": true,
            });
            let resp: Value = client
                .post_json("/v1/spaces", &payload)
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "space {} (branch={}, template={})",
                    resp.pointer("/mirror/repo_id")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    resp.pointer("/mirror/default_branch")
                        .and_then(Value::as_str)
                        .unwrap_or("main"),
                    resp.pointer("/mirror/current_main_template_id")
                        .and_then(Value::as_str)
                        .unwrap_or("<unbaked>"),
                );
            }
            Ok(())
        }
        "bake" => {
            let mut repo: Option<String> = None;
            let mut commit_sha: Option<String> = None;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "-h" | "--help" => {
                        println!(
                            "Usage: mabox git space bake <owner/repo> [--commit SHA] [--json]"
                        );
                        return Ok(());
                    }
                    "--commit" => commit_sha = Some(take_value(sub_args, &mut i, "--commit")?),
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && repo.is_none() => {
                        repo = Some(other.to_owned());
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unknown option for `mabox git space bake`: {other}"
                        ));
                    }
                }
            }
            let repo = repo.ok_or_else(|| {
                "missing space slug; usage: `mabox git space bake <owner/repo>`".to_owned()
            })?;
            let Some((owner, name)) = repo.trim().split_once('/') else {
                return Err(format!(
                    "invalid space slug {repo:?}; expected <owner/repo>"
                ));
            };
            let path = format!(
                "/v1/spaces/{}/{}/bake",
                percent_encode_segment(owner),
                percent_encode_segment(name)
            );
            let payload = json!({ "commit_sha": commit_sha });
            let resp: Value = client
                .post_json(&path, &payload)
                .await
                .map_err(|e| e.to_string())?;
            if globals.json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "baked {} commit={} template={}",
                    resp.pointer("/mirror/repo_id")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    resp.pointer("/bake/commit_sha")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                    resp.pointer("/bake/template/template_id")
                        .and_then(Value::as_str)
                        .unwrap_or("-"),
                );
            }
            Ok(())
        }
        other => Err(format!(
            "unknown `mabox git space` action {other:?} (expected `add`, `ls`, or `bake`)"
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_run(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let mut issue_id: Option<String> = None;
    let mut repo_id: Option<String> = None;
    let mut harnesses: Vec<String> = Vec::new();
    let mut verify = false;
    let mut prompt: Option<String> = None;
    let mut pr_number: Option<u64> = None;
    let mut solve_cmd: Option<String> = None;
    let mut verify_cmd: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox git run <issue> [--repo <owner/repo>] --harnesses <h1,h2,...> [--verify] [--prompt TEXT] [--solve-cmd CMD] [--verify-cmd CMD] [--pr N]"
                );
                return Ok(());
            }
            "--repo" => repo_id = Some(take_value(args, &mut i, "--repo")?),
            "--harnesses" => {
                let raw = take_value(args, &mut i, "--harnesses")?;
                for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    harnesses.push(item.to_owned());
                }
            }
            "--verify" => {
                verify = true;
                i += 1;
            }
            "--no-verify" => {
                verify = false;
                i += 1;
            }
            "--prompt" => prompt = Some(take_value(args, &mut i, "--prompt")?),
            "--solve-cmd" => solve_cmd = Some(take_value(args, &mut i, "--solve-cmd")?),
            "--verify-cmd" => verify_cmd = Some(take_value(args, &mut i, "--verify-cmd")?),
            "--pr" => {
                let raw = take_value(args, &mut i, "--pr")?;
                pr_number = Some(
                    raw.parse::<u64>()
                        .map_err(|e| format!("invalid --pr {raw:?}: {e}"))?,
                );
            }
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && issue_id.is_none() => {
                issue_id = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox git run`: {other}")),
        }
    }

    let issue_id = issue_id.ok_or_else(|| {
        "missing issue reference; usage: `mabox git run issue/108 --harnesses codex,claude-code,openma --verify`"
            .to_owned()
    })?;
    if harnesses.is_empty() {
        harnesses = vec![
            "codex".to_owned(),
            "claude-code".to_owned(),
            "openma".to_owned(),
        ];
    }

    let client = git_client(endpoint, globals.token.clone(), grant)?;
    let resolved_repo = if let Some(r) = repo_id {
        r
    } else {
        let mirrors: Value = client
            .get_json("/v1/mirrors")
            .await
            .map_err(|e| e.to_string())?;
        let list = mirrors["mirrors"].as_array().map_or(&[][..], Vec::as_slice);
        if list.len() == 1 {
            list[0]["repo_id"].as_str().unwrap_or_default().to_owned()
        } else {
            return Err(
                "multiple or zero mirrors registered; specify `--repo <owner/repo>`".to_owned(),
            );
        }
    };

    let encoded_issue = percent_encode_segment(&issue_id);
    let payload = json!({
        "repo_id": resolved_repo,
        "issue_id": issue_id,
        "harnesses": harnesses,
        "verify": verify,
        "prompt": prompt,
        "pr_number": pr_number,
        "solve_cmd": solve_cmd,
        "verify_cmd": verify_cmd,
    });
    let resp: Value = client
        .post_json(&format!("/v1/issues/{encoded_issue}/run"), &payload)
        .await
        .map_err(|e| e.to_string())?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "change={} template={} selected={} preview={}",
            resp.pointer("/change/change_id")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            resp["base_template_id"].as_str().unwrap_or("-"),
            resp["selected_attempt_id"].as_str().unwrap_or("<none>"),
            resp.pointer("/binding/preview_url")
                .and_then(Value::as_str)
                .unwrap_or("-"),
        );
        if let Some(attempts) = resp["attempts"].as_array() {
            for att in attempts {
                println!(
                    "  harness={:<14} status={:<10} exit={:<4} sandbox={} checkpoint={}",
                    att["harness_ref"].as_str().unwrap_or("-"),
                    att["status"].as_str().unwrap_or("-"),
                    att["verifier_exit_code"]
                        .as_i64()
                        .map_or_else(|| "-".to_owned(), |c| c.to_string()),
                    att["sandbox_id"].as_str().unwrap_or("-"),
                    att["checkpoint_id"].as_str().unwrap_or("-"),
                );
            }
        }
    }
    Ok(())
}

/// Resolves the live sandbox for `<mr>` via `mabox-git-server` and hands off
/// straight to `mabox acp` (`crate::acp_proxy::cmd_acp`) for 3-pipe WSS takeover!
async fn cmd_git_attach(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<ExitCode, String> {
    let (flag_slice, cmd_slice) = match args.iter().position(|a| a == "--") {
        Some(pos) => (&args[..pos], &args[pos + 1..]),
        None => (args, &[][..]),
    };

    let mut mr_ref: Option<String> = None;
    let mut passthrough_acp_flags: Vec<String> = Vec::new();
    let mut i = 0;
    while i < flag_slice.len() {
        match flag_slice[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox git attach <mr> [--raw] [--local-cwd DIR] [--guest-cwd DIR] [--idle-pause-ms MS] [-- <cmd...>]"
                );
                return Ok(ExitCode::SUCCESS);
            }
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--raw" | "--delegate-local-fs" => {
                passthrough_acp_flags.push(flag_slice[i].clone());
                i += 1;
            }
            flag @ ("--local-cwd" | "--guest-cwd" | "--idle-pause-ms" | "--edge-url"
            | "--harness" | "--env") => {
                let val = take_value(flag_slice, &mut i, flag)?;
                passthrough_acp_flags.push(flag.to_owned());
                passthrough_acp_flags.push(val);
            }
            other if !other.starts_with('-') && mr_ref.is_none() => {
                mr_ref = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox git attach`: {other}")),
        }
    }

    let mr_ref = mr_ref.ok_or_else(|| {
        "missing MR / change reference; usage: `mabox git attach mr/42`".to_owned()
    })?;

    let client = git_client(endpoint, globals.token.clone(), grant)?;
    let encoded = percent_encode_segment(&mr_ref);
    let target: Value = client
        .get_json(&format!("/v1/changes/{encoded}/attach"))
        .await
        .map_err(|e| e.to_string())?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&target).map_err(|e| e.to_string())?
        );
        return Ok(ExitCode::SUCCESS);
    }

    let sandbox_id = target["sandbox_id"]
        .as_str()
        .ok_or_else(|| "attach response missing sandbox_id".to_owned())?;

    let mut acp_globals = globals.clone();
    if let Some(mabox_ep) = target["mabox_endpoint"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        acp_globals.endpoint = mabox_ep.to_owned();
    }

    let acp_args = build_acp_attach_args(&target, &passthrough_acp_flags, cmd_slice);
    eprintln!(
        "mabox git attach: bridging change {} -> sandbox {sandbox_id} via `mabox acp`",
        target["change_id"].as_str().unwrap_or(&mr_ref)
    );
    acp_proxy::cmd_acp(&acp_globals, &acp_args).await
}

pub(crate) fn build_acp_attach_args(
    target: &Value,
    passthrough_flags: &[String],
    cmd_slice: &[String],
) -> Vec<String> {
    let mut acp_args = Vec::new();
    if let Some(sb) = target["sandbox_id"].as_str() {
        acp_args.push("--sandbox".to_owned());
        acp_args.push(sb.to_owned());
    }
    if !passthrough_flags.iter().any(|f| f == "--harness")
        && let Some(harness) = target["harness"].as_str().filter(|s| !s.is_empty())
    {
        acp_args.push("--harness".to_owned());
        acp_args.push(harness.to_owned());
    }
    if !passthrough_flags.iter().any(|f| f == "--guest-cwd")
        && let Some(cwd) = target["guest_cwd"].as_str().filter(|s| !s.is_empty())
    {
        acp_args.push("--guest-cwd".to_owned());
        acp_args.push(cwd.to_owned());
    }
    acp_args.extend(passthrough_flags.iter().cloned());
    if !cmd_slice.is_empty() {
        acp_args.push("--".to_owned());
        acp_args.extend(cmd_slice.iter().cloned());
    }
    acp_args
}

async fn cmd_git_deploy(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let mut mr_ref: Option<String> = None;
    let mut prod = false;
    let mut canary_pct: Option<u8> = None;
    let mut mode = "auto".to_owned();
    let mut domain: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: mabox git deploy <mr> [--prod] [--canary <pct>] [--mode auto|isolate|service] [--domain <host>]"
                );
                return Ok(());
            }
            "--prod" => {
                prod = true;
                i += 1;
            }
            "--canary" => {
                let raw = take_value(args, &mut i, "--canary")?;
                let trimmed = raw.trim().trim_end_matches('%');
                let pct = trimmed
                    .parse::<u8>()
                    .map_err(|e| format!("invalid --canary {raw:?}: {e}"))?;
                if pct == 0 || pct > 100 {
                    return Err("--canary must be in 1..=100".to_owned());
                }
                canary_pct = Some(pct);
            }
            "--mode" => mode = take_value(args, &mut i, "--mode")?,
            "--domain" => domain = Some(take_value(args, &mut i, "--domain")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && mr_ref.is_none() => {
                mr_ref = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox git deploy`: {other}")),
        }
    }

    let mr_ref = mr_ref.ok_or_else(|| {
        "missing MR / change reference; usage: `mabox git deploy mr/42 --prod`".to_owned()
    })?;

    let client = git_client(endpoint, globals.token.clone(), grant)?;
    let encoded = percent_encode_segment(&mr_ref);
    let payload = json!({
        "prod": prod,
        "canary_pct": canary_pct,
        "mode": mode,
        "domain": domain,
    });
    let resp: Value = client
        .post_json(&format!("/v1/changes/{encoded}/deploy"), &payload)
        .await
        .map_err(|e| e.to_string())?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "deployed change={} service={} revision={} mode={} weight={}% url={}",
            resp["change_id"].as_str().unwrap_or("-"),
            resp.pointer("/promotion/service_id")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            resp.pointer("/promotion/revision_id")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            resp.pointer("/promotion/mode")
                .and_then(Value::as_str)
                .unwrap_or("-"),
            resp.pointer("/promotion/traffic_weight_pct")
                .and_then(Value::as_u64)
                .unwrap_or(100),
            resp.pointer("/promotion/url")
                .and_then(Value::as_str)
                .unwrap_or("-"),
        );
    }
    Ok(())
}

async fn cmd_git_merge(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let mut mr_ref: Option<String> = None;
    let mut verify_cmd: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!("Usage: mabox git merge <mr> [--verify-cmd CMD] [--json]");
                return Ok(());
            }
            "--verify-cmd" => verify_cmd = Some(take_value(args, &mut i, "--verify-cmd")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && mr_ref.is_none() => {
                mr_ref = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox git merge`: {other}")),
        }
    }

    let mr_ref = mr_ref.ok_or_else(|| {
        "missing MR / change reference; usage: `mabox git merge mr/42`".to_owned()
    })?;

    let client = git_client(endpoint, globals.token.clone(), grant)?;
    let encoded = percent_encode_segment(&mr_ref);
    let payload = json!({
        "verify_cmd": verify_cmd,
    });
    let resp: Value = client
        .post_json(&format!("/v1/changes/{encoded}/merge"), &payload)
        .await
        .map_err(|e| e.to_string())?;

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "merge change={} repo={} status={} commit={} main_version={} retries={}",
            resp["change_id"].as_str().unwrap_or("-"),
            resp["repo_id"].as_str().unwrap_or("-"),
            resp["status"].as_str().unwrap_or("-"),
            resp["merged_commit_sha"].as_str().unwrap_or("-"),
            resp["main_ref_version"].as_u64().unwrap_or(0),
            resp["cas_retries"].as_u64().unwrap_or(0),
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DatasetExportCliArgs {
    pub tenant_id: String,
    pub formats: Vec<String>,
    pub since: Option<String>,
    pub out_path: Option<String>,
    pub repo_id: Option<String>,
}

pub(crate) fn parse_dataset_export_args(
    default_tenant: &str,
    args: &[String],
    json_output: &mut bool,
) -> Result<Option<DatasetExportCliArgs>, String> {
    let mut formats: Vec<String> = Vec::new();
    let mut since: Option<String> = None;
    let mut out_path: Option<String> = None;
    let mut repo_id: Option<String> = None;
    let mut tenant_id = default_tenant.to_owned();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return Ok(None),
            "--format" => {
                let raw = take_value(args, &mut i, "--format")?;
                for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let norm = item.to_ascii_lowercase();
                    if !matches!(norm.as_str(), "rlvr" | "dpo" | "sft") {
                        return Err(format!(
                            "unsupported dataset format {item:?} (expected rlvr, dpo, or sft)"
                        ));
                    }
                    if !formats.contains(&norm) {
                        formats.push(norm);
                    }
                }
            }
            "--since" => since = Some(take_value(args, &mut i, "--since")?),
            "--out" => out_path = Some(take_value(args, &mut i, "--out")?),
            "--repo" => repo_id = Some(take_value(args, &mut i, "--repo")?),
            "--tenant" => tenant_id = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                *json_output = true;
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox git dataset export`: {other}"
                ));
            }
        }
    }

    if formats.is_empty() {
        formats = vec!["rlvr".to_owned(), "dpo".to_owned()];
    }

    Ok(Some(DatasetExportCliArgs {
        tenant_id,
        formats,
        since,
        out_path,
        repo_id,
    }))
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_dataset(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!(
            "Usage:\n  mabox git dataset export --format rlvr,dpo,sft [--since <dur>] [--out <path>] [--repo <owner/repo>] [--tenant <t>]\n  mabox git dataset policy <get|set> <owner/repo> [--tenant <t>] [--export-for-training true|false]\n  mabox git dataset opt-in <trace_id> [--enable|--disable] [--tenant <t>]"
        );
        return Ok(());
    };
    let client = git_client(endpoint, globals.token.clone(), grant)?;

    if action == "policy" {
        let Some((sub, policy_args)) = sub_args.split_first() else {
            println!("Usage: mabox git dataset policy <get|set> <owner/repo> [OPTIONS]");
            return Ok(());
        };
        match sub.as_str() {
            "get" => {
                let repo = policy_args
                    .first()
                    .ok_or_else(|| "usage: mabox git dataset policy get <owner/repo>".to_owned())?;
                let Some((owner, name)) = repo.trim().split_once('/') else {
                    return Err(format!("invalid repo slug {repo:?}; expected <owner/repo>"));
                };
                let resp: Value = client
                    .get_json(&format!(
                        "/v1/repos/{}/{}/policy",
                        percent_encode_segment(owner),
                        percent_encode_segment(name)
                    ))
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            "set" => {
                let mut repo: Option<String> = None;
                let mut tenant_id: Option<String> = None;
                let mut export_for_training = false;
                let mut i = 0;
                while i < policy_args.len() {
                    match policy_args[i].as_str() {
                        "--tenant" => {
                            tenant_id = Some(take_value(policy_args, &mut i, "--tenant")?);
                        }
                        "--export-for-training" => {
                            let raw = take_value(policy_args, &mut i, "--export-for-training")?;
                            export_for_training = match raw.trim().to_ascii_lowercase().as_str() {
                                "true" | "1" | "yes" => true,
                                "false" | "0" | "no" => false,
                                _ => {
                                    return Err(format!(
                                        "invalid --export-for-training {raw:?} (expected true|false)"
                                    ));
                                }
                            };
                        }
                        "--enable" => {
                            export_for_training = true;
                            i += 1;
                        }
                        "--disable" => {
                            export_for_training = false;
                            i += 1;
                        }
                        "--json" => {
                            globals.json_output = true;
                            i += 1;
                        }
                        other if !other.starts_with('-') && repo.is_none() => {
                            repo = Some(other.to_owned());
                            i += 1;
                        }
                        other => {
                            return Err(format!(
                                "unknown option for `dataset policy set`: {other}"
                            ));
                        }
                    }
                }
                let repo = repo.ok_or_else(|| "missing <owner/repo>".to_owned())?;
                let Some((owner, name)) = repo.trim().split_once('/') else {
                    return Err(format!("invalid repo slug {repo:?}; expected <owner/repo>"));
                };
                let payload = json!({
                    "tenant_id": tenant_id,
                    "export_for_training": export_for_training,
                    "grant_id": grant,
                });
                let resp: Value = client
                    .put_json(
                        &format!(
                            "/v1/repos/{}/{}/policy",
                            percent_encode_segment(owner),
                            percent_encode_segment(name)
                        ),
                        &payload,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            other => {
                return Err(format!(
                    "unknown `mabox git dataset policy` action {other:?} (expected get|set)"
                ));
            }
        }
    }

    if action == "opt-in" {
        let mut trace_id: Option<String> = None;
        let mut opt_in = true;
        let mut tenant_id: Option<String> = None;
        let mut i = 0;
        while i < sub_args.len() {
            match sub_args[i].as_str() {
                "--enable" => {
                    opt_in = true;
                    i += 1;
                }
                "--disable" => {
                    opt_in = false;
                    i += 1;
                }
                "--tenant" => tenant_id = Some(take_value(sub_args, &mut i, "--tenant")?),
                "--json" => {
                    globals.json_output = true;
                    i += 1;
                }
                other if !other.starts_with('-') && trace_id.is_none() => {
                    trace_id = Some(other.to_owned());
                    i += 1;
                }
                other => return Err(format!("unknown option for `dataset opt-in`: {other}")),
            }
        }
        let tid = trace_id.ok_or_else(|| "missing <trace_id>".to_owned())?;
        let payload = json!({
            "training_opt_in": opt_in,
            "tenant_id": tenant_id,
            "grant_id": grant,
        });
        let resp: Value = client
            .post_json(
                &format!("/v1/trajectories/{}/opt-in", percent_encode_segment(&tid)),
                &payload,
            )
            .await
            .map_err(|e| e.to_string())?;
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    if action != "export" {
        return Err(format!(
            "unknown `mabox git dataset` action {action:?} (expected export|policy|opt-in)"
        ));
    }

    let Some(parsed) =
        parse_dataset_export_args(&globals.tenant, sub_args, &mut globals.json_output)?
    else {
        println!(
            "Usage: mabox git dataset export --format rlvr,dpo,sft [--since <dur>] [--out <path>] [--repo <owner/repo>] [--tenant <t>] [--json]"
        );
        return Ok(());
    };

    let payload = json!({
        "tenant_id": parsed.tenant_id,
        "formats": parsed.formats,
        "repo_id": parsed.repo_id,
        "since": parsed.since,
        "out_path": parsed.out_path,
    });
    let resp: Value = client
        .post_json("/v1/datasets/export", &payload)
        .await
        .map_err(|e| e.to_string())?;

    // If `--out` is a local path (not a remote s3:// or gs:// URI), materialize `<format>.jsonl`.
    if let Some(out_dir) = parsed.out_path.as_deref()
        && !out_dir.contains("://")
        && let Some(datasets) = resp["datasets_jsonl"].as_object()
    {
        let dir = Path::new(out_dir);
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create export dir {}: {e}", dir.display()))?;
        for (fmt, content_val) in datasets {
            let content = content_val.as_str().unwrap_or_default();
            let file_path = dir.join(format!("{fmt}.jsonl"));
            std::fs::write(&file_path, content)
                .map_err(|e| format!("failed to write {}: {e}", file_path.display()))?;
        }
    }

    if globals.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "exported tenant={} scanned={} exported={} skipped_opt_out={} skipped_other_tenant={}",
            resp["tenant_id"].as_str().unwrap_or("-"),
            resp["total_scanned"].as_u64().unwrap_or(0),
            resp["exported_trajectories"].as_u64().unwrap_or(0),
            resp["skipped_opt_out"].as_u64().unwrap_or(0),
            resp["skipped_other_tenant"].as_u64().unwrap_or(0),
        );
        if let Some(counts) = resp["record_counts"].as_object() {
            for (fmt, n) in counts {
                println!("  format={fmt:<6} records={}", n.as_u64().unwrap_or(0));
            }
        }
    }
    Ok(())
}

fn parse_capability_pairs(raw: &str) -> Result<serde_json::Map<String, Value>, String> {
    let mut map = serde_json::Map::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((scope, level)) = item.split_once('=') else {
            return Err(format!(
                "invalid capability {item:?}; expected scope=deny|read|stage_write|direct_write"
            ));
        };
        let norm = level.trim().to_ascii_lowercase();
        if !matches!(
            norm.as_str(),
            "deny" | "read" | "stage_write" | "direct_write"
        ) {
            return Err(format!("invalid capability level {level:?}"));
        }
        map.insert(scope.trim().to_owned(), Value::String(norm));
    }
    Ok(map)
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_intent(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox git intent <create|ls|get|claim|sub> [OPTIONS]");
        return Ok(());
    };
    let client = git_client(endpoint, globals.token.clone(), grant)?;
    match action.as_str() {
        "ls" | "list" => {
            let mut repo: Option<String> = None;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--repo" => repo = Some(take_value(sub_args, &mut i, "--repo")?),
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `intent ls`: {other}")),
                }
            }
            let path = match repo {
                Some(r) => format!("/v1/intents?repo_id={}", percent_encode_segment(&r)),
                None => "/v1/intents".to_owned(),
            };
            let resp: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "get" => {
            let id = sub_args
                .first()
                .ok_or_else(|| "usage: mabox git intent get <intent_id>".to_owned())?;
            let resp: Value = client
                .get_json(&format!("/v1/intents/{}", percent_encode_segment(id)))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "create" => {
            let mut repo: Option<String> = None;
            let mut title: Option<String> = None;
            let mut description = String::new();
            let mut verifiers: Vec<String> = Vec::new();
            let mut budget: Option<u32> = None;
            let mut owner: Option<String> = None;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--repo" => repo = Some(take_value(sub_args, &mut i, "--repo")?),
                    "--title" => title = Some(take_value(sub_args, &mut i, "--title")?),
                    "--description" => {
                        description = take_value(sub_args, &mut i, "--description")?;
                    }
                    "--verifier" => {
                        verifiers.push(take_value(sub_args, &mut i, "--verifier")?);
                    }
                    "--owner" => owner = Some(take_value(sub_args, &mut i, "--owner")?),
                    "--budget" => {
                        let raw = take_value(sub_args, &mut i, "--budget")?;
                        budget = Some(
                            raw.parse::<u32>()
                                .map_err(|e| format!("invalid --budget {raw:?}: {e}"))?,
                        );
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `intent create`: {other}")),
                }
            }
            let payload = json!({
                "repo_id": repo.ok_or_else(|| "missing --repo <owner/repo>".to_owned())?,
                "title": title.ok_or_else(|| "missing --title TEXT".to_owned())?,
                "description": description,
                "verifiers": verifiers,
                "owner": owner,
                "budget_max_attempts": budget,
            });
            let resp: Value = client
                .post_json("/v1/intents", &payload)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "claim" => {
            let mut intent_id: Option<String> = None;
            let mut claimant: Option<String> = None;
            let mut lease_ttl_ms: Option<u64> = None;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--claimant" => claimant = Some(take_value(sub_args, &mut i, "--claimant")?),
                    "--ttl-ms" => {
                        let raw = take_value(sub_args, &mut i, "--ttl-ms")?;
                        lease_ttl_ms = Some(
                            raw.parse::<u64>()
                                .map_err(|e| format!("invalid --ttl-ms {raw:?}: {e}"))?,
                        );
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && intent_id.is_none() => {
                        intent_id = Some(other.to_owned());
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `intent claim`: {other}")),
                }
            }
            let id = intent_id.ok_or_else(|| "missing <intent_id>".to_owned())?;
            let payload = json!({
                "claimant": claimant.ok_or_else(|| "missing --claimant NAME".to_owned())?,
                "lease_ttl_ms": lease_ttl_ms,
                "grant_id": grant,
            });
            let resp: Value = client
                .post_json(
                    &format!("/v1/intents/{}/claim", percent_encode_segment(&id)),
                    &payload,
                )
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "sub" => {
            let mut parent_id: Option<String> = None;
            let mut title: Option<String> = None;
            let mut harness = "agent".to_owned();
            let mut ceiling = "stage_write".to_owned();
            let mut caps_raw = "sandbox.exec=stage_write,repo.patch=stage_write".to_owned();
            let mut ttl_ms: u64 = 600_000;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--title" => title = Some(take_value(sub_args, &mut i, "--title")?),
                    "--harness" => harness = take_value(sub_args, &mut i, "--harness")?,
                    "--ceiling" => ceiling = take_value(sub_args, &mut i, "--ceiling")?,
                    "--caps" => caps_raw = take_value(sub_args, &mut i, "--caps")?,
                    "--ttl-ms" => {
                        let raw = take_value(sub_args, &mut i, "--ttl-ms")?;
                        ttl_ms = raw
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --ttl-ms {raw:?}: {e}"))?;
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && parent_id.is_none() => {
                        parent_id = Some(other.to_owned());
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `intent sub`: {other}")),
                }
            }
            let pid = parent_id.ok_or_else(|| "missing <parent_intent_id>".to_owned())?;
            let caps = parse_capability_pairs(&caps_raw)?;
            let payload = json!({
                "title": title.ok_or_else(|| "missing --title TEXT".to_owned())?,
                "parent_grant_id": grant,
                "child_principal": {
                    "kind": "agent",
                    "harness": harness,
                    "model": "default",
                    "version": "latest",
                    "owner_subject": "human",
                },
                "child_ceiling": ceiling,
                "child_capabilities": caps,
                "child_ttl_ms": ttl_ms,
            });
            let resp: Value = client
                .post_json(
                    &format!("/v1/intents/{}/sub-intents", percent_encode_segment(&pid)),
                    &payload,
                )
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!(
            "unknown `mabox git intent` action {other:?} (expected create|ls|get|claim|sub)"
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_grant(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox git grant <issue|get|attenuate> [OPTIONS]");
        return Ok(());
    };
    let client = git_client(endpoint, globals.token.clone(), grant)?;
    match action.as_str() {
        "get" => {
            let id = sub_args
                .first()
                .ok_or_else(|| "usage: mabox git grant get <grant_id>".to_owned())?;
            let resp: Value = client
                .get_json(&format!("/v1/grants/{}", percent_encode_segment(id)))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "issue" => {
            let mut subject = "human".to_owned();
            let mut tenant = globals.tenant.clone();
            let mut ceiling = "direct_write".to_owned();
            let mut caps_raw = "sandbox.exec=stage_write,repo.patch=stage_write,repo.main=direct_write,service.deploy=direct_write,intent.delegate=stage_write,decision.resolve=direct_write,policy.admin=direct_write".to_owned();
            let mut ttl_ms: u64 = 3_600_000;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--subject" => subject = take_value(sub_args, &mut i, "--subject")?,
                    "--tenant" => tenant = take_value(sub_args, &mut i, "--tenant")?,
                    "--ceiling" => ceiling = take_value(sub_args, &mut i, "--ceiling")?,
                    "--caps" => caps_raw = take_value(sub_args, &mut i, "--caps")?,
                    "--ttl-ms" => {
                        let raw = take_value(sub_args, &mut i, "--ttl-ms")?;
                        ttl_ms = raw
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --ttl-ms {raw:?}: {e}"))?;
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `grant issue`: {other}")),
                }
            }
            let caps = parse_capability_pairs(&caps_raw)?;
            let payload = json!({
                "principal": { "kind": "human", "subject": subject, "tenant": tenant },
                "ceiling": ceiling,
                "capabilities": caps,
                "ttl_ms": ttl_ms,
            });
            let resp: Value = client
                .post_json("/v1/grants", &payload)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "attenuate" => {
            let mut parent_id: Option<String> = None;
            let mut harness = "agent".to_owned();
            let mut owner = "human".to_owned();
            let mut ceiling = "stage_write".to_owned();
            let mut caps_raw = "sandbox.exec=stage_write,repo.patch=stage_write".to_owned();
            let mut ttl_ms: u64 = 600_000;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--harness" => harness = take_value(sub_args, &mut i, "--harness")?,
                    "--owner" => owner = take_value(sub_args, &mut i, "--owner")?,
                    "--ceiling" => ceiling = take_value(sub_args, &mut i, "--ceiling")?,
                    "--caps" => caps_raw = take_value(sub_args, &mut i, "--caps")?,
                    "--ttl-ms" => {
                        let raw = take_value(sub_args, &mut i, "--ttl-ms")?;
                        ttl_ms = raw
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --ttl-ms {raw:?}: {e}"))?;
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && parent_id.is_none() => {
                        parent_id = Some(other.to_owned());
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `grant attenuate`: {other}")),
                }
            }
            let pid = parent_id.ok_or_else(|| "missing <parent_grant_id>".to_owned())?;
            let caps = parse_capability_pairs(&caps_raw)?;
            let payload = json!({
                "principal": {
                    "kind": "agent",
                    "harness": harness,
                    "model": "default",
                    "version": "latest",
                    "owner_subject": owner,
                },
                "ceiling": ceiling,
                "capabilities": caps,
                "ttl_ms": ttl_ms,
            });
            let resp: Value = client
                .post_json(
                    &format!("/v1/grants/{}/attenuate", percent_encode_segment(&pid)),
                    &payload,
                )
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!(
            "unknown `mabox git grant` action {other:?} (expected issue|get|attenuate)"
        )),
    }
}

async fn cmd_git_verify(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let mut mr_ref: Option<String> = None;
    let mut verify_cmd: Option<String> = None;
    let mut verifier: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--verify-cmd" => verify_cmd = Some(take_value(args, &mut i, "--verify-cmd")?),
            "--verifier" => verifier = Some(take_value(args, &mut i, "--verifier")?),
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && mr_ref.is_none() => {
                mr_ref = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox git verify`: {other}")),
        }
    }
    let mr = mr_ref.ok_or_else(|| "usage: mabox git verify <mr> [--verify-cmd CMD]".to_owned())?;
    let client = git_client(endpoint, globals.token.clone(), grant)?;
    let payload = json!({
        "verifier_agent": verifier,
        "verify_cmd": verify_cmd,
        "grant_id": grant,
    });
    let resp: Value = client
        .post_json(
            &format!("/v1/changes/{}/verify", percent_encode_segment(&mr)),
            &payload,
        )
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn cmd_git_review(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let mut mr_ref: Option<String> = None;
    let mut decision = "comment".to_owned();
    let mut reviewer = "human".to_owned();
    let mut comment = String::new();
    let mut takeover_diff: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--decision" => decision = take_value(args, &mut i, "--decision")?,
            "--reviewer" => reviewer = take_value(args, &mut i, "--reviewer")?,
            "--comment" => comment = take_value(args, &mut i, "--comment")?,
            "--takeover-diff" => {
                takeover_diff = Some(take_value(args, &mut i, "--takeover-diff")?);
            }
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            other if !other.starts_with('-') && mr_ref.is_none() => {
                mr_ref = Some(other.to_owned());
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox git review`: {other}")),
        }
    }
    let mr = mr_ref.ok_or_else(|| {
        "usage: mabox git review <mr> --decision approve|comment|reject".to_owned()
    })?;
    let client = git_client(endpoint, globals.token.clone(), grant)?;
    let payload = json!({
        "reviewer": reviewer,
        "decision": decision,
        "comment": comment,
        "takeover_acp_diff": takeover_diff,
        "grant_id": grant,
    });
    let resp: Value = client
        .post_json(
            &format!("/v1/changes/{}/review", percent_encode_segment(&mr)),
            &payload,
        )
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
    );
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_decision(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox git decision <ls|create|resolve> [OPTIONS]");
        return Ok(());
    };
    let client = git_client(endpoint, globals.token.clone(), grant)?;
    match action.as_str() {
        "ls" | "list" => {
            let mut repo: Option<String> = None;
            let mut status: Option<String> = None;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--repo" => repo = Some(take_value(sub_args, &mut i, "--repo")?),
                    "--status" => status = Some(take_value(sub_args, &mut i, "--status")?),
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `decision ls`: {other}")),
                }
            }
            let mut params = Vec::new();
            if let Some(r) = repo {
                params.push(format!("repo_id={}", percent_encode_segment(&r)));
            }
            if let Some(s) = status {
                params.push(format!("status={}", percent_encode_segment(&s)));
            }
            let path = if params.is_empty() {
                "/v1/decisions".to_owned()
            } else {
                format!("/v1/decisions?{}", params.join("&"))
            };
            let resp: Value = client.get_json(&path).await.map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "create" => {
            let mut repo: Option<String> = None;
            let mut change_id: Option<String> = None;
            let mut intent_id: Option<String> = None;
            let mut reason: Option<String> = None;
            let mut options: Vec<String> = Vec::new();
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--repo" => repo = Some(take_value(sub_args, &mut i, "--repo")?),
                    "--change" => change_id = Some(take_value(sub_args, &mut i, "--change")?),
                    "--intent" => intent_id = Some(take_value(sub_args, &mut i, "--intent")?),
                    "--reason" => reason = Some(take_value(sub_args, &mut i, "--reason")?),
                    "--option" => options.push(take_value(sub_args, &mut i, "--option")?),
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `decision create`: {other}")),
                }
            }
            let payload = json!({
                "repo_id": repo.ok_or_else(|| "missing --repo <owner/repo>".to_owned())?,
                "change_id": change_id,
                "intent_id": intent_id,
                "reason": reason.ok_or_else(|| "missing --reason TEXT".to_owned())?,
                "options": options,
            });
            let resp: Value = client
                .post_json("/v1/decisions", &payload)
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "resolve" => {
            let mut decision_id: Option<String> = None;
            let mut option: Option<String> = None;
            let mut note: Option<String> = None;
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--option" => option = Some(take_value(sub_args, &mut i, "--option")?),
                    "--note" => note = Some(take_value(sub_args, &mut i, "--note")?),
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && decision_id.is_none() => {
                        decision_id = Some(other.to_owned());
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `decision resolve`: {other}")),
                }
            }
            let id = decision_id.ok_or_else(|| "missing <decision_id>".to_owned())?;
            let payload = json!({
                "selected_option": option.ok_or_else(|| "missing --option OPT".to_owned())?,
                "note": note,
                "grant_id": grant,
            });
            let resp: Value = client
                .post_json(
                    &format!("/v1/decisions/{}/resolve", percent_encode_segment(&id)),
                    &payload,
                )
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!(
            "unknown `mabox git decision` action {other:?} (expected ls|create|resolve)"
        )),
    }
}

#[allow(clippy::too_many_lines)]
async fn cmd_git_guard(
    globals: &mut GlobalOpts,
    endpoint: &str,
    grant: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox git guard <get|set> <owner/repo> [OPTIONS]");
        return Ok(());
    };
    let client = git_client(endpoint, globals.token.clone(), grant)?;
    match action.as_str() {
        "get" => {
            let repo = sub_args
                .first()
                .ok_or_else(|| "usage: mabox git guard get <owner/repo>".to_owned())?;
            let Some((owner, name)) = repo.trim().split_once('/') else {
                return Err(format!("invalid repo slug {repo:?}; expected <owner/repo>"));
            };
            let resp: Value = client
                .get_json(&format!(
                    "/v1/repos/{}/{}/commit-guard",
                    percent_encode_segment(owner),
                    percent_encode_segment(name)
                ))
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "set" => {
            let mut repo: Option<String> = None;
            let mut require_attestation = false;
            let mut require_cross_verify = false;
            let mut require_human_approval = false;
            let mut require_prod_quorum = false;
            let mut protected_paths: Vec<String> = Vec::new();
            let mut i = 0;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--require-attestation" => {
                        require_attestation = true;
                        i += 1;
                    }
                    "--require-cross-verify" => {
                        require_cross_verify = true;
                        i += 1;
                    }
                    "--require-human-approval" => {
                        require_human_approval = true;
                        i += 1;
                    }
                    "--require-prod-quorum" => {
                        require_prod_quorum = true;
                        i += 1;
                    }
                    "--protect-path" => {
                        protected_paths.push(take_value(sub_args, &mut i, "--protect-path")?);
                    }
                    "--json" => {
                        globals.json_output = true;
                        i += 1;
                    }
                    other if !other.starts_with('-') && repo.is_none() => {
                        repo = Some(other.to_owned());
                        i += 1;
                    }
                    other => return Err(format!("unknown option for `guard set`: {other}")),
                }
            }
            let repo = repo.ok_or_else(|| "missing <owner/repo>".to_owned())?;
            let Some((owner, name)) = repo.trim().split_once('/') else {
                return Err(format!("invalid repo slug {repo:?}; expected <owner/repo>"));
            };
            let payload = json!({
                "require_verified_attestation": require_attestation,
                "require_cross_verify": require_cross_verify,
                "require_human_approval": require_human_approval,
                "protected_paths": protected_paths,
                "require_prod_deploy_quorum": require_prod_quorum,
                "grant_id": grant,
            });
            let resp: Value = client
                .put_json(
                    &format!(
                        "/v1/repos/{}/{}/commit-guard",
                        percent_encode_segment(owner),
                        percent_encode_segment(name)
                    ),
                    &payload,
                )
                .await
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!(
            "unknown `mabox git guard` action {other:?} (expected get|set)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{build_acp_attach_args, parse_dataset_export_args, percent_encode_segment};

    #[test]
    fn builds_acp_attach_args_bridging_into_mabox_acp() {
        let target = json!({
            "change_id": "chg-42",
            "sandbox_id": "sb-mr-42",
            "harness": "codex",
            "guest_cwd": "/workspace"
        });
        let args = build_acp_attach_args(
            &target,
            &["--local-cwd".to_owned(), "/tmp/repo".to_owned()],
            &["codex-acp".to_owned()],
        );
        assert_eq!(
            args,
            vec![
                "--sandbox",
                "sb-mr-42",
                "--harness",
                "codex",
                "--guest-cwd",
                "/workspace",
                "--local-cwd",
                "/tmp/repo",
                "--",
                "codex-acp",
            ]
        );
    }

    #[test]
    fn encodes_issue_and_mr_segments_safely() {
        assert_eq!(percent_encode_segment("mr/42"), "mr%2F42");
        assert_eq!(percent_encode_segment("issue/108"), "issue%2F108");
    }

    #[test]
    fn parses_dataset_export_flags_and_rejects_unknown_format() {
        let mut json_flag = false;
        let args = vec![
            "--format".to_owned(),
            "rlvr,dpo,sft".to_owned(),
            "--since".to_owned(),
            "7d".to_owned(),
            "--out".to_owned(),
            "/tmp/out".to_owned(),
            "--tenant".to_owned(),
            "acme".to_owned(),
            "--json".to_owned(),
        ];
        let parsed = parse_dataset_export_args("default", &args, &mut json_flag)
            .expect("valid export args")
            .expect("not help");
        assert!(json_flag);
        assert_eq!(parsed.tenant_id, "acme");
        assert_eq!(parsed.formats, vec!["rlvr", "dpo", "sft"]);
        assert_eq!(parsed.since.as_deref(), Some("7d"));
        assert_eq!(parsed.out_path.as_deref(), Some("/tmp/out"));

        let bad_args = vec!["--format".to_owned(), "parquet-raw".to_owned()];
        let err = parse_dataset_export_args("default", &bad_args, &mut json_flag)
            .expect_err("unknown format must fail closed");
        assert!(err.contains("unsupported dataset format"));
    }
}
