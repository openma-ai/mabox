//! Thin CLI dispatch for `mabox duck` (RFC-0005 §6.3).
//!
//! Communicates exclusively with `mabox-duck-server` over HTTP
//! (`MABOX_DUCK_ENDPOINT`, default `http://127.0.0.1:8092`), keeping all
//! `mabox` core crates 100% DuckDB-agnostic.

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::{Value, json};

use crate::{GlobalOpts, take_value};

const DEFAULT_DUCK_ENDPOINT: &str = "http://127.0.0.1:8092";

fn resolve_duck_endpoint(override_url: Option<&str>) -> String {
    if let Some(url) = override_url.map(str::trim).filter(|s| !s.is_empty()) {
        return url.trim_end_matches('/').to_owned();
    }
    env::var("MABOX_DUCK_ENDPOINT")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_DUCK_ENDPOINT.to_owned())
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

fn build_http() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

async fn duck_get(
    http: &reqwest::Client,
    endpoint: &str,
    path: &str,
    globals: &GlobalOpts,
) -> Result<Value, String> {
    let url = format!("{endpoint}{path}");
    let mut req = http.get(&url).header("x-mabox-tenant", &globals.tenant);
    if let Some(tok) = &globals.token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("GET {url} failed: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("read response failed: {e}"))?;
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
    if !status.is_success() {
        let msg = body["error"]
            .as_str()
            .map_or_else(|| body.to_string(), ToOwned::to_owned);
        return Err(format!("mabox-duck-server ({status}): {msg}"));
    }
    Ok(body)
}

async fn duck_post(
    http: &reqwest::Client,
    endpoint: &str,
    path: &str,
    payload: &Value,
    globals: &GlobalOpts,
) -> Result<Value, String> {
    let url = format!("{endpoint}{path}");
    let mut req = http
        .post(&url)
        .header("content-type", "application/json")
        .header("x-mabox-tenant", &globals.tenant)
        .body(payload.to_string());
    if let Some(tok) = &globals.token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("POST {url} failed: {e}"))?;
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("read response failed: {e}"))?;
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
    if !status.is_success() {
        let msg = body["error"]
            .as_str()
            .map_or_else(|| body.to_string(), ToOwned::to_owned);
        return Err(format!("mabox-duck-server ({status}): {msg}"));
    }
    Ok(body)
}

fn print_duck_help() {
    println!(
        "mabox duck — Serverless DuckDB + DuckLake CLI (RFC-0005)\n\n\
         USAGE\n\
           mabox duck [--duck-endpoint URL] <SUBCOMMAND> [OPTIONS]\n\n\
         ENVIRONMENT\n\
           MABOX_DUCK_ENDPOINT   mabox-duck-server HTTP endpoint (default {DEFAULT_DUCK_ENDPOINT})\n\n\
         SUBCOMMANDS\n\
           status                                          Check mabox-duck-server health and lakes\n\
           lake create <name> --bucket <B> [OPTIONS]       Register a tenant DuckLake lake\n\
           lake ls                                         List lakes owned by the current tenant\n\
           query <lake> <sql> [--branch B] [--read-only]   Execute SQL (auto-wakes paused sandbox)\n\
           branch create <lake> <branch> [--from B]        Create an O(1) logical data branch\n\
           branch ls <lake>                                List branches & head snapshots\n\
           pause <lake> [--branch B]                       Pause idle compute sandbox to $0 RAM\n\
           mount-spec <lake> [--branch B] [--read-only]    Export WORM mabox-vfs MountSpec & init SQL"
    );
}

/// Entrypoint for `mabox duck <subcommand>`.
pub(crate) async fn cmd_duck(
    globals: &mut GlobalOpts,
    raw_args: &[String],
) -> Result<ExitCode, String> {
    let mut endpoint_override: Option<String> = None;
    let mut idx = 0;
    while idx < raw_args.len() {
        match raw_args[idx].as_str() {
            "--duck-endpoint" => {
                endpoint_override = Some(take_value(raw_args, &mut idx, "--duck-endpoint")?);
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
        print_duck_help();
        return Ok(ExitCode::SUCCESS);
    };
    if matches!(subcmd.as_str(), "-h" | "--help" | "help") {
        print_duck_help();
        return Ok(ExitCode::SUCCESS);
    }

    let endpoint = resolve_duck_endpoint(endpoint_override.as_deref());
    let http = build_http()?;

    match subcmd.as_str() {
        "status" => cmd_duck_status(&http, globals, &endpoint, args).await?,
        "lake" => cmd_duck_lake(&http, globals, &endpoint, args).await?,
        "query" => cmd_duck_query(&http, globals, &endpoint, args).await?,
        "branch" => cmd_duck_branch(&http, globals, &endpoint, args).await?,
        "pause" => cmd_duck_pause(&http, globals, &endpoint, args).await?,
        "mount-spec" => cmd_duck_mount_spec(&http, globals, &endpoint, args).await?,
        other => {
            return Err(format!(
                "unknown `mabox duck` subcommand {other:?}; run `mabox duck --help`"
            ));
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_duck_status(
    http: &reqwest::Client,
    globals: &GlobalOpts,
    endpoint: &str,
    args: &[String],
) -> Result<(), String> {
    let json_flag = globals.json_output || args.iter().any(|a| a == "--json");
    let health = duck_get(http, endpoint, "/healthz", globals).await?;
    let lakes = duck_get(http, endpoint, "/v1/lakes", globals).await?;
    if json_flag {
        let out = json!({
            "endpoint": endpoint,
            "tenant": globals.tenant,
            "health": health,
            "lakes": lakes["lakes"],
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let lake_count = lakes["lakes"].as_array().map_or(0, Vec::len);
    println!(
        "mabox-duck-server: {endpoint} ({})",
        health["status"].as_str().unwrap_or("unknown")
    );
    println!(
        "  backend:         {}",
        health["engine_backend"].as_str().unwrap_or("-")
    );
    println!(
        "  active sessions: {}",
        health["active_sessions"].as_u64().unwrap_or(0)
    );
    println!(
        "  tenant lakes:    {lake_count} (tenant={})",
        globals.tenant
    );
    Ok(())
}

async fn cmd_duck_lake(
    http: &reqwest::Client,
    globals: &GlobalOpts,
    endpoint: &str,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox duck lake <create|ls> [OPTIONS]");
        return Ok(());
    };
    match action.as_str() {
        "ls" | "list" => {
            let json_flag = globals.json_output || sub_args.iter().any(|a| a == "--json");
            let resp = duck_get(http, endpoint, "/v1/lakes", globals).await?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            let lakes = resp["lakes"].as_array().map_or(&[][..], Vec::as_slice);
            if lakes.is_empty() {
                println!("no lakes registered for tenant `{}`", globals.tenant);
                return Ok(());
            }
            for lake in lakes {
                println!(
                    "{}\tbucket={}\tcatalog={}",
                    lake["lake_id"].as_str().unwrap_or("-"),
                    lake["config"]["lake"]["bucket"].as_str().unwrap_or("-"),
                    lake["config"]["catalog"]["mode"].as_str().unwrap_or("-"),
                );
            }
            Ok(())
        }
        "create" => {
            let Some((name, opts)) = sub_args.split_first() else {
                return Err(
                    "usage: mabox duck lake create <name> --bucket <B> [--endpoint URL] [--credential-ref REF] [--shared-lance]"
                        .to_owned(),
                );
            };
            let mut bucket: Option<String> = None;
            let mut obj_endpoint = String::new();
            let mut credential_ref: Option<String> = None;
            let mut shared_lance = false;
            let mut json_flag = globals.json_output;
            let mut i = 0;
            while i < opts.len() {
                match opts[i].as_str() {
                    "--bucket" => bucket = Some(take_value(opts, &mut i, "--bucket")?),
                    "--endpoint" => obj_endpoint = take_value(opts, &mut i, "--endpoint")?,
                    "--credential-ref" => {
                        credential_ref = Some(take_value(opts, &mut i, "--credential-ref")?);
                    }
                    "--shared-lance" => {
                        shared_lance = true;
                        i += 1;
                    }
                    "--json" => {
                        json_flag = true;
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unknown option for `mabox duck lake create`: {other}"
                        ));
                    }
                }
            }
            let bucket = bucket.ok_or_else(|| "missing required `--bucket <B>`".to_owned())?;
            let payload = json!({
                "config": {
                    "lake": {
                        "name": name,
                        "bucket": bucket,
                        "endpoint": obj_endpoint,
                        "credential_ref": credential_ref,
                        "enable_shared_lance_prefix": shared_lance,
                    }
                }
            });
            let resp = duck_post(http, endpoint, "/v1/lakes", &payload, globals).await?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("created lake `{name}` (tenant={})", globals.tenant);
            }
            Ok(())
        }
        other => Err(format!("unknown `mabox duck lake` action {other:?}")),
    }
}

async fn cmd_duck_query(
    http: &reqwest::Client,
    globals: &GlobalOpts,
    endpoint: &str,
    args: &[String],
) -> Result<(), String> {
    if args.len() < 2 {
        return Err(
            "usage: mabox duck query <lake> <sql> [--branch B] [--read-only] [--json]".to_owned(),
        );
    }
    let lake = &args[0];
    let sql = &args[1];
    let mut branch: Option<String> = None;
    let mut read_only = false;
    let mut json_flag = globals.json_output;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--branch" => branch = Some(take_value(args, &mut i, "--branch")?),
            "--read-only" => {
                read_only = true;
                i += 1;
            }
            "--json" => {
                json_flag = true;
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox duck query`: {other}")),
        }
    }
    let path = format!("/v1/lakes/{}/query", percent_encode_segment(lake));
    let payload = json!({
        "sql": sql,
        "branch": branch,
        "read_only": read_only,
    });
    let resp = duck_post(http, endpoint, &path, &payload, globals).await?;
    if json_flag {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let rows = resp["result"]["rows"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    println!(
        "ok (branch={}, epoch={}, snapshot={}, backend={}, rows={})",
        resp["branch"].as_str().unwrap_or("main"),
        resp["session_epoch"].as_u64().unwrap_or(0),
        resp["snapshot"].as_u64().unwrap_or(0),
        resp["result"]["engine_backend"].as_str().unwrap_or("-"),
        rows.len()
    );
    for row in rows {
        println!("{row}");
    }
    Ok(())
}

async fn cmd_duck_branch(
    http: &reqwest::Client,
    globals: &GlobalOpts,
    endpoint: &str,
    args: &[String],
) -> Result<(), String> {
    let Some((action, sub_args)) = args.split_first() else {
        println!("Usage: mabox duck branch <create|ls> <lake> [OPTIONS]");
        return Ok(());
    };
    match action.as_str() {
        "ls" | "list" => {
            let Some(lake) = sub_args.first() else {
                return Err("usage: mabox duck branch ls <lake> [--json]".to_owned());
            };
            let json_flag = globals.json_output || sub_args.iter().any(|a| a == "--json");
            let path = format!("/v1/lakes/{}/branches", percent_encode_segment(lake));
            let resp = duck_get(http, endpoint, &path, globals).await?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            for br in resp["branches"].as_array().map_or(&[][..], Vec::as_slice) {
                println!(
                    "{}\thead_snapshot={}\tparent={}\tsandbox={}",
                    br["branch"].as_str().unwrap_or("-"),
                    br["head_snapshot"].as_u64().unwrap_or(0),
                    br["parent_branch"].as_str().unwrap_or("none"),
                    br["sandbox_id"].as_str().unwrap_or("-"),
                );
            }
            Ok(())
        }
        "create" => {
            if sub_args.len() < 2 {
                return Err(
                    "usage: mabox duck branch create <lake> <branch> [--from PARENT] [--json]"
                        .to_owned(),
                );
            }
            let lake = &sub_args[0];
            let branch = &sub_args[1];
            let mut from_branch: Option<String> = None;
            let mut json_flag = globals.json_output;
            let mut i = 2;
            while i < sub_args.len() {
                match sub_args[i].as_str() {
                    "--from" => from_branch = Some(take_value(sub_args, &mut i, "--from")?),
                    "--json" => {
                        json_flag = true;
                        i += 1;
                    }
                    other => {
                        return Err(format!(
                            "unknown option for `mabox duck branch create`: {other}"
                        ));
                    }
                }
            }
            let path = format!("/v1/lakes/{}/branches", percent_encode_segment(lake));
            let payload = json!({ "branch": branch, "from_branch": from_branch });
            let resp = duck_post(http, endpoint, &path, &payload, globals).await?;
            if json_flag {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!("created branch `{branch}` on lake `{lake}`");
            }
            Ok(())
        }
        other => Err(format!("unknown `mabox duck branch` action {other:?}")),
    }
}

async fn cmd_duck_pause(
    http: &reqwest::Client,
    globals: &GlobalOpts,
    endpoint: &str,
    args: &[String],
) -> Result<(), String> {
    let Some((lake, opts)) = args.split_first() else {
        return Err("usage: mabox duck pause <lake> [--branch B] [--json]".to_owned());
    };
    let mut branch: Option<String> = None;
    let mut json_flag = globals.json_output;
    let mut i = 0;
    while i < opts.len() {
        match opts[i].as_str() {
            "--branch" => branch = Some(take_value(opts, &mut i, "--branch")?),
            "--json" => {
                json_flag = true;
                i += 1;
            }
            other => return Err(format!("unknown option for `mabox duck pause`: {other}")),
        }
    }
    let path = format!("/v1/lakes/{}/sessions/pause", percent_encode_segment(lake));
    let resp = duck_post(http, endpoint, &path, &json!({ "branch": branch }), globals).await?;
    if json_flag {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "paused lake `{lake}` (phase={})",
            resp["session"]["session_phase"].as_str().unwrap_or("-")
        );
    }
    Ok(())
}

async fn cmd_duck_mount_spec(
    http: &reqwest::Client,
    globals: &GlobalOpts,
    endpoint: &str,
    args: &[String],
) -> Result<(), String> {
    let Some((lake, opts)) = args.split_first() else {
        return Err("usage: mabox duck mount-spec <lake> [--branch B] [--read-only]".to_owned());
    };
    let mut branch: Option<String> = None;
    let mut read_only = false;
    let mut i = 0;
    while i < opts.len() {
        match opts[i].as_str() {
            "--branch" => branch = Some(take_value(opts, &mut i, "--branch")?),
            "--read-only" => {
                read_only = true;
                i += 1;
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox duck mount-spec`: {other}"
                ));
            }
        }
    }
    let mut path = format!("/v1/lakes/{}/mount-spec", percent_encode_segment(lake));
    let mut qs = Vec::new();
    if let Some(b) = branch {
        qs.push(format!("branch={}", percent_encode_segment(&b)));
    }
    if read_only {
        qs.push("read_only=true".to_owned());
    }
    if !qs.is_empty() {
        path.push('?');
        path.push_str(&qs.join("&"));
    }
    let resp = duck_get(http, endpoint, &path, globals).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
    );
    Ok(())
}
