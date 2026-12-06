//! Automatic Linux-primary / macOS-offload command routing for `mabox run` and
//! `mabox exec` (`--auto-apple`).
//!
//! Normal commands run inside the primary Linux sandbox (`pool="default"`).
//! When a command invokes an Apple-exclusive developer tool (`xcodebuild`,
//! `xcrun`, `simctl`, `codesign`, `notarytool`, `productbuild`, `ibtool`,
//! `actool`, `pkgbuild`, `xcresulttool`, `xcode-select`, `pod`)—either directly
//! or nested inside a shell script, Makefile, or build tool—this module lazily
//! acquires a macOS sandbox on `macos_pool`, syncs the workspace archive via
//! `/v1/sandboxes/{id}/archive`, executes on macOS (normalizing `xcrun`
//! subtools like `simctl`), syncs build outputs back to Linux, and relays exact
//! stdout, stderr, and exit code back to the waiting Linux process.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::oneshot;

use crate::http_client::ApiClient;
use crate::{
    CreateFlags, create_and_start_sandbox, destroy_sandbox, next_id, percent_encode_query_value,
    run_exec_capture, unix_now_ms,
};

pub const APPLE_TOOLS: &[&str] = &[
    "xcodebuild",
    "xcrun",
    "simctl",
    "codesign",
    "notarytool",
    "productbuild",
    "ibtool",
    "actool",
    "pkgbuild",
    "xcresulttool",
    "xcode-select",
    "pod",
];

pub const XCRUN_SUBTOOLS: &[&str] = &["simctl", "notarytool", "xcresulttool"];

pub const DEFAULT_FORWARD_ENV_KEYS: &[&str] = &[
    "DEVELOPER_DIR",
    "CONFIGURATION",
    "SDKROOT",
    "CODE_SIGNING_ALLOWED",
    "CODE_SIGNING_REQUIRED",
    "CI",
];

const BLOCKED_FORWARD_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "OLDPWD",
    "SHLVL",
    "_",
    "TMPDIR",
    "MABOX_APPLE_MAILBOX",
    "MABOX_APPLE_FORWARD_ENV",
];

const SHELL_BASENAMES: &[&str] = &["sh", "dash", "ash", "bash", "zsh"];

const SHELL_COMPOUND_MARKERS: &[&str] =
    &["&&", "||", ";", "|", "\n", "\r", ">", "<", "`", "$(", "&"];

pub const APPLE_SHIM_SCRIPT: &str = r#"#!/bin/sh
umask 077

fail() {
    printf '%s\n' "mabox: $*" >&2
    exit 125
}

case ${MABOX_APPLE_MAILBOX:-} in
    /*) ;;
    *) fail "missing Apple routing mailbox" ;;
esac
call=$(mktemp -d "$MABOX_APPLE_MAILBOX/queue/call.XXXXXXXXXX") ||
    fail "cannot open Apple routing mailbox"

# A sentinel preserves any trailing newlines in the directory name across
# command substitution. Strip it and the one newline written by pwd.
cwd=$(pwd -P && printf .) || fail "cannot resolve working directory"
cwd=${cwd%?}
cwd=${cwd%?}

if [ -n "${MABOX_APPLE_FORWARD_ENV:-}" ]; then
    old_ifs=$IFS
    IFS=', '
    for key in $MABOX_APPLE_FORWARD_ENV; do
        case $key in
            ''|[0-9]*|*[!A-Za-z0-9_]*) continue ;;
        esac
        eval "mabox_is_set=\${$key+x}"
        if [ -n "$mabox_is_set" ]; then
            eval "mabox_val=\$$key"
            printf '%s=%s\000' "$key" "$mabox_val"
        fi
    done > "$call/env.tmp" && mv "$call/env.tmp" "$call/env" || fail "cannot publish Apple env"
    IFS=$old_ifs
fi

printf '%s\000' "${0##*/}" "$cwd" "$@" > "$call/request.tmp" &&
    mv "$call/request.tmp" "$call/request" || fail "cannot publish Apple command"

while [ ! -s "$call/done" ]; do
    [ -d "$call" ] || fail "Apple routing mailbox closed"
    sleep 0.1 2>/dev/null || sleep 1 || exit 125
done

status=$(cat "$call/done") || fail "cannot read Apple command status"
case $status in
    ''|*[!0-9]*) fail "invalid Apple command status" ;;
esac
[ "$status" -le 255 ] || fail "invalid Apple command status"
cat "$call/stdout" || fail "cannot read Apple command stdout"
cat "$call/stderr" >&2 || fail "cannot read Apple command stderr"
exit "$status"
"#;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AutoAppleOpts {
    pub enabled: bool,
    pub macos_pool: String,
    pub macos_image_ref: String,
    pub macos_vcpu_count: u8,
    pub macos_memory_mib: u32,
    pub workspace_dir: Option<String>,
    pub macos_workspace_dir: Option<String>,
    pub poll_interval_ms: u64,
}

impl Default for AutoAppleOpts {
    fn default() -> Self {
        Self {
            enabled: false,
            macos_pool: "macos-arm64".to_owned(),
            macos_image_ref: "macos".to_owned(),
            macos_vcpu_count: 4,
            macos_memory_mib: 4096,
            workspace_dir: Some("/workspace".to_owned()),
            macos_workspace_dir: None,
            poll_interval_ms: 50,
        }
    }
}

impl AutoAppleOpts {
    #[must_use]
    pub fn effective_macos_workspace(&self) -> Option<&str> {
        self.macos_workspace_dir
            .as_deref()
            .or(self.workspace_dir.as_deref())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShimRequest {
    pub tool: String,
    pub cwd: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteTarget {
    Linux,
    Macos,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteDecision {
    pub target: RouteTarget,
    pub matched_tool: Option<String>,
    pub direct_macos_argv: Option<Vec<String>>,
    pub direct_env: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct OffloadedCall {
    pub tool: String,
    pub resolved_command: Vec<String>,
    pub linux_cwd: Option<String>,
    pub macos_cwd: Option<String>,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub sync_to_macos_bytes: usize,
    pub sync_from_macos_bytes: usize,
    pub macos_sandbox_id: String,
    pub direct: bool,
}

fn posix_basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((_, tail)) => tail,
        None => trimmed,
    }
}

fn posix_normpath(raw: &str) -> String {
    let is_abs = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && parts.last() != Some(&"..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

#[must_use]
pub fn is_safe_forward_env_key(key: &str) -> bool {
    if key.is_empty() || BLOCKED_FORWARD_ENV_KEYS.contains(&key) {
        return false;
    }
    if key.starts_with("LD_") || key.starts_with("DYLD_") || key.starts_with("MABOX_") {
        return false;
    }
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[must_use]
pub fn filter_forward_env(
    env: &BTreeMap<String, String>,
    allowed_keys: &[&str],
) -> BTreeMap<String, String> {
    env.iter()
        .filter(|(k, _)| is_safe_forward_env_key(k) && allowed_keys.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[must_use]
pub fn resolve_macos_command(tool: &str, args: &[String]) -> Vec<String> {
    let base = posix_basename(tool);
    if XCRUN_SUBTOOLS.contains(&base) {
        let mut out = Vec::with_capacity(args.len() + 2);
        out.push("xcrun".to_owned());
        out.push(base.to_owned());
        out.extend(args.iter().cloned());
        out
    } else {
        let mut out = Vec::with_capacity(args.len() + 1);
        out.push(base.to_owned());
        out.extend(args.iter().cloned());
        out
    }
}

pub fn parse_shim_request(raw: &[u8], env_raw: Option<&[u8]>) -> Result<ShimRequest, String> {
    let Some(body) = raw.strip_suffix(&[0]) else {
        return Err("malformed Apple shim request: missing NUL terminator".to_owned());
    };
    let fields: Vec<String> = body
        .split(|b| *b == 0)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect();
    if fields.len() < 2 || fields[0].is_empty() {
        return Err("malformed Apple shim request: expected tool and cwd".to_owned());
    }
    let tool = posix_basename(&fields[0]).to_owned();
    if !APPLE_TOOLS.contains(&tool.as_str()) {
        return Err(format!(
            "disallowed Apple shim tool {tool:?}; only allowlisted Apple tools may offload to macOS"
        ));
    }
    let cwd = fields[1].clone();
    let args = fields[2..].to_vec();

    let mut env = BTreeMap::new();
    if let Some(raw_env) = env_raw {
        let trimmed = raw_env.strip_suffix(&[0]).unwrap_or(raw_env);
        if !trimmed.is_empty() {
            for entry in trimmed.split(|b| *b == 0) {
                let text = String::from_utf8_lossy(entry);
                if let Some((k, v)) = text.split_once('=')
                    && is_safe_forward_env_key(k)
                {
                    env.insert(k.to_owned(), v.to_owned());
                }
            }
        }
    }

    Ok(ShimRequest {
        tool,
        cwd,
        args,
        env,
    })
}

pub fn build_shim_mailbox_tar(tools: &[&str]) -> Result<Vec<u8>, String> {
    let mut builder = tar::Builder::new(Vec::new());
    let now_secs = unix_now_ms() / 1000;

    for (dir_name, mode) in [("bin", 0o755_u32), ("queue", 0o700_u32)] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(mode);
        header.set_mtime(now_secs);
        header.set_cksum();
        builder
            .append_data(&mut header, dir_name, io::empty())
            .map_err(|e| format!("failed to add {dir_name} to shim tar: {e}"))?;
    }

    let shim_bytes = APPLE_SHIM_SCRIPT.as_bytes();
    let mut seen = BTreeSet::new();
    for raw_tool in tools {
        let tool = posix_basename(raw_tool.trim());
        if tool.is_empty()
            || !seen.insert(tool)
            || tool.contains('/')
            || tool == "."
            || tool == ".."
        {
            continue;
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(u64::try_from(shim_bytes.len()).unwrap_or(0));
        header.set_mode(0o755);
        header.set_mtime(now_secs);
        header.set_cksum();
        builder
            .append_data(&mut header, format!("bin/{tool}"), shim_bytes)
            .map_err(|e| format!("failed to add bin/{tool} to shim tar: {e}"))?;
    }

    builder
        .into_inner()
        .map_err(|e| format!("failed to finalize shim mailbox tar: {e}"))
}

#[must_use]
pub fn translate_guest_cwd(
    guest_cwd: Option<&str>,
    linux_workspace: Option<&str>,
    macos_workspace: Option<&str>,
) -> Option<String> {
    let norm_macos = macos_workspace.map(posix_normpath);
    let Some(raw_cwd) = guest_cwd else {
        return norm_macos;
    };
    let norm_cwd = posix_normpath(raw_cwd);
    if let (Some(linux_ws), Some(mac_ws)) = (linux_workspace, norm_macos.as_deref()) {
        let norm_linux = posix_normpath(linux_ws);
        if norm_cwd == norm_linux {
            return Some(mac_ws.to_owned());
        }
        let prefix = if norm_linux == "/" {
            "/".to_owned()
        } else {
            format!("{norm_linux}/")
        };
        if let Some(rel) = norm_cwd.strip_prefix(&prefix)
            && !rel.is_empty()
            && !rel.starts_with("..")
            && !format!("/{rel}/").contains("/../")
        {
            return Some(posix_normpath(&format!("{mac_ws}/{rel}")));
        }
    }
    norm_macos
}

#[must_use]
pub fn wrap_command_with_apple_shims(
    command: &[String],
    mailbox: &str,
    env: &BTreeMap<String, String>,
) -> (Vec<String>, BTreeMap<String, String>) {
    let mut merged = env.clone();
    merged.insert("MABOX_APPLE_MAILBOX".to_owned(), mailbox.to_owned());
    merged
        .entry("MABOX_APPLE_FORWARD_ENV".to_owned())
        .or_insert_with(|| DEFAULT_FORWARD_ENV_KEYS.join(","));
    if let Some(existing) = merged.get("PATH").cloned() {
        let updated = if existing.is_empty() {
            format!("{mailbox}/bin")
        } else {
            format!("{mailbox}/bin:{existing}")
        };
        merged.insert("PATH".to_owned(), updated);
    }

    if let Some((program, args)) = command.split_first() {
        let base = posix_basename(program);
        if SHELL_BASENAMES.contains(&base)
            && args.len() >= 2
            && matches!(args[0].as_str(), "-c" | "-lc")
        {
            let mut wrapped = Vec::with_capacity(command.len());
            wrapped.push(program.clone());
            wrapped.push(args[0].clone());
            wrapped.push(format!(
                "PATH=\"$MABOX_APPLE_MAILBOX/bin${{PATH:+:$PATH}}\"; export PATH\n{}",
                args[1]
            ));
            wrapped.extend(args[2..].iter().cloned());
            return (wrapped, merged);
        }
    }

    let mut wrapped = Vec::with_capacity(command.len() + 4);
    wrapped.push("/bin/sh".to_owned());
    wrapped.push("-c".to_owned());
    wrapped.push(
        "PATH=\"$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}\"; export PATH; exec \"$@\"".to_owned(),
    );
    wrapped.push("mabox-apple-router".to_owned());
    wrapped.extend(command.iter().cloned());
    (wrapped, merged)
}

fn split_simple_shell_command(script: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;

    for ch in script.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            has_token = true;
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                escaped = true;
            } else {
                current.push(ch);
            }
            has_token = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                has_token = true;
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            ' ' | '\t' => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            _ => {
                current.push(ch);
                has_token = true;
            }
        }
    }
    if in_single || in_double || escaped {
        return None;
    }
    if has_token {
        tokens.push(current);
    }
    Some(tokens)
}

fn unwrap_env_prefix(tokens: &[String]) -> (Vec<String>, BTreeMap<String, String>) {
    let mut idx = 0;
    let mut env = BTreeMap::new();
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if idx == 0 && posix_basename(tok) == "env" {
            idx += 1;
            while idx < tokens.len() {
                match tokens[idx].as_str() {
                    "-i" | "--ignore-environment" => idx += 1,
                    "--" => {
                        idx += 1;
                        break;
                    }
                    _ => break,
                }
            }
            continue;
        }
        if let Some((k, v)) = tok.split_once('=')
            && !k.is_empty()
            && k.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            if is_safe_forward_env_key(k) {
                env.insert(k.to_owned(), v.to_owned());
            }
            idx += 1;
            continue;
        }
        break;
    }
    (tokens[idx..].to_vec(), env)
}

#[must_use]
pub fn classify_command(command: &[String]) -> RouteDecision {
    let (direct_tokens, direct_env) = unwrap_env_prefix(command);
    if let Some((first, rest)) = direct_tokens.split_first() {
        let base = posix_basename(first);
        if APPLE_TOOLS.contains(&base) {
            return RouteDecision {
                target: RouteTarget::Macos,
                matched_tool: Some(base.to_owned()),
                direct_macos_argv: Some(resolve_macos_command(base, rest)),
                direct_env,
            };
        }
    }

    if let Some((program, args)) = command.split_first() {
        let base = posix_basename(program);
        if SHELL_BASENAMES.contains(&base)
            && args.len() == 2
            && matches!(args[0].as_str(), "-c" | "-lc")
        {
            let script = args[1].trim();
            if !script.is_empty()
                && !SHELL_COMPOUND_MARKERS.iter().any(|m| script.contains(m))
                && let Some(parsed) = split_simple_shell_command(script)
            {
                let (unwrapped, shell_env) = unwrap_env_prefix(&parsed);
                if let Some((first, rest)) = unwrapped.split_first() {
                    let shell_base = posix_basename(first);
                    if APPLE_TOOLS.contains(&shell_base) {
                        return RouteDecision {
                            target: RouteTarget::Macos,
                            matched_tool: Some(shell_base.to_owned()),
                            direct_macos_argv: Some(resolve_macos_command(shell_base, rest)),
                            direct_env: shell_env,
                        };
                    }
                }
            }
        }
    }

    RouteDecision {
        target: RouteTarget::Linux,
        matched_tool: None,
        direct_macos_argv: None,
        direct_env: BTreeMap::new(),
    }
}

async fn fs_stat_exists(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    path: &str,
) -> Result<bool, String> {
    let route = format!(
        "/v1/sandboxes/{}/fs/stat?tenant={}&path={}",
        percent_encode_query_value(sandbox_id),
        percent_encode_query_value(tenant),
        percent_encode_query_value(path),
    );
    let resp: Value = client.get_json(&route).await.map_err(|e| e.to_string())?;
    Ok(resp["exists"].as_bool().unwrap_or(false))
}

async fn fs_list_dir_names(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    path: &str,
) -> Result<Vec<(String, bool)>, String> {
    let route = format!(
        "/v1/sandboxes/{}/fs/list?tenant={}&path={}",
        percent_encode_query_value(sandbox_id),
        percent_encode_query_value(tenant),
        percent_encode_query_value(path),
    );
    let resp: Value = client.get_json(&route).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    if let Some(entries) = resp["entries"].as_array() {
        for entry in entries {
            if let Some(name) = entry["name"].as_str() {
                let is_dir = entry["is_dir"].as_bool().unwrap_or(false);
                out.push((name.to_owned(), is_dir));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

async fn fs_read_bytes(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    path: &str,
) -> Result<Vec<u8>, String> {
    let route = format!(
        "/v1/sandboxes/{}/fs?tenant={}&path={}",
        percent_encode_query_value(sandbox_id),
        percent_encode_query_value(tenant),
        percent_encode_query_value(path),
    );
    client
        .get_bytes(&route, "application/octet-stream")
        .await
        .map_err(|e| e.to_string())
}

async fn fs_write_bytes(
    client: &ApiClient,
    tenant: &str,
    sandbox_id: &str,
    path: &str,
    data: &[u8],
) -> Result<(), String> {
    let route = format!(
        "/v1/sandboxes/{}/fs?tenant={}&path={}&create_parents=true",
        percent_encode_query_value(sandbox_id),
        percent_encode_query_value(tenant),
        percent_encode_query_value(path),
    );
    let _: Value = client
        .put_bytes_json(&route, "application/octet-stream", data)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn archive_sync(
    client: &ApiClient,
    tenant: &str,
    src_sandbox: &str,
    src_dir: &str,
    dst_sandbox: &str,
    dst_dir: &str,
) -> Result<usize, String> {
    if !fs_stat_exists(client, tenant, src_sandbox, src_dir)
        .await
        .unwrap_or(false)
    {
        return Ok(0);
    }
    let dl_route = format!(
        "/v1/sandboxes/{}/archive?tenant={}&path={}",
        percent_encode_query_value(src_sandbox),
        percent_encode_query_value(tenant),
        percent_encode_query_value(src_dir),
    );
    let tar_bytes = client
        .get_bytes(&dl_route, "application/x-tar")
        .await
        .map_err(|e| e.to_string())?;
    let ul_route = format!(
        "/v1/sandboxes/{}/archive?tenant={}&path={}&create_parents=true",
        percent_encode_query_value(dst_sandbox),
        percent_encode_query_value(tenant),
        percent_encode_query_value(dst_dir),
    );
    let _: Value = client
        .put_bytes_json(&ul_route, "application/x-tar", &tar_bytes)
        .await
        .map_err(|e| e.to_string())?;
    Ok(tar_bytes.len())
}

async fn ensure_macos_sandbox(
    client: &ApiClient,
    tenant: &str,
    opts: &AutoAppleOpts,
    linux_sandbox_id: &str,
    slot: &mut Option<String>,
) -> Result<String, String> {
    if let Some(id) = slot.as_ref() {
        return Ok(id.clone());
    }
    let mut mac_flags = CreateFlags {
        pool: Some(opts.macos_pool.clone()),
        image_ref: opts.macos_image_ref.clone(),
        vcpu_count: opts.macos_vcpu_count,
        memory_mib: opts.macos_memory_mib,
        ..CreateFlags::default()
    };
    mac_flags.labels.insert(
        "mabox.apple_router.linux_sandbox".to_owned(),
        linux_sandbox_id.to_owned(),
    );
    let record = create_and_start_sandbox(client, tenant, &mac_flags).await?;
    let mac_id = record["sandbox"]
        .as_str()
        .ok_or_else(|| "control plane omitted macOS sandbox id".to_owned())?
        .to_owned();
    *slot = Some(mac_id.clone());
    Ok(mac_id)
}

#[allow(clippy::too_many_arguments)]
async fn offload_one_to_macos(
    client: &ApiClient,
    tenant: &str,
    linux_sandbox_id: &str,
    opts: &AutoAppleOpts,
    macos_slot: &mut Option<String>,
    tool: &str,
    resolved_argv: &[String],
    linux_cwd: Option<&str>,
    env: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    direct: bool,
) -> Result<(i32, Vec<u8>, Vec<u8>, OffloadedCall), String> {
    let t0 = Instant::now();
    let mac_id = ensure_macos_sandbox(client, tenant, opts, linux_sandbox_id, macos_slot).await?;
    let to_bytes = if let (Some(ws), Some(mac_ws)) = (
        opts.workspace_dir.as_deref(),
        opts.effective_macos_workspace(),
    ) {
        archive_sync(client, tenant, linux_sandbox_id, ws, &mac_id, mac_ws).await?
    } else {
        0
    };
    let mac_cwd = translate_guest_cwd(
        linux_cwd,
        opts.workspace_dir.as_deref(),
        opts.effective_macos_workspace(),
    );
    let (exit_code, stdout, stderr) = run_exec_capture(
        client,
        tenant,
        &mac_id,
        resolved_argv,
        mac_cwd.clone(),
        env,
        timeout_ms,
    )
    .await?;
    let from_bytes = if let (Some(ws), Some(mac_ws)) = (
        opts.workspace_dir.as_deref(),
        opts.effective_macos_workspace(),
    ) {
        archive_sync(client, tenant, &mac_id, mac_ws, linux_sandbox_id, ws).await?
    } else {
        0
    };
    let call = OffloadedCall {
        tool: tool.to_owned(),
        resolved_command: resolved_argv.to_vec(),
        linux_cwd: linux_cwd.map(ToOwned::to_owned),
        macos_cwd: mac_cwd,
        exit_code,
        duration_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
        sync_to_macos_bytes: to_bytes,
        sync_from_macos_bytes: from_bytes,
        macos_sandbox_id: mac_id,
        direct,
    };
    Ok((exit_code, stdout, stderr, call))
}

fn emit_result(
    exit_code: i32,
    stdout: &[u8],
    stderr: &[u8],
    target: &str,
    offloaded: &[OffloadedCall],
    json_output: bool,
) -> Result<ExitCode, String> {
    if json_output {
        let calls_json: Vec<Value> = offloaded
            .iter()
            .map(|c| {
                json!({
                    "tool": c.tool,
                    "resolved_command": c.resolved_command,
                    "linux_cwd": c.linux_cwd,
                    "macos_cwd": c.macos_cwd,
                    "exit_code": c.exit_code,
                    "duration_ms": c.duration_ms,
                    "sync_to_macos_bytes": c.sync_to_macos_bytes,
                    "sync_from_macos_bytes": c.sync_from_macos_bytes,
                    "macos_sandbox_id": c.macos_sandbox_id,
                    "direct": c.direct,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "target": target,
                "exit_code": exit_code,
                "stdout": String::from_utf8_lossy(stdout),
                "stderr": String::from_utf8_lossy(stderr),
                "offloaded_calls": calls_json,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        let mut out = io::stdout().lock();
        let _ = out.write_all(stdout);
        let _ = out.flush();
        let mut err = io::stderr().lock();
        let _ = err.write_all(stderr);
        let _ = err.flush();
    }
    let code = u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1);
    Ok(ExitCode::from(code))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub async fn execute_auto_apple(
    client: &ApiClient,
    tenant: &str,
    linux_sandbox_id: &str,
    command: &[String],
    cwd: Option<String>,
    env_vars: BTreeMap<String, String>,
    timeout_ms: Option<u64>,
    opts: &AutoAppleOpts,
    json_output: bool,
) -> Result<ExitCode, String> {
    let decision = classify_command(command);
    let base_forward_env = filter_forward_env(&env_vars, DEFAULT_FORWARD_ENV_KEYS);
    let mut macos_slot: Option<String> = None;

    if decision.target == RouteTarget::Macos
        && let Some(resolved_argv) = decision.direct_macos_argv.as_ref()
    {
        let mut merged_env = base_forward_env;
        merged_env.extend(decision.direct_env);
        let effective_cwd = cwd.as_deref().or(opts.workspace_dir.as_deref());
        let res = offload_one_to_macos(
            client,
            tenant,
            linux_sandbox_id,
            opts,
            &mut macos_slot,
            decision
                .matched_tool
                .as_deref()
                .unwrap_or_else(|| resolved_argv.first().map_or("xcodebuild", String::as_str)),
            resolved_argv,
            effective_cwd,
            merged_env,
            timeout_ms,
            true,
        )
        .await;
        if let Some(mac_id) = macos_slot.as_deref() {
            let _ = destroy_sandbox(client, tenant, mac_id).await;
        }
        let (exit_code, stdout, stderr, call) = res?;
        return emit_result(exit_code, &stdout, &stderr, "macos", &[call], json_output);
    }

    // Linux-primary execution with transparent Apple PATH shims.
    let mailbox_base = opts
        .workspace_dir
        .as_deref()
        .map(posix_normpath)
        .filter(|ws| ws == "/tmp" || ws.starts_with("/tmp/"))
        .map_or("/tmp", |_| "/var/tmp");
    let mailbox = format!("{mailbox_base}/{}", next_id("mabox-apple"));
    let queue_dir = format!("{mailbox}/queue");

    let tar_bytes = build_shim_mailbox_tar(APPLE_TOOLS)?;
    let upload_route = format!(
        "/v1/sandboxes/{}/archive?tenant={}&path={}&create_parents=true",
        percent_encode_query_value(linux_sandbox_id),
        percent_encode_query_value(tenant),
        percent_encode_query_value(&mailbox),
    );
    let _: Value = client
        .put_bytes_json(&upload_route, "application/x-tar", &tar_bytes)
        .await
        .map_err(|e| format!("failed to install Apple shim mailbox: {e}"))?;

    let (wrapped_cmd, wrapped_env) = wrap_command_with_apple_shims(command, &mailbox, &env_vars);

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let poller_client = client.clone();
    let poller_tenant = tenant.to_owned();
    let poller_linux_sb = linux_sandbox_id.to_owned();
    let poller_opts = opts.clone();
    let poller_queue = queue_dir.clone();
    let poller_handle = tokio::spawn(async move {
        let mut mac_slot: Option<String> = None;
        let mut handled = BTreeSet::new();
        let mut offloaded: Vec<OffloadedCall> = Vec::new();
        let poll_dur = Duration::from_millis(poller_opts.poll_interval_ms.max(10));

        loop {
            if stop_rx.try_recv().is_ok() {
                break;
            }
            let entries = fs_list_dir_names(
                &poller_client,
                &poller_tenant,
                &poller_linux_sb,
                &poller_queue,
            )
            .await
            .unwrap_or_default();
            let mut did_work = false;
            for (name, is_dir) in entries {
                if !is_dir || handled.contains(&name) {
                    continue;
                }
                let call_dir = format!("{poller_queue}/{name}");
                let req_path = format!("{call_dir}/request");
                if !fs_stat_exists(&poller_client, &poller_tenant, &poller_linux_sb, &req_path)
                    .await
                    .unwrap_or(false)
                {
                    continue;
                }
                let Ok(req_bytes) =
                    fs_read_bytes(&poller_client, &poller_tenant, &poller_linux_sb, &req_path)
                        .await
                else {
                    continue;
                };
                handled.insert(name);
                did_work = true;
                let env_path = format!("{call_dir}/env");
                let env_bytes =
                    fs_read_bytes(&poller_client, &poller_tenant, &poller_linux_sb, &env_path)
                        .await
                        .ok();
                let parsed = match parse_shim_request(&req_bytes, env_bytes.as_deref()) {
                    Ok(req) => req,
                    Err(err) => {
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/stdout"),
                            &[],
                        )
                        .await;
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/stderr"),
                            format!("mabox: {err}\n").as_bytes(),
                        )
                        .await;
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/done"),
                            b"125\n",
                        )
                        .await;
                        continue;
                    }
                };
                let mut merged_env = base_forward_env.clone();
                merged_env.extend(parsed.env);
                let resolved = resolve_macos_command(&parsed.tool, &parsed.args);
                match offload_one_to_macos(
                    &poller_client,
                    &poller_tenant,
                    &poller_linux_sb,
                    &poller_opts,
                    &mut mac_slot,
                    &parsed.tool,
                    &resolved,
                    Some(&parsed.cwd),
                    merged_env,
                    timeout_ms,
                    false,
                )
                .await
                {
                    Ok((code, out, err_bytes, call)) => {
                        offloaded.push(call);
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/stdout"),
                            &out,
                        )
                        .await;
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/stderr"),
                            &err_bytes,
                        )
                        .await;
                        let mut status_line = String::new();
                        let _ = writeln!(status_line, "{}", code.clamp(0, 255));
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/done"),
                            status_line.as_bytes(),
                        )
                        .await;
                    }
                    Err(err) => {
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/stdout"),
                            &[],
                        )
                        .await;
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/stderr"),
                            format!("mabox: Apple offload for {} failed: {err}\n", parsed.tool)
                                .as_bytes(),
                        )
                        .await;
                        let _ = fs_write_bytes(
                            &poller_client,
                            &poller_tenant,
                            &poller_linux_sb,
                            &format!("{call_dir}/done"),
                            b"125\n",
                        )
                        .await;
                    }
                }
            }
            if !did_work {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    () = tokio::time::sleep(poll_dur) => {}
                }
            }
        }
        (mac_slot, offloaded)
    });

    let linux_exec = run_exec_capture(
        client,
        tenant,
        linux_sandbox_id,
        &wrapped_cmd,
        cwd,
        wrapped_env,
        timeout_ms,
    )
    .await;

    let _ = stop_tx.send(());
    let (mac_slot, offloaded) = poller_handle.await.unwrap_or((None, Vec::new()));

    // Clean up temporary mailbox inside the Linux sandbox and any lazily allocated macOS sandbox.
    let _ = run_exec_capture(
        client,
        tenant,
        linux_sandbox_id,
        &["/bin/rm".to_owned(), "-rf".to_owned(), mailbox],
        None,
        BTreeMap::new(),
        Some(10_000),
    )
    .await;
    if let Some(mac_id) = mac_slot.as_deref() {
        let _ = destroy_sandbox(client, tenant, mac_id).await;
    }

    let (exit_code, stdout, stderr) = linux_exec?;
    let target = if offloaded.is_empty() {
        "linux"
    } else {
        "hybrid"
    };
    emit_result(exit_code, &stdout, &stderr, target, &offloaded, json_output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_direct_apple_vs_hybrid_vs_linux_commands() {
        let linux = classify_command(&["cargo".to_owned(), "test".to_owned()]);
        assert_eq!(linux.target, RouteTarget::Linux);

        let hybrid = classify_command(&[
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "pnpm build && xcodebuild -scheme App".to_owned(),
        ]);
        assert_eq!(hybrid.target, RouteTarget::Linux);

        let direct =
            classify_command(&["simctl".to_owned(), "list".to_owned(), "devices".to_owned()]);
        assert_eq!(direct.target, RouteTarget::Macos);
        assert_eq!(
            direct.direct_macos_argv.as_deref(),
            Some(
                &[
                    "xcrun".to_owned(),
                    "simctl".to_owned(),
                    "list".to_owned(),
                    "devices".to_owned()
                ][..]
            )
        );

        let shell_direct = classify_command(&[
            "/bin/sh".to_owned(),
            "-lc".to_owned(),
            "CONFIGURATION=Release notarytool history".to_owned(),
        ]);
        assert_eq!(shell_direct.target, RouteTarget::Macos);
        assert_eq!(
            shell_direct.direct_macos_argv.as_deref(),
            Some(
                &[
                    "xcrun".to_owned(),
                    "notarytool".to_owned(),
                    "history".to_owned()
                ][..]
            )
        );
        assert_eq!(
            shell_direct
                .direct_env
                .get("CONFIGURATION")
                .map(String::as_str),
            Some("Release")
        );
    }

    #[test]
    fn parses_shim_request_and_filters_unsafe_env() {
        let raw = b"xcodebuild\0/workspace/ios\0-scheme\0My App\0";
        let env_raw = b"CONFIGURATION=Release\0PATH=/evil\0DEVELOPER_DIR=/Applications/Xcode.app\0";
        let parsed = parse_shim_request(raw, Some(env_raw)).expect("parse shim request");
        assert_eq!(parsed.tool, "xcodebuild");
        assert_eq!(parsed.cwd, "/workspace/ios");
        assert_eq!(parsed.args, vec!["-scheme".to_owned(), "My App".to_owned()]);
        assert_eq!(
            parsed.env.get("CONFIGURATION").map(String::as_str),
            Some("Release")
        );
        assert_eq!(
            parsed.env.get("DEVELOPER_DIR").map(String::as_str),
            Some("/Applications/Xcode.app")
        );
        assert!(!parsed.env.contains_key("PATH"));

        // Non-allowlisted tools (e.g. arbitrary shells or binaries) must be rejected fail-closed.
        for disallowed in [
            &b"sh\0/workspace\0-c\0id\0"[..],
            &b"/bin/bash\0/workspace\0-lc\0whoami\0"[..],
            &b"curl\0/workspace\0https://example.com\0"[..],
        ] {
            assert!(
                parse_shim_request(disallowed, None).is_err(),
                "disallowed shim tool must be rejected"
            );
        }
    }

    #[test]
    fn builds_valid_mailbox_tar_and_wraps_login_shells() {
        let tar_bytes = build_shim_mailbox_tar(APPLE_TOOLS).expect("build tar");
        let mut archive = tar::Archive::new(tar_bytes.as_slice());
        let names: Vec<String> = archive
            .entries()
            .expect("entries")
            .filter_map(Result::ok)
            .filter_map(|e| e.path().ok().map(|p| p.to_string_lossy().into_owned()))
            .collect();
        assert!(names.iter().any(|n| n == "bin/xcodebuild"));
        assert!(names.iter().any(|n| n == "bin/simctl"));
        assert!(names.iter().any(|n| n == "queue" || n == "queue/"));

        let (wrapped, env) = wrap_command_with_apple_shims(
            &[
                "/bin/sh".to_owned(),
                "-lc".to_owned(),
                "pnpm build && xcodebuild -version".to_owned(),
            ],
            "/tmp/mb",
            &BTreeMap::new(),
        );
        assert_eq!(wrapped[0], "/bin/sh");
        assert_eq!(wrapped[1], "-lc");
        assert!(wrapped[2].contains("PATH=\"$MABOX_APPLE_MAILBOX/bin${PATH:+:$PATH}\""));
        assert_eq!(
            env.get("MABOX_APPLE_MAILBOX").map(String::as_str),
            Some("/tmp/mb")
        );
    }

    #[test]
    fn translates_guest_cwd_safely() {
        assert_eq!(
            translate_guest_cwd(Some("/workspace/ios"), Some("/workspace"), Some("/macws"))
                .as_deref(),
            Some("/macws/ios")
        );
        assert_eq!(
            translate_guest_cwd(Some("/"), Some("/workspace"), Some("/macws")).as_deref(),
            Some("/macws")
        );
        assert_eq!(
            translate_guest_cwd(
                Some("/workspace/../../etc"),
                Some("/workspace"),
                Some("/macws")
            )
            .as_deref(),
            Some("/macws")
        );
    }
}
