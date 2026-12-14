//! Thin JSON-RPC 2.0 stdio MCP server for Isolated Agent Worktrees (`mabox wt mcp`).
//!
//! Speaks newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` (diagnostics ONLY
//! on `stderr`) and delegates 100% of worktree operations directly to
//! `mabox_workspace::WorkspaceEngine` with zero duplicated business logic.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use mabox_workspace::{
    DiffOptions, ForkOptions, InitOptions, MergeStatus, PublishMode, PublishOptions,
    RefreshBaseOptions, StorageBackend, WorkspaceControlClient, WorkspaceEngine, WorkspaceError,
    WorkspacePreset,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::worktree::build_engine;
use crate::{GlobalOpts, take_value};

/// Default MCP protocol version advertised by `mabox wt mcp`.
pub const DEFAULT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Supported MCP protocol versions negotiated during `initialize`.
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

/// Standard JSON-RPC 2.0 error codes.
pub const ERR_PARSE_ERROR: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
#[allow(dead_code)]
pub const ERR_INTERNAL_ERROR: i64 = -32603;

/// Parsed CLI options for `mabox wt mcp`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct McpCliArgs {
    pub repo: Option<PathBuf>,
    pub show_help: bool,
}

/// Parsed JSON-RPC 2.0 request or notification (Sans-I/O).
#[derive(Clone, Debug, PartialEq)]
pub struct McpRequest {
    pub id: Option<Value>,
    pub method: String,
    pub params: Value,
}

/// JSON-RPC 2.0 error object (Sans-I/O).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct McpRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl McpRpcError {
    #[must_use]
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    #[must_use]
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_PARAMS, message)
    }
}

/// JSON-RPC 2.0 response envelope (Sans-I/O).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct McpResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<McpRpcError>,
}

impl McpResponse {
    #[must_use]
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: Value, error: McpRpcError) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Parses CLI arguments for `mabox wt mcp`.
///
/// # Errors
///
/// Returns an error string on unrecognized options or missing flag values.
pub fn parse_mcp_args(globals: &mut GlobalOpts, args: &[String]) -> Result<McpCliArgs, String> {
    let mut parsed = McpCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                parsed.show_help = true;
                i += 1;
            }
            "--endpoint" => globals.endpoint = take_value(args, &mut i, "--endpoint")?,
            "--token" => globals.token = Some(take_value(args, &mut i, "--token")?),
            "--tenant" => globals.tenant = take_value(args, &mut i, "--tenant")?,
            "--json" => {
                globals.json_output = true;
                i += 1;
            }
            "--repo" | "-C" => {
                parsed.repo = Some(PathBuf::from(take_value(args, &mut i, "--repo")?));
            }
            other => {
                return Err(format!(
                    "unknown option for `mabox wt mcp`: {other}; run `mabox wt mcp --help`"
                ));
            }
        }
    }
    Ok(parsed)
}

fn print_mcp_help() {
    println!(
        "mabox wt mcp — Thin JSON-RPC 2.0 MCP server over stdio for Isolated Agent Worktrees

USAGE
  mabox wt mcp [OPTIONS]

OPTIONS
  --repo <PATH>       Explicit Git repository path (default: auto-discover from cwd)
  --endpoint <URL>    Control-plane endpoint (default: $MABOX_ENDPOINT or http://127.0.0.1:8080)
  --token <TOKEN>     Control-plane API token
  --tenant <TENANT>   Tenant namespace (default: $MABOX_TENANT or default)
  --json              Explicitly confirm JSON-RPC output mode (always active on stdout)
  -h, --help          Show this help message

TOOLS EXPOSED
  wt_ls, wt_fork, wt_exec, wt_diff, wt_step, wt_log,
  wt_rollback, wt_sync, wt_merge, wt_publish, wt_rm"
    );
}

/// Entrypoint for `mabox wt mcp` / `mabox worktree mcp`.
///
/// # Errors
///
/// Returns an error if arguments are invalid, the repository cannot be
/// discovered, or writing to stdout fails.
pub async fn cmd_wt_mcp(globals: &mut GlobalOpts, args: &[String]) -> Result<ExitCode, String> {
    let parsed = parse_mcp_args(globals, args)?;
    if parsed.show_help {
        print_mcp_help();
        return Ok(ExitCode::SUCCESS);
    }

    let engine = build_engine(globals, parsed.repo.as_ref())?;
    let dispatcher = McpDispatcher::new(engine);

    // Spawn a dedicated OS reader thread for stdin so blocking line reads
    // never stall Tokio worker threads and require zero extra Tokio features.
    let (line_tx, mut line_rx) = mpsc::channel::<io::Result<String>>(32);
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = io::BufReader::new(stdin.lock());
        let mut buf = String::new();
        loop {
            buf.clear();
            match reader.read_line(&mut buf) {
                Ok(0) => break,
                Ok(_) => {
                    if line_tx.blocking_send(Ok(buf.clone())).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = line_tx.blocking_send(Err(err));
                    break;
                }
            }
        }
    });

    while let Some(item) = line_rx.recv().await {
        let line = item.map_err(|err| format!("failed reading stdin: {err}"))?;
        if let Some(reply) = dispatcher.dispatch_line(&line).await {
            let mut stdout = io::stdout().lock();
            stdout
                .write_all(reply.as_bytes())
                .and_then(|()| stdout.write_all(b"\n"))
                .and_then(|()| stdout.flush())
                .map_err(|err| format!("failed writing MCP response to stdout: {err}"))?;
        }
    }

    Ok(ExitCode::SUCCESS)
}

/// Runs the newline-delimited JSON-RPC 2.0 MCP loop over arbitrary async
/// `reader` / `writer` streams (used for unit and integration testing without
/// touching process stdio).
///
/// # Errors
///
/// Returns any underlying stream I/O error.
#[allow(dead_code)]
pub async fn serve_stdio_streams<C, R, W>(
    dispatcher: &McpDispatcher<C>,
    mut reader: R,
    mut writer: W,
) -> io::Result<()>
where
    C: WorkspaceControlClient,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        if let Some(reply) = dispatcher.dispatch_line(&line).await {
            writer.write_all(reply.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Parses a single newline-delimited JSON-RPC 2.0 message line (Sans-I/O).
///
/// Returns `Ok(None)` for blank lines, `Ok(Some(req))` for valid requests or
/// notifications, and `Err(response)` with a JSON-RPC `-32700` or `-32600`
/// error envelope for malformed payloads.
///
/// # Errors
///
/// Returns a ready-to-send [`McpResponse`] error when JSON parsing or envelope
/// validation fails.
pub fn parse_jsonrpc_line(raw: &str) -> Result<Option<McpRequest>, Box<McpResponse>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let value: Value = serde_json::from_str(trimmed).map_err(|err| {
        Box::new(McpResponse::err(
            Value::Null,
            McpRpcError::new(ERR_PARSE_ERROR, format!("parse error: {err}")),
        ))
    })?;

    let Some(obj) = value.as_object() else {
        return Err(Box::new(McpResponse::err(
            Value::Null,
            McpRpcError::new(
                ERR_INVALID_REQUEST,
                "invalid request: JSON-RPC payload must be an object",
            ),
        )));
    };

    let id = match obj.get("id") {
        None => None,
        Some(v @ (Value::String(_) | Value::Number(_) | Value::Null)) => Some(v.clone()),
        Some(_) => {
            return Err(Box::new(McpResponse::err(
                Value::Null,
                McpRpcError::new(
                    ERR_INVALID_REQUEST,
                    "invalid request: `id` must be a string, number, or null",
                ),
            )));
        }
    };
    let err_id = id.clone().unwrap_or(Value::Null);

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Box::new(McpResponse::err(
            err_id,
            McpRpcError::new(
                ERR_INVALID_REQUEST,
                "invalid request: `jsonrpc` must be \"2.0\"",
            ),
        )));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
    else {
        return Err(Box::new(McpResponse::err(
            err_id,
            McpRpcError::new(
                ERR_INVALID_REQUEST,
                "invalid request: missing non-empty `method` string",
            ),
        )));
    };

    let params = match obj.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(v @ (Value::Object(_) | Value::Array(_))) => v.clone(),
        Some(_) => {
            return Err(Box::new(McpResponse::err(
                err_id,
                McpRpcError::new(
                    ERR_INVALID_REQUEST,
                    "invalid request: `params` must be an object or array",
                ),
            )));
        }
    };

    Ok(Some(McpRequest {
        id,
        method: method.to_owned(),
        params,
    }))
}

/// Negotiates the MCP protocol version requested by a client `initialize` call.
#[must_use]
pub fn negotiate_protocol_version(params: &Value) -> &'static str {
    if let Some(requested) = params.get("protocolVersion").and_then(Value::as_str) {
        for supported in SUPPORTED_PROTOCOL_VERSIONS {
            if *supported == requested {
                return supported;
            }
        }
    }
    DEFAULT_MCP_PROTOCOL_VERSION
}

/// Returns the canonical MCP tool catalog for `mabox wt mcp` (Sans-I/O).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "wt_ls",
            "description": "List isolated worktrees and reconciled sandbox status for the repository (or all repositories).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "all_projects": {
                        "type": "boolean",
                        "description": "List worktrees across all local repositories instead of only the current repo."
                    }
                }
            }
        }),
        json!({
            "name": "wt_fork",
            "description": "Create an isolated worktree branched from a Git ref / working-tree (--base) or CoW-cloned from another worktree (--from).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Unique worktree name ([A-Za-z0-9][A-Za-z0-9._-]{0,63})."
                    },
                    "base": {
                        "type": "string",
                        "description": "Base ref: working-tree (default), HEAD, origin/main, or commit SHA."
                    },
                    "fetch": {
                        "type": "boolean",
                        "description": "Fetch the remote ref before branching when base is a remote tracking ref."
                    },
                    "from": {
                        "type": "string",
                        "description": "Optional parent worktree name to CoW-clone (files and live VM state)."
                    },
                    "template": {
                        "type": "string",
                        "description": "Optional OCI template ID override."
                    },
                    "allow_hosts": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Additional egress allowlisted hostnames."
                    },
                    "hide": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Additional repo-relative paths/globs to hide from the guest."
                    },
                    "include_default_hides": {
                        "type": "boolean",
                        "description": "Include built-in fail-closed hide_paths defaults (.env, .git/hooks, *.pem, *.key). Defaults to true."
                    },
                    "vcpu": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 255,
                        "description": "Optional guest vCPU override."
                    },
                    "memory_mib": {
                        "type": "integer",
                        "minimum": 128,
                        "description": "Optional guest memory override in MiB."
                    },
                    "eager": {
                        "type": "boolean",
                        "description": "Boot the microVM immediately instead of deferring until first exec."
                    },
                    "exec": {
                        "description": "Optional initial command (shell string or argv string array) to run immediately after fork."
                    }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "wt_exec",
            "description": "Execute a command inside an isolated worktree (auto-materializes staged or resumes paused VMs).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "command": {
                        "description": "Command to execute: either a shell command string (run via /bin/sh -lc) or a non-empty argv array of strings."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional guest working directory (defaults to /repo)."
                    },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Optional environment variables to inject into the command."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional execution timeout in milliseconds."
                    }
                },
                "required": ["name", "command"]
            }
        }),
        json!({
            "name": "wt_diff",
            "description": "Return a host-validated clean source diff for a worktree (fail-closed against .git/**, hide_paths, traversal, and escaping symlinks).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "base": {
                        "type": "string",
                        "description": "Optional base commit/ref to diff against (defaults to refs/mabox/base)."
                    },
                    "stat": {
                        "type": "boolean",
                        "description": "Omit raw patch text and return only structured file change statistics."
                    },
                    "name_only": {
                        "type": "boolean",
                        "description": "Omit raw patch text and return changed file paths alongside summary."
                    },
                    "max_patch_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum patch byte cap for fail-closed validation."
                    }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "wt_step",
            "description": "Record a lightweight in-VM Git step savepoint (and optional full VM checkpoint).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "message": {
                        "type": "string",
                        "description": "Step commit message."
                    },
                    "vm_checkpoint": {
                        "type": "boolean",
                        "description": "Also capture a full VM checkpoint linked to this step."
                    }
                },
                "required": ["name", "message"]
            }
        }),
        json!({
            "name": "wt_log",
            "description": "Return recorded step history for a worktree (newest first).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum number of step records to return."
                    }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "wt_rollback",
            "description": "Rewind a worktree to a previous code step or restore a full VM checkpoint.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "step": {
                        "type": "string",
                        "description": "Optional target commit SHA or Git ref for code rollback."
                    },
                    "vm_checkpoint_id": {
                        "type": "string",
                        "description": "Optional full VM checkpoint ID to restore."
                    }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "wt_sync",
            "description": "Sync newer host commits into a warm worktree without losing installed dependencies or build caches. Returns structured conflict paths if conflicts occur.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "from": {
                        "type": "string",
                        "description": "Host Git ref to sync from (default: HEAD)."
                    }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "wt_merge",
            "description": "Git 3-way merge validated source changes from source worktree into target worktree's warm VM. Returns structured conflict paths and optional --verify test failure output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Destination worktree name."
                    },
                    "source": {
                        "type": "string",
                        "description": "Source worktree name whose changes will be merged."
                    },
                    "verify": {
                        "type": "boolean",
                        "description": "Run configured test_cmd inside target after a clean merge (rolls back on failure)."
                    }
                },
                "required": ["target", "source"]
            }
        }),
        json!({
            "name": "wt_publish",
            "description": "Publish host-validated worktree source changes to a host Git branch (temp-index, zero hooks), working tree, or raw patch.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["branch", "working-tree", "patch"],
                        "description": "Publish mode (default: branch)."
                    },
                    "branch": {
                        "type": "string",
                        "description": "Target Git branch name for branch mode."
                    },
                    "message": {
                        "type": "string",
                        "description": "Commit message for branch mode."
                    },
                    "verify": {
                        "type": "boolean",
                        "description": "Run configured test_cmd before publishing."
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Allow non-fast-forward branch update if target branch already exists."
                    },
                    "max_patch_bytes": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum patch byte cap for fail-closed validation."
                    }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "wt_rm",
            "description": "Destroy a worktree, clean up its backing sandbox and frozen base, and prune its registry entry.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "description": "Worktree name."
                    },
                    "force": {
                        "type": "boolean",
                        "description": "Force removal even if unpublished source changes exist."
                    }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "wt_init",
            "description": "Initialize or update .mabox/workspace.toml for the repository using an optional ecosystem preset (auto|node|electron|rust|python) plus explicit overrides, or preview with dry_run.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "preset": {
                        "type": "string",
                        "enum": ["auto", "node", "electron", "rust", "python"],
                        "description": "Built-in ecosystem preset (auto detects package.json/lockfiles/.npmrc/Cargo.toml/pyproject.toml)."
                    },
                    "template": {
                        "type": "string",
                        "description": "Optional template ID override (e.g. node-dev, rust-dev)."
                    },
                    "test_cmd": {
                        "type": "string",
                        "description": "Optional verification command for merge/publish --verify."
                    },
                    "storage_backend": {
                        "type": "string",
                        "enum": ["auto", "block-ext4", "overlayfs"],
                        "description": "Workspace storage backend override."
                    },
                    "vcpu": {
                        "type": "integer",
                        "description": "Default guest vCPU count."
                    },
                    "memory_mib": {
                        "type": "integer",
                        "description": "Default guest memory in MiB."
                    },
                    "base_exclude": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Repo-relative paths or globs excluded when seeding base.ext4 (e.g. [\"**/node_modules\", \"target\"])."
                    },
                    "base_warmup_cmd": {
                        "type": "string",
                        "description": "Shell command run inside the Linux builder VM to pre-warm dependencies into base.ext4."
                    },
                    "no_warmup": {
                        "type": "boolean",
                        "description": "Clear/skip base_warmup_cmd (even when implied by a preset)."
                    },
                    "allow_hosts": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Allowed outbound egress hosts."
                    },
                    "extra_hide": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Additional secret/path patterns to scrub from guest views."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview resolved preset and rendered TOML without writing .mabox/workspace.toml."
                    }
                }
            }
        }),
        json!({
            "name": "wt_refresh_base",
            "description": "Build or incrementally git-fetch update the repository's shared base.ext4 disk image.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_ref": {
                        "type": "string",
                        "description": "Git ref to sync into base.ext4 (defaults to HEAD)."
                    },
                    "fetch": {
                        "type": "boolean",
                        "description": "Run host git fetch before syncing commits into base.ext4."
                    },
                    "force_rebuild": {
                        "type": "boolean",
                        "description": "Rebuild base.ext4 from scratch instead of incremental bundle sync."
                    }
                }
            }
        }),
    ]
}

/// Sans-I/O JSON-RPC 2.0 MCP dispatcher delegating directly to [`WorkspaceEngine`].
pub struct McpDispatcher<C: WorkspaceControlClient> {
    engine: WorkspaceEngine<C>,
}

impl<C: WorkspaceControlClient> McpDispatcher<C> {
    #[must_use]
    pub fn new(engine: WorkspaceEngine<C>) -> Self {
        Self { engine }
    }

    /// Borrows the underlying [`WorkspaceEngine`].
    #[must_use]
    #[allow(dead_code)]
    pub fn engine(&self) -> &WorkspaceEngine<C> {
        &self.engine
    }

    /// Processes a single JSON-RPC 2.0 line and returns an optional compact
    /// JSON response line (returns `None` for blank lines and notifications).
    pub async fn dispatch_line(&self, line: &str) -> Option<String> {
        let response = match parse_jsonrpc_line(line) {
            Ok(None) => return None,
            Ok(Some(req)) => self.dispatch_request(req).await?,
            Err(err_resp) => *err_resp,
        };
        serde_json::to_string(&response).ok()
    }

    /// Dispatches a parsed [`McpRequest`]. Notifications (`id: None`) return
    /// `None` per JSON-RPC 2.0.
    pub async fn dispatch_request(&self, req: McpRequest) -> Option<McpResponse> {
        // Notifications never receive a JSON-RPC response.
        let id = req.id?;

        match req.method.as_str() {
            "initialize" => {
                let protocol_version = negotiate_protocol_version(&req.params);
                Some(McpResponse::ok(
                    id,
                    json!({
                        "protocolVersion": protocol_version,
                        "capabilities": {
                            "tools": {
                                "listChanged": false
                            }
                        },
                        "serverInfo": {
                            "name": "mabox-wt",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                ))
            }
            "ping" | "notifications/initialized" => Some(McpResponse::ok(id, json!({}))),
            "tools/list" => Some(McpResponse::ok(
                id,
                json!({
                    "tools": mcp_tool_definitions()
                }),
            )),
            "tools/call" => match self.handle_tools_call(&req.params).await {
                Ok(result) => Some(McpResponse::ok(id, result)),
                Err(rpc_err) => Some(McpResponse::err(id, rpc_err)),
            },
            other => Some(McpResponse::err(
                id,
                McpRpcError::new(ERR_METHOD_NOT_FOUND, format!("method not found: `{other}`")),
            )),
        }
    }

    async fn handle_tools_call(&self, params: &Value) -> Result<Value, McpRpcError> {
        let Some(params_obj) = params.as_object() else {
            return Err(McpRpcError::invalid_params(
                "`tools/call` params must be a JSON object",
            ));
        };
        let Some(tool_name) = params_obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            return Err(McpRpcError::invalid_params(
                "`tools/call` requires a non-empty string `name`",
            ));
        };
        let arguments = match params_obj.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return Err(McpRpcError::invalid_params(
                    "`tools/call` `arguments` must be a JSON object",
                ));
            }
        };

        self.call_tool(tool_name, &arguments).await
    }

    #[allow(clippy::too_many_lines)]
    async fn call_tool(&self, tool_name: &str, args: &Value) -> Result<Value, McpRpcError> {
        match tool_name {
            "wt_ls" => {
                let all_projects = opt_bool(args, "all_projects")?.unwrap_or(false);
                match self.engine.list(all_projects).await {
                    Ok(worktrees) => Ok(tool_result(&json!({ "worktrees": worktrees }), false)),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_fork" => {
                let name = req_non_empty_str(args, "name")?;
                let mut opts = ForkOptions::new(name);
                opts.base = opt_str(args, "base")?;
                opts.fetch = opt_bool(args, "fetch")?.unwrap_or(false);
                opts.from_worktree = opt_str(args, "from")?;
                opts.template = opt_str(args, "template")?;
                opts.allow_hosts = opt_str_vec(args, "allow_hosts")?.unwrap_or_default();
                opts.extra_hide = opt_str_vec(args, "hide")?.unwrap_or_default();
                // Fail-closed: default hide_paths remain enabled unless caller explicitly opts out.
                opts.include_default_hides =
                    opt_bool(args, "include_default_hides")?.unwrap_or(true);
                opts.vcpu_count = opt_u8(args, "vcpu")?;
                opts.memory_mib = opt_u32(args, "memory_mib")?;
                opts.eager = opt_bool(args, "eager")?.unwrap_or(false);
                opts.initial_exec = opt_command(args, "exec")?;

                match self.engine.fork(opts).await {
                    Ok(res) => {
                        let initial_exec = res.initial_exec_output.as_ref().map(|out| {
                            json!({
                                "exit_code": out.exit_code,
                                "stdout": out.stdout_lossy(),
                                "stderr": out.stderr_lossy(),
                            })
                        });
                        Ok(tool_result(
                            &json!({
                                "worktree": res.worktree,
                                "initial_exec_output": initial_exec,
                            }),
                            false,
                        ))
                    }
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_exec" => {
                let name = req_non_empty_str(args, "name")?;
                let command = req_command(args, "command")?;
                let cwd = opt_str(args, "cwd")?;
                let env = opt_str_map(args, "env")?.unwrap_or_default();
                let timeout_ms = opt_u64(args, "timeout_ms")?;

                match self
                    .engine
                    .exec(&name, &command, cwd, env, timeout_ms)
                    .await
                {
                    Ok(out) => Ok(tool_result(
                        &json!({
                            "worktree": name,
                            "exit_code": out.exit_code,
                            "stdout": out.stdout_lossy(),
                            "stderr": out.stderr_lossy(),
                        }),
                        false,
                    )),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_diff" => {
                let name = req_non_empty_str(args, "name")?;
                let base = opt_str(args, "base")?;
                let stat = opt_bool(args, "stat")?.unwrap_or(false);
                let name_only = opt_bool(args, "name_only")?.unwrap_or(false);
                let max_patch_bytes = opt_usize(args, "max_patch_bytes")?;

                match self
                    .engine
                    .diff(
                        &name,
                        DiffOptions {
                            base,
                            max_patch_bytes,
                        },
                    )
                    .await
                {
                    Ok(res) => {
                        let mut payload = json!({
                            "worktree": res.worktree,
                            "base": res.base,
                            "summary": res.summary,
                        });
                        if name_only {
                            let mut files = Vec::new();
                            files.extend(res.summary.added.iter().cloned());
                            files.extend(res.summary.modified.iter().cloned());
                            files.extend(res.summary.deleted.iter().cloned());
                            files.extend(res.summary.renamed.iter().map(|(_, to)| to.clone()));
                            payload["files"] = json!(files);
                        }
                        if !stat && !name_only {
                            payload["patch"] = json!(res.patch);
                        }
                        Ok(tool_result(&payload, false))
                    }
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_step" => {
                let name = req_non_empty_str(args, "name")?;
                let message = req_str(args, "message")?;
                let vm_checkpoint = opt_bool(args, "vm_checkpoint")?.unwrap_or(false);

                match self.engine.step(&name, &message, vm_checkpoint).await {
                    Ok(step) => Ok(tool_result(&json!(step), false)),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_log" => {
                let name = req_non_empty_str(args, "name")?;
                let limit = opt_usize(args, "limit")?;

                match self.engine.log(&name, limit) {
                    Ok(steps) => Ok(tool_result(
                        &json!({
                            "worktree": name,
                            "steps": steps,
                        }),
                        false,
                    )),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_rollback" => {
                let name = req_non_empty_str(args, "name")?;
                let step = opt_str(args, "step")?;
                let vm_checkpoint_id = opt_str(args, "vm_checkpoint_id")?;
                let mode = if vm_checkpoint_id.is_some() {
                    "vm"
                } else {
                    "code"
                };

                match self
                    .engine
                    .rollback(&name, step.as_deref(), vm_checkpoint_id.as_deref())
                    .await
                {
                    Ok(restored_to) => Ok(tool_result(
                        &json!({
                            "worktree": name,
                            "restored_to": restored_to,
                            "mode": mode,
                        }),
                        false,
                    )),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_sync" => {
                let name = req_non_empty_str(args, "name")?;
                let from = opt_str(args, "from")?.unwrap_or_else(|| "HEAD".to_owned());

                match self.engine.sync(&name, &from).await {
                    Ok(res) => {
                        let is_err = res.status != MergeStatus::Clean;
                        Ok(tool_result(&json!(res), is_err))
                    }
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_merge" => {
                let target = req_non_empty_str(args, "target")?;
                let source = req_non_empty_str(args, "source")?;
                let verify = opt_bool(args, "verify")?.unwrap_or(false);

                match self.engine.merge(&target, &source, verify).await {
                    Ok(res) => {
                        let is_err = res.status != MergeStatus::Clean;
                        Ok(tool_result(&json!(res), is_err))
                    }
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_publish" => {
                let name = req_non_empty_str(args, "name")?;
                let mode = match opt_str(args, "mode")?.as_deref() {
                    None | Some("branch") => PublishMode::Branch,
                    Some("working-tree" | "worktree") => PublishMode::WorkingTree,
                    Some("patch") => PublishMode::Patch,
                    Some(other) => {
                        return Err(McpRpcError::invalid_params(format!(
                            "invalid `mode` `{other}`; expected `branch`, `working-tree`, or `patch`"
                        )));
                    }
                };
                let opts = PublishOptions {
                    mode,
                    branch: opt_str(args, "branch")?,
                    message: opt_str(args, "message")?,
                    verify: opt_bool(args, "verify")?.unwrap_or(false),
                    force: opt_bool(args, "force")?.unwrap_or(false),
                    max_patch_bytes: opt_usize(args, "max_patch_bytes")?,
                };

                match self.engine.publish(&name, opts).await {
                    Ok(res) => Ok(tool_result(&json!(res), false)),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_rm" => {
                let name = req_non_empty_str(args, "name")?;
                let force = opt_bool(args, "force")?.unwrap_or(false);

                match self.engine.remove(&name, force).await {
                    Ok(()) => Ok(tool_result(&json!({ "removed": name }), false)),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_init" => {
                let preset = match opt_str(args, "preset")? {
                    Some(raw) => Some(
                        WorkspacePreset::parse(&raw)
                            .map_err(|e| McpRpcError::invalid_params(e.to_string()))?,
                    ),
                    None => None,
                };
                let storage_backend = match opt_str(args, "storage_backend")? {
                    Some(raw) => Some(
                        StorageBackend::parse(&raw)
                            .map_err(|e| McpRpcError::invalid_params(e.to_string()))?,
                    ),
                    None => None,
                };
                let opts = InitOptions {
                    preset,
                    template: opt_str(args, "template")?,
                    test_cmd: opt_str(args, "test_cmd")?,
                    storage_backend,
                    vcpu: opt_u8(args, "vcpu")?,
                    memory_mib: opt_u32(args, "memory_mib")?,
                    base_exclude: opt_str_vec(args, "base_exclude")?.unwrap_or_default(),
                    base_warmup_cmd: opt_str(args, "base_warmup_cmd")?,
                    no_warmup: opt_bool(args, "no_warmup")?.unwrap_or(false),
                    extra_hide: opt_str_vec(args, "extra_hide")?.unwrap_or_default(),
                    allow_hosts: opt_str_vec(args, "allow_hosts")?.unwrap_or_default(),
                    dry_run: opt_bool(args, "dry_run")?.unwrap_or(false),
                    ..InitOptions::default()
                };
                match self.engine.init(opts) {
                    Ok(res) => Ok(tool_result(&json!(res), false)),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            "wt_refresh_base" => {
                let opts = RefreshBaseOptions {
                    target_ref: opt_str(args, "target_ref")?,
                    fetch: opt_bool(args, "fetch")?.unwrap_or(false),
                    force_rebuild: opt_bool(args, "force_rebuild")?.unwrap_or(false),
                };
                match self.engine.refresh_base(opts).await {
                    Ok(res) => Ok(tool_result(&json!(res), false)),
                    Err(err) => Ok(workspace_error_tool_result(&err)),
                }
            }
            unknown => Err(McpRpcError::invalid_params(format!(
                "unknown tool `{unknown}`"
            ))),
        }
    }
}

fn tool_result(structured: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string(structured).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [
            {
                "type": "text",
                "text": text,
            }
        ],
        "structuredContent": structured,
        "isError": is_error,
    })
}

fn workspace_error_tool_result(err: &WorkspaceError) -> Value {
    let kind = workspace_error_kind(err);
    tool_result(
        &json!({
            "error": err.to_string(),
            "kind": kind,
        }),
        true,
    )
}

const fn workspace_error_kind(err: &WorkspaceError) -> &'static str {
    match err {
        WorkspaceError::Io(_) => "io",
        WorkspaceError::NotGitRepo(_) => "not_git_repo",
        WorkspaceError::Config(_) => "config",
        WorkspaceError::Registry(_) => "registry",
        WorkspaceError::InvalidInput(_) => "invalid_input",
        WorkspaceError::InvalidState(_) => "invalid_state",
        WorkspaceError::NotFound(_) => "not_found",
        WorkspaceError::AlreadyExists(_) => "already_exists",
        WorkspaceError::UnpublishedChanges(_) => "unpublished_changes",
        WorkspaceError::BranchExists(_) => "branch_exists",
        WorkspaceError::Conflict(_) => "conflict",
        WorkspaceError::VerifyFailed(_) => "verify_failed",
        WorkspaceError::UnsafePatch(_) => "unsafe_patch",
        WorkspaceError::Git(_) => "git",
        WorkspaceError::ControlPlane(_) => "control_plane",
        WorkspaceError::Daemon(_) => "daemon",
        WorkspaceError::ExecFailed(_) => "exec_failed",
    }
}

fn req_str(args: &Value, field: &str) -> Result<String, McpRpcError> {
    args.get(field)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| McpRpcError::invalid_params(format!("missing required string `{field}`")))
}

fn req_non_empty_str(args: &Value, field: &str) -> Result<String, McpRpcError> {
    let value = req_str(args, field)?;
    if value.trim().is_empty() {
        return Err(McpRpcError::invalid_params(format!(
            "`{field}` must be a non-empty string"
        )));
    }
    Ok(value)
}

fn opt_str(args: &Value, field: &str) -> Result<Option<String>, McpRpcError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(McpRpcError::invalid_params(format!(
            "`{field}` must be a string"
        ))),
    }
}

fn opt_bool(args: &Value, field: &str) -> Result<Option<bool>, McpRpcError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(McpRpcError::invalid_params(format!(
            "`{field}` must be a boolean"
        ))),
    }
}

fn opt_u64(args: &Value, field: &str) -> Result<Option<u64>, McpRpcError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            McpRpcError::invalid_params(format!("`{field}` must be an unsigned integer"))
        }),
    }
}

fn opt_usize(args: &Value, field: &str) -> Result<Option<usize>, McpRpcError> {
    match opt_u64(args, field)? {
        None => Ok(None),
        Some(n) => usize::try_from(n)
            .map(Some)
            .map_err(|_| McpRpcError::invalid_params(format!("`{field}` is out of range"))),
    }
}

fn opt_u8(args: &Value, field: &str) -> Result<Option<u8>, McpRpcError> {
    match opt_u64(args, field)? {
        None => Ok(None),
        Some(n) => u8::try_from(n)
            .map(Some)
            .map_err(|_| McpRpcError::invalid_params(format!("`{field}` must be in 0..=255"))),
    }
}

fn opt_u32(args: &Value, field: &str) -> Result<Option<u32>, McpRpcError> {
    match opt_u64(args, field)? {
        None => Ok(None),
        Some(n) => u32::try_from(n)
            .map(Some)
            .map_err(|_| McpRpcError::invalid_params(format!("`{field}` is out of range for u32"))),
    }
}

fn opt_str_vec(args: &Value, field: &str) -> Result<Option<Vec<String>>, McpRpcError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(McpRpcError::invalid_params(format!(
                        "`{field}` entries must be strings"
                    )));
                };
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
        Some(_) => Err(McpRpcError::invalid_params(format!(
            "`{field}` must be an array of strings"
        ))),
    }
}

fn opt_str_map(args: &Value, field: &str) -> Result<Option<BTreeMap<String, String>>, McpRpcError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                let Some(s) = v.as_str() else {
                    return Err(McpRpcError::invalid_params(format!(
                        "`{field}.{k}` must be a string"
                    )));
                };
                out.insert(k.clone(), s.to_owned());
            }
            Ok(Some(out))
        }
        Some(_) => Err(McpRpcError::invalid_params(format!(
            "`{field}` must be an object mapping strings to strings"
        ))),
    }
}

fn parse_command_value(val: &Value, field: &str) -> Result<Vec<String>, McpRpcError> {
    match val {
        Value::String(cmd) => {
            if cmd.trim().is_empty() {
                return Err(McpRpcError::invalid_params(format!(
                    "`{field}` command string cannot be empty"
                )));
            }
            Ok(vec!["/bin/sh".to_owned(), "-lc".to_owned(), cmd.clone()])
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(McpRpcError::invalid_params(format!(
                    "`{field}` command array cannot be empty"
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(McpRpcError::invalid_params(format!(
                        "`{field}` command array entries must be strings"
                    )));
                };
                out.push(s.to_owned());
            }
            Ok(out)
        }
        _ => Err(McpRpcError::invalid_params(format!(
            "`{field}` must be a command string or non-empty array of strings"
        ))),
    }
}

fn req_command(args: &Value, field: &str) -> Result<Vec<String>, McpRpcError> {
    let Some(val) = args.get(field) else {
        return Err(McpRpcError::invalid_params(format!(
            "missing required `{field}` parameter"
        )));
    };
    parse_command_value(val, field)
}

fn opt_command(args: &Value, field: &str) -> Result<Option<Vec<String>>, McpRpcError> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => parse_command_value(val, field).map(Some),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use mabox_workspace::{
        BoxFuture, CreateSandboxRequest, EngineSettings, ExecOutput, ExecRequest,
        ForkSandboxRequest, InitOptions, SandboxInfo, StorageBackend, TemplateInfo,
        WorkspaceControlClient, WorkspaceEngine, WorkspaceError,
    };
    use serde_json::{Value, json};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    pub(crate) struct TestDir(PathBuf);

    impl TestDir {
        pub(crate) fn new(prefix: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "mabox-cli-mcp-test-{prefix}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("mkdir test dir");
            Self(dir)
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=Test User",
                "-c",
                "user.email=test@example.com",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.autocrlf=false",
                "-C",
            ])
            .arg(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn init_repo(dir: &Path) -> String {
        git(dir, &["init", "-b", "main"]);
        git(dir, &["config", "core.autocrlf", "false"]);
        fs::create_dir_all(dir.join("src")).expect("mkdir src");
        fs::write(dir.join(".gitignore"), "target/\nnode_modules/\n").expect("write gitignore");
        fs::write(dir.join("README.md"), "# Demo\n").expect("write readme");
        fs::write(dir.join("src/lib.rs"), "pub fn val() -> u32 {\n    1\n}\n").expect("write lib");
        git(dir, &["add", "."]);
        git(dir, &["commit", "-m", "initial commit"]);
        git(dir, &["rev-parse", "HEAD"])
    }

    /// Formats a host path for safe interpolation inside a POSIX shell script
    /// (stripping Windows verbatim `\\?\` prefixes and converting `\` to `/`).
    fn to_posix_shell_path(path: &Path) -> String {
        let raw = path.to_string_lossy();
        let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        stripped.replace('\\', "/").trim_end_matches('/').to_owned()
    }

    #[cfg(windows)]
    struct WindowsPosixShell {
        sh_path: PathBuf,
        path_prefixes: Vec<PathBuf>,
    }

    #[cfg(windows)]
    fn resolve_windows_posix_shell() -> &'static WindowsPosixShell {
        static SHELL: std::sync::OnceLock<WindowsPosixShell> = std::sync::OnceLock::new();
        SHELL.get_or_init(|| {
            let mut git_roots: Vec<PathBuf> = Vec::new();

            // 1. Discover the Git for Windows root via `git --exec-path`.
            if let Ok(out) = Command::new("git").arg("--exec-path").output()
                && out.status.success()
            {
                let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if !raw.is_empty() {
                    let exec_path = PathBuf::from(raw);
                    for anc in exec_path.ancestors().take(4) {
                        git_roots.push(anc.to_path_buf());
                    }
                }
            }

            // 2. Inspect `PATH` entries containing `git.exe`.
            if let Some(path_os) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path_os) {
                    if dir.join("git.exe").is_file() {
                        git_roots.push(dir.clone());
                        if let Some(parent) = dir.parent() {
                            git_roots.push(parent.to_path_buf());
                        }
                    }
                }
            }

            // 3. Standard Git for Windows installation roots.
            for fallback in [r"C:\Program Files\Git", r"C:\Program Files (x86)\Git"] {
                git_roots.push(PathBuf::from(fallback));
            }

            for root in &git_roots {
                let usr_bin = root.join("usr").join("bin");
                let bin = root.join("bin");
                let candidates = [
                    usr_bin.join("sh.exe"),
                    bin.join("sh.exe"),
                    usr_bin.join("bash.exe"),
                    bin.join("bash.exe"),
                ];
                if let Some(sh_path) = candidates.into_iter().find(|p| p.is_file()) {
                    let mut path_prefixes = Vec::new();
                    for sub in [
                        usr_bin,
                        root.join("mingw64").join("bin"),
                        root.join("mingw32").join("bin"),
                        root.join("cmd"),
                        bin,
                    ] {
                        if sub.is_dir() && !path_prefixes.contains(&sub) {
                            path_prefixes.push(sub);
                        }
                    }
                    return WindowsPosixShell {
                        sh_path,
                        path_prefixes,
                    };
                }
            }

            // 4. Last-resort fallback: `sh.exe` or `bash.exe` directly on `PATH`.
            if let Some(path_os) = std::env::var_os("PATH") {
                for dir in std::env::split_paths(&path_os) {
                    for exe in ["sh.exe", "bash.exe"] {
                        let cand = dir.join(exe);
                        if cand.is_file() {
                            return WindowsPosixShell {
                                sh_path: cand,
                                path_prefixes: vec![dir],
                            };
                        }
                    }
                }
            }

            WindowsPosixShell {
                sh_path: PathBuf::from("sh"),
                path_prefixes: Vec::new(),
            }
        })
    }

    #[cfg(windows)]
    fn build_windows_mock_command(cmd_vec: &mut [String]) -> Command {
        let shell = resolve_windows_posix_shell();
        let program: PathBuf = if cmd_vec[0] == "/bin/sh" {
            // Use non-login `-c` on Windows so MSYS2 `/etc/profile` does not
            // override `cwd` or add login startup noise.
            if cmd_vec.get(1).map(String::as_str) == Some("-lc") {
                cmd_vec[1] = "-c".to_owned();
            }
            shell.sh_path.clone()
        } else {
            let raw = &cmd_vec[0];
            let direct = PathBuf::from(raw);
            if direct.is_absolute() || raw.contains('\\') || raw.contains('/') {
                direct
            } else {
                let exe_name = if raw.to_ascii_lowercase().ends_with(".exe") {
                    raw.clone()
                } else {
                    format!("{raw}.exe")
                };
                shell
                    .path_prefixes
                    .iter()
                    .map(|dir| dir.join(&exe_name))
                    .find(|cand| cand.is_file())
                    .unwrap_or(direct)
            }
        };
        let mut cmd = Command::new(program);
        if !shell.path_prefixes.is_empty() {
            let mut dirs = shell.path_prefixes.clone();
            if let Some(existing) = std::env::var_os("PATH") {
                dirs.extend(std::env::split_paths(&existing));
            }
            if let Ok(joined) = std::env::join_paths(dirs) {
                cmd.env("PATH", joined);
            }
        }
        cmd.env("CHERE_INVOKING", "1");
        cmd
    }

    fn copy_dir_all(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).expect("mkdir dst");
        for entry in fs::read_dir(src).expect("read_dir") {
            let entry = entry.expect("entry");
            let ty = entry.file_type().expect("file_type");
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_all(&entry.path(), &dst_path);
            } else if ty.is_file() {
                fs::copy(entry.path(), dst_path).expect("copy");
            }
        }
    }

    #[derive(Clone)]
    struct MockSandbox {
        info: SandboxInfo,
        repo_dir: PathBuf,
        root_dir: PathBuf,
    }

    pub(crate) struct LocalGitMockClient {
        root: PathBuf,
        sandboxes: Mutex<HashMap<String, MockSandbox>>,
    }

    impl LocalGitMockClient {
        fn new(root: PathBuf) -> Self {
            fs::create_dir_all(&root).expect("mkdir mock root");
            Self {
                root,
                sandboxes: Mutex::new(HashMap::new()),
            }
        }

        fn map_guest_path(sb_root: &Path, repo_dir: &Path, guest_path: &str) -> PathBuf {
            if let Some(rel) = guest_path.strip_prefix("/repo/") {
                repo_dir.join(rel)
            } else if guest_path == "/repo" {
                repo_dir.to_path_buf()
            } else if let Some(rel) = guest_path.strip_prefix("/tmp/") {
                sb_root.join("tmp").join(rel)
            } else {
                sb_root.join(guest_path.trim_start_matches('/'))
            }
        }
    }

    impl WorkspaceControlClient for LocalGitMockClient {
        fn healthz(&self) -> BoxFuture<'_, bool> {
            Box::pin(async { Ok(true) })
        }

        fn list_sandboxes<'a>(&'a self, tenant: &'a str) -> BoxFuture<'a, Vec<SandboxInfo>> {
            Box::pin(async move {
                let guard = self.sandboxes.lock().expect("lock");
                Ok(guard
                    .values()
                    .filter(|s| s.info.tenant == tenant)
                    .map(|s| s.info.clone())
                    .collect())
            })
        }

        fn get_sandbox<'a>(
            &'a self,
            tenant: &'a str,
            sandbox_id: &'a str,
        ) -> BoxFuture<'a, Option<SandboxInfo>> {
            Box::pin(async move {
                let guard = self.sandboxes.lock().expect("lock");
                Ok(guard
                    .get(sandbox_id)
                    .filter(|s| s.info.tenant == tenant)
                    .map(|s| s.info.clone()))
            })
        }

        fn create_and_start_sandbox(
            &self,
            request: CreateSandboxRequest,
        ) -> BoxFuture<'_, SandboxInfo> {
            Box::pin(async move {
                let sb_root = self.root.join(&request.sandbox_id);
                let repo_dir = sb_root.join("repo");
                fs::create_dir_all(sb_root.join("tmp")).expect("mkdir tmp");
                if let Some(shadow) = request.mounts.iter().find(|m| m.mount_path == "/repo") {
                    copy_dir_all(Path::new(&shadow.source), &repo_dir);
                } else {
                    fs::create_dir_all(&repo_dir).expect("mkdir repo");
                }
                let info = SandboxInfo {
                    tenant: request.tenant,
                    sandbox: request.sandbox_id.clone(),
                    observed: "Running".to_owned(),
                    revision: 1,
                    assigned_node: Some("node-local".to_owned()),
                    checkpoint_id: None,
                };
                self.sandboxes.lock().expect("lock").insert(
                    request.sandbox_id,
                    MockSandbox {
                        info: info.clone(),
                        repo_dir,
                        root_dir: sb_root,
                    },
                );
                Ok(info)
            })
        }

        fn exec(&self, request: ExecRequest) -> BoxFuture<'_, ExecOutput> {
            Box::pin(async move {
                let sb = self
                    .sandboxes
                    .lock()
                    .expect("lock")
                    .get(&request.sandbox_id)
                    .cloned()
                    .ok_or_else(|| WorkspaceError::NotFound(request.sandbox_id.clone()))?;
                let tmp_dir = sb.root_dir.join("tmp");
                fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
                let cwd = match request.cwd.as_deref() {
                    Some("/repo") | None => sb.repo_dir.clone(),
                    Some(other) => Self::map_guest_path(&sb.root_dir, &sb.repo_dir, other),
                };

                let mut cmd_vec = request.command.clone();
                if cmd_vec.len() >= 3 && cmd_vec[0] == "/bin/sh" {
                    let tmp_str = to_posix_shell_path(&tmp_dir);
                    let repo_str = to_posix_shell_path(&sb.repo_dir);
                    let effective_tmp = if cwd == sb.repo_dir && tmp_str.contains(' ') {
                        "../tmp".to_owned()
                    } else {
                        tmp_str
                    };
                    cmd_vec[2] = cmd_vec[2]
                        .replace("/tmp/", &format!("{effective_tmp}/"))
                        .replace("/repo/", &format!("{repo_str}/"));
                } else if cmd_vec.first().map(String::as_str) == Some("rm") {
                    for arg in &mut cmd_vec[1..] {
                        if arg.starts_with("/repo/") || arg.starts_with("/tmp/") {
                            *arg = Self::map_guest_path(&sb.root_dir, &sb.repo_dir, arg)
                                .to_string_lossy()
                                .into_owned();
                        }
                    }
                }

                #[cfg(windows)]
                let mut command = build_windows_mock_command(&mut cmd_vec);

                #[cfg(not(windows))]
                let mut command = Command::new(&cmd_vec[0]);

                command.args(&cmd_vec[1..]).current_dir(&cwd);
                for (k, v) in &request.env {
                    command.env(k, v);
                }
                let out = command
                    .output()
                    .map_err(|e| WorkspaceError::ExecFailed(e.to_string()))?;
                Ok(ExecOutput {
                    exit_code: out.status.code().unwrap_or(1),
                    stdout: out.stdout,
                    stderr: out.stderr,
                })
            })
        }

        fn pause_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            sandbox_id: &'a str,
            checkpoint_id: &'a str,
        ) -> BoxFuture<'a, SandboxInfo> {
            Box::pin(async move {
                let mut guard = self.sandboxes.lock().expect("lock");
                let sb = guard
                    .get_mut(sandbox_id)
                    .ok_or_else(|| WorkspaceError::NotFound(sandbox_id.to_owned()))?;
                sb.info.observed = "Paused".to_owned();
                sb.info.checkpoint_id = Some(checkpoint_id.to_owned());
                Ok(sb.info.clone())
            })
        }

        fn resume_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            sandbox_id: &'a str,
        ) -> BoxFuture<'a, SandboxInfo> {
            Box::pin(async move {
                let mut guard = self.sandboxes.lock().expect("lock");
                let sb = guard
                    .get_mut(sandbox_id)
                    .ok_or_else(|| WorkspaceError::NotFound(sandbox_id.to_owned()))?;
                sb.info.observed = "Running".to_owned();
                Ok(sb.info.clone())
            })
        }

        fn fork_sandbox(&self, request: ForkSandboxRequest) -> BoxFuture<'_, SandboxInfo> {
            Box::pin(async move {
                let parent = self
                    .sandboxes
                    .lock()
                    .expect("lock")
                    .get(&request.source_sandbox)
                    .cloned()
                    .ok_or_else(|| WorkspaceError::NotFound(request.source_sandbox.clone()))?;
                let child_root = self.root.join(&request.child_sandbox);
                let child_repo = child_root.join("repo");
                fs::create_dir_all(child_root.join("tmp")).expect("mkdir tmp");
                copy_dir_all(&parent.repo_dir, &child_repo);
                let info = SandboxInfo {
                    tenant: request.tenant,
                    sandbox: request.child_sandbox.clone(),
                    observed: "Running".to_owned(),
                    revision: 1,
                    assigned_node: Some("node-local".to_owned()),
                    checkpoint_id: None,
                };
                self.sandboxes.lock().expect("lock").insert(
                    request.child_sandbox,
                    MockSandbox {
                        info: info.clone(),
                        repo_dir: child_repo,
                        root_dir: child_root,
                    },
                );
                Ok(info)
            })
        }

        fn restore_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            sandbox_id: &'a str,
            checkpoint_id: &'a str,
        ) -> BoxFuture<'a, SandboxInfo> {
            Box::pin(async move {
                let mut guard = self.sandboxes.lock().expect("lock");
                let sb = guard
                    .get_mut(sandbox_id)
                    .ok_or_else(|| WorkspaceError::NotFound(sandbox_id.to_owned()))?;
                sb.info.observed = "Running".to_owned();
                sb.info.checkpoint_id = Some(checkpoint_id.to_owned());
                Ok(sb.info.clone())
            })
        }

        fn destroy_sandbox<'a>(
            &'a self,
            _tenant: &'a str,
            sandbox_id: &'a str,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let removed = self.sandboxes.lock().expect("lock").remove(sandbox_id);
                if let Some(sb) = removed {
                    let _ = fs::remove_dir_all(&sb.root_dir);
                }
                Ok(())
            })
        }

        fn write_guest_file<'a>(
            &'a self,
            _tenant: &'a str,
            sandbox_id: &'a str,
            guest_path: &'a str,
            bytes: &'a [u8],
        ) -> BoxFuture<'a, ()> {
            Box::pin(async move {
                let sb = self
                    .sandboxes
                    .lock()
                    .expect("lock")
                    .get(sandbox_id)
                    .cloned()
                    .ok_or_else(|| WorkspaceError::NotFound(sandbox_id.to_owned()))?;
                let dst = Self::map_guest_path(&sb.root_dir, &sb.repo_dir, guest_path);
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(dst, bytes)?;
                Ok(())
            })
        }

        fn read_guest_file<'a>(
            &'a self,
            _tenant: &'a str,
            sandbox_id: &'a str,
            guest_path: &'a str,
        ) -> BoxFuture<'a, Vec<u8>> {
            Box::pin(async move {
                let sb = self
                    .sandboxes
                    .lock()
                    .expect("lock")
                    .get(sandbox_id)
                    .cloned()
                    .ok_or_else(|| WorkspaceError::NotFound(sandbox_id.to_owned()))?;
                let src = Self::map_guest_path(&sb.root_dir, &sb.repo_dir, guest_path);
                Ok(fs::read(src)?)
            })
        }

        fn get_template<'a>(
            &'a self,
            _tenant: &'a str,
            _template_id: &'a str,
        ) -> BoxFuture<'a, Option<TemplateInfo>> {
            Box::pin(async { Ok(None) })
        }

        fn rebuild_template<'a>(
            &'a self,
            _tenant: &'a str,
            _template_id: &'a str,
            _spec: Value,
        ) -> BoxFuture<'a, TemplateInfo> {
            Box::pin(async {
                Err(WorkspaceError::ControlPlane(
                    "templates unused in mock".to_owned(),
                ))
            })
        }
    }

    pub(crate) fn make_test_engine(
        tmp: &TestDir,
    ) -> (PathBuf, WorkspaceEngine<LocalGitMockClient>) {
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).expect("mkdir repo");
        let _ = init_repo(&repo);
        let client = LocalGitMockClient::new(tmp.path().join("mock-sandboxes"));
        let settings = EngineSettings {
            repo_root: repo.clone(),
            endpoint: "http://127.0.0.1:8080".to_owned(),
            tenant: "default".to_owned(),
            worktrees_root: tmp.path().join("worktrees"),
            mabox_bin: None,
            auto_dev: false,
        };
        let engine = WorkspaceEngine::new(client, settings);
        // Use OverlayFs so tests run identically on any host filesystem without mkfs.ext4.
        engine
            .init(InitOptions {
                storage_backend: Some(StorageBackend::OverlayFs),
                test_cmd: Some("grep -q 'val' src/lib.rs".to_owned()),
                ..InitOptions::default()
            })
            .expect("init workspace config");
        (repo, engine)
    }

    fn make_dispatcher(tmp: &TestDir) -> (PathBuf, McpDispatcher<LocalGitMockClient>) {
        let (repo, engine) = make_test_engine(tmp);
        (repo, McpDispatcher::new(engine))
    }

    async fn call_rpc(dispatcher: &McpDispatcher<LocalGitMockClient>, req: Value) -> Value {
        let line = serde_json::to_string(&req).expect("encode req");
        let reply = dispatcher
            .dispatch_line(&line)
            .await
            .expect("expected JSON-RPC response");
        serde_json::from_str(&reply).expect("decode response")
    }

    #[test]
    fn parse_jsonrpc_line_validates_protocol_errors() {
        assert_eq!(parse_jsonrpc_line("   \n").expect("blank"), None);

        let err = parse_jsonrpc_line("{not valid json").expect_err("parse error");
        assert_eq!(err.error.as_ref().expect("err").code, ERR_PARSE_ERROR);

        let err = parse_jsonrpc_line("[]").expect_err("non-object");
        assert_eq!(err.error.as_ref().expect("err").code, ERR_INVALID_REQUEST);

        let err = parse_jsonrpc_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
            .expect_err("wrong version");
        assert_eq!(err.error.as_ref().expect("err").code, ERR_INVALID_REQUEST);

        let err = parse_jsonrpc_line(r#"{"jsonrpc":"2.0","id":2,"method":""}"#)
            .expect_err("empty method");
        assert_eq!(err.error.as_ref().expect("err").code, ERR_INVALID_REQUEST);

        let notif = parse_jsonrpc_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .expect("valid notification")
            .expect("some");
        assert!(notif.id.is_none());
        assert_eq!(notif.method, "notifications/initialized");
    }

    #[test]
    fn parse_mcp_args_handles_repo_json_and_unknown_flags() {
        let mut globals = GlobalOpts::from_env();
        let args = vec![
            "--repo".to_owned(),
            "/tmp/example".to_owned(),
            "--json".to_owned(),
            "--tenant".to_owned(),
            "acme".to_owned(),
        ];
        let parsed = parse_mcp_args(&mut globals, &args).expect("parse args");
        assert_eq!(parsed.repo, Some(PathBuf::from("/tmp/example")));
        assert!(!parsed.show_help);
        assert!(globals.json_output);
        assert_eq!(globals.tenant, "acme");

        let err = parse_mcp_args(&mut globals, &["--bogus".to_owned()]).expect_err("unknown flag");
        assert!(err.contains("unknown option"));
    }

    #[tokio::test]
    async fn mcp_lifecycle_and_tool_catalog_match_spec() {
        let tmp = TestDir::new("lifecycle");
        let (_repo, dispatcher) = make_dispatcher(&tmp);

        let init = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "clientInfo": { "name": "test-client", "version": "1.0" }
                }
            }),
        )
        .await;
        assert_eq!(init["jsonrpc"], "2.0");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(init["result"]["serverInfo"]["name"], "mabox-wt");
        assert!(init["result"]["capabilities"]["tools"].is_object());

        // Notification must produce NO response.
        let notif_reply = dispatcher
            .dispatch_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        assert!(notif_reply.is_none());

        let ping = call_rpc(
            &dispatcher,
            json!({"jsonrpc": "2.0", "id": "p1", "method": "ping"}),
        )
        .await;
        assert_eq!(ping["id"], "p1");
        assert_eq!(ping["result"], json!({}));

        let list = call_rpc(
            &dispatcher,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .await;
        let tool_names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(
            tool_names,
            vec![
                "wt_ls",
                "wt_fork",
                "wt_exec",
                "wt_diff",
                "wt_step",
                "wt_log",
                "wt_rollback",
                "wt_sync",
                "wt_merge",
                "wt_publish",
                "wt_rm",
                "wt_init",
                "wt_refresh_base",
            ]
        );

        // Unknown method -> -32601.
        let unknown_method = call_rpc(
            &dispatcher,
            json!({"jsonrpc": "2.0", "id": 3, "method": "resources/list"}),
        )
        .await;
        assert_eq!(unknown_method["error"]["code"], ERR_METHOD_NOT_FOUND);

        // Unknown tool -> -32602.
        let unknown_tool = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "wt_does_not_exist", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(unknown_tool["error"]["code"], ERR_INVALID_PARAMS);

        // Missing required param -> -32602.
        let missing_param = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "wt_exec", "arguments": { "name": "a" } }
            }),
        )
        .await;
        assert_eq!(missing_param["error"]["code"], ERR_INVALID_PARAMS);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn mcp_end_to_end_worktree_ops_merge_conflicts_and_publish() {
        let tmp = TestDir::new("e2e");
        let (repo, dispatcher) = make_dispatcher(&tmp);

        // 1. Fork two worktrees `alpha` and `beta`.
        let fork_a = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": { "name": "wt_fork", "arguments": { "name": "alpha", "eager": true } }
            }),
        )
        .await;
        assert_eq!(fork_a["result"]["isError"], false);
        assert_eq!(
            fork_a["result"]["structuredContent"]["worktree"]["name"],
            "alpha"
        );

        let fork_b = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                "params": { "name": "wt_fork", "arguments": { "name": "beta", "eager": true } }
            }),
        )
        .await;
        assert_eq!(fork_b["result"]["isError"], false);

        // 2. wt_ls shows both worktrees.
        let ls = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 12, "method": "tools/call",
                "params": { "name": "wt_ls", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(ls["result"]["isError"], false);
        assert_eq!(
            ls["result"]["structuredContent"]["worktrees"]
                .as_array()
                .expect("worktrees")
                .len(),
            2
        );

        // 3. wt_exec edits a file in alpha, wt_step records it, wt_log lists it.
        let exec_a = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 13, "method": "tools/call",
                "params": {
                    "name": "wt_exec",
                    "arguments": {
                        "name": "alpha",
                        "command": "printf 'pub fn val() -> u32 {\\n    42\\n}\\n' > src/lib.rs"
                    }
                }
            }),
        )
        .await;
        assert_eq!(exec_a["result"]["structuredContent"]["exit_code"], 0);

        let step_a = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 14, "method": "tools/call",
                "params": {
                    "name": "wt_step",
                    "arguments": { "name": "alpha", "message": "bump val to 42" }
                }
            }),
        )
        .await;
        assert_eq!(step_a["result"]["isError"], false);
        assert_eq!(step_a["result"]["structuredContent"]["step_index"], 1);

        let log_a = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 15, "method": "tools/call",
                "params": { "name": "wt_log", "arguments": { "name": "alpha", "limit": 5 } }
            }),
        )
        .await;
        assert_eq!(
            log_a["result"]["structuredContent"]["steps"]
                .as_array()
                .expect("steps")
                .len(),
            1
        );

        // 4. wt_diff returns validated patch and summary.
        let diff_a = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 16, "method": "tools/call",
                "params": { "name": "wt_diff", "arguments": { "name": "alpha" } }
            }),
        )
        .await;
        assert_eq!(diff_a["result"]["isError"], false);
        assert!(
            diff_a["result"]["structuredContent"]["patch"]
                .as_str()
                .expect("patch")
                .contains("+    42")
        );

        // 5. Edit a disjoint file in beta and merge beta -> alpha with verify=true.
        let _ = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 17, "method": "tools/call",
                "params": {
                    "name": "wt_exec",
                    "arguments": { "name": "beta", "command": "printf 'notes\\n' > NOTES.md" }
                }
            }),
        )
        .await;
        let merge_ok = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 18, "method": "tools/call",
                "params": {
                    "name": "wt_merge",
                    "arguments": { "target": "alpha", "source": "beta", "verify": true }
                }
            }),
        )
        .await;
        assert_eq!(merge_ok["result"]["isError"], false);
        assert_eq!(merge_ok["result"]["structuredContent"]["status"], "clean");

        // 6. Conflicting edit on src/lib.rs in beta -> wt_merge reports structured conflict paths.
        let _ = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 19, "method": "tools/call",
                "params": {
                    "name": "wt_exec",
                    "arguments": {
                        "name": "beta",
                        "command": "printf 'pub fn val() -> u32 {\\n    999\\n}\\n' > src/lib.rs"
                    }
                }
            }),
        )
        .await;
        let merge_conflict = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 20, "method": "tools/call",
                "params": {
                    "name": "wt_merge",
                    "arguments": { "target": "alpha", "source": "beta", "verify": false }
                }
            }),
        )
        .await;
        assert_eq!(merge_conflict["result"]["isError"], true);
        assert_eq!(
            merge_conflict["result"]["structuredContent"]["status"],
            "conflict"
        );
        let conflicts = merge_conflict["result"]["structuredContent"]["conflicts"]
            .as_array()
            .expect("conflicts array");
        assert!(conflicts.iter().any(|c| c.as_str() == Some("src/lib.rs")));

        // 7. Rollback alpha back to step 1 (clears conflict markers).
        let rb = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 21, "method": "tools/call",
                "params": { "name": "wt_rollback", "arguments": { "name": "alpha" } }
            }),
        )
        .await;
        assert_eq!(rb["result"]["isError"], false);
        assert_eq!(rb["result"]["structuredContent"]["mode"], "code");

        // 8. Host commits a new file and wt_sync brings it cleanly into alpha.
        fs::write(repo.join("HOST.md"), "from host\n").expect("write host file");
        git(&repo, &["add", "HOST.md"]);
        git(&repo, &["commit", "-m", "host commit"]);
        let sync_res = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 22, "method": "tools/call",
                "params": { "name": "wt_sync", "arguments": { "name": "alpha", "from": "HEAD" } }
            }),
        )
        .await;
        assert_eq!(sync_res["result"]["isError"], false);
        assert_eq!(sync_res["result"]["structuredContent"]["status"], "clean");

        // 9. wt_publish publishes alpha cleanly to a host branch.
        let pub_res = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 23, "method": "tools/call",
                "params": {
                    "name": "wt_publish",
                    "arguments": {
                        "name": "alpha",
                        "mode": "branch",
                        "branch": "feat/mcp-alpha"
                    }
                }
            }),
        )
        .await;
        assert_eq!(pub_res["result"]["isError"], false);
        assert_eq!(
            pub_res["result"]["structuredContent"]["branch"]["branch"],
            "feat/mcp-alpha"
        );

        // 10. wt_rm refuses dirty worktree without force, then succeeds with force=true.
        let rm_refused = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 24, "method": "tools/call",
                "params": { "name": "wt_rm", "arguments": { "name": "alpha", "force": false } }
            }),
        )
        .await;
        assert_eq!(rm_refused["result"]["isError"], true);
        assert_eq!(
            rm_refused["result"]["structuredContent"]["kind"],
            "unpublished_changes"
        );

        let rm_ok = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 25, "method": "tools/call",
                "params": { "name": "wt_rm", "arguments": { "name": "alpha", "force": true } }
            }),
        )
        .await;
        assert_eq!(rm_ok["result"]["isError"], false);
        assert_eq!(rm_ok["result"]["structuredContent"]["removed"], "alpha");
    }

    #[tokio::test]
    async fn mcp_enforces_fail_closed_env_and_git_hooks_protection() {
        let tmp = TestDir::new("security");
        let (_repo, dispatcher) = make_dispatcher(&tmp);

        let fork_res = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "wt_fork", "arguments": { "name": "sec", "eager": true } }
            }),
        )
        .await;
        assert_eq!(
            fork_res["result"]["isError"], false,
            "fork sec failed: {fork_res}"
        );

        // Guest writes hidden `.env` secret -> wt_diff and wt_publish MUST fail closed.
        let write_env = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "wt_exec",
                    "arguments": { "name": "sec", "command": "printf 'SECRET=leak\\n' > .env" }
                }
            }),
        )
        .await;
        assert_eq!(
            write_env["result"]["isError"], false,
            "write .env failed: {write_env}"
        );
        assert_eq!(write_env["result"]["structuredContent"]["exit_code"], 0);

        let diff_env = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "wt_diff", "arguments": { "name": "sec" } }
            }),
        )
        .await;
        assert_eq!(diff_env["result"]["isError"], true);
        assert_eq!(
            diff_env["result"]["structuredContent"]["kind"],
            "unsafe_patch"
        );

        let pub_env = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": { "name": "wt_publish", "arguments": { "name": "sec" } }
            }),
        )
        .await;
        assert_eq!(pub_env["result"]["isError"], true);
        assert_eq!(
            pub_env["result"]["structuredContent"]["kind"],
            "unsafe_patch"
        );

        // Remove `.env`, instead plant a symlink pointing into `.git/hooks/pre-commit`.
        // On Windows, unprivileged NTFS symlink creation is disabled by default
        // and MSYS2 `ln -s` copies instead of creating a dangling symlink, so stage
        // the exact Git mode `120000` symlink directly in the guest index with
        // `--skip-worktree` (producing the identical `new file mode 120000` diff).
        #[cfg(not(windows))]
        let hook_link_cmd = "rm -f .env && ln -s .git/hooks/pre-commit evil-hook-link";
        #[cfg(windows)]
        let hook_link_cmd = "rm -f .env && sha=$(printf '%s' '.git/hooks/pre-commit' | git hash-object -w --stdin) && git update-index --add --cacheinfo \"120000,$sha,evil-hook-link\" && git update-index --skip-worktree evil-hook-link";

        let plant_link = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {
                    "name": "wt_exec",
                    "arguments": {
                        "name": "sec",
                        "command": hook_link_cmd
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            plant_link["result"]["isError"], false,
            "plant symlink failed: {plant_link}"
        );
        assert_eq!(
            plant_link["result"]["structuredContent"]["exit_code"], 0,
            "plant symlink failed: {plant_link}"
        );

        let diff_hook = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": { "name": "wt_diff", "arguments": { "name": "sec" } }
            }),
        )
        .await;
        assert_eq!(diff_hook["result"]["isError"], true);
        assert_eq!(
            diff_hook["result"]["structuredContent"]["kind"],
            "unsafe_patch"
        );
    }

    #[tokio::test]
    async fn mcp_stdio_stream_emits_strict_ndjson_with_zero_contamination() {
        let tmp = TestDir::new("stdio");
        let (_repo, dispatcher) = make_dispatcher(&tmp);

        let input = concat!(
            "\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"wt_ls\",\"arguments\":{}}}\n",
        );
        let reader = tokio::io::BufReader::new(input.as_bytes());
        let mut out_buf = Vec::new();
        serve_stdio_streams(&dispatcher, reader, &mut out_buf)
            .await
            .expect("serve stdio");

        let out_str = String::from_utf8(out_buf).expect("valid utf8");
        let lines: Vec<&str> = out_str.lines().collect();
        // Exactly 3 responses (blank line and notification emit nothing).
        assert_eq!(lines.len(), 3, "unexpected stdout lines: {out_str:?}");
        for (expected_id, line) in [1_i64, 2, 3].into_iter().zip(lines) {
            let parsed: Value = serde_json::from_str(line).expect("strict JSON line");
            assert_eq!(parsed["jsonrpc"], "2.0");
            assert_eq!(parsed["id"], expected_id);
            assert!(parsed["result"].is_object());
        }
    }

    #[tokio::test]
    async fn mcp_merge_verify_failure_returns_structured_exit_code_and_output() {
        let tmp = TestDir::new("verify-fail");
        let (_repo, dispatcher) = make_dispatcher(&tmp);

        let fork_dst = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "wt_fork", "arguments": { "name": "dst", "eager": true } }
            }),
        )
        .await;
        assert_eq!(
            fork_dst["result"]["isError"], false,
            "fork dst failed: {fork_dst}"
        );
        let fork_src = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "wt_fork", "arguments": { "name": "src", "eager": true } }
            }),
        )
        .await;
        assert_eq!(
            fork_src["result"]["isError"], false,
            "fork src failed: {fork_src}"
        );
        // Break the `grep -q 'val' src/lib.rs` check in `src`.
        let edit_src = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "wt_exec",
                    "arguments": {
                        "name": "src",
                        "command": "printf 'pub fn broken() -> u32 { 0 }\\n' > src/lib.rs"
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            edit_src["result"]["isError"], false,
            "edit src failed: {edit_src}"
        );
        assert_eq!(edit_src["result"]["structuredContent"]["exit_code"], 0);

        let res = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {
                    "name": "wt_merge",
                    "arguments": { "target": "dst", "source": "src", "verify": true }
                }
            }),
        )
        .await;
        assert_eq!(res["result"]["isError"], true);
        assert_eq!(
            res["result"]["structuredContent"]["status"],
            "verify_failed"
        );
        assert_eq!(res["result"]["structuredContent"]["verify_exit_code"], 1);
        assert!(res["result"]["structuredContent"]["verify_output"].is_string());
    }

    #[test]
    fn to_posix_shell_path_normalizes_windows_separators_and_verbatim_prefix() {
        assert_eq!(
            to_posix_shell_path(Path::new(r"\\?\C:\Users\runneradmin\AppData\Local\Temp\")),
            "C:/Users/runneradmin/AppData/Local/Temp"
        );
        assert_eq!(
            to_posix_shell_path(Path::new(r"C:\work\mock\tmp")),
            "C:/work/mock/tmp"
        );
        assert_eq!(
            to_posix_shell_path(Path::new("/tmp/mabox-test/")),
            "/tmp/mabox-test"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn mcp_wt_init_preset_dry_run_write_and_refresh_base() {
        let tmp = TestDir::new("wt-init-preset");
        let (repo, dispatcher) = make_dispatcher(&tmp);
        let _ = fs::remove_file(repo.join(".mabox/workspace.toml"));
        fs::write(repo.join("package.json"), r#"{"name":"mono"}"#).expect("write pkg");
        fs::write(repo.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").expect("write lock");

        // 1. Dry-run preview forwards every option without writing to disk.
        let dry = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "wt_init",
                    "arguments": {
                        "preset": "auto",
                        "template": "custom-node",
                        "test_cmd": "pnpm test",
                        "storage_backend": "overlayfs",
                        "vcpu": 6,
                        "memory_mib": 8192,
                        "base_warmup_cmd": "pnpm install --offline",
                        "extra_hide": ["*.secret"],
                        "allow_hosts": ["npm.internal.example"],
                        "dry_run": true
                    }
                }
            }),
        )
        .await;
        assert_eq!(dry["result"]["isError"], false, "dry_run failed: {dry}");
        let sc = &dry["result"]["structuredContent"];
        assert_eq!(sc["written"], false);
        assert_eq!(sc["resolved_preset"]["preset"], "node");
        assert_eq!(sc["config"]["template"], "custom-node");
        assert_eq!(sc["config"]["test_cmd"], "pnpm test");
        assert_eq!(sc["config"]["runtime"]["storage_backend"], "overlay-fs");
        assert_eq!(sc["config"]["runtime"]["vcpu"], 6);
        assert_eq!(sc["config"]["runtime"]["memory_mib"], 8192);
        assert_eq!(
            sc["config"]["runtime"]["base_warmup_cmd"],
            "pnpm install --offline"
        );
        assert!(
            sc["config"]["shadow"]["hide"]
                .as_array()
                .expect("shadow.hide")
                .iter()
                .any(|v| v == "*.secret")
        );
        assert!(
            sc["config"]["network"]["allow_hosts"]
                .as_array()
                .expect("allow_hosts")
                .iter()
                .any(|v| v == "npm.internal.example")
        );
        assert!(
            sc["rendered_toml"]
                .as_str()
                .is_some_and(|s| s.contains("**/node_modules"))
        );
        assert!(!repo.join(".mabox/workspace.toml").exists());

        // 2. Real write with preset + no_warmup + custom exclude persists workspace.toml.
        let write = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "wt_init",
                    "arguments": {
                        "preset": "node",
                        "no_warmup": true,
                        "base_exclude": ["apps/docs/.cache"]
                    }
                }
            }),
        )
        .await;
        assert_eq!(write["result"]["isError"], false, "write failed: {write}");
        let wsc = &write["result"]["structuredContent"];
        assert_eq!(wsc["written"], true);
        assert!(wsc["config"]["runtime"]["base_warmup_cmd"].is_null());
        assert!(repo.join(".mabox/workspace.toml").is_file());
        let saved = fs::read_to_string(repo.join(".mabox/workspace.toml")).expect("read toml");
        assert!(saved.contains("**/node_modules"));
        assert!(saved.contains("apps/docs/.cache"));
        assert!(!saved.contains("base_warmup_cmd"));

        // 3. wt_refresh_base resolves cleanly under the mock client (falls back to overlayfs when guest lacks mkfs.ext4).
        let refresh = call_rpc(
            &dispatcher,
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "wt_refresh_base",
                    "arguments": {}
                }
            }),
        )
        .await;
        assert_eq!(
            refresh["result"]["isError"], false,
            "wt_refresh_base failed: {refresh}"
        );
    }
}
