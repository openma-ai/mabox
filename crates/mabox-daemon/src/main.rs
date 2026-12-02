//! Native single-node control daemon.
//!
//! The daemon deliberately exposes a small newline-delimited JSON protocol
//! over stdio or a Unix socket. The protocol carries native control commands,
//! not Kubernetes resources, and can be replaced by gRPC without changing the
//! control or node state machines.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use mabox_control::{
    AuditEvent, ControlError, ControlPlane, ControlState, ControlStore, CreateRequest,
    DesiredState, ExecOperationRef, ExecRecord, ExecRequest as ControlExecRequest, FileStore,
    IdempotencyKey, LsmStore, NodeCommand, NodeCommandKind, NodeEvent, NodeExecResult, NodeId,
    NodeSpec, OperationKind, OperationRef, PersistedExecRequest, PersistedExecResult,
    PersistedOperation, PersistedSandbox, SandboxKey, SandboxPolicy, SandboxRecord, StoreError,
};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::{
    ExecRequest, FirecrackerRuntime, FirecrackerRuntimeConfig, LoopbackNode, NodeAgent,
    require_firecracker_host,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Health,
    Create {
        tenant: String,
        sandbox: String,
        spec: NodeSpec,
        idempotency_key: String,
        now_unix_ms: u64,
    },
    Heartbeat {
        node_id: String,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    },
    Assign {
        tenant: String,
        sandbox: String,
        node_id: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    Apply {
        tenant: String,
        sandbox: String,
        spec: NodeSpec,
        command: NodeCommand,
    },
    Pause {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    Resume {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    Destroy {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
    },
    Fork {
        source_tenant: String,
        source_sandbox: String,
        child_tenant: String,
        child_sandbox: String,
        node_id: String,
        idempotency_key: String,
        assign_idempotency_key: String,
        now_unix_ms: u64,
    },
    Get {
        tenant: String,
        sandbox: String,
    },
    Exec {
        tenant: String,
        sandbox: String,
        request_id: u64,
        program: String,
        args: Vec<String>,
        cwd: Option<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
}

#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DaemonStoreKind {
    Lsm,
    File,
}

impl DaemonStoreKind {
    fn from_env(raw: Option<&str>, state_dir: &Path) -> Result<Self, String> {
        match raw.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value)
                if value.eq_ignore_ascii_case("lsm") || value.eq_ignore_ascii_case("rocksdb") =>
            {
                Ok(Self::Lsm)
            }
            Some(value) if value.eq_ignore_ascii_case("file") => Ok(Self::File),
            Some(value) => Err(format!(
                "unsupported MABOX_DAEMON_STORE={value}; use lsm (or rocksdb) or file"
            )),
            None => {
                let legacy_file = state_dir.join("control-state.json");
                let lsm_dir = state_dir.join("control.lsm");
                if legacy_file.exists() && !lsm_dir.exists() {
                    Ok(Self::File)
                } else {
                    Ok(Self::Lsm)
                }
            }
        }
    }
}

enum DaemonStore {
    Lsm(LsmStore),
    File(FileStore),
}

impl DaemonStore {
    fn open(state_dir: &Path, kind: DaemonStoreKind) -> Result<Self, StoreError> {
        match kind {
            DaemonStoreKind::Lsm => Ok(Self::Lsm(LsmStore::open(state_dir.join("control.lsm"))?)),
            DaemonStoreKind::File => Ok(Self::File(FileStore::new(
                state_dir.join("control-state.json"),
            ))),
        }
    }

    const fn kind(&self) -> DaemonStoreKind {
        match self {
            Self::Lsm(_) => DaemonStoreKind::Lsm,
            Self::File(_) => DaemonStoreKind::File,
        }
    }
}

impl ControlStore for DaemonStore {
    fn load(&self) -> Result<ControlState, StoreError> {
        match self {
            Self::Lsm(store) => store.load(),
            Self::File(store) => store.load(),
        }
    }

    fn save(&mut self, state: &ControlState) -> Result<(), StoreError> {
        match self {
            Self::Lsm(store) => store.save(state),
            Self::File(store) => store.save(state),
        }
    }

    fn commit(&mut self, before: &ControlState, after: &ControlState) -> Result<(), StoreError> {
        match self {
            Self::Lsm(store) => store.commit(before, after),
            Self::File(store) => store.commit(before, after),
        }
    }

    fn get_sandbox(&self, key: &SandboxKey) -> Result<Option<PersistedSandbox>, StoreError> {
        match self {
            Self::Lsm(store) => store.get_sandbox(key),
            Self::File(store) => store.get_sandbox(key),
        }
    }

    fn autopause_due(&self, now_unix_ms: u64) -> Result<Vec<PersistedSandbox>, StoreError> {
        match self {
            Self::Lsm(store) => store.autopause_due(now_unix_ms),
            Self::File(store) => store.autopause_due(now_unix_ms),
        }
    }

    fn audit_events(&self) -> Result<Vec<AuditEvent>, StoreError> {
        match self {
            Self::Lsm(store) => store.audit_events(),
            Self::File(store) => store.audit_events(),
        }
    }

    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox)>, StoreError> {
        match self {
            Self::Lsm(store) => store.pending_node_commands(node),
            Self::File(store) => store.pending_node_commands(node),
        }
    }

    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<Vec<(PersistedOperation, PersistedSandbox, PersistedExecRequest)>, StoreError> {
        match self {
            Self::Lsm(store) => store.pending_node_execs(node),
            Self::File(store) => store.pending_node_execs(node),
        }
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<Option<(PersistedOperation, Option<PersistedExecResult>)>, StoreError> {
        match self {
            Self::Lsm(store) => store.get_operation(operation_id),
            Self::File(store) => store.get_operation(operation_id),
        }
    }

    fn check_ready(&self) -> Result<(), StoreError> {
        match self {
            Self::Lsm(store) => store.check_ready(),
            Self::File(store) => store.check_ready(),
        }
    }

    fn try_record_audit(
        &mut self,
        tenant: &str,
        sandbox: &str,
        action: &str,
        actor: &str,
        at_unix_ms: u64,
        operation_id: Option<&str>,
        details: &Value,
    ) -> Result<Option<AuditEvent>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_record_audit(
                tenant,
                sandbox,
                action,
                actor,
                at_unix_ms,
                operation_id,
                details,
            ),
            Self::File(store) => store.try_record_audit(
                tenant,
                sandbox,
                action,
                actor,
                at_unix_ms,
                operation_id,
                details,
            ),
        }
    }

    fn try_create_with_policy(
        &mut self,
        request: &CreateRequest,
        policy: &SandboxPolicy,
    ) -> Result<Option<OperationRef>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_create_with_policy(request, policy),
            Self::File(store) => store.try_create_with_policy(request, policy),
        }
    }

    fn try_heartbeat(
        &mut self,
        node: &NodeId,
        capacity_cpu: u32,
        capacity_memory_mib: u64,
        now_unix_ms: u64,
    ) -> Result<Option<()>, ControlError> {
        match self {
            Self::Lsm(store) => {
                store.try_heartbeat(node, capacity_cpu, capacity_memory_mib, now_unix_ms)
            }
            Self::File(store) => {
                store.try_heartbeat(node, capacity_cpu, capacity_memory_mib, now_unix_ms)
            }
        }
    }

    fn try_exec(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        request: &ControlExecRequest,
    ) -> Result<Option<ExecOperationRef>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_exec(key, expected_revision, idempotency_key, request),
            Self::File(store) => store.try_exec(key, expected_revision, idempotency_key, request),
        }
    }

    fn try_apply_node_exec_result(
        &mut self,
        key: &SandboxKey,
        result: &NodeExecResult,
    ) -> Result<Option<ExecRecord>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_apply_node_exec_result(key, result),
            Self::File(store) => store.try_apply_node_exec_result(key, result),
        }
    }

    fn try_reconcile_node_restart(&mut self, node: &NodeId) -> Result<Option<u64>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_reconcile_node_restart(node),
            Self::File(store) => store.try_reconcile_node_restart(node),
        }
    }

    fn try_assign_node(
        &mut self,
        key: &SandboxKey,
        node: &NodeId,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
    ) -> Result<Option<NodeCommand>, ControlError> {
        match self {
            Self::Lsm(store) => {
                store.try_assign_node(key, node, expected_revision, idempotency_key)
            }
            Self::File(store) => {
                store.try_assign_node(key, node, expected_revision, idempotency_key)
            }
        }
    }

    fn try_apply_node_event(
        &mut self,
        key: &SandboxKey,
        event: &NodeEvent,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_apply_node_event(key, event),
            Self::File(store) => store.try_apply_node_event(key, event),
        }
    }

    fn try_request_node_command(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        idempotency_key: &IdempotencyKey,
        kind: OperationKind,
        desired: DesiredState,
        command_kind: &NodeCommandKind,
    ) -> Result<Option<OperationRef>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_request_node_command(
                key,
                expected_revision,
                idempotency_key,
                kind,
                desired,
                command_kind,
            ),
            Self::File(store) => store.try_request_node_command(
                key,
                expected_revision,
                idempotency_key,
                kind,
                desired,
                command_kind,
            ),
        }
    }

    fn try_renew_lease(
        &mut self,
        key: &SandboxKey,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    ) -> Result<Option<SandboxRecord>, ControlError> {
        match self {
            Self::Lsm(store) => {
                store.try_renew_lease(key, expected_revision, extension_ms, now_unix_ms)
            }
            Self::File(store) => {
                store.try_renew_lease(key, expected_revision, extension_ms, now_unix_ms)
            }
        }
    }

    fn try_fork(
        &mut self,
        source: &SandboxKey,
        child: &SandboxKey,
        idempotency_key: &IdempotencyKey,
        now_unix_ms: u64,
    ) -> Result<Option<OperationRef>, ControlError> {
        match self {
            Self::Lsm(store) => store.try_fork(source, child, idempotency_key, now_unix_ms),
            Self::File(store) => store.try_fork(source, child, idempotency_key, now_unix_ms),
        }
    }
}

struct Daemon {
    control: ControlPlane<DaemonStore>,
    node: LoopbackNode<FirecrackerRuntime>,
    node_id: NodeId,
}

impl Daemon {
    fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let capabilities = require_firecracker_host()?;
        eprintln!(
            "mabox-daemon ready kvm={} vsock={} tun={}",
            capabilities.kvm, capabilities.vsock, capabilities.tun
        );
        let state_dir = env::var_os("MABOX_STATE_DIR")
            .map_or_else(|| PathBuf::from("/var/lib/mabox"), PathBuf::from);
        fs::create_dir_all(&state_dir)?;
        let firecracker_bin = required_path("MABOX_FIRECRACKER_BIN")?;
        let kernel_image = required_path("MABOX_KERNEL_IMAGE")?;
        let node_id =
            NodeId::new(env::var("MABOX_NODE_ID").unwrap_or_else(|_| "single-node".to_owned()))?;
        let store_kind =
            DaemonStoreKind::from_env(env::var("MABOX_DAEMON_STORE").ok().as_deref(), &state_dir)?;
        let store = DaemonStore::open(&state_dir, store_kind)?;
        eprintln!("mabox-daemon control store={:?}", store.kind());
        let runtime = FirecrackerRuntime::new(FirecrackerRuntimeConfig::new(
            firecracker_bin,
            kernel_image,
            &state_dir,
        ));
        runtime.cleanup_orphaned_processes()?;
        let mut control = ControlPlane::new(store);
        let _ = control.reconcile_node_restart(&node_id)?;
        Ok(Self {
            control,
            node: LoopbackNode::new(NodeAgent::new(runtime)),
            node_id,
        })
    }

    #[allow(clippy::too_many_lines)]
    fn handle(&mut self, request: Request) -> Result<Value, String> {
        match request {
            Request::Health => Ok(json!({
                "status": "ok",
                "node_id": self.node_id.to_string(),
            })),
            Request::Create {
                tenant,
                sandbox,
                spec,
                idempotency_key,
                now_unix_ms,
            } => {
                let key = key(&tenant, &sandbox).map_err(display_error)?;
                let result = self
                    .control
                    .create(CreateRequest {
                        key,
                        spec: spec.to_spec().map_err(display_error)?,
                        idempotency_key: IdempotencyKey::new(idempotency_key)
                            .map_err(display_error)?,
                        now_unix_ms,
                    })
                    .map_err(display_error)?;
                Ok(operation_json(&result))
            }
            Request::Heartbeat {
                node_id,
                capacity_cpu,
                capacity_memory_mib,
                now_unix_ms,
            } => {
                self.control
                    .heartbeat(
                        NodeId::new(node_id).map_err(display_error)?,
                        capacity_cpu,
                        capacity_memory_mib,
                        now_unix_ms,
                    )
                    .map_err(display_error)?;
                Ok(json!({ "accepted": true }))
            }
            Request::Assign {
                tenant,
                sandbox,
                node_id,
                expected_revision,
                idempotency_key,
            } => {
                let command = self
                    .control
                    .assign_node(
                        &key(&tenant, &sandbox).map_err(display_error)?,
                        &NodeId::new(node_id).map_err(display_error)?,
                        expected_revision,
                        IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                    )
                    .map_err(display_error)?;
                Ok(json!({ "command": command }))
            }
            Request::Apply {
                tenant,
                sandbox,
                spec,
                command,
            } => {
                let spec = spec.to_spec().map_err(display_error)?;
                self.apply_command(&tenant, &sandbox, &spec, &command)
            }
            Request::Pause {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
                checkpoint_id,
            } => self.apply_control_command(
                &tenant,
                &sandbox,
                expected_revision,
                IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                |control, key, revision, idem| control.pause(key, revision, idem, checkpoint_id),
            ),
            Request::Resume {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self.apply_control_command(
                &tenant,
                &sandbox,
                expected_revision,
                IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                ControlPlane::resume,
            ),
            Request::Destroy {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self.apply_control_command(
                &tenant,
                &sandbox,
                expected_revision,
                IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                ControlPlane::destroy,
            ),
            Request::Fork {
                source_tenant,
                source_sandbox,
                child_tenant,
                child_sandbox,
                node_id,
                idempotency_key,
                assign_idempotency_key,
                now_unix_ms,
            } => {
                let source = key(&source_tenant, &source_sandbox).map_err(display_error)?;
                let child = key(&child_tenant, &child_sandbox).map_err(display_error)?;
                let forked = self
                    .control
                    .fork(
                        &source,
                        child.clone(),
                        IdempotencyKey::new(idempotency_key).map_err(display_error)?,
                        now_unix_ms,
                    )
                    .map_err(display_error)?;
                let command = self
                    .control
                    .assign_node(
                        &child,
                        &NodeId::new(node_id).map_err(display_error)?,
                        forked.sandbox.revision,
                        IdempotencyKey::new(assign_idempotency_key).map_err(display_error)?,
                    )
                    .map_err(display_error)?;
                self.apply_command(
                    &child_tenant,
                    &child_sandbox,
                    &forked.sandbox.spec,
                    &command,
                )
            }
            Request::Get { tenant, sandbox } => {
                let record = self
                    .control
                    .get(&key(&tenant, &sandbox).map_err(display_error)?)
                    .map_err(display_error)?;
                Ok(record_json(&record))
            }
            Request::Exec {
                tenant,
                sandbox,
                request_id,
                program,
                args,
                cwd,
                env,
                timeout_ms,
            } => {
                let key = key(&tenant, &sandbox).map_err(display_error)?;
                let record = self.control.get(&key).map_err(display_error)?;
                if record.assigned_node.as_ref() != Some(&self.node_id) {
                    return Err("sandbox is not assigned to this node".to_owned());
                }
                let id = SandboxId::new(sandbox).map_err(|error| error.to_string())?;
                let result = self
                    .node
                    .agent_mut()
                    .exec(
                        &id,
                        &ExecRequest {
                            request_id,
                            program,
                            args,
                            cwd,
                            env,
                            timeout_ms,
                        },
                    )
                    .map_err(|error| error.to_string())?;
                Ok(json!({
                    "stdout": String::from_utf8_lossy(&result.stdout),
                    "stderr": String::from_utf8_lossy(&result.stderr),
                    "exit_code": result.exit_code,
                }))
            }
        }
    }

    fn apply_control_command(
        &mut self,
        tenant: &str,
        sandbox: &str,
        expected_revision: u64,
        idempotency_key: IdempotencyKey,
        request: impl FnOnce(
            &mut ControlPlane<DaemonStore>,
            &SandboxKey,
            u64,
            IdempotencyKey,
        ) -> Result<mabox_control::OperationRef, ControlError>,
    ) -> Result<Value, String> {
        let key = key(tenant, sandbox).map_err(display_error)?;
        let operation = request(&mut self.control, &key, expected_revision, idempotency_key)
            .map_err(display_error)?;
        let command = operation
            .command
            .ok_or_else(|| "operation did not produce a node command".to_owned())?;
        self.apply_command(tenant, sandbox, &operation.sandbox.spec, &command)
    }

    fn apply_command(
        &mut self,
        tenant: &str,
        sandbox: &str,
        spec: &SandboxSpec,
        command: &NodeCommand,
    ) -> Result<Value, String> {
        let event = self
            .node
            .apply(command, spec)
            .map_err(|error| error.to_string())?;
        let record = self
            .control
            .apply_node_event(&key(tenant, sandbox).map_err(display_error)?, event)
            .map_err(display_error)?;
        Ok(record_json(&record))
    }
}

fn process_line(daemon: &mut Daemon, line: &str) -> String {
    let response = match serde_json::from_str::<Request>(line) {
        Ok(request) => match daemon.handle(request) {
            Ok(result) => Response {
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => Response {
                ok: false,
                result: None,
                error: Some(error),
            },
        },
        Err(error) => Response {
            ok: false,
            result: None,
            error: Some(error.to_string()),
        },
    };
    serde_json::to_string(&response).unwrap_or_else(|error| {
        format!("{{\"ok\":false,\"error\":\"serialization failed: {error}\"}}")
    })
}

fn serve_stdio(mut daemon: Daemon) -> Result<(), Box<dyn std::error::Error>> {
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let response = process_line(&mut daemon, &line?);
        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }
    Ok(())
}

fn serve_unix(
    mut daemon: Daemon,
    path: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    eprintln!("mabox-daemon listening on {}", path.display());
    for stream in listener.incoming() {
        let stream = stream?;
        handle_stream(&mut daemon, stream)?;
    }
    Ok(())
}

fn handle_stream(daemon: &mut Daemon, stream: UnixStream) -> io::Result<()> {
    let reader = BufReader::new(stream.try_clone()?);
    let mut writer = io::BufWriter::new(stream);
    for line in reader.lines() {
        let response = process_line(daemon, &line?);
        writeln!(writer, "{response}")?;
        writer.flush()?;
    }
    Ok(())
}

fn key(tenant: &str, sandbox: &str) -> Result<SandboxKey, String> {
    SandboxKey::new(
        tenant.to_owned(),
        SandboxId::new(sandbox.to_owned()).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())
}

fn required_path(name: &str) -> Result<PathBuf, io::Error> {
    env::var_os(name).map(PathBuf::from).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} must point to a Firecracker artifact"),
        )
    })
}

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn operation_json(operation: &mabox_control::OperationRef) -> Value {
    json!({
        "operation_id": operation.operation_id,
        "replayed": operation.replayed,
        "command": operation.command,
        "sandbox": record_json(&operation.sandbox),
    })
}

fn record_json(record: &mabox_control::SandboxRecord) -> Value {
    json!({
        "tenant": record.key.tenant,
        "sandbox": record.key.sandbox.as_str(),
        "image_ref": record.spec.image_ref,
        "desired": format!("{:?}", record.desired),
        "observed": format!("{:?}", record.observed),
        "runtime_generation": record.runtime_generation,
        "fence_token": record.fence_token,
        "assigned_node": record.assigned_node.as_ref().map(ToString::to_string),
        "checkpoint": record.checkpoint,
        "revision": record.revision,
        "lease": record.lease,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    mabox_node::install_default_crypto_provider();
    let mode = env::args().nth(1).unwrap_or_else(|| "stdio".to_owned());
    match mode.as_str() {
        "stdio" => serve_stdio(Daemon::from_env()?),
        "unix" => {
            let path = env::args()
                .nth(2)
                .map(PathBuf::from)
                .or_else(|| env::var_os("MABOX_SOCKET").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/run/mabox/mabox.sock"));
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            serve_unix(Daemon::from_env()?, &path)
        }
        "-h" | "--help" | "help" => {
            println!(
                "mabox-daemon\n\n  stdio              Run the JSONL native API on stdin/stdout\n  unix [PATH]        Run the same API on a Unix socket\n\nEnvironment\n  MABOX_FIRECRACKER_BIN\n  MABOX_KERNEL_IMAGE\n  MABOX_STATE_DIR (default /var/lib/mabox)\n  MABOX_NODE_ID (default single-node)\n  MABOX_DAEMON_STORE (default lsm, or file if legacy control-state.json exists; accepts lsm, rocksdb, file)"
            );
            Ok(())
        }
        other => Err(format!("unknown mode {other}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!(
                "mabox-daemon-{prefix}-{}-{seq}-{stamp}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn daemon_store_kind_selects_lsm_by_default_and_preserves_legacy_file_upgrade() {
        let fresh = TempDir::new("fresh");
        assert_eq!(
            DaemonStoreKind::from_env(None, &fresh.0).expect("default lsm"),
            DaemonStoreKind::Lsm
        );
        assert_eq!(
            DaemonStoreKind::from_env(Some("rocksdb"), &fresh.0).expect("rocksdb alias"),
            DaemonStoreKind::Lsm
        );
        assert_eq!(
            DaemonStoreKind::from_env(Some("file"), &fresh.0).expect("explicit file"),
            DaemonStoreKind::File
        );
        assert!(DaemonStoreKind::from_env(Some("sqlite"), &fresh.0).is_err());

        // Legacy state directory with control-state.json keeps using FileStore unless overridden.
        let legacy = TempDir::new("legacy");
        fs::write(legacy.0.join("control-state.json"), "{}").expect("write legacy file");
        assert_eq!(
            DaemonStoreKind::from_env(None, &legacy.0).expect("legacy file"),
            DaemonStoreKind::File
        );
        assert_eq!(
            DaemonStoreKind::from_env(Some("lsm"), &legacy.0).expect("explicit lsm override"),
            DaemonStoreKind::Lsm
        );
    }

    #[test]
    fn daemon_store_round_trips_both_lsm_and_file_backends() {
        for kind in [DaemonStoreKind::Lsm, DaemonStoreKind::File] {
            let dir = TempDir::new(&format!("rt-{kind:?}"));
            let store = DaemonStore::open(&dir.0, kind).expect("open store");
            assert_eq!(store.kind(), kind);
            let mut plane = ControlPlane::new(store);
            let sb_key = key("tenant-a", "sb-daemon").expect("key");
            let created = plane
                .create(CreateRequest {
                    key: sb_key.clone(),
                    spec: SandboxSpec {
                        image_ref: "/rootfs.ext4".into(),
                        vcpu_count: 1,
                        memory_mib: 256,
                        hard_ttl: None,
                        lease_ttl: None,
                        renewal_window: Duration::from_secs(5),
                    },
                    idempotency_key: IdempotencyKey::new("daemon-create-1").expect("idem"),
                    now_unix_ms: 1_000,
                })
                .expect("create");
            assert!(!created.replayed);
            drop(plane);

            let reopened = ControlPlane::new(DaemonStore::open(&dir.0, kind).expect("reopen"));
            assert_eq!(reopened.get(&sb_key).expect("get").revision, 1);
        }
    }
}
