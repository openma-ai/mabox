//! Native control-only HTTP server.
//!
//! This binary owns durable control metadata and node fencing. It does not
//! start Firecracker or execute workload commands itself. Guest execution is
//! durably queued here and carried out by a fenced node agent.

use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mabox_control::{
    ControlError, ControlPlane, ControlStore, CreateRequest, ExecRequest, FileStore,
    IdempotencyKey, NodeEvent, NodeExecResult, NodeId, NodeSpec, NormalizedPostgresStore,
    PostgresStore, SandboxKey, SandboxPolicy,
};
use mabox_core::SandboxId;
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum CommandRequest {
    Create {
        tenant: String,
        sandbox: String,
        spec: NodeSpec,
        #[serde(default)]
        policy: SandboxPolicy,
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
    Pause {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    Snapshot {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        checkpoint_id: String,
    },
    Restore {
        tenant: String,
        sandbox: String,
        node_id: String,
        expected_revision: u64,
        idempotency_key: String,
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
    RenewLease {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        extension_ms: u64,
        now_unix_ms: u64,
    },
    Fork {
        source_tenant: String,
        source_sandbox: String,
        child_tenant: String,
        child_sandbox: String,
        idempotency_key: String,
        now_unix_ms: u64,
    },
    Get {
        tenant: String,
        sandbox: String,
    },
    Exec {
        tenant: String,
        sandbox: String,
        expected_revision: u64,
        idempotency_key: String,
        request_id: u64,
        program: String,
        #[serde(default)]
        args: Vec<String>,
        cwd: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct ExecRequestBody {
    tenant: String,
    sandbox: String,
    expected_revision: u64,
    idempotency_key: String,
    request_id: u64,
    program: String,
    #[serde(default)]
    args: Vec<String>,
    cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EventRequest {
    tenant: String,
    sandbox: String,
    event: NodeEvent,
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecEventRequest {
    tenant: String,
    sandbox: String,
    result: NodeExecResult,
    registration_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NodePollRequest {
    node_id: String,
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    now_unix_ms: u64,
    registration_token: Option<String>,
    #[serde(default)]
    restarted: bool,
}

#[derive(Debug, Deserialize)]
struct AutopauseDueRequest {
    now_unix_ms: u64,
}

#[derive(Debug, Deserialize)]
struct AuditEventRequest {
    tenant: String,
    sandbox: String,
    action: String,
    actor: String,
    at_unix_ms: u64,
    operation_id: Option<String>,
    #[serde(default)]
    details: Value,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum DatabaseSchema {
    #[default]
    Jsonb,
    Normalized,
}

impl DatabaseSchema {
    fn parse(raw: Option<&str>) -> Result<Self, String> {
        let Some(value) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::Jsonb);
        };
        if value.eq_ignore_ascii_case("jsonb") {
            Ok(Self::Jsonb)
        } else if value.eq_ignore_ascii_case("normalized") {
            Ok(Self::Normalized)
        } else {
            Err(format!(
                "unsupported MABOX_DATABASE_SCHEMA={value}; use jsonb or normalized"
            ))
        }
    }
}

#[derive(Debug)]
enum ServerStore {
    File(FileStore),
    Postgres(PostgresStore),
    NormalizedPostgres(Box<NormalizedPostgresStore>),
}

impl ControlStore for ServerStore {
    fn load(&self) -> Result<mabox_control::ControlState, mabox_control::StoreError> {
        match self {
            Self::File(store) => store.load(),
            Self::Postgres(store) => store.load(),
            Self::NormalizedPostgres(store) => store.load(),
        }
    }

    fn save(
        &mut self,
        state: &mabox_control::ControlState,
    ) -> Result<(), mabox_control::StoreError> {
        match self {
            Self::File(store) => store.save(state),
            Self::Postgres(store) => store.save(state),
            Self::NormalizedPostgres(store) => store.save(state),
        }
    }

    fn commit(
        &mut self,
        before: &mabox_control::ControlState,
        after: &mabox_control::ControlState,
    ) -> Result<(), mabox_control::StoreError> {
        match self {
            Self::File(store) => store.commit(before, after),
            Self::Postgres(store) => store.commit(before, after),
            Self::NormalizedPostgres(store) => store.commit(before, after),
        }
    }

    fn get_sandbox(
        &self,
        key: &SandboxKey,
    ) -> Result<Option<mabox_control::PersistedSandbox>, mabox_control::StoreError> {
        match self {
            Self::File(store) => store.get_sandbox(key),
            Self::Postgres(store) => store.get_sandbox(key),
            Self::NormalizedPostgres(store) => store.get_sandbox(key),
        }
    }

    fn autopause_due(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<mabox_control::PersistedSandbox>, mabox_control::StoreError> {
        match self {
            Self::File(store) => store.autopause_due(now_unix_ms),
            Self::Postgres(store) => store.autopause_due(now_unix_ms),
            Self::NormalizedPostgres(store) => store.autopause_due(now_unix_ms),
        }
    }

    fn audit_events(&self) -> Result<Vec<mabox_control::AuditEvent>, mabox_control::StoreError> {
        match self {
            Self::File(store) => store.audit_events(),
            Self::Postgres(store) => store.audit_events(),
            Self::NormalizedPostgres(store) => store.audit_events(),
        }
    }

    fn pending_node_commands(
        &self,
        node: &NodeId,
    ) -> Result<
        Vec<(
            mabox_control::PersistedOperation,
            mabox_control::PersistedSandbox,
        )>,
        mabox_control::StoreError,
    > {
        match self {
            Self::File(store) => store.pending_node_commands(node),
            Self::Postgres(store) => store.pending_node_commands(node),
            Self::NormalizedPostgres(store) => store.pending_node_commands(node),
        }
    }

    fn pending_node_execs(
        &self,
        node: &NodeId,
    ) -> Result<
        Vec<(
            mabox_control::PersistedOperation,
            mabox_control::PersistedSandbox,
            mabox_control::PersistedExecRequest,
        )>,
        mabox_control::StoreError,
    > {
        match self {
            Self::File(store) => store.pending_node_execs(node),
            Self::Postgres(store) => store.pending_node_execs(node),
            Self::NormalizedPostgres(store) => store.pending_node_execs(node),
        }
    }

    fn get_operation(
        &self,
        operation_id: &str,
    ) -> Result<
        Option<(
            mabox_control::PersistedOperation,
            Option<mabox_control::PersistedExecResult>,
        )>,
        mabox_control::StoreError,
    > {
        match self {
            Self::File(store) => store.get_operation(operation_id),
            Self::Postgres(store) => store.get_operation(operation_id),
            Self::NormalizedPostgres(store) => store.get_operation(operation_id),
        }
    }

    fn check_ready(&self) -> Result<(), mabox_control::StoreError> {
        match self {
            Self::File(store) => store.check_ready(),
            Self::Postgres(store) => store.check_ready(),
            Self::NormalizedPostgres(store) => store.check_ready(),
        }
    }
}

struct ControlServer {
    plane: ControlPlane<ServerStore>,
    api_token: Option<String>,
    require_api_token: bool,
    node_registration_token: Option<String>,
    require_node_registration_token: bool,
    cloud_only: bool,
    artifact_rootfs: PathBuf,
}

impl fmt::Debug for ControlServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ControlServer")
            .field("plane", &self.plane)
            .field("api_token", &self.api_token.as_ref().map(|_| "[REDACTED]"))
            .field("require_api_token", &self.require_api_token)
            .field(
                "node_registration_token",
                &self.node_registration_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "require_node_registration_token",
                &self.require_node_registration_token,
            )
            .field("cloud_only", &self.cloud_only)
            .field("artifact_rootfs", &self.artifact_rootfs)
            .finish()
    }
}

impl ControlServer {
    #[allow(dead_code)]
    fn new(state_path: impl Into<PathBuf>) -> Self {
        Self::with_store_mode(ServerStore::File(FileStore::new(state_path)), false, None)
    }

    fn with_store_mode(
        store: ServerStore,
        cloud_only: bool,
        artifact_rootfs: Option<PathBuf>,
    ) -> Self {
        Self {
            plane: ControlPlane::new(store),
            api_token: env::var("MABOX_CONTROL_API_TOKEN")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            require_api_token: false,
            node_registration_token: env::var("MABOX_NODE_REGISTRATION_TOKEN")
                .ok()
                .filter(|value| !value.is_empty()),
            require_node_registration_token: false,
            cloud_only,
            artifact_rootfs: artifact_rootfs
                .or_else(|| env::var_os("MABOX_ARTIFACT_ROOTFS").map(PathBuf::from))
                .unwrap_or_else(|| PathBuf::from("/rootfs.ext4")),
        }
    }

    fn from_environment(state_path: impl Into<PathBuf>) -> Result<Self, String> {
        let state_path = state_path.into();
        let database_dsn = env::var("MABOX_DATABASE_DSN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let database_schema_raw = env::var("MABOX_DATABASE_SCHEMA").ok();
        let database_schema = DatabaseSchema::parse(database_schema_raw.as_deref())?;
        let profile = env::var("MABOX_PROFILE").unwrap_or_default();
        let require_database = env::var("MABOX_REQUIRE_DATABASE").is_ok_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"
            )
        }) || profile.eq_ignore_ascii_case("cloud");
        let node_registration_token = env::var("MABOX_NODE_REGISTRATION_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        let api_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|value| !value.trim().is_empty());
        if require_database && api_token.is_none() {
            return Err(
                "MABOX_CONTROL_API_TOKEN is required for the cloud control server".to_owned(),
            );
        }
        if require_database && node_registration_token.is_none() {
            return Err(
                "MABOX_NODE_REGISTRATION_TOKEN is required for the cloud control server".to_owned(),
            );
        }
        let cloud_only = profile.eq_ignore_ascii_case("cloud")
            || env::var("MABOX_CLOUD_ONLY").is_ok_and(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                )
            });
        let mut server = Self::from_configuration_with_schema(
            state_path,
            database_dsn,
            database_schema,
            require_database,
            cloud_only,
            env::var_os("MABOX_ARTIFACT_ROOTFS").map(PathBuf::from),
        )?;
        server.api_token = api_token;
        server.require_api_token = require_database;
        server.node_registration_token = node_registration_token;
        server.require_node_registration_token = require_database;
        Ok(server)
    }

    #[allow(dead_code)]
    fn from_configuration(
        state_path: PathBuf,
        database_dsn: Option<String>,
        require_database: bool,
    ) -> Result<Self, String> {
        Self::from_configuration_with_mode(state_path, database_dsn, require_database, false, None)
    }

    #[allow(dead_code)]
    fn from_configuration_with_mode(
        state_path: PathBuf,
        database_dsn: Option<String>,
        require_database: bool,
        cloud_only: bool,
        artifact_rootfs: Option<PathBuf>,
    ) -> Result<Self, String> {
        Self::from_configuration_with_schema(
            state_path,
            database_dsn,
            DatabaseSchema::Jsonb,
            require_database,
            cloud_only,
            artifact_rootfs,
        )
    }

    fn from_configuration_with_schema(
        state_path: PathBuf,
        database_dsn: Option<String>,
        database_schema: DatabaseSchema,
        require_database: bool,
        cloud_only: bool,
        artifact_rootfs: Option<PathBuf>,
    ) -> Result<Self, String> {
        match database_dsn {
            Some(dsn) => {
                validate_database_dsn(&dsn, require_database)?;
                let store = match database_schema {
                    DatabaseSchema::Jsonb => ServerStore::Postgres(PostgresStore::new(dsn)),
                    DatabaseSchema::Normalized => {
                        ServerStore::NormalizedPostgres(Box::new(NormalizedPostgresStore::new(dsn)))
                    }
                };
                Ok(Self::with_store_mode(store, cloud_only, artifact_rootfs))
            }
            None if require_database => {
                Err("MABOX_DATABASE_DSN is required for the cloud control server".to_owned())
            }
            None if database_schema == DatabaseSchema::Normalized => {
                Err("MABOX_DATABASE_SCHEMA=normalized requires MABOX_DATABASE_DSN".to_owned())
            }
            None => Ok(Self::with_store_mode(
                ServerStore::File(FileStore::new(state_path)),
                cloud_only,
                artifact_rootfs,
            )),
        }
    }

    fn validate_create_spec(&self, spec: &NodeSpec) -> Result<(), ControlError> {
        if !self.cloud_only {
            return Ok(());
        }
        let expected = self.artifact_rootfs.to_string_lossy();
        if spec.image_ref != expected {
            return Err(ControlError::InvalidSpec(format!(
                "cloud profile only accepts the controlled artifact rootfs {expected}"
            )));
        }
        Ok(())
    }

    #[allow(dead_code)]
    fn dispatch(&mut self, method: &str, path: &str, body: &[u8]) -> HttpResponse {
        self.dispatch_with_auth(method, path, None, body)
    }

    fn dispatch_with_auth(
        &mut self,
        method: &str,
        path: &str,
        authorization: Option<&str>,
        body: &[u8],
    ) -> HttpResponse {
        if self.require_api_token
            && !matches!((method, path), ("GET", "/healthz" | "/readyz"))
            && !self.api_token_valid(authorization)
        {
            return HttpResponse::error(401, "invalid control API token");
        }
        match (method, path) {
            ("GET", "/healthz") => HttpResponse::json(200, json!({"status":"ok"})),
            ("GET", "/readyz") => self.ready(),
            ("GET", "/v1/state") => match self.plane.state() {
                Ok(state) => HttpResponse::json(200, state),
                Err(error) => error_response(error),
            },
            ("GET", "/v1/audit") => match self.plane.audit_events() {
                Ok(events) => HttpResponse::json(200, json!({"events": events})),
                Err(error) => error_response(error),
            },
            ("POST", "/v1/audit") => match serde_json::from_slice::<AuditEventRequest>(body) {
                Ok(request) => self.audit(request),
                Err(error) => HttpResponse::error(400, format!("invalid audit event: {error}")),
            },
            ("POST", "/v1/autopause/due") => {
                match serde_json::from_slice::<AutopauseDueRequest>(body) {
                    Ok(request) => self.autopause_due(&request),
                    Err(error) => {
                        HttpResponse::error(400, format!("invalid autopause request: {error}"))
                    }
                }
            }
            ("POST", "/v1/autopause/reconcile") => {
                match serde_json::from_slice::<AutopauseDueRequest>(body) {
                    Ok(request) => self.autopause_reconcile(&request),
                    Err(error) => HttpResponse::error(
                        400,
                        format!("invalid autopause reconcile request: {error}"),
                    ),
                }
            }
            ("POST", "/v1/command") => match serde_json::from_slice::<CommandRequest>(body) {
                Ok(command) => self.command(command),
                Err(error) => HttpResponse::error(400, format!("invalid command: {error}")),
            },
            ("POST", "/v1/exec") => match serde_json::from_slice::<ExecRequestBody>(body) {
                Ok(request) => self.exec(request),
                Err(error) => HttpResponse::error(400, format!("invalid exec request: {error}")),
            },
            ("POST", "/v1/event") => match serde_json::from_slice::<EventRequest>(body) {
                Ok(request) => self.event(request),
                Err(error) => HttpResponse::error(400, format!("invalid event: {error}")),
            },
            ("POST", "/v1/exec/event") => match serde_json::from_slice::<ExecEventRequest>(body) {
                Ok(request) => self.exec_event(request),
                Err(error) => HttpResponse::error(400, format!("invalid exec event: {error}")),
            },
            ("POST", "/v1/node/poll") => match serde_json::from_slice::<NodePollRequest>(body) {
                Ok(request) => self.poll(request),
                Err(error) => HttpResponse::error(400, format!("invalid node poll: {error}")),
            },
            ("GET", path) if path.strip_prefix("/v1/exec/").is_some() => {
                self.exec_status(path.strip_prefix("/v1/exec/").unwrap_or_default())
            }
            ("GET", path) if path.strip_prefix("/v1/operation/").is_some() => {
                self.operation_status(path.strip_prefix("/v1/operation/").unwrap_or_default())
            }
            _ => HttpResponse::error(404, "route not found".to_owned()),
        }
    }

    fn command(&mut self, command: CommandRequest) -> HttpResponse {
        match self.command_result(command) {
            Ok(value) => HttpResponse::json(200, value),
            Err(error) => error_response(error),
        }
    }

    fn ready(&self) -> HttpResponse {
        match self.plane.check_ready() {
            Ok(()) => HttpResponse::json(200, json!({"status":"ready"})),
            Err(error) => HttpResponse::error(503, error.to_string()),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn command_result(&mut self, command: CommandRequest) -> Result<Value, ControlError> {
        match command {
            CommandRequest::Create {
                tenant,
                sandbox,
                spec,
                policy,
                idempotency_key,
                now_unix_ms,
            } => {
                self.validate_create_spec(&spec)?;
                // Older clients put policy inside NodeSpec. Prefer the explicit
                // request field when supplied, while retaining that wire format.
                let policy = if policy == SandboxPolicy::default() {
                    spec.policy.clone()
                } else {
                    policy
                };
                self.plane
                    .create_with_policy(
                        CreateRequest {
                            key: make_key(&tenant, &sandbox)?,
                            spec: spec.to_spec()?,
                            idempotency_key: IdempotencyKey::new(idempotency_key)?,
                            now_unix_ms,
                        },
                        policy,
                    )
                    .map(|operation| operation_json(&operation))
            }
            CommandRequest::Heartbeat {
                node_id,
                capacity_cpu,
                capacity_memory_mib,
                now_unix_ms,
            } => self
                .plane
                .heartbeat(
                    NodeId::new(node_id)?,
                    capacity_cpu,
                    capacity_memory_mib,
                    now_unix_ms,
                )
                .map(|()| json!({"accepted":true})),
            CommandRequest::Assign {
                tenant,
                sandbox,
                node_id,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .assign_node(
                    &make_key(&tenant, &sandbox)?,
                    &NodeId::new(node_id)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|command| {
                    serde_json::to_value(command)
                        .unwrap_or_else(|error| json!({"error":error.to_string()}))
                }),
            CommandRequest::Pause {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
                checkpoint_id,
            } => self
                .plane
                .pause(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                    checkpoint_id,
                )
                .map(|operation| operation_json(&operation)),
            CommandRequest::Snapshot {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
                checkpoint_id,
            } => self
                .plane
                .pause(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                    checkpoint_id,
                )
                .map(|operation| operation_json(&operation)),
            CommandRequest::Restore {
                tenant,
                sandbox,
                node_id,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .restore(
                    &make_key(&tenant, &sandbox)?,
                    &NodeId::new(node_id)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|command| {
                    serde_json::to_value(command)
                        .unwrap_or_else(|error| json!({"error":error.to_string()}))
                }),
            CommandRequest::Resume {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .resume(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|operation| operation_json(&operation)),
            CommandRequest::Destroy {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
            } => self
                .plane
                .destroy(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                )
                .map(|operation| operation_json(&operation)),
            CommandRequest::RenewLease {
                tenant,
                sandbox,
                expected_revision,
                extension_ms,
                now_unix_ms,
            } => self
                .plane
                .renew_lease(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    extension_ms,
                    now_unix_ms,
                )
                .map(|record| record_json(&record)),
            CommandRequest::Fork {
                source_tenant,
                source_sandbox,
                child_tenant,
                child_sandbox,
                idempotency_key,
                now_unix_ms,
            } => self
                .plane
                .fork(
                    &make_key(&source_tenant, &source_sandbox)?,
                    make_key(&child_tenant, &child_sandbox)?,
                    IdempotencyKey::new(idempotency_key)?,
                    now_unix_ms,
                )
                .map(|operation| operation_json(&operation)),
            CommandRequest::Get { tenant, sandbox } => self
                .plane
                .get(&make_key(&tenant, &sandbox)?)
                .map(|record| record_json(&record)),
            CommandRequest::Exec {
                tenant,
                sandbox,
                expected_revision,
                idempotency_key,
                request_id,
                program,
                args,
                cwd,
            } => self
                .plane
                .exec(
                    &make_key(&tenant, &sandbox)?,
                    expected_revision,
                    IdempotencyKey::new(idempotency_key)?,
                    ExecRequest {
                        request_id,
                        program,
                        args,
                        cwd,
                    },
                )
                .map(|operation| exec_operation_json(&operation)),
        }
    }

    fn exec(&mut self, request: ExecRequestBody) -> HttpResponse {
        self.command(CommandRequest::Exec {
            tenant: request.tenant,
            sandbox: request.sandbox,
            expected_revision: request.expected_revision,
            idempotency_key: request.idempotency_key,
            request_id: request.request_id,
            program: request.program,
            args: request.args,
            cwd: request.cwd,
        })
    }

    fn audit(&mut self, request: AuditEventRequest) -> HttpResponse {
        match self.plane.record_audit(
            request.tenant,
            request.sandbox,
            request.action,
            request.actor,
            request.at_unix_ms,
            request.operation_id,
            request.details,
        ) {
            Ok(event) => HttpResponse::json(200, event),
            Err(error) => error_response(error),
        }
    }

    fn autopause_due(&self, request: &AutopauseDueRequest) -> HttpResponse {
        match self.plane.autopause_due(request.now_unix_ms) {
            Ok(sandboxes) => HttpResponse::json(
                200,
                json!({
                    "sandboxes": sandboxes.iter().map(record_json).collect::<Vec<_>>()
                }),
            ),
            Err(error) => error_response(error),
        }
    }

    fn autopause_reconcile(&mut self, request: &AutopauseDueRequest) -> HttpResponse {
        match self.plane.reconcile_autopause(request.now_unix_ms) {
            Ok(operations) => HttpResponse::json(
                200,
                json!({
                    "operations": operations.iter().map(operation_json).collect::<Vec<_>>()
                }),
            ),
            Err(error) => error_response(error),
        }
    }

    fn event(&mut self, request: EventRequest) -> HttpResponse {
        if !self.node_token_valid(request.registration_token.as_deref()) {
            return HttpResponse::error(401, "invalid node registration token");
        }
        match self.event_result(request) {
            Ok(value) => HttpResponse::json(200, value),
            Err(error) => error_response(error),
        }
    }

    fn event_result(&mut self, request: EventRequest) -> Result<Value, ControlError> {
        self.plane
            .apply_node_event(&make_key(&request.tenant, &request.sandbox)?, request.event)
            .map(|record| record_json(&record))
    }

    fn exec_event(&mut self, request: ExecEventRequest) -> HttpResponse {
        if !self.node_token_valid(request.registration_token.as_deref()) {
            return HttpResponse::error(401, "invalid node registration token");
        }
        let key = match make_key(&request.tenant, &request.sandbox) {
            Ok(key) => key,
            Err(error) => return error_response(error),
        };
        match self.plane.apply_node_exec_result(&key, request.result) {
            Ok(record) => HttpResponse::json(200, record),
            Err(error) => error_response(error),
        }
    }

    fn exec_status(&self, operation_id: &str) -> HttpResponse {
        if operation_id.is_empty() {
            return HttpResponse::error(400, "exec operation id must not be empty");
        }
        match self.plane.get_operation(operation_id) {
            Ok(Some((operation, result)))
                if operation.kind == mabox_control::OperationKind::Exec =>
            {
                HttpResponse::json(
                    200,
                    json!({
                        "operation_id": operation.id,
                        "phase": operation.phase,
                        "error": operation.error,
                        "result": result,
                    }),
                )
            }
            Ok(Some(_) | None) => HttpResponse::error(404, "exec operation not found"),
            Err(error) => error_response(error),
        }
    }

    fn operation_status(&self, operation_id: &str) -> HttpResponse {
        if operation_id.is_empty() {
            return HttpResponse::error(400, "operation id must not be empty");
        }
        match self.plane.get_operation(operation_id) {
            Ok(Some((operation, result))) => HttpResponse::json(
                200,
                json!({
                    "operation": operation,
                    "result": result,
                }),
            ),
            Ok(None) => HttpResponse::error(404, "operation not found"),
            Err(error) => error_response(error),
        }
    }

    fn poll(&mut self, request: NodePollRequest) -> HttpResponse {
        if !self.node_token_valid(request.registration_token.as_deref()) {
            return HttpResponse::error(401, "invalid node registration token");
        }
        match self.poll_result(request) {
            Ok((commands, execs)) => {
                HttpResponse::json(200, json!({"commands": commands, "execs": execs}))
            }
            Err(error) => error_response(error),
        }
    }

    fn poll_result(
        &mut self,
        request: NodePollRequest,
    ) -> Result<
        (
            Vec<mabox_control::NodeDispatch>,
            Vec<mabox_control::NodeExecDispatch>,
        ),
        ControlError,
    > {
        let node = NodeId::new(request.node_id)?;
        self.plane.heartbeat(
            node.clone(),
            request.capacity_cpu,
            request.capacity_memory_mib,
            request.now_unix_ms,
        )?;
        if request.restarted {
            self.plane.reconcile_node_restart(&node)?;
        }
        Ok((
            self.plane.pending_node_commands(&node)?,
            self.plane.pending_node_execs(&node)?,
        ))
    }

    fn node_token_valid(&self, token: Option<&str>) -> bool {
        if self.require_node_registration_token {
            return self
                .node_registration_token
                .as_deref()
                .is_some_and(|expected| token == Some(expected));
        }
        match self.node_registration_token.as_deref() {
            Some(expected) => token == Some(expected),
            None => true,
        }
    }

    fn api_token_valid(&self, authorization: Option<&str>) -> bool {
        let Some(expected) = self.api_token.as_deref() else {
            return false;
        };
        authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|provided| provided == expected)
    }
}

fn validate_database_dsn(dsn: &str, require_database: bool) -> Result<(), String> {
    if !require_database {
        return Ok(());
    }
    let sslmode = dsn
        .split_once('?')
        .map(|(_, query)| query)
        .or(Some(dsn))
        .and_then(|query| {
            query.split(['&', ' ', '\n']).find_map(|part| {
                let (key, value) = part.split_once('=')?;
                key.eq_ignore_ascii_case("sslmode").then_some(value)
            })
        })
        .map(str::to_ascii_lowercase);
    let Some(sslmode) = sslmode else {
        return Err(
            "cloud PostgreSQL DSNs must set sslmode=require, verify-ca, verify-full, or explicit sslmode=disable for a trusted in-cluster endpoint"
                .to_owned(),
        );
    };
    if matches!(
        sslmode.as_str(),
        "disable" | "require" | "verify-ca" | "verify-full"
    ) {
        Ok(())
    } else {
        Err(format!(
            "unsupported PostgreSQL sslmode={sslmode}; use disable, require, verify-ca, or verify-full"
        ))
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json<T: serde::Serialize>(status: u16, value: T) -> Self {
        let body = serde_json::to_vec(&value)
            .unwrap_or_else(|error| json!({"error":error.to_string()}).to_string().into_bytes());
        Self { status, body }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, json!({"error":message.into()}))
    }

    fn write_to(self, stream: &mut TcpStream) -> io::Result<()> {
        let reason = match self.status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            401 => "Unauthorized",
            409 => "Conflict",
            503 => "Service Unavailable",
            500 => "Internal Server Error",
            _ => "Error",
        };
        write!(
            stream,
            "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            reason,
            self.body.len()
        )?;
        stream.write_all(&self.body)
    }
}

fn error_response(error: impl std::fmt::Display) -> HttpResponse {
    let message = error.to_string();
    let status = if message.contains("already exists")
        || message.contains("revision conflict")
        || message.contains("optimistic revision conflict")
        || message.contains("stale")
    {
        409
    } else if message.contains("control store") {
        500
    } else {
        400
    };
    HttpResponse::error(status, message)
}

fn make_key(tenant: &str, sandbox: &str) -> Result<SandboxKey, ControlError> {
    SandboxKey::new(
        tenant.to_owned(),
        SandboxId::new(sandbox.to_owned())
            .map_err(|error| ControlError::InvalidIdentity(error.to_string()))?,
    )
}

fn operation_json(operation: &mabox_control::OperationRef) -> Value {
    json!({
        "operation_id": operation.operation_id,
        "replayed": operation.replayed,
        "command": operation.command,
        "sandbox": record_json(&operation.sandbox),
    })
}

fn exec_operation_json(operation: &mabox_control::ExecOperationRef) -> Value {
    json!({
        "operation_id": operation.operation_id,
        "replayed": operation.replayed,
        "sandbox": record_json(&operation.sandbox),
        "request": operation.request,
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
        "last_activity_unix_ms": record.last_activity_unix_ms,
        "lease": record.lease,
        "policy": record.policy,
    })
}

fn serve(server: ControlServer, address: &str) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(address)?;
    eprintln!("mabox-control-server listening on {address}");
    let server = Arc::new(Mutex::new(server));
    for stream in listener.incoming() {
        let stream = stream?;
        let server = Arc::clone(&server);
        std::thread::Builder::new()
            .name("mabox-control-http".to_owned())
            .spawn(move || handle_connection(stream, server))?;
    }
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
fn handle_connection(mut stream: TcpStream, server: Arc<Mutex<ControlServer>>) {
    let response = (|| -> io::Result<HttpResponse> {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let (method, path, authorization, body) = read_request(&mut stream)?;

        // Liveness must not wait for a durable control mutation. A checkpoint
        // can legitimately spend seconds in PostgreSQL or object storage, and
        // that work must not cause Kubernetes to restart the control server.
        if method == "GET" && path == "/healthz" {
            return Ok(HttpResponse::json(200, json!({"status":"ok"})));
        }

        let mut server = server
            .lock()
            .map_err(|_| io::Error::other("control server lock poisoned"))?;
        Ok(server.dispatch_with_auth(&method, &path, authorization.as_deref(), &body))
    })();

    match response {
        Ok(response) => {
            if let Err(error) = response.write_to(&mut stream) {
                eprintln!("mabox-control-server response write failed: {error}");
            }
        }
        Err(error) => {
            let _ = HttpResponse::error(400, error.to_string()).write_to(&mut stream);
        }
    }
}

fn read_request(stream: &mut TcpStream) -> io::Result<(String, String, Option<String>, Vec<u8>)> {
    let mut headers = Vec::new();
    let mut byte = [0_u8; 1];
    while !headers.ends_with(b"\r\n\r\n") {
        if headers.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP headers too large",
            ));
        }
        stream.read_exact(&mut byte)?;
        headers.push(byte[0]);
    }
    let header_text = std::str::from_utf8(&headers)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?;
    let path = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP path"))?
        .split('?')
        .next()
        .unwrap_or_default();
    let mut authorization = None;
    let mut content_length = 0;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("authorization") {
            authorization = Some(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid content length: {error}"),
                )
            })?;
        }
    }
    if content_length > MAX_BODY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP body too large",
        ));
    }
    let mut body = vec![0_u8; content_length];
    stream.read_exact(&mut body)?;
    Ok((method.to_owned(), path.to_owned(), authorization, body))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address = env::var("MABOX_CONTROL_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
    let state_path = env::var_os("MABOX_CONTROL_STATE").map_or_else(
        || PathBuf::from("/var/lib/mabox/control-state.json"),
        PathBuf::from,
    );
    if let Some(parent) = state_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let server = ControlServer::from_environment(state_path)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    serve(server, &address)
}

#[cfg(test)]
mod tests {
    use super::{ControlServer, DatabaseSchema, NodeSpec};
    use mabox_control::SandboxPolicy;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn cloud_configuration_requires_durable_database() {
        let error = ControlServer::from_configuration(
            PathBuf::from("/tmp/mabox-test-state.json"),
            None,
            true,
        )
        .expect_err("cloud mode must reject an implicit FileStore");
        assert!(error.contains("MABOX_DATABASE_DSN"));
    }

    #[test]
    fn configured_database_selects_postgres_store_without_connecting() {
        let server = ControlServer::from_configuration(
            PathBuf::from("/tmp/mabox-test-state.json"),
            Some("postgresql://mabox@127.0.0.1/mabox?sslmode=require".to_owned()),
            true,
        )
        .expect("configured database should select the durable store");
        assert_eq!(server.node_registration_token, None);
    }

    #[test]
    fn cloud_database_requires_explicit_sslmode() {
        let error = ControlServer::from_configuration(
            PathBuf::from("/tmp/mabox-test-state.json"),
            Some("postgresql://mabox@db.example/mabox".to_owned()),
            true,
        )
        .expect_err("cloud DSN must not silently downgrade to plaintext");
        assert!(error.contains("sslmode"));
    }

    #[test]
    fn required_node_registration_token_rejects_missing_token() {
        let mut server = ControlServer::new("/tmp/mabox-test-state.json");
        server.require_node_registration_token = true;
        assert!(!server.node_token_valid(None));
        assert!(!server.node_token_valid(Some("wrong-token")));
        server.node_registration_token = Some("correct-token-1234".to_owned());
        assert!(server.node_token_valid(Some("correct-token-1234")));
    }

    #[test]
    fn required_api_token_protects_non_health_routes() {
        let mut server = ControlServer::new("/tmp/mabox-test-state.json");
        server.require_api_token = true;
        server.api_token = Some("correct-api-token-1234".to_owned());
        assert_eq!(server.dispatch("GET", "/healthz", &[]).status, 200);
        assert_eq!(server.dispatch("GET", "/v1/state", &[]).status, 401);
        assert_eq!(
            server
                .dispatch_with_auth("GET", "/v1/state", Some("Bearer wrong-api-token"), &[],)
                .status,
            401
        );
        assert_eq!(
            server
                .dispatch_with_auth(
                    "GET",
                    "/v1/state",
                    Some("Bearer correct-api-token-1234"),
                    &[],
                )
                .status,
            200
        );
    }

    #[test]
    fn cloud_create_rejects_uncontrolled_host_rootfs() {
        let mut server = ControlServer::from_configuration_with_mode(
            PathBuf::from("/tmp/mabox-test-state.json"),
            None,
            false,
            true,
            Some(PathBuf::from("/rootfs.ext4")),
        )
        .expect("test cloud server");
        let command = serde_json::json!({
            "op":"create",
            "tenant":"t1",
            "sandbox":"s1",
            "spec": {
                "image_ref":"/etc/passwd",
                "vcpu_count":1,
                "memory_mib":256,
                "renewal_window_ms":1000
            },
            "idempotency_key":"create-1",
            "now_unix_ms":100
        });
        let response = server.dispatch(
            "POST",
            "/v1/command",
            &serde_json::to_vec(&command).expect("json"),
        );
        assert_eq!(response.status, 400);
        assert!(String::from_utf8_lossy(&response.body).contains("controlled artifact rootfs"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn health_and_create_are_served_without_runtime_dependencies() {
        let path = std::env::temp_dir().join(format!(
            "mabox-control-server-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let mut server = ControlServer::new(&path);
        assert_eq!(server.dispatch("GET", "/healthz", &[]).status, 200);
        assert_eq!(server.dispatch("GET", "/readyz", &[]).status, 200);
        let command = serde_json::json!({
            "op":"create",
            "tenant":"t1",
            "sandbox":"s1",
            "spec": NodeSpec {
                image_ref:"/rootfs.ext4".into(),
                vcpu_count:1,
                memory_mib:256,
                hard_ttl_ms:None,
                lease_ttl_ms:None,
                renewal_window_ms:1_000,
                policy: SandboxPolicy::default(),
            },
            "idempotency_key":"create-1",
            "now_unix_ms":100,
        });
        let response = server.dispatch(
            "POST",
            "/v1/command",
            &serde_json::to_vec(&command).expect("json"),
        );
        assert_eq!(response.status, 200);
        let create_body: serde_json::Value =
            serde_json::from_slice(&response.body).expect("create json");
        let autopause = serde_json::json!({"now_unix_ms":100});
        let autopause_response = server.dispatch(
            "POST",
            "/v1/autopause/reconcile",
            &serde_json::to_vec(&autopause).expect("autopause json"),
        );
        assert_eq!(autopause_response.status, 200);
        let operation_id = create_body["operation_id"]
            .as_str()
            .expect("create operation id");
        assert_eq!(
            server
                .dispatch("GET", &format!("/v1/operation/{operation_id}"), &[])
                .status,
            200
        );
        assert_eq!(server.dispatch("GET", "/v1/state", &[]).status, 200);
        let poll = serde_json::json!({
            "node_id":"node-a",
            "capacity_cpu":4,
            "capacity_memory_mib":4096,
            "now_unix_ms":100,
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/node/poll",
                    &serde_json::to_vec(&poll).expect("json"),
                )
                .status,
            200
        );
        let renew = serde_json::json!({
            "op":"renew_lease",
            "tenant":"t1",
            "sandbox":"s1",
            "expected_revision":1,
            "extension_ms":500,
            "now_unix_ms":100,
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/command",
                    &serde_json::to_vec(&renew).expect("json"),
                )
                .status,
            200
        );
        let get = serde_json::json!({
            "op":"get",
            "tenant":"t1",
            "sandbox":"s1",
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/command",
                    &serde_json::to_vec(&get).expect("json"),
                )
                .status,
            200
        );
        let assign = serde_json::json!({
            "op":"assign",
            "tenant":"t1",
            "sandbox":"s1",
            "node_id":"node-a",
            "expected_revision":2,
            "idempotency_key":"assign-1",
        });
        assert_eq!(
            server
                .dispatch(
                    "POST",
                    "/v1/command",
                    &serde_json::to_vec(&assign).expect("json"),
                )
                .status,
            200
        );
        let pending = server.dispatch(
            "POST",
            "/v1/node/poll",
            &serde_json::to_vec(&poll).expect("json"),
        );
        assert_eq!(pending.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&pending.body).expect("poll json");
        assert_eq!(body["commands"].as_array().expect("commands").len(), 1);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn database_schema_parses_default_and_normalized_and_rejects_unknown() {
        assert_eq!(
            DatabaseSchema::parse(None).expect("default"),
            DatabaseSchema::Jsonb
        );
        assert_eq!(
            DatabaseSchema::parse(Some("  ")).expect("blank"),
            DatabaseSchema::Jsonb
        );
        assert_eq!(
            DatabaseSchema::parse(Some("jsonb")).expect("jsonb"),
            DatabaseSchema::Jsonb
        );
        assert_eq!(
            DatabaseSchema::parse(Some("NORMALIZED")).expect("normalized"),
            DatabaseSchema::Normalized
        );
        let err = DatabaseSchema::parse(Some("sqlite")).expect_err("invalid schema");
        assert!(err.contains("MABOX_DATABASE_SCHEMA"));
    }

    #[test]
    fn normalized_schema_selects_normalized_store_and_requires_dsn() {
        let server = ControlServer::from_configuration_with_schema(
            PathBuf::from("/tmp/mabox-test-state.json"),
            Some("postgres://mabox:secret@db.internal:5432/mabox?sslmode=verify-ca".into()),
            DatabaseSchema::Normalized,
            true,
            true,
            None,
        )
        .expect("normalized server");
        let debug = format!("{server:?}");
        assert!(debug.contains("NormalizedPostgresStore"));
        assert!(!debug.contains("secret"));

        let err = ControlServer::from_configuration_with_schema(
            PathBuf::from("/tmp/mabox-test-state.json"),
            None,
            DatabaseSchema::Normalized,
            false,
            false,
            None,
        )
        .expect_err("normalized without dsn must fail");
        assert!(err.contains("MABOX_DATABASE_DSN"));
    }
}
