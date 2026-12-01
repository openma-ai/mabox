//! Lock-free async `PostgreSQL` transactions for [`crate::NormalizedPostgresStore`].
//!
//! Every hot control-plane mutation runs as an optimistic MVCC transaction
//! using `deadpool-postgres` prepared statements (`prepare_cached`), conditional
//! SQL compare-and-swap (`WHERE ... AND revision = $expected`), and lock-free
//! `PostgreSQL` sequences (`mabox_control_seq`, `mabox_order_seq`,
//! `mabox_revision_seq`). No `FOR UPDATE`, `FOR SHARE`, advisory lock, or global
//! meta-row write is performed on the hot path.

use deadpool_postgres::{Client, Transaction};
use serde_json::{Value, json};
use tokio_postgres::types::Json;

use crate::normalized_postgres::{
    SELECT_OPERATION_COLS, SELECT_SANDBOX_COLS, autopause_due_at, backend_err, decode_exec_request,
    decode_exec_result, decode_operation, decode_sandbox, desired_state_to_str,
    operation_kind_to_str, operation_phase_to_str, sandbox_state_to_str, u64_to_i64,
};
use crate::{
    AuditEvent, ControlError, CreateRequest, DesiredState, ExecOperationRef, ExecRecord,
    ExecRequest, IdempotencyKey, LeaseRecord, NodeCommand, NodeCommandKind, NodeEvent,
    NodeExecRequest, NodeExecResult, NodeId, OperationKind, OperationPhase, OperationRef,
    PersistedOperation, PersistedSandbox, PersistedSpec, SandboxKey, SandboxPolicy, SandboxRecord,
    SandboxStateWire, StoreError, command_is_valid_for_state, requested_audit_action,
    transitioned_audit_action, unix_now_ms,
};

fn is_unique_violation(error: &tokio_postgres::Error, constraint: &str) -> bool {
    error
        .as_db_error()
        .is_some_and(|db| db.code().code() == "23505" && db.constraint() == Some(constraint))
}

fn is_sandbox_unique_violation(error: &tokio_postgres::Error) -> bool {
    is_unique_violation(error, "mabox_sandboxes_pkey")
        || is_unique_violation(error, "mabox_sandboxes_sandbox_id_key")
}

async fn bump_revision(tx: &Transaction<'_>) -> Result<(), StoreError> {
    let stmt = tx
        .prepare_cached("SELECT nextval('mabox_revision_seq')")
        .await
        .map_err(backend_err)?;
    tx.query_one(&stmt, &[]).await.map_err(backend_err)?;
    Ok(())
}

async fn next_seq_order_rev(tx: &Transaction<'_>) -> Result<(u64, i64), StoreError> {
    let stmt = tx
        .prepare_cached(
            "SELECT nextval('mabox_control_seq'), \
                    nextval('mabox_order_seq'), \
                    nextval('mabox_revision_seq')",
        )
        .await
        .map_err(backend_err)?;
    let row = tx.query_one(&stmt, &[]).await.map_err(backend_err)?;
    let seq = u64::try_from(row.try_get::<_, i64>(0).map_err(backend_err)?)
        .map_err(|_| StoreError::Backend("negative mabox_control_seq value".into()))?;
    let order: i64 = row.try_get(1).map_err(backend_err)?;
    Ok((seq, order))
}

async fn next_two_seqs_order_rev(tx: &Transaction<'_>) -> Result<(u64, u64, i64), StoreError> {
    let stmt = tx
        .prepare_cached(
            "SELECT nextval('mabox_control_seq'), \
                    nextval('mabox_control_seq'), \
                    nextval('mabox_order_seq'), \
                    nextval('mabox_revision_seq')",
        )
        .await
        .map_err(backend_err)?;
    let row = tx.query_one(&stmt, &[]).await.map_err(backend_err)?;
    let seq1 = u64::try_from(row.try_get::<_, i64>(0).map_err(backend_err)?)
        .map_err(|_| StoreError::Backend("negative mabox_control_seq value".into()))?;
    let seq2 = u64::try_from(row.try_get::<_, i64>(1).map_err(backend_err)?)
        .map_err(|_| StoreError::Backend("negative mabox_control_seq value".into()))?;
    let order: i64 = row.try_get(2).map_err(backend_err)?;
    Ok((seq1, seq2, order))
}

async fn next_seq_and_order(tx: &Transaction<'_>) -> Result<(u64, i64), StoreError> {
    let stmt = tx
        .prepare_cached("SELECT nextval('mabox_control_seq'), nextval('mabox_order_seq')")
        .await
        .map_err(backend_err)?;
    let row = tx.query_one(&stmt, &[]).await.map_err(backend_err)?;
    let seq = u64::try_from(row.try_get::<_, i64>(0).map_err(backend_err)?)
        .map_err(|_| StoreError::Backend("negative mabox_control_seq value".into()))?;
    let order: i64 = row.try_get(1).map_err(backend_err)?;
    Ok((seq, order))
}

async fn fetch_idempotency(
    tx: &Transaction<'_>,
    tenant: &str,
    key: &str,
) -> Result<Option<String>, StoreError> {
    let stmt = tx
        .prepare_cached(
            "SELECT operation_id FROM mabox_idempotency_keys \
             WHERE tenant_id = $1 AND idempotency_key = $2",
        )
        .await
        .map_err(backend_err)?;
    let row = tx
        .query_opt(&stmt, &[&tenant, &key])
        .await
        .map_err(backend_err)?;
    row.map(|row| row.try_get::<_, String>(0).map_err(backend_err))
        .transpose()
}

async fn fetch_sandbox(
    tx: &Transaction<'_>,
    key: &SandboxKey,
) -> Result<Option<PersistedSandbox>, StoreError> {
    let tenant = key.tenant.as_str();
    let sandbox = key.sandbox.as_str();
    let sql = format!(
        "SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes \
         WHERE tenant_id = $1 AND sandbox_id = $2"
    );
    let stmt = tx.prepare_cached(&sql).await.map_err(backend_err)?;
    let row = tx
        .query_opt(&stmt, &[&tenant, &sandbox])
        .await
        .map_err(backend_err)?;
    row.as_ref().map(|row| decode_sandbox(row, 0)).transpose()
}

async fn fetch_operation(
    tx: &Transaction<'_>,
    operation_id: &str,
) -> Result<Option<PersistedOperation>, StoreError> {
    let sql =
        format!("SELECT {SELECT_OPERATION_COLS} FROM mabox_operations WHERE operation_id = $1");
    let stmt = tx.prepare_cached(&sql).await.map_err(backend_err)?;
    let row = tx
        .query_opt(&stmt, &[&operation_id])
        .await
        .map_err(backend_err)?;
    row.as_ref().map(|row| decode_operation(row, 0)).transpose()
}

async fn current_sandbox_revision(
    tx: &Transaction<'_>,
    key: &SandboxKey,
) -> Result<Option<u64>, StoreError> {
    let tenant = key.tenant.as_str();
    let sandbox = key.sandbox.as_str();
    let stmt = tx
        .prepare_cached(
            "SELECT revision FROM mabox_sandboxes WHERE tenant_id = $1 AND sandbox_id = $2",
        )
        .await
        .map_err(backend_err)?;
    let row = tx
        .query_opt(&stmt, &[&tenant, &sandbox])
        .await
        .map_err(backend_err)?;
    row.map(|row| {
        let rev: i64 = row.try_get(0).map_err(backend_err)?;
        u64::try_from(rev).map_err(|_| StoreError::Backend("negative sandbox revision".into()))
    })
    .transpose()
}

async fn insert_sandbox_raw(
    tx: &Transaction<'_>,
    order: i64,
    sandbox: &PersistedSandbox,
) -> Result<(), ControlError> {
    let desired = desired_state_to_str(sandbox.desired);
    let observed = sandbox_state_to_str(sandbox.observed);
    let runtime_generation = u64_to_i64(sandbox.runtime_generation, "runtime_generation")?;
    let fence_token = u64_to_i64(sandbox.fence_token, "fence_token")?;
    let checkpoint = sandbox.checkpoint.as_ref().map(Json);
    let lease_expires = sandbox
        .lease
        .expires_at_unix_ms
        .map(|value| u64_to_i64(value, "lease.expires_at_unix_ms"))
        .transpose()?;
    let lease_hard = sandbox
        .lease
        .hard_deadline_unix_ms
        .map(|value| u64_to_i64(value, "lease.hard_deadline_unix_ms"))
        .transpose()?;
    let lease_renewal = u64_to_i64(sandbox.lease.renewal_window_ms, "lease.renewal_window_ms")?;
    let revision = u64_to_i64(sandbox.revision, "sandbox.revision")?;
    let autopause_enabled = sandbox.policy.autopause.enabled;
    let autopause_idle_ttl = u64_to_i64(
        sandbox.policy.autopause.idle_ttl_ms,
        "policy.autopause.idle_ttl_ms",
    )?;
    let autopause_grace = u64_to_i64(
        sandbox.policy.autopause.grace_period_ms,
        "policy.autopause.grace_period_ms",
    )?;
    let autopause_due = autopause_due_at(sandbox);
    let last_activity = u64_to_i64(sandbox.last_activity_unix_ms, "last_activity_unix_ms")?;

    let stmt = tx
        .prepare_cached(
            "INSERT INTO mabox_sandboxes (\
                 tenant_id, sandbox_id, spec, desired, observed, runtime_generation, \
                 fence_token, assigned_node, checkpoint, lease_expires_at_unix_ms, \
                 lease_hard_deadline_unix_ms, lease_renewal_window_ms, revision, \
                 autopause_enabled, autopause_idle_ttl_ms, autopause_grace_period_ms, \
                 autopause_due_at_unix_ms, policy, last_activity_unix_ms, insert_order\
             ) VALUES (\
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, \
                 $11, $12, $13, $14, $15, $16, $17, $18, $19, $20\
             )",
        )
        .await
        .map_err(backend_err)?;

    tx.execute(
        &stmt,
        &[
            &sandbox.tenant,
            &sandbox.sandbox,
            &Json(&sandbox.spec),
            &desired,
            &observed,
            &runtime_generation,
            &fence_token,
            &sandbox.assigned_node,
            &checkpoint,
            &lease_expires,
            &lease_hard,
            &lease_renewal,
            &revision,
            &autopause_enabled,
            &autopause_idle_ttl,
            &autopause_grace,
            &autopause_due,
            &Json(&sandbox.policy),
            &last_activity,
            &order,
        ],
    )
    .await
    .map_err(|error| {
        if is_sandbox_unique_violation(&error) {
            ControlError::AlreadyExists(
                SandboxKey::new(
                    sandbox.tenant.clone(),
                    mabox_core::SandboxId::new(sandbox.sandbox.clone())
                        .expect("validated sandbox id"),
                )
                .expect("validated sandbox key"),
            )
        } else {
            ControlError::Store(backend_err(error))
        }
    })?;
    Ok(())
}

async fn insert_operation(
    tx: &Transaction<'_>,
    order: i64,
    operation: &PersistedOperation,
) -> Result<(), StoreError> {
    let kind = operation_kind_to_str(operation.kind);
    let phase = operation_phase_to_str(operation.phase);
    let generation = u64_to_i64(operation.generation, "operation.generation")?;
    let fence_token = u64_to_i64(operation.fence_token, "operation.fence_token")?;
    let command = operation.command.as_ref().map(Json);
    let stmt = tx
        .prepare_cached(
            "INSERT INTO mabox_operations (\
                 operation_id, kind, tenant_id, sandbox_id, phase, \
                 generation, fence_token, command, error, insert_order\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .await
        .map_err(backend_err)?;
    tx.execute(
        &stmt,
        &[
            &operation.id,
            &kind,
            &operation.tenant,
            &operation.sandbox,
            &phase,
            &generation,
            &fence_token,
            &command,
            &operation.error,
            &order,
        ],
    )
    .await
    .map_err(backend_err)?;
    Ok(())
}

async fn insert_audit_event(
    tx: &Transaction<'_>,
    order: i64,
    event: &AuditEvent,
) -> Result<(), StoreError> {
    let at_unix_ms = u64_to_i64(event.at_unix_ms, "audit_event.at_unix_ms")?;
    let stmt = tx
        .prepare_cached(
            "INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .await
        .map_err(backend_err)?;
    tx.execute(
        &stmt,
        &[
            &event.event_id,
            &at_unix_ms,
            &event.tenant,
            &event.sandbox,
            &event.action,
            &event.actor,
            &event.operation_id,
            &event.details,
            &order,
        ],
    )
    .await
    .map_err(backend_err)?;
    Ok(())
}

async fn insert_idempotency(
    tx: &Transaction<'_>,
    tenant: &str,
    key: &str,
    operation_id: &str,
    order: i64,
) -> Result<bool, StoreError> {
    let stmt = tx
        .prepare_cached(
            "INSERT INTO mabox_idempotency_keys (\
                 tenant_id, idempotency_key, operation_id, insert_order\
             ) VALUES ($1, $2, $3, $4)",
        )
        .await
        .map_err(backend_err)?;
    match tx
        .execute(&stmt, &[&tenant, &key, &operation_id, &order])
        .await
    {
        Ok(_) => Ok(true),
        Err(error) if is_unique_violation(&error, "mabox_idempotency_keys_pkey") => Ok(false),
        Err(error) => Err(backend_err(error)),
    }
}

fn make_op_requested_audit(seq: u64, operation: &PersistedOperation) -> AuditEvent {
    AuditEvent {
        event_id: format!("audit-{seq}"),
        at_unix_ms: unix_now_ms(),
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: requested_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase}),
    }
}

fn make_op_transitioned_audit(seq: u64, operation: &PersistedOperation) -> AuditEvent {
    AuditEvent {
        event_id: format!("audit-{seq}"),
        at_unix_ms: unix_now_ms(),
        tenant: operation.tenant.clone(),
        sandbox: operation.sandbox.clone(),
        action: transitioned_audit_action(operation.kind),
        actor: "control-plane".into(),
        operation_id: Some(operation.id.clone()),
        details: json!({"phase": operation.phase, "error": operation.error}),
    }
}

fn build_replay_op_ref(
    operation: &PersistedOperation,
    sandbox: &PersistedSandbox,
) -> Result<OperationRef, ControlError> {
    Ok(OperationRef {
        operation_id: operation.id.clone(),
        sandbox: sandbox.to_public()?,
        operation: operation.to_public()?,
        command: operation.command.as_ref().map(|kind| NodeCommand {
            operation_id: operation.id.clone(),
            sandbox: sandbox.sandbox.clone(),
            generation: operation.generation,
            fence_token: operation.fence_token,
            kind: kind.clone(),
        }),
        replayed: true,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn op_record_audit(
    client: &mut Client,
    tenant: &str,
    sandbox: &str,
    action: &str,
    actor: &str,
    at_unix_ms: u64,
    operation_id: Option<&str>,
    details: &Value,
) -> Result<AuditEvent, ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let (seq, order) = next_seq_order_rev(&tx).await?;
    let event = AuditEvent {
        event_id: format!("audit-{seq}"),
        at_unix_ms,
        tenant: tenant.to_owned(),
        sandbox: sandbox.to_owned(),
        action: action.to_owned(),
        actor: actor.to_owned(),
        operation_id: operation_id.map(str::to_owned),
        details: details.clone(),
    };
    insert_audit_event(&tx, order, &event).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(event)
}

pub(crate) async fn op_heartbeat(
    client: &mut Client,
    node: &NodeId,
    capacity_cpu: u32,
    capacity_memory_mib: u64,
    now_unix_ms: u64,
) -> Result<(), ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let heartbeat = u64_to_i64(now_unix_ms, "node.last_heartbeat_unix_ms")?;
    let cpu = i64::from(capacity_cpu);
    let mem = u64_to_i64(capacity_memory_mib, "node.capacity_memory_mib")?;
    let node_id = node.0.as_str();
    let stmt = tx
        .prepare_cached(
            "INSERT INTO mabox_nodes (\
                 node_id, last_heartbeat_unix_ms, capacity_cpu, capacity_memory_mib, insert_order\
             ) VALUES ($1, $2, $3, $4, nextval('mabox_order_seq')) \
             ON CONFLICT (node_id) DO UPDATE SET \
                 last_heartbeat_unix_ms = EXCLUDED.last_heartbeat_unix_ms, \
                 capacity_cpu = EXCLUDED.capacity_cpu, \
                 capacity_memory_mib = EXCLUDED.capacity_memory_mib",
        )
        .await
        .map_err(backend_err)?;
    tx.execute(&stmt, &[&node_id, &heartbeat, &cpu, &mem])
        .await
        .map_err(backend_err)?;
    bump_revision(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(())
}

pub(crate) async fn op_renew_lease(
    client: &mut Client,
    key: &SandboxKey,
    expected_revision: u64,
    extension_ms: u64,
    now_unix_ms: u64,
) -> Result<SandboxRecord, ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let mut sandbox = fetch_sandbox(&tx, key)
        .await?
        .ok_or_else(|| ControlError::NotFound(key.clone()))?;
    if sandbox.revision != expected_revision {
        return Err(ControlError::RevisionConflict {
            expected: expected_revision,
            actual: sandbox.revision,
        });
    }
    sandbox.lease.renew(extension_ms, now_unix_ms)?;
    sandbox.last_activity_unix_ms = now_unix_ms;
    sandbox.revision = sandbox.revision.saturating_add(1);
    let public = sandbox.to_public()?;

    let lease_expires = sandbox
        .lease
        .expires_at_unix_ms
        .map(|value| u64_to_i64(value, "lease.expires_at_unix_ms"))
        .transpose()?;
    let last_activity = u64_to_i64(sandbox.last_activity_unix_ms, "last_activity_unix_ms")?;
    let autopause_due = autopause_due_at(&sandbox);
    let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let stmt = tx
        .prepare_cached(
            "UPDATE mabox_sandboxes \
             SET lease_expires_at_unix_ms = $3, \
                 last_activity_unix_ms = $4, \
                 autopause_due_at_unix_ms = $5, \
                 revision = revision + 1 \
             WHERE tenant_id = $1 AND sandbox_id = $2 AND revision = $6",
        )
        .await
        .map_err(backend_err)?;
    let updated = tx
        .execute(
            &stmt,
            &[
                &tenant,
                &sandbox_id,
                &lease_expires,
                &last_activity,
                &autopause_due,
                &expected_i64,
            ],
        )
        .await
        .map_err(backend_err)?;
    if updated == 0 {
        let actual = current_sandbox_revision(&tx, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        return Err(ControlError::RevisionConflict {
            expected: expected_revision,
            actual,
        });
    }
    bump_revision(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(public)
}

pub(crate) async fn op_create_with_policy(
    client: &mut Client,
    request: &CreateRequest,
    policy: &SandboxPolicy,
) -> Result<OperationRef, ControlError> {
    for _attempt in 0..2 {
        let tx = client.transaction().await.map_err(backend_err)?;
        if let Some(op_id) =
            fetch_idempotency(&tx, &request.key.tenant, &request.idempotency_key.0).await?
        {
            let operation = fetch_operation(&tx, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no operation".into())
            })?;
            let sandbox = fetch_sandbox(&tx, &request.key).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no sandbox".into())
            })?;
            if sandbox.spec != PersistedSpec::from_spec(&request.spec) || sandbox.policy != *policy
            {
                return Err(ControlError::IdempotencyConflict);
            }
            let op_ref = build_replay_op_ref(&operation, &sandbox)?;
            bump_revision(&tx).await?;
            tx.commit().await.map_err(backend_err)?;
            return Ok(op_ref);
        }

        let sandbox_name = request.key.sandbox.as_str();
        let exists_stmt = tx
            .prepare_cached("SELECT 1 FROM mabox_sandboxes WHERE sandbox_id = $1")
            .await
            .map_err(backend_err)?;
        if tx
            .query_opt(&exists_stmt, &[&sandbox_name])
            .await
            .map_err(backend_err)?
            .is_some()
        {
            return Err(ControlError::AlreadyExists(request.key.clone()));
        }

        let sandbox = PersistedSandbox::new(
            &request.key,
            &request.spec,
            request.now_unix_ms,
            policy.clone(),
        );
        let public_sandbox = sandbox.to_public()?;
        let (op_seq, audit_seq, order) = next_two_seqs_order_rev(&tx).await?;
        let operation_id = format!("op-{op_seq}");
        let operation = PersistedOperation {
            id: operation_id.clone(),
            kind: OperationKind::Create,
            tenant: request.key.tenant.clone(),
            sandbox: sandbox_name.to_owned(),
            phase: OperationPhase::Pending,
            generation: sandbox.runtime_generation,
            fence_token: sandbox.fence_token,
            command: None,
            error: None,
        };
        let public_operation = operation.to_public()?;
        let audit = make_op_requested_audit(audit_seq, &operation);

        if !insert_idempotency(
            &tx,
            &request.key.tenant,
            &request.idempotency_key.0,
            &operation_id,
            order,
        )
        .await?
        {
            drop(tx);
            continue;
        }
        insert_sandbox_raw(&tx, order, &sandbox).await?;
        insert_operation(&tx, order, &operation).await?;
        insert_audit_event(&tx, order, &audit).await?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(OperationRef {
            operation_id,
            sandbox: public_sandbox,
            operation: public_operation,
            command: None,
            replayed: false,
        });
    }
    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_assign_node(
    client: &mut Client,
    key: &SandboxKey,
    node: &NodeId,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
) -> Result<NodeCommand, ControlError> {
    for _attempt in 0..2 {
        let tx = client.transaction().await.map_err(backend_err)?;
        if let Some(op_id) = fetch_idempotency(&tx, &key.tenant, &idempotency_key.0).await? {
            let operation = fetch_operation(&tx, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no operation".into())
            })?;
            if !matches!(
                operation.kind,
                OperationKind::Start | OperationKind::Restore
            ) {
                return Err(ControlError::IdempotencyConflict);
            }
            let command_kind = operation.command.clone().ok_or_else(|| {
                ControlError::InvalidNodeState("assignment operation has no command".into())
            })?;
            bump_revision(&tx).await?;
            tx.commit().await.map_err(backend_err)?;
            return Ok(NodeCommand {
                operation_id: operation.id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation: operation.generation,
                fence_token: operation.fence_token,
                kind: command_kind,
            });
        }

        let node_id = node.0.as_str();
        let node_stmt = tx
            .prepare_cached("SELECT 1 FROM mabox_nodes WHERE node_id = $1")
            .await
            .map_err(backend_err)?;
        if tx
            .query_opt(&node_stmt, &[&node_id])
            .await
            .map_err(backend_err)?
            .is_none()
        {
            return Err(ControlError::NodeNotFound(node.clone()));
        }

        let mut sandbox = fetch_sandbox(&tx, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        if sandbox.revision != expected_revision {
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual: sandbox.revision,
            });
        }

        sandbox.assigned_node = Some(node.0.clone());
        sandbox.observed = SandboxStateWire::Creating;
        sandbox.fence_token = sandbox.fence_token.saturating_add(1);
        sandbox.revision = sandbox.revision.saturating_add(1);
        let (operation_kind, command_kind) = sandbox.checkpoint.as_ref().map_or(
            (OperationKind::Start, NodeCommandKind::Start),
            |checkpoint| {
                (
                    OperationKind::Restore,
                    NodeCommandKind::Restore {
                        checkpoint: checkpoint.clone(),
                    },
                )
            },
        );
        let generation = sandbox.runtime_generation;
        let fence_token = sandbox.fence_token;
        let (op_seq, audit_seq, order) = next_two_seqs_order_rev(&tx).await?;
        let operation_id = format!("op-{op_seq}");
        let operation = PersistedOperation {
            id: operation_id.clone(),
            kind: operation_kind,
            tenant: key.tenant.clone(),
            sandbox: key.sandbox.as_str().to_owned(),
            phase: OperationPhase::Running,
            generation,
            fence_token,
            command: Some(command_kind.clone()),
            error: None,
        };
        let audit = make_op_requested_audit(audit_seq, &operation);

        if !insert_idempotency(&tx, &key.tenant, &idempotency_key.0, &operation_id, order).await? {
            drop(tx);
            continue;
        }

        let fence_i64 = u64_to_i64(fence_token, "fence_token")?;
        let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
        let observed = sandbox_state_to_str(sandbox.observed);
        let autopause_due = autopause_due_at(&sandbox);
        let tenant = key.tenant.as_str();
        let sandbox_id = key.sandbox.as_str();
        let update_stmt = tx
            .prepare_cached(
                "UPDATE mabox_sandboxes \
                 SET assigned_node = $3, observed = $4, fence_token = $5, \
                     revision = revision + 1, autopause_due_at_unix_ms = $6 \
                 WHERE tenant_id = $1 AND sandbox_id = $2 AND revision = $7",
            )
            .await
            .map_err(backend_err)?;
        let updated = tx
            .execute(
                &update_stmt,
                &[
                    &tenant,
                    &sandbox_id,
                    &sandbox.assigned_node,
                    &observed,
                    &fence_i64,
                    &autopause_due,
                    &expected_i64,
                ],
            )
            .await
            .map_err(backend_err)?;
        if updated == 0 {
            let actual = current_sandbox_revision(&tx, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual,
            });
        }
        insert_operation(&tx, order, &operation).await?;
        insert_audit_event(&tx, order, &audit).await?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(NodeCommand {
            operation_id,
            sandbox: key.sandbox.as_str().to_owned(),
            generation,
            fence_token,
            kind: command_kind,
        });
    }
    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_request_node_command(
    client: &mut Client,
    key: &SandboxKey,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    kind: OperationKind,
    desired: DesiredState,
    command_kind: &NodeCommandKind,
) -> Result<OperationRef, ControlError> {
    for _attempt in 0..2 {
        let tx = client.transaction().await.map_err(backend_err)?;
        if let Some(op_id) = fetch_idempotency(&tx, &key.tenant, &idempotency_key.0).await? {
            let operation = fetch_operation(&tx, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no operation".into())
            })?;
            if operation.kind != kind {
                return Err(ControlError::IdempotencyConflict);
            }
            let sandbox = fetch_sandbox(&tx, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let op_ref = build_replay_op_ref(&operation, &sandbox)?;
            bump_revision(&tx).await?;
            tx.commit().await.map_err(backend_err)?;
            return Ok(op_ref);
        }

        let mut sandbox = fetch_sandbox(&tx, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        if sandbox.revision != expected_revision {
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual: sandbox.revision,
            });
        }
        if !command_is_valid_for_state(command_kind, sandbox.observed) {
            return Err(ControlError::InvalidNodeState(
                "requested node operation is incompatible with observed sandbox state".into(),
            ));
        }
        if sandbox.assigned_node.is_none() {
            return Err(ControlError::InvalidNodeState(
                "sandbox has not been assigned to a node".into(),
            ));
        }
        sandbox.desired = desired;
        sandbox.revision = sandbox.revision.saturating_add(1);
        let public_sandbox = sandbox.to_public()?;
        let generation = sandbox.runtime_generation;
        let fence_token = sandbox.fence_token;

        let (op_seq, audit_seq, order) = next_two_seqs_order_rev(&tx).await?;
        let operation_id = format!("op-{op_seq}");
        let operation = PersistedOperation {
            id: operation_id.clone(),
            kind,
            tenant: key.tenant.clone(),
            sandbox: sandbox.sandbox.clone(),
            phase: OperationPhase::Running,
            generation,
            fence_token,
            command: Some(command_kind.clone()),
            error: None,
        };
        let public_operation = operation.to_public()?;
        let audit = make_op_requested_audit(audit_seq, &operation);

        if !insert_idempotency(&tx, &key.tenant, &idempotency_key.0, &operation_id, order).await? {
            drop(tx);
            continue;
        }

        let desired_str = desired_state_to_str(desired);
        let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
        let tenant = key.tenant.as_str();
        let sandbox_id = key.sandbox.as_str();
        let update_stmt = tx
            .prepare_cached(
                "UPDATE mabox_sandboxes SET desired = $3, revision = revision + 1 \
                 WHERE tenant_id = $1 AND sandbox_id = $2 AND revision = $4",
            )
            .await
            .map_err(backend_err)?;
        let updated = tx
            .execute(
                &update_stmt,
                &[&tenant, &sandbox_id, &desired_str, &expected_i64],
            )
            .await
            .map_err(backend_err)?;
        if updated == 0 {
            let actual = current_sandbox_revision(&tx, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual,
            });
        }
        insert_operation(&tx, order, &operation).await?;
        insert_audit_event(&tx, order, &audit).await?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(OperationRef {
            operation_id: operation_id.clone(),
            sandbox: public_sandbox,
            operation: public_operation,
            command: Some(NodeCommand {
                operation_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation,
                fence_token,
                kind: command_kind.clone(),
            }),
            replayed: false,
        });
    }
    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_apply_node_event(
    client: &mut Client,
    key: &SandboxKey,
    event: &NodeEvent,
) -> Result<SandboxRecord, ControlError> {
    if event.sandbox != key.sandbox.as_str() {
        return Err(ControlError::InvalidNodeState(
            "node event sandbox does not match the target".into(),
        ));
    }
    let tx = client.transaction().await.map_err(backend_err)?;
    let mut operation = fetch_operation(&tx, &event.operation_id)
        .await?
        .ok_or_else(|| {
            ControlError::InvalidNodeState("node event references an unknown operation".into())
        })?;
    if operation.tenant != key.tenant || operation.sandbox != key.sandbox.as_str() {
        return Err(ControlError::InvalidNodeState(
            "node event operation does not belong to the target".into(),
        ));
    }
    let mut sandbox = fetch_sandbox(&tx, key)
        .await?
        .ok_or_else(|| ControlError::NotFound(key.clone()))?;
    if sandbox.runtime_generation != event.generation || sandbox.fence_token != event.fence_token {
        return Err(ControlError::StaleFence {
            expected_generation: sandbox.runtime_generation,
            expected_fence: sandbox.fence_token,
        });
    }
    if operation.phase == OperationPhase::Succeeded || operation.phase == OperationPhase::Failed {
        let public = sandbox.to_public()?;
        bump_revision(&tx).await?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(public);
    }

    let previous_revision = sandbox.revision;
    sandbox.observed = event.observed;
    if event.checkpoint.is_some() {
        sandbox.checkpoint.clone_from(&event.checkpoint);
    }
    if event.observed == SandboxStateWire::Stopped && operation.kind == OperationKind::Destroy {
        sandbox.assigned_node = None;
    }
    sandbox.revision = sandbox.revision.saturating_add(1);
    let public = sandbox.to_public()?;

    operation.phase = if event.error.is_some() {
        OperationPhase::Failed
    } else {
        OperationPhase::Succeeded
    };
    operation.error.clone_from(&event.error);

    let phase_str = operation_phase_to_str(operation.phase);
    let op_stmt = tx
        .prepare_cached(
            "UPDATE mabox_operations SET phase = $2, error = $3 \
             WHERE operation_id = $1 AND phase NOT IN ('Succeeded', 'Failed')",
        )
        .await
        .map_err(backend_err)?;
    let op_updated = tx
        .execute(&op_stmt, &[&operation.id, &phase_str, &operation.error])
        .await
        .map_err(backend_err)?;
    if op_updated == 0 {
        let latest = fetch_sandbox(&tx, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        bump_revision(&tx).await?;
        tx.commit().await.map_err(backend_err)?;
        return latest.to_public();
    }

    let observed_str = sandbox_state_to_str(sandbox.observed);
    let checkpoint_json = sandbox.checkpoint.as_ref().map(Json);
    let autopause_due = autopause_due_at(&sandbox);
    let expected_gen = u64_to_i64(event.generation, "generation")?;
    let expected_fence = u64_to_i64(event.fence_token, "fence_token")?;
    let expected_rev = u64_to_i64(previous_revision, "revision")?;
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let sb_stmt = tx
        .prepare_cached(
            "UPDATE mabox_sandboxes \
             SET observed = $3, checkpoint = $4, assigned_node = $5, \
                 revision = revision + 1, autopause_due_at_unix_ms = $6 \
             WHERE tenant_id = $1 AND sandbox_id = $2 \
               AND runtime_generation = $7 AND fence_token = $8 AND revision = $9",
        )
        .await
        .map_err(backend_err)?;
    let sb_updated = tx
        .execute(
            &sb_stmt,
            &[
                &tenant,
                &sandbox_id,
                &observed_str,
                &checkpoint_json,
                &sandbox.assigned_node,
                &autopause_due,
                &expected_gen,
                &expected_fence,
                &expected_rev,
            ],
        )
        .await
        .map_err(backend_err)?;
    if sb_updated == 0 {
        let latest = fetch_sandbox(&tx, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        if latest.runtime_generation != event.generation || latest.fence_token != event.fence_token
        {
            return Err(ControlError::StaleFence {
                expected_generation: latest.runtime_generation,
                expected_fence: latest.fence_token,
            });
        }
        return Err(ControlError::Store(StoreError::Conflict));
    }

    let (audit_seq, order) = next_seq_order_rev(&tx).await?;
    let audit = make_op_transitioned_audit(audit_seq, &operation);
    insert_audit_event(&tx, order, &audit).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(public)
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_exec(
    client: &mut Client,
    key: &SandboxKey,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    request: &ExecRequest,
) -> Result<ExecOperationRef, ControlError> {
    for _attempt in 0..2 {
        let tx = client.transaction().await.map_err(backend_err)?;
        if let Some(op_id) = fetch_idempotency(&tx, &key.tenant, &idempotency_key.0).await? {
            let operation = fetch_operation(&tx, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("exec idempotency record has no operation".into())
            })?;
            if operation.kind != OperationKind::Exec {
                return Err(ControlError::IdempotencyConflict);
            }
            let sandbox = fetch_sandbox(&tx, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let req_stmt = tx
                .prepare_cached(
                    "SELECT operation_id, tenant_id, sandbox_id, request \
                     FROM mabox_exec_requests WHERE operation_id = $1",
                )
                .await
                .map_err(backend_err)?;
            let req_row = tx
                .query_opt(&req_stmt, &[&operation.id])
                .await
                .map_err(backend_err)?
                .ok_or_else(|| {
                    ControlError::InvalidNodeState("exec operation has no persisted request".into())
                })?;
            let persisted = decode_exec_request(&req_row, 0)?;
            let exec_ref = ExecOperationRef {
                operation_id: operation.id.clone(),
                sandbox: sandbox.to_public()?,
                operation: operation.to_public()?,
                request: NodeExecRequest {
                    operation_id: operation.id.clone(),
                    sandbox: sandbox.sandbox.clone(),
                    generation: operation.generation,
                    fence_token: operation.fence_token,
                    request: persisted.request,
                },
                replayed: true,
            };
            bump_revision(&tx).await?;
            tx.commit().await.map_err(backend_err)?;
            return Ok(exec_ref);
        }

        let mut sandbox = fetch_sandbox(&tx, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        if sandbox.revision != expected_revision {
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual: sandbox.revision,
            });
        }
        if sandbox.observed != SandboxStateWire::Running {
            return Err(ControlError::InvalidNodeState(
                "exec requires a running sandbox".into(),
            ));
        }
        if sandbox.assigned_node.is_none() {
            return Err(ControlError::InvalidNodeState(
                "sandbox has not been assigned to a node".into(),
            ));
        }

        let generation = sandbox.runtime_generation;
        let fence_token = sandbox.fence_token;
        sandbox.last_activity_unix_ms = unix_now_ms();
        sandbox.revision = sandbox.revision.saturating_add(1);
        let public_sandbox = sandbox.to_public()?;

        let (op_seq, audit_seq, order) = next_two_seqs_order_rev(&tx).await?;
        let operation_id = format!("op-{op_seq}");
        let operation = PersistedOperation {
            id: operation_id.clone(),
            kind: OperationKind::Exec,
            tenant: key.tenant.clone(),
            sandbox: key.sandbox.as_str().to_owned(),
            phase: OperationPhase::Running,
            generation,
            fence_token,
            command: None,
            error: None,
        };
        let public_operation = operation.to_public()?;
        let audit = make_op_requested_audit(audit_seq, &operation);

        if !insert_idempotency(&tx, &key.tenant, &idempotency_key.0, &operation_id, order).await? {
            drop(tx);
            continue;
        }

        let last_activity = u64_to_i64(sandbox.last_activity_unix_ms, "last_activity_unix_ms")?;
        let autopause_due = autopause_due_at(&sandbox);
        let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
        let tenant = key.tenant.as_str();
        let sandbox_id = key.sandbox.as_str();
        let update_stmt = tx
            .prepare_cached(
                "UPDATE mabox_sandboxes \
                 SET last_activity_unix_ms = $3, autopause_due_at_unix_ms = $4, \
                     revision = revision + 1 \
                 WHERE tenant_id = $1 AND sandbox_id = $2 \
                   AND revision = $5 AND observed = 'Running'",
            )
            .await
            .map_err(backend_err)?;
        let updated = tx
            .execute(
                &update_stmt,
                &[
                    &tenant,
                    &sandbox_id,
                    &last_activity,
                    &autopause_due,
                    &expected_i64,
                ],
            )
            .await
            .map_err(backend_err)?;
        if updated == 0 {
            let actual = current_sandbox_revision(&tx, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual,
            });
        }
        insert_operation(&tx, order, &operation).await?;
        let req_stmt = tx
            .prepare_cached(
                "INSERT INTO mabox_exec_requests (\
                     operation_id, tenant_id, sandbox_id, request, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5)",
            )
            .await
            .map_err(backend_err)?;
        tx.execute(
            &req_stmt,
            &[&operation_id, &tenant, &sandbox_id, &Json(request), &order],
        )
        .await
        .map_err(backend_err)?;
        insert_audit_event(&tx, order, &audit).await?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(ExecOperationRef {
            operation_id: operation_id.clone(),
            sandbox: public_sandbox,
            operation: public_operation,
            request: NodeExecRequest {
                operation_id,
                sandbox: key.sandbox.as_str().to_owned(),
                generation,
                fence_token,
                request: request.clone(),
            },
            replayed: false,
        });
    }
    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_apply_node_exec_result(
    client: &mut Client,
    key: &SandboxKey,
    result: &NodeExecResult,
) -> Result<ExecRecord, ControlError> {
    if result.sandbox != key.sandbox.as_str() {
        return Err(ControlError::InvalidNodeState(
            "exec result sandbox does not match the target".into(),
        ));
    }
    let tx = client.transaction().await.map_err(backend_err)?;
    let mut operation = fetch_operation(&tx, &result.operation_id)
        .await?
        .ok_or_else(|| {
            ControlError::InvalidNodeState("exec result references an unknown operation".into())
        })?;
    if operation.kind != OperationKind::Exec
        || operation.tenant != key.tenant
        || operation.sandbox != key.sandbox.as_str()
    {
        return Err(ControlError::InvalidNodeState(
            "exec result operation does not belong to the target".into(),
        ));
    }
    if operation.generation != result.generation || operation.fence_token != result.fence_token {
        return Err(ControlError::StaleFence {
            expected_generation: operation.generation,
            expected_fence: operation.fence_token,
        });
    }

    let select_existing_stmt = tx
        .prepare_cached(
            "SELECT operation_id, request_id, stdout, stderr, exit_code, error \
             FROM mabox_exec_results WHERE operation_id = $1",
        )
        .await
        .map_err(backend_err)?;
    if let Some(row) = tx
        .query_opt(&select_existing_stmt, &[&result.operation_id])
        .await
        .map_err(backend_err)?
    {
        let persisted = decode_exec_result(&row, 0)?;
        bump_revision(&tx).await?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(ExecRecord {
            operation_id: persisted.operation_id,
            request_id: persisted.request_id,
            stdout: persisted.stdout,
            stderr: persisted.stderr,
            exit_code: persisted.exit_code,
            error: persisted.error,
        });
    }

    let exit_code = if result.error.is_some() {
        None
    } else {
        Some(result.exit_code)
    };
    let public = ExecRecord {
        operation_id: result.operation_id.clone(),
        request_id: result.request_id,
        stdout: result.stdout.clone(),
        stderr: result.stderr.clone(),
        exit_code,
        error: result.error.clone(),
    };
    operation.phase = if public.error.is_some() {
        OperationPhase::Failed
    } else {
        OperationPhase::Succeeded
    };
    operation.error.clone_from(&public.error);

    let (audit_seq, order) = next_seq_order_rev(&tx).await?;
    let req_id = u64_to_i64(result.request_id, "exec_result.request_id")?;
    let stdout = result.stdout.as_slice();
    let stderr = result.stderr.as_slice();
    let insert_stmt = tx
        .prepare_cached(
            "INSERT INTO mabox_exec_results (\
                 operation_id, request_id, stdout, stderr, exit_code, error, insert_order\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (operation_id) DO NOTHING",
        )
        .await
        .map_err(backend_err)?;
    let inserted = tx
        .execute(
            &insert_stmt,
            &[
                &result.operation_id,
                &req_id,
                &stdout,
                &stderr,
                &exit_code,
                &result.error,
                &order,
            ],
        )
        .await
        .map_err(backend_err)?;
    if inserted == 0 {
        let row = tx
            .query_one(&select_existing_stmt, &[&result.operation_id])
            .await
            .map_err(backend_err)?;
        let persisted = decode_exec_result(&row, 0)?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(ExecRecord {
            operation_id: persisted.operation_id,
            request_id: persisted.request_id,
            stdout: persisted.stdout,
            stderr: persisted.stderr,
            exit_code: persisted.exit_code,
            error: persisted.error,
        });
    }

    let phase_str = operation_phase_to_str(operation.phase);
    let op_stmt = tx
        .prepare_cached(
            "UPDATE mabox_operations SET phase = $2, error = $3 WHERE operation_id = $1",
        )
        .await
        .map_err(backend_err)?;
    tx.execute(&op_stmt, &[&operation.id, &phase_str, &operation.error])
        .await
        .map_err(backend_err)?;
    let audit = make_op_transitioned_audit(audit_seq, &operation);
    insert_audit_event(&tx, order, &audit).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(public)
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_fork(
    client: &mut Client,
    source: &SandboxKey,
    child: &SandboxKey,
    idempotency_key: &IdempotencyKey,
    now_unix_ms: u64,
) -> Result<OperationRef, ControlError> {
    for _attempt in 0..2 {
        let tx = client.transaction().await.map_err(backend_err)?;
        if let Some(op_id) = fetch_idempotency(&tx, &child.tenant, &idempotency_key.0).await? {
            let operation = fetch_operation(&tx, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("fork idempotency record has no operation".into())
            })?;
            let sandbox = fetch_sandbox(&tx, child).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("fork idempotency record has no sandbox".into())
            })?;
            let op_ref = build_replay_op_ref(&operation, &sandbox)?;
            bump_revision(&tx).await?;
            tx.commit().await.map_err(backend_err)?;
            return Ok(op_ref);
        }

        let child_name = child.sandbox.as_str();
        let exists_stmt = tx
            .prepare_cached("SELECT 1 FROM mabox_sandboxes WHERE sandbox_id = $1")
            .await
            .map_err(backend_err)?;
        if tx
            .query_opt(&exists_stmt, &[&child_name])
            .await
            .map_err(backend_err)?
            .is_some()
        {
            return Err(ControlError::AlreadyExists(child.clone()));
        }

        let source_record = fetch_sandbox(&tx, source)
            .await?
            .ok_or_else(|| ControlError::NotFound(source.clone()))?;
        let checkpoint = source_record
            .checkpoint
            .clone()
            .ok_or_else(|| ControlError::MissingCheckpoint(source.clone()))?;

        let mut child_record = source_record;
        child.tenant.clone_into(&mut child_record.tenant);
        child_name.clone_into(&mut child_record.sandbox);
        child_record.observed = SandboxStateWire::Creating;
        child_record.desired = DesiredState::Running;
        child_record.runtime_generation = child_record.runtime_generation.saturating_add(1);
        child_record.fence_token = 0;
        child_record.assigned_node = None;
        child_record.revision = 1;
        child_record.checkpoint = Some(checkpoint);
        child_record.lease = LeaseRecord::from_spec(&child_record.spec.to_spec()?, now_unix_ms);
        child_record.last_activity_unix_ms = now_unix_ms;
        let public_sandbox = child_record.to_public()?;

        let (op_seq, audit_seq, order) = next_two_seqs_order_rev(&tx).await?;
        let operation_id = format!("op-{op_seq}");
        let operation = PersistedOperation {
            id: operation_id.clone(),
            kind: OperationKind::Fork,
            tenant: child.tenant.clone(),
            sandbox: child_name.to_owned(),
            phase: OperationPhase::Succeeded,
            generation: child_record.runtime_generation,
            fence_token: 0,
            command: None,
            error: None,
        };
        let public_operation = operation.to_public()?;
        let audit = make_op_requested_audit(audit_seq, &operation);

        if !insert_idempotency(&tx, &child.tenant, &idempotency_key.0, &operation_id, order).await?
        {
            drop(tx);
            continue;
        }
        insert_sandbox_raw(&tx, order, &child_record).await?;
        insert_operation(&tx, order, &operation).await?;
        insert_audit_event(&tx, order, &audit).await?;
        tx.commit().await.map_err(backend_err)?;
        return Ok(OperationRef {
            operation_id,
            sandbox: public_sandbox,
            operation: public_operation,
            command: None,
            replayed: false,
        });
    }
    Err(ControlError::Store(StoreError::Conflict))
}

pub(crate) async fn op_reconcile_node_restart(
    client: &mut Client,
    node: &NodeId,
) -> Result<u64, ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let node_id = node.0.as_str();
    let sb_stmt = tx
        .prepare_cached(
            "UPDATE mabox_sandboxes \
             SET observed = 'Failed', desired = 'Stopped', assigned_node = NULL, \
                 runtime_generation = runtime_generation + 1, \
                 fence_token = fence_token + 1, \
                 revision = revision + 1, \
                 autopause_due_at_unix_ms = NULL \
             WHERE assigned_node = $1 AND observed NOT IN ('Stopped', 'Failed') \
             RETURNING tenant_id, sandbox_id",
        )
        .await
        .map_err(backend_err)?;
    let affected_rows = tx.query(&sb_stmt, &[&node_id]).await.map_err(backend_err)?;
    let affected = affected_rows.len() as u64;

    if !affected_rows.is_empty() {
        let affected_tenants = affected_rows
            .iter()
            .map(|row| row.try_get::<_, String>(0).map_err(backend_err))
            .collect::<Result<Vec<_>, _>>()?;
        let affected_sandboxes = affected_rows
            .iter()
            .map(|row| row.try_get::<_, String>(1).map_err(backend_err))
            .collect::<Result<Vec<_>, _>>()?;
        let err_msg = "node agent restarted before runtime reattach";
        let op_sql = format!(
            "WITH target_ops AS (\
                 SELECT o.operation_id, o.insert_order \
                 FROM mabox_operations o \
                 INNER JOIN unnest($1::text[], $2::text[]) AS t(tenant_id, sandbox_id) \
                     ON o.tenant_id = t.tenant_id AND o.sandbox_id = t.sandbox_id \
                 WHERE o.phase IN ('Pending', 'Running')\
             ), updated AS (\
                 UPDATE mabox_operations o \
                 SET phase = 'Failed', error = $3 \
                 FROM target_ops t \
                 WHERE o.operation_id = t.operation_id \
                 RETURNING o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.phase, \
                           o.generation, o.fence_token, o.command, o.error, o.insert_order\
             ) \
             SELECT {SELECT_OPERATION_COLS} FROM updated ORDER BY insert_order ASC"
        );
        let op_stmt = tx.prepare_cached(&op_sql).await.map_err(backend_err)?;
        let updated_ops = tx
            .query(
                &op_stmt,
                &[&affected_tenants, &affected_sandboxes, &err_msg],
            )
            .await
            .map_err(backend_err)?;
        for row in &updated_ops {
            let operation = decode_operation(row, 0)?;
            let (audit_seq, order) = next_seq_and_order(&tx).await?;
            let audit = make_op_transitioned_audit(audit_seq, &operation);
            insert_audit_event(&tx, order, &audit).await?;
        }
    }

    bump_revision(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(affected)
}
