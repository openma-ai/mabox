//! Lock-free 1-RTT async `PostgreSQL` mutations for [`crate::NormalizedPostgresStore`].
//!
//! Every hot control-plane mutation executes as a single atomic `PostgreSQL`
//! data-modifying CTE (`WITH ... AS MATERIALIZED (...) INSERT/UPDATE ... RETURNING ...`)
//! using `deadpool-postgres` prepared statements (`prepare_cached`), conditional
//! SQL compare-and-swap (`WHERE ... AND revision = $expected`), and lock-free
//! `PostgreSQL` sequences (`mabox_control_seq`, `mabox_order_seq`,
//! `mabox_revision_seq`).
//!
//! Running each mutation in a single SQL statement eliminates explicit
//! `BEGIN`/`COMMIT` round-trips and collapses multi-query flows (formerly 4-9
//! RTTs) to 1 RTT on the happy path while preserving atomic rollback on
//! constraint violation and exact `MemoryStore` parity. No `FOR UPDATE`,
//! `FOR SHARE`, advisory lock, or global meta-row write is performed on the
//! hot path.

use std::collections::HashSet;

use deadpool_postgres::Client;
use serde_json::{Value, json};
use tokio_postgres::types::Json;

use crate::normalized_postgres::{
    SELECT_OPERATION_COLS, SELECT_SANDBOX_COLS, autopause_due_at, backend_err, decode_exec_request,
    decode_exec_result, decode_operation, decode_sandbox, desired_state_to_str,
    operation_kind_to_str, operation_phase_to_str, sandbox_state_to_str, u64_to_i64,
};
use crate::{
    AuditEvent, CheckpointKind, CheckpointRecord, CheckpointRef, CheckpointStatus, ControlError,
    CreateRequest, DesiredState, ExecOperationRef, ExecRecord, ExecRequest, IdempotencyKey,
    LeaseRecord, NodeCommand, NodeCommandKind, NodeEvent, NodeExecRequest, NodeExecResult,
    NodeHeartbeatMetrics, NodeId, NodeRestartReconcileReport, Operation, OperationKind,
    OperationPhase, OperationRef, PersistedOperation, PersistedSandbox, PersistedSpec, PruneStats,
    SandboxKey, SandboxPolicy, SandboxRecord, SandboxStateWire, StoreError,
    command_is_valid_for_state, extract_live_disk_snapshot_metadata, is_assignable_sandbox_state,
    is_default_pool_id, map_node_event_fsm_error, requested_audit_action, unix_now_ms,
    validate_checkpoint_id, validate_checkpoint_metadata,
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

fn is_division_by_zero(error: &tokio_postgres::Error) -> bool {
    error
        .as_db_error()
        .is_some_and(|db| db.code().code() == "22012")
}

async fn bump_revision(client: &Client) -> Result<(), StoreError> {
    let stmt = client
        .prepare_cached("SELECT nextval('mabox_revision_seq')")
        .await
        .map_err(backend_err)?;
    client.query_one(&stmt, &[]).await.map_err(backend_err)?;
    Ok(())
}

async fn fetch_idempotency(
    client: &Client,
    tenant: &str,
    key: &str,
) -> Result<Option<String>, StoreError> {
    let stmt = client
        .prepare_cached(
            "SELECT operation_id FROM mabox_idempotency_keys \
             WHERE tenant_id = $1 AND idempotency_key = $2",
        )
        .await
        .map_err(backend_err)?;
    let row = client
        .query_opt(&stmt, &[&tenant, &key])
        .await
        .map_err(backend_err)?;
    row.map(|row| row.try_get::<_, String>(0).map_err(backend_err))
        .transpose()
}

async fn fetch_sandbox(
    client: &Client,
    key: &SandboxKey,
) -> Result<Option<PersistedSandbox>, StoreError> {
    let tenant = key.tenant.as_str();
    let sandbox = key.sandbox.as_str();
    let sql = format!(
        "SELECT {SELECT_SANDBOX_COLS} FROM mabox_sandboxes \
         WHERE tenant_id = $1 AND sandbox_id = $2"
    );
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    let row = client
        .query_opt(&stmt, &[&tenant, &sandbox])
        .await
        .map_err(backend_err)?;
    row.as_ref().map(|row| decode_sandbox(row, 0)).transpose()
}

async fn fetch_operation(
    client: &Client,
    operation_id: &str,
) -> Result<Option<PersistedOperation>, StoreError> {
    let sql =
        format!("SELECT {SELECT_OPERATION_COLS} FROM mabox_operations WHERE operation_id = $1");
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    let row = client
        .query_opt(&stmt, &[&operation_id])
        .await
        .map_err(backend_err)?;
    row.as_ref().map(|row| decode_operation(row, 0)).transpose()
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

fn allowed_observed_states(command: &NodeCommandKind) -> &'static [&'static str] {
    match command {
        NodeCommandKind::Pause
        | NodeCommandKind::Snapshot { .. }
        | NodeCommandKind::LiveDiskSnapshot { .. } => &["Running"],
        NodeCommandKind::Resume => &["Paused", "Dormant"],
        NodeCommandKind::Destroy => &["Running", "Paused", "Dormant", "Failed"],
        NodeCommandKind::Start | NodeCommandKind::Restore { .. } => &["Creating", "Dormant"],
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn op_record_audit(
    client: &Client,
    tenant: &str,
    sandbox: &str,
    action: &str,
    actor: &str,
    at_unix_ms: u64,
    operation_id: Option<&str>,
    details: &Value,
) -> Result<AuditEvent, ControlError> {
    let at_i64 = u64_to_i64(at_unix_ms, "audit_event.at_unix_ms")?;
    let stmt = client
        .prepare_cached(
            "WITH seqs AS MATERIALIZED (\
                 SELECT nextval('mabox_control_seq') AS seq, \
                        nextval('mabox_order_seq') AS ord, \
                        nextval('mabox_revision_seq') AS rev\
             ), ins AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || seqs.seq::text, $1, $2, $3, $4, $5, $6, $7, seqs.ord \
                 FROM seqs \
                 RETURNING event_id\
             ) \
             SELECT event_id FROM ins",
        )
        .await
        .map_err(backend_err)?;
    let row = client
        .query_one(
            &stmt,
            &[
                &at_i64,
                &tenant,
                &sandbox,
                &action,
                &actor,
                &operation_id,
                &details,
            ],
        )
        .await
        .map_err(backend_err)?;
    let event_id: String = row.try_get(0).map_err(backend_err)?;
    Ok(AuditEvent {
        event_id,
        at_unix_ms,
        tenant: tenant.to_owned(),
        sandbox: sandbox.to_owned(),
        action: action.to_owned(),
        actor: actor.to_owned(),
        operation_id: operation_id.map(str::to_owned),
        details: details.clone(),
    })
}

// Requires live PostgreSQL `deadpool_postgres::Client` (covered by fvdd-deep Postgres TCK).
#[cfg_attr(mutants, mutants::skip)]
#[allow(clippy::too_many_lines)]
pub(crate) async fn op_heartbeat(
    client: &Client,
    node: &NodeId,
    metrics: NodeHeartbeatMetrics,
    now_unix_ms: u64,
) -> Result<(), ControlError> {
    let heartbeat = u64_to_i64(now_unix_ms, "node.last_heartbeat_unix_ms")?;
    let role = metrics.role;
    let is_cache_only = role.is_cache_only();
    let cpu = i64::from(if is_cache_only {
        0
    } else {
        metrics.capacity_cpu
    });
    let mem = u64_to_i64(metrics.capacity_memory_mib, "node.capacity_memory_mib")?;
    let physical_cpu = i64::from(metrics.physical_cpu);
    let physical_mem = u64_to_i64(metrics.physical_memory_mib, "node.physical_memory_mib")?;
    let host_mem_pct = i16::from(metrics.host_memory_used_pct);
    let host_cpu_pct = i16::from(metrics.host_cpu_used_pct);
    let preempting = metrics.preempting;
    let pool = crate::normalize_pool_id(&metrics.pool);
    let availability_zone = crate::normalize_availability_zone(metrics.availability_zone);
    let node_role = role.as_str();
    let active_ingress = Json(&metrics.active_ingress_sandboxes);
    let normalized_cached = if is_cache_only {
        Vec::new()
    } else {
        crate::normalize_cached_artifacts(metrics.cached_artifacts)
    };
    let cached_artifacts = Json(&normalized_cached);
    let peer_advertise_addr =
        crate::normalize_peer_advertise_addr(metrics.peer_advertise_addr).unwrap_or_default();
    let mesh_advertise_addr =
        crate::normalize_mesh_advertise_addr(metrics.mesh_advertise_addr).unwrap_or_default();
    let release_id = metrics.release_id.as_str();
    let agent_version = metrics.agent_version.as_str();
    let supported_compat = Json(&metrics.supported_compat_classes);
    let reattach_capable = metrics.reattach_capable;
    let normalized_isolation = if metrics.isolation_classes.is_empty() {
        Vec::new()
    } else {
        crate::normalize_isolation_classes(metrics.isolation_classes)
    };
    let normalized_caps = if metrics.capabilities.is_empty() {
        Vec::new()
    } else {
        crate::normalize_runtime_capabilities(metrics.capabilities)
    };
    let isolation_classes = Json(&normalized_isolation);
    let capabilities = Json(&normalized_caps);
    let capacity_cpu_millicores = u64_to_i64(
        if is_cache_only {
            0
        } else {
            metrics.capacity_cpu_millicores
        },
        "node.capacity_cpu_millicores",
    )?;
    let capacity_gpus = i32::try_from(if is_cache_only {
        0
    } else {
        metrics.capacity_gpus
    })
    .unwrap_or(i32::MAX);
    let gpu_vram_mib = i32::try_from(metrics.gpu_vram_mib).unwrap_or(i32::MAX);
    let cuda_checkpoint_available = metrics.cuda_checkpoint_available;
    let host_zram = metrics.host_zram.as_ref().map(Json);
    let surplus_telemetry = metrics.surplus_telemetry.as_ref().map(Json);
    let attestation_public_key = metrics.attestation_public_key.as_ref().map(Json);
    let node_id = node.0.as_str();
    let stmt = client
        .prepare_cached(
            "WITH upserted AS (\
                 INSERT INTO mabox_nodes (\
                     node_id, last_heartbeat_unix_ms, capacity_cpu, \
                     capacity_memory_mib, physical_cpu, physical_memory_mib, \
                     host_memory_used_pct, host_cpu_used_pct, preempting, pool, active_ingress_sandboxes, \
                     cached_artifacts, release_id, agent_version, supported_compat_classes, reattach_capable, peer_advertise_addr, \
                     isolation_classes, capabilities, capacity_cpu_millicores, capacity_gpus, \
                     gpu_model, gpu_vram_mib, cuda_driver_version, gpu_arch, cuda_checkpoint_available, trusted_tenant_scope, \
                     availability_zone, node_role, host_zram, mesh_advertise_addr, attestation_public_key, surplus_telemetry, insert_order\
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, $33, nextval('mabox_order_seq')) \
                 ON CONFLICT (node_id) DO UPDATE SET \
                     last_heartbeat_unix_ms = EXCLUDED.last_heartbeat_unix_ms, \
                     capacity_cpu = EXCLUDED.capacity_cpu, \
                     capacity_memory_mib = EXCLUDED.capacity_memory_mib, \
                     physical_cpu = EXCLUDED.physical_cpu, \
                     physical_memory_mib = EXCLUDED.physical_memory_mib, \
                     host_memory_used_pct = EXCLUDED.host_memory_used_pct, \
                     host_cpu_used_pct = EXCLUDED.host_cpu_used_pct, \
                     preempting = EXCLUDED.preempting, \
                     pool = EXCLUDED.pool, \
                     active_ingress_sandboxes = EXCLUDED.active_ingress_sandboxes, \
                     cached_artifacts = EXCLUDED.cached_artifacts, \
                     release_id = CASE WHEN EXCLUDED.release_id <> '' THEN EXCLUDED.release_id ELSE mabox_nodes.release_id END, \
                     agent_version = CASE WHEN EXCLUDED.agent_version <> '' THEN EXCLUDED.agent_version ELSE mabox_nodes.agent_version END, \
                     supported_compat_classes = CASE WHEN jsonb_array_length(EXCLUDED.supported_compat_classes) > 0 THEN EXCLUDED.supported_compat_classes ELSE mabox_nodes.supported_compat_classes END, \
                     reattach_capable = EXCLUDED.reattach_capable, \
                     peer_advertise_addr = CASE WHEN EXCLUDED.peer_advertise_addr <> '' THEN EXCLUDED.peer_advertise_addr ELSE mabox_nodes.peer_advertise_addr END, \
                     isolation_classes = CASE WHEN jsonb_array_length(EXCLUDED.isolation_classes) > 0 THEN EXCLUDED.isolation_classes ELSE mabox_nodes.isolation_classes END, \
                     capabilities = CASE WHEN jsonb_array_length(EXCLUDED.capabilities) > 0 THEN EXCLUDED.capabilities ELSE mabox_nodes.capabilities END, \
                     capacity_cpu_millicores = EXCLUDED.capacity_cpu_millicores, \
                     capacity_gpus = EXCLUDED.capacity_gpus, \
                     gpu_model = EXCLUDED.gpu_model, \
                     gpu_vram_mib = EXCLUDED.gpu_vram_mib, \
                     cuda_driver_version = EXCLUDED.cuda_driver_version, \
                     gpu_arch = EXCLUDED.gpu_arch, \
                     cuda_checkpoint_available = EXCLUDED.cuda_checkpoint_available, \
                     trusted_tenant_scope = EXCLUDED.trusted_tenant_scope, \
                     availability_zone = COALESCE(EXCLUDED.availability_zone, mabox_nodes.availability_zone), \
                     node_role = EXCLUDED.node_role, \
                     host_zram = EXCLUDED.host_zram, \
                     mesh_advertise_addr = CASE WHEN EXCLUDED.mesh_advertise_addr <> '' THEN EXCLUDED.mesh_advertise_addr ELSE mabox_nodes.mesh_advertise_addr END, \
                     attestation_public_key = COALESCE(EXCLUDED.attestation_public_key, mabox_nodes.attestation_public_key), \
                     surplus_telemetry = EXCLUDED.surplus_telemetry \
                 RETURNING 1\
             ) \
             SELECT nextval('mabox_revision_seq') FROM upserted",
        )
        .await
        .map_err(backend_err)?;
    client
        .query_one(
            &stmt,
            &[
                &node_id,
                &heartbeat,
                &cpu,
                &mem,
                &physical_cpu,
                &physical_mem,
                &host_mem_pct,
                &host_cpu_pct,
                &preempting,
                &pool,
                &active_ingress,
                &cached_artifacts,
                &release_id,
                &agent_version,
                &supported_compat,
                &reattach_capable,
                &peer_advertise_addr,
                &isolation_classes,
                &capabilities,
                &capacity_cpu_millicores,
                &capacity_gpus,
                &metrics.gpu_model,
                &gpu_vram_mib,
                &metrics.cuda_driver_version,
                &metrics.gpu_arch,
                &cuda_checkpoint_available,
                &metrics.trusted_tenant_scope,
                &availability_zone,
                &node_role,
                &host_zram,
                &mesh_advertise_addr,
                &attestation_public_key,
                &surplus_telemetry,
            ],
        )
        .await
        .map_err(backend_err)?;
    if !metrics.recent_activity_sandboxes.is_empty() {
        let touch_stmt = client
            .prepare_cached(
                "UPDATE mabox_sandboxes \
                 SET last_activity_unix_ms = GREATEST(last_activity_unix_ms, $2::bigint), \
                     autopause_due_at_unix_ms = CASE \
                         WHEN NOT autopause_enabled THEN NULL \
                         WHEN (GREATEST(last_activity_unix_ms, $2::bigint)::numeric + autopause_idle_ttl_ms::numeric) > 9223372036854775807 THEN NULL \
                         ELSE GREATEST(last_activity_unix_ms, $2::bigint) + autopause_idle_ttl_ms \
                     END \
                 WHERE sandbox_id = ANY($1) \
                   AND assigned_node = $3 \
                   AND observed = 'Running' \
                   AND last_activity_unix_ms < $2::bigint",
            )
            .await
            .map_err(backend_err)?;
        client
            .execute(
                &touch_stmt,
                &[&metrics.recent_activity_sandboxes, &heartbeat, &node_id],
            )
            .await
            .map_err(backend_err)?;
    }
    Ok(())
}

pub(crate) async fn op_update_sandbox_network_policy(
    client: &Client,
    key: &SandboxKey,
    network: &crate::NetworkPolicy,
    now_unix_ms: u64,
) -> Result<SandboxRecord, ControlError> {
    crate::validate_network_policy(network)?;
    let now_i64 = u64_to_i64(now_unix_ms, "last_activity_unix_ms")?;
    let mut sandbox = fetch_sandbox(client, key)
        .await?
        .ok_or_else(|| ControlError::NotFound(key.clone()))?;
    if matches!(
        sandbox.observed,
        SandboxStateWire::Stopped | SandboxStateWire::Failed
    ) {
        return Err(ControlError::InvalidNodeState(format!(
            "cannot update network policy for terminal sandbox in state {:?}",
            sandbox.observed
        )));
    }
    let expected_i64 = u64_to_i64(sandbox.revision, "revision")?;
    sandbox.policy.network = network.clone();
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let sql = format!(
        "WITH updated AS (\
             UPDATE mabox_sandboxes \
             SET policy = $4, \
                 last_activity_unix_ms = $5::bigint, \
                 revision = revision + 1 \
             WHERE tenant_id = $1 \
               AND sandbox_id = $2 \
               AND revision = $3 \
               AND observed NOT IN ('Stopped', 'Failed') \
             RETURNING {SELECT_SANDBOX_COLS}\
         ) \
         SELECT {SELECT_SANDBOX_COLS}, nextval('mabox_revision_seq') FROM updated"
    );
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    if let Some(row) = client
        .query_opt(
            &stmt,
            &[
                &tenant,
                &sandbox_id,
                &expected_i64,
                &Json(&sandbox.policy),
                &now_i64,
            ],
        )
        .await
        .map_err(backend_err)?
    {
        return decode_sandbox(&row, 0)?.to_public();
    }
    let latest = fetch_sandbox(client, key)
        .await?
        .ok_or_else(|| ControlError::NotFound(key.clone()))?;
    if matches!(
        latest.observed,
        SandboxStateWire::Stopped | SandboxStateWire::Failed
    ) {
        return Err(ControlError::InvalidNodeState(format!(
            "cannot update network policy for terminal sandbox in state {:?}",
            latest.observed
        )));
    }
    Err(ControlError::RevisionConflict {
        expected: sandbox.revision,
        actual: latest.revision,
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_renew_lease(
    client: &Client,
    key: &SandboxKey,
    expected_revision: u64,
    extension_ms: u64,
    now_unix_ms: u64,
) -> Result<SandboxRecord, ControlError> {
    let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
    let now_i64 = u64_to_i64(now_unix_ms, "last_activity_unix_ms")?;
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();

    if let Ok(ext_i64) = i64::try_from(extension_ms) {
        let sql = format!(
            "WITH updated AS (\
                 UPDATE mabox_sandboxes \
                 SET lease_expires_at_unix_ms = CASE \
                         WHEN lease_hard_deadline_unix_ms IS NOT NULL THEN \
                             LEAST(\
                                 GREATEST(COALESCE(lease_expires_at_unix_ms, $5::bigint), $5::bigint)::numeric + $4::bigint::numeric, \
                                 lease_hard_deadline_unix_ms::numeric\
                             )::bigint \
                         ELSE \
                             GREATEST(COALESCE(lease_expires_at_unix_ms, $5::bigint), $5::bigint) + $4::bigint \
                     END, \
                     last_activity_unix_ms = $5::bigint, \
                     autopause_due_at_unix_ms = CASE \
                         WHEN NOT autopause_enabled THEN NULL \
                         WHEN ($5::bigint::numeric + autopause_idle_ttl_ms::numeric) > 9223372036854775807 THEN NULL \
                         ELSE $5::bigint + autopause_idle_ttl_ms \
                     END, \
                     revision = revision + 1 \
                 WHERE tenant_id = $1 \
                   AND sandbox_id = $2 \
                   AND revision = $3 \
                   AND observed NOT IN ('Stopped', 'Failed') \
                   AND (lease_hard_deadline_unix_ms IS NULL OR $5::bigint < lease_hard_deadline_unix_ms) \
                   AND (\
                       lease_hard_deadline_unix_ms IS NOT NULL \
                       OR (GREATEST(COALESCE(lease_expires_at_unix_ms, $5::bigint), $5::bigint)::numeric + $4::bigint::numeric) <= 9223372036854775807\
                   ) \
                 RETURNING {SELECT_SANDBOX_COLS}\
             ) \
             SELECT {SELECT_SANDBOX_COLS}, nextval('mabox_revision_seq') FROM updated"
        );
        let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
        if let Some(row) = client
            .query_opt(
                &stmt,
                &[&tenant, &sandbox_id, &expected_i64, &ext_i64, &now_i64],
            )
            .await
            .map_err(backend_err)?
        {
            return decode_sandbox(&row, 0)?.to_public();
        }
    }

    // Fallback: classify exact error (NotFound / RevisionConflict /
    // LeaseHardExpired / BIGINT overflow) or complete extreme u64 extensions
    // clamped by a hard deadline.
    let mut sandbox = fetch_sandbox(client, key)
        .await?
        .ok_or_else(|| ControlError::NotFound(key.clone()))?;
    if sandbox.revision != expected_revision {
        return Err(ControlError::RevisionConflict {
            expected: expected_revision,
            actual: sandbox.revision,
        });
    }
    if matches!(
        sandbox.observed,
        SandboxStateWire::Stopped | SandboxStateWire::Failed
    ) {
        return Err(ControlError::InvalidNodeState(format!(
            "cannot renew lease for terminal sandbox in state {:?}",
            sandbox.observed
        )));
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
    let autopause_due = autopause_due_at(&sandbox);
    let fallback_stmt = client
        .prepare_cached(
            "WITH updated AS (\
                 UPDATE mabox_sandboxes \
                 SET lease_expires_at_unix_ms = $3, \
                     last_activity_unix_ms = $4, \
                     autopause_due_at_unix_ms = $5, \
                     revision = revision + 1 \
                 WHERE tenant_id = $1 AND sandbox_id = $2 AND revision = $6 \
                 RETURNING 1\
             ) \
             SELECT nextval('mabox_revision_seq') FROM updated",
        )
        .await
        .map_err(backend_err)?;
    if client
        .query_opt(
            &fallback_stmt,
            &[
                &tenant,
                &sandbox_id,
                &lease_expires,
                &now_i64,
                &autopause_due,
                &expected_i64,
            ],
        )
        .await
        .map_err(backend_err)?
        .is_none()
    {
        let actual = fetch_sandbox(client, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?
            .revision;
        return Err(ControlError::RevisionConflict {
            expected: expected_revision,
            actual,
        });
    }
    Ok(public)
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_create_with_policy(
    client: &Client,
    request: &CreateRequest,
    policy: &SandboxPolicy,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<OperationRef, ControlError> {
    let tenant = request.key.tenant.as_str();
    let idem_key = request.idempotency_key.0.as_str();
    let sandbox_name = request.key.sandbox.as_str();

    let sandbox = PersistedSandbox::new(
        &request.key,
        &request.spec,
        request.now_unix_ms,
        policy.clone(),
    );
    let public_sandbox = sandbox.to_public()?;
    let desired = desired_state_to_str(sandbox.desired);
    let observed = sandbox_state_to_str(sandbox.observed);
    let runtime_generation = u64_to_i64(sandbox.runtime_generation, "runtime_generation")?;
    let fence_token = u64_to_i64(sandbox.fence_token, "fence_token")?;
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
    let autopause_due = autopause_due_at(&sandbox);
    let last_activity = u64_to_i64(sandbox.last_activity_unix_ms, "last_activity_unix_ms")?;
    let audit_now_ms = unix_now_ms();
    let audit_at = u64_to_i64(audit_now_ms, "audit_event.at_unix_ms")?;
    let audit_action = requested_audit_action(OperationKind::Create);
    let audit_details = json!({"phase": OperationPhase::Pending});
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let cte_sql = format!(
        "WITH seqs AS MATERIALIZED (\
             SELECT nextval('mabox_control_seq') AS op_seq, \
                    nextval('mabox_control_seq') AS audit_seq, \
                    nextval('mabox_order_seq') AS ord, \
                    nextval('mabox_revision_seq') AS rev \
             WHERE NOT EXISTS (\
                 SELECT 1 FROM mabox_idempotency_keys \
                 WHERE tenant_id = $1 AND idempotency_key = $2\
             ) \
             AND NOT EXISTS (\
                 SELECT 1 FROM mabox_sandboxes \
                 WHERE sandbox_id = $3\
             )\
         ), ins_idem AS (\
             INSERT INTO mabox_idempotency_keys (\
                 tenant_id, idempotency_key, operation_id, insert_order\
             ) \
             SELECT $1, $2, 'op-' || seqs.op_seq::text, seqs.ord \
             FROM seqs\
         ), ins_sb AS (\
             INSERT INTO mabox_sandboxes (\
                 tenant_id, sandbox_id, spec, desired, observed, runtime_generation, \
                 fence_token, assigned_node, checkpoint, lease_expires_at_unix_ms, \
                 lease_hard_deadline_unix_ms, lease_renewal_window_ms, revision, \
                 autopause_enabled, autopause_idle_ttl_ms, autopause_grace_period_ms, \
                 autopause_due_at_unix_ms, policy, last_activity_unix_ms, insert_order\
             ) \
             SELECT $1, $3, $4, $5, $6, $7, $8, NULL, NULL, $9, \
                    $10, $11, $12, $13, $14, $15, $16, $17, $18, seqs.ord \
             FROM seqs\
         ), ins_op AS (\
             INSERT INTO mabox_operations (\
                 operation_id, kind, tenant_id, sandbox_id, phase, \
                 generation, fence_token, command, error, insert_order\
             ) \
             SELECT 'op-' || seqs.op_seq::text, 'Create', $1, $3, 'Pending', \
                    $7, $8, NULL, NULL, seqs.ord \
             FROM seqs\
         ), ins_audit AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || seqs.audit_seq::text, $19, $1, $3, \
                    $20, 'control-plane', 'op-' || seqs.op_seq::text, $21, seqs.ord \
             FROM seqs{audit_guard}\
         ) \
         SELECT 'op-' || seqs.op_seq::text FROM seqs"
    );
    let cte_stmt = client.prepare_cached(&cte_sql).await.map_err(backend_err)?;

    for _attempt in 0..2 {
        match client
            .query_opt(
                &cte_stmt,
                &[
                    &tenant,
                    &idem_key,
                    &sandbox_name,
                    &Json(&sandbox.spec),
                    &desired,
                    &observed,
                    &runtime_generation,
                    &fence_token,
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
                    &audit_at,
                    &audit_action,
                    &audit_details,
                ],
            )
            .await
        {
            Ok(Some(row)) => {
                let operation_id: String = row.try_get(0).map_err(backend_err)?;
                let operation = Operation {
                    id: operation_id.clone(),
                    kind: OperationKind::Create,
                    sandbox: request.key.clone(),
                    phase: OperationPhase::Pending,
                    generation: sandbox.runtime_generation,
                    fence_token: sandbox.fence_token,
                    error: None,
                };
                if let Some(sink) = external_audit {
                    sink.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms: audit_now_ms,
                        tenant: tenant.to_owned(),
                        sandbox: sandbox_name.to_owned(),
                        action: audit_action,
                        actor: "control-plane".to_owned(),
                        operation_id: Some(operation_id.clone()),
                        details: audit_details,
                    });
                }
                return Ok(OperationRef {
                    operation_id,
                    sandbox: public_sandbox,
                    operation,
                    command: None,
                    replayed: false,
                });
            }
            Ok(None) => {}
            Err(error)
                if is_sandbox_unique_violation(&error)
                    || is_unique_violation(&error, "mabox_idempotency_keys_pkey") => {}
            Err(error) => return Err(ControlError::Store(backend_err(error))),
        }

        if let Some(op_id) = fetch_idempotency(client, tenant, idem_key).await? {
            let operation = fetch_operation(client, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no operation".into())
            })?;
            let existing = fetch_sandbox(client, &request.key).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no sandbox".into())
            })?;
            if existing.spec != PersistedSpec::from_spec(&request.spec)
                || existing.policy != *policy
            {
                return Err(ControlError::IdempotencyConflict);
            }
            let op_ref = build_replay_op_ref(&operation, &existing)?;
            bump_revision(client).await?;
            return Ok(op_ref);
        }

        let exists_stmt = client
            .prepare_cached("SELECT 1 FROM mabox_sandboxes WHERE sandbox_id = $1")
            .await
            .map_err(backend_err)?;
        if client
            .query_opt(&exists_stmt, &[&sandbox_name])
            .await
            .map_err(backend_err)?
            .is_some()
        {
            return Err(ControlError::AlreadyExists(request.key.clone()));
        }
    }

    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn op_assign_node(
    client: &Client,
    key: &SandboxKey,
    node: &NodeId,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    require_checkpoint: bool,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<NodeCommand, ControlError> {
    op_assign_node_with_checkpoint(
        client,
        key,
        node,
        expected_revision,
        idempotency_key,
        require_checkpoint,
        None,
        external_audit,
    )
    .await
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn op_assign_node_with_checkpoint(
    client: &Client,
    key: &SandboxKey,
    node: &NodeId,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    require_checkpoint: bool,
    override_checkpoint: Option<&CheckpointRef>,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<NodeCommand, ControlError> {
    op_assign_node_with_checkpoint_and_overrides(
        client,
        key,
        node,
        expected_revision,
        idempotency_key,
        require_checkpoint,
        override_checkpoint,
        None,
        None,
        external_audit,
    )
    .await
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn op_assign_node_with_checkpoint_and_overrides(
    client: &Client,
    key: &SandboxKey,
    node: &NodeId,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    require_checkpoint: bool,
    override_checkpoint: Option<&CheckpointRef>,
    override_spec: Option<&PersistedSpec>,
    override_policy: Option<&SandboxPolicy>,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<NodeCommand, ControlError> {
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let node_id = node.0.as_str();
    let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
    let idem_key = idempotency_key.0.as_str();
    let audit_now_ms = unix_now_ms();
    let audit_at = u64_to_i64(audit_now_ms, "audit_event.at_unix_ms")?;
    let override_cp_json = override_checkpoint.map(Json);
    let override_spec_json = override_spec.map(Json);
    let override_policy_json = override_policy.map(Json);
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let cte_sql = format!(
        "WITH updated_sb AS (\
                 UPDATE mabox_sandboxes \
                 SET assigned_node = $3, \
                     pending_assignment = FALSE, \
                     desired = 'Running', \
                     observed = 'Creating', \
                     checkpoint = COALESCE($8, checkpoint), \
                     spec = COALESCE($9, spec), \
                     policy = COALESCE($10, policy), \
                     runtime_generation = CASE \
                         WHEN fence_token > 0 THEN runtime_generation + 1 \
                         ELSE runtime_generation \
                     END, \
                     fence_token = fence_token + 1, \
                     revision = revision + 1 \
                 WHERE tenant_id = $1 \
                   AND sandbox_id = $2 \
                   AND revision = $4 \
                   AND observed NOT IN ('Running', 'Stopping', 'Stopped') \
                   AND (NOT $7 OR COALESCE($8, checkpoint) IS NOT NULL) \
                   AND EXISTS (\
                       SELECT 1 FROM mabox_nodes \
                       WHERE node_id = $3 \
                         AND lifecycle_state NOT IN ('drained', 'retired') \
                         AND node_role <> 'cache_only' \
                         AND (\
                             pool = COALESCE(NULLIF(BTRIM(policy->>'pool'), ''), 'default') \
                             OR (\
                                 jsonb_typeof(policy->'fallback_pools') = 'array' \
                                 AND EXISTS (\
                                     SELECT 1 \
                                     FROM jsonb_array_elements_text(policy->'fallback_pools') AS fp(val) \
                                     WHERE COALESCE(NULLIF(BTRIM(fp.val), ''), 'default') = mabox_nodes.pool\
                                 )\
                             )\
                         ) \
                         AND (\
                             COALESCE($10, mabox_sandboxes.policy)->'anti_affinity' IS NULL \
                             OR COALESCE($10, mabox_sandboxes.policy)->'anti_affinity' = 'null'::jsonb \
                             OR COALESCE(COALESCE($10, mabox_sandboxes.policy)->'anti_affinity'->>'enforcement', 'hard') <> 'hard' \
                             OR (\
                                 (\
                                     COALESCE(COALESCE($10, mabox_sandboxes.policy)->'anti_affinity'->>'topology_domain', 'availability_zone') <> 'availability_zone' \
                                     OR NULLIF(BTRIM(LOWER(mabox_nodes.availability_zone)), '') IS NOT NULL\
                                 ) \
                                 AND NOT EXISTS (\
                                     SELECT 1 \
                                     FROM mabox_sandboxes peer \
                                     LEFT JOIN mabox_nodes peer_node ON peer_node.node_id = peer.assigned_node \
                                     WHERE peer.tenant_id = $1 \
                                       AND peer.sandbox_id <> $2 \
                                       AND peer.assigned_node IS NOT NULL \
                                       AND peer.observed IN ('Creating', 'Running', 'Stopping', 'Dormant') \
                                       AND NULLIF(BTRIM(peer.policy->'anti_affinity'->>'key'), '') \
                                           = NULLIF(BTRIM(COALESCE($10, mabox_sandboxes.policy)->'anti_affinity'->>'key'), '') \
                                       AND (\
                                           peer.assigned_node = $3 \
                                           OR (\
                                               COALESCE(COALESCE($10, mabox_sandboxes.policy)->'anti_affinity'->>'topology_domain', 'availability_zone') = 'availability_zone' \
                                               AND NULLIF(BTRIM(LOWER(peer_node.availability_zone)), '') \
                                                   = NULLIF(BTRIM(LOWER(mabox_nodes.availability_zone)), '')\
                                           )\
                                       )\
                                 )\
                             )\
                         )\
                   ) \
                   AND NOT EXISTS (\
                       SELECT 1 FROM mabox_idempotency_keys \
                       WHERE tenant_id = $1 AND idempotency_key = $5\
                   ) \
                 RETURNING runtime_generation, fence_token, checkpoint\
             ), seqs AS MATERIALIZED (\
                 SELECT nextval('mabox_control_seq') AS op_seq, \
                        nextval('mabox_control_seq') AS audit_seq, \
                        nextval('mabox_order_seq') AS ord, \
                        nextval('mabox_revision_seq') AS rev, \
                        u.runtime_generation, \
                        u.fence_token, \
                        u.checkpoint \
                 FROM updated_sb u\
             ), settle_create_op AS (\
                 UPDATE mabox_operations \
                 SET phase = 'Succeeded' \
                 WHERE tenant_id = $1 \
                   AND sandbox_id = $2 \
                   AND kind = 'Create' \
                   AND phase = 'Pending' \
                   AND EXISTS (SELECT 1 FROM updated_sb)\
             ), ins_idem AS (\
                 INSERT INTO mabox_idempotency_keys (\
                     tenant_id, idempotency_key, operation_id, insert_order\
                 ) \
                 SELECT $1, $5, 'op-' || s.op_seq::text, s.ord \
                 FROM seqs s\
             ), ins_op AS (\
                 INSERT INTO mabox_operations (\
                     operation_id, kind, tenant_id, sandbox_id, phase, \
                     generation, fence_token, command, error, insert_order\
                 ) \
                 SELECT 'op-' || s.op_seq::text, \
                        CASE WHEN s.checkpoint IS NULL THEN 'Start' ELSE 'Restore' END, \
                        $1, $2, 'Running', s.runtime_generation, s.fence_token, \
                        CASE WHEN s.checkpoint IS NULL THEN to_jsonb('Start'::text) \
                             ELSE jsonb_build_object('Restore', jsonb_build_object('checkpoint', s.checkpoint)) \
                        END, \
                        NULL, s.ord \
                 FROM seqs s\
             ), ins_audit AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || s.audit_seq::text, $6, $1, $2, \
                        CASE WHEN s.checkpoint IS NULL THEN 'operation.start.requested' \
                             ELSE 'operation.restore.requested' \
                        END, \
                        'control-plane', 'op-' || s.op_seq::text, \
                        '{{\"phase\":\"Running\"}}'::jsonb, s.ord \
                 FROM seqs s{audit_guard}\
             ) \
             SELECT 'op-' || s.op_seq::text, s.runtime_generation, s.fence_token, s.checkpoint \
             FROM seqs s"
    );
    let cte_stmt = client.prepare_cached(&cte_sql).await.map_err(backend_err)?;

    for _attempt in 0..2 {
        match client
            .query_opt(
                &cte_stmt,
                &[
                    &tenant,
                    &sandbox_id,
                    &node_id,
                    &expected_i64,
                    &idem_key,
                    &audit_at,
                    &require_checkpoint,
                    &override_cp_json,
                    &override_spec_json,
                    &override_policy_json,
                ],
            )
            .await
        {
            Ok(Some(row)) => {
                let operation_id: String = row.try_get(0).map_err(backend_err)?;
                let generation = u64::try_from(row.try_get::<_, i64>(1).map_err(backend_err)?)
                    .map_err(|_| StoreError::Backend("negative runtime_generation".into()))?;
                let fence_token = u64::try_from(row.try_get::<_, i64>(2).map_err(backend_err)?)
                    .map_err(|_| StoreError::Backend("negative fence_token".into()))?;
                let checkpoint: Option<Json<CheckpointRef>> =
                    row.try_get(3).map_err(backend_err)?;
                let is_restore = checkpoint.is_some();
                let kind = checkpoint.map_or(NodeCommandKind::Start, |cp| {
                    NodeCommandKind::Restore { checkpoint: cp.0 }
                });
                if let Some(sink) = external_audit {
                    sink.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms: audit_now_ms,
                        tenant: tenant.to_owned(),
                        sandbox: sandbox_id.to_owned(),
                        action: if is_restore {
                            "operation.restore.requested".to_owned()
                        } else {
                            "operation.start.requested".to_owned()
                        },
                        actor: "control-plane".to_owned(),
                        operation_id: Some(operation_id.clone()),
                        details: json!({"phase": "Running"}),
                    });
                }
                return Ok(NodeCommand {
                    operation_id,
                    sandbox: sandbox_id.to_owned(),
                    generation,
                    fence_token,
                    kind,
                });
            }
            Ok(None) => {}
            Err(error) if is_unique_violation(&error, "mabox_idempotency_keys_pkey") => {}
            Err(error) => return Err(ControlError::Store(backend_err(error))),
        }

        if require_checkpoint {
            let sandbox = fetch_sandbox(client, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            if sandbox.checkpoint.is_none() {
                return Err(ControlError::MissingCheckpoint(key.clone()));
            }
        }

        if let Some(op_id) = fetch_idempotency(client, tenant, idem_key).await? {
            let operation = fetch_operation(client, &op_id).await?.ok_or_else(|| {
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
            bump_revision(client).await?;
            return Ok(NodeCommand {
                operation_id: operation.id,
                sandbox: sandbox_id.to_owned(),
                generation: operation.generation,
                fence_token: operation.fence_token,
                kind: command_kind,
            });
        }

        let node_stmt = client
            .prepare_cached(
                "SELECT pool, lifecycle_state, node_role, availability_zone FROM mabox_nodes WHERE node_id = $1",
            )
            .await
            .map_err(backend_err)?;
        let Some(node_row) = client
            .query_opt(&node_stmt, &[&node_id])
            .await
            .map_err(backend_err)?
        else {
            return Err(ControlError::NodeNotFound(node.clone()));
        };
        let node_pool: String = node_row.try_get(0).map_err(backend_err)?;
        let node_lifecycle: String = node_row.try_get(1).map_err(backend_err)?;
        let node_role: String = node_row.try_get(2).map_err(backend_err)?;
        let node_az: Option<String> = node_row.try_get(3).map_err(backend_err)?;
        if node_role == "cache_only" {
            return Err(ControlError::InvalidNodeState(format!(
                "node {} has role cache_only and cannot accept sandbox assignments",
                node.0
            )));
        }
        if node_lifecycle == "drained" || node_lifecycle == "retired" {
            return Err(ControlError::InvalidNodeState(format!(
                "node {} is {node_lifecycle} and cannot accept sandbox assignments",
                node.0
            )));
        }

        let sandbox = fetch_sandbox(client, key)
            .await?
            .ok_or_else(|| ControlError::NotFound(key.clone()))?;
        if !is_assignable_sandbox_state(sandbox.observed) {
            return Err(ControlError::InvalidNodeState(format!(
                "cannot assign sandbox {} in state {:?}",
                key.sandbox, sandbox.observed
            )));
        }
        if !sandbox.allows_pool(&node_pool) {
            return Err(ControlError::InvalidNodeState(format!(
                "cross-pool assignment rejected: sandbox {} requires pool {}, node {} belongs to pool {}",
                key.sandbox,
                sandbox.pool_id(),
                node.0,
                crate::normalize_pool_id(&node_pool)
            )));
        }
        let effective_policy = override_policy.unwrap_or(&sandbox.policy);
        if let Some(aa) = effective_policy.anti_affinity.as_ref()
            && aa.enforcement == mabox_core::AntiAffinityEnforcement::Hard
        {
            let norm_key = aa.normalized_key();
            let peer_stmt = client
                .prepare_cached(
                    "SELECT peer.assigned_node, peer_node.availability_zone \
                     FROM mabox_sandboxes peer \
                     LEFT JOIN mabox_nodes peer_node ON peer_node.node_id = peer.assigned_node \
                     WHERE peer.tenant_id = $1 \
                       AND peer.sandbox_id <> $2 \
                       AND peer.assigned_node IS NOT NULL \
                       AND peer.observed IN ('Creating', 'Running', 'Stopping', 'Dormant') \
                       AND NULLIF(BTRIM(peer.policy->'anti_affinity'->>'key'), '') = $3",
                )
                .await
                .map_err(backend_err)?;
            let peer_rows = client
                .query(&peer_stmt, &[&tenant, &sandbox_id, &norm_key])
                .await
                .map_err(backend_err)?;
            let mut peers = Vec::with_capacity(peer_rows.len());
            for row in peer_rows {
                let peer_node_id: String = row.try_get(0).map_err(backend_err)?;
                let peer_az: Option<String> = row.try_get(1).map_err(backend_err)?;
                peers.push(mabox_core::fsm::postgres_ha::PlacedPeer {
                    node_id: peer_node_id,
                    availability_zone: peer_az,
                });
            }
            let parsed_role =
                crate::NodeRole::parse(&node_role).unwrap_or(crate::NodeRole::Compute);
            if let mabox_core::fsm::postgres_ha::AntiAffinityDecision::Rejected(reason) =
                mabox_core::fsm::postgres_ha::evaluate_anti_affinity_candidate(
                    aa,
                    &node.0,
                    node_az.as_deref(),
                    crate::placement_role_from_node_role(parsed_role),
                    &peers,
                )
            {
                return Err(ControlError::InvalidNodeState(
                    crate::format_anti_affinity_rejection(
                        key.sandbox.as_str(),
                        &node.0,
                        aa,
                        reason,
                    ),
                ));
            }
        }
        if sandbox.revision != expected_revision {
            return Err(ControlError::RevisionConflict {
                expected: expected_revision,
                actual: sandbox.revision,
            });
        }
    }

    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn op_request_node_command(
    client: &Client,
    key: &SandboxKey,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    kind: OperationKind,
    desired: DesiredState,
    command_kind: &NodeCommandKind,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<OperationRef, ControlError> {
    if let NodeCommandKind::LiveDiskSnapshot {
        checkpoint_id,
        metadata,
    } = command_kind
    {
        validate_checkpoint_id(checkpoint_id)?;
        validate_checkpoint_metadata(metadata)?;
    }
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let desired_str = desired_state_to_str(desired);
    let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
    let allowed = allowed_observed_states(command_kind);
    let idem_key = idempotency_key.0.as_str();
    let kind_str = operation_kind_to_str(kind);
    let is_destroy = kind == OperationKind::Destroy;
    let audit_now_ms = unix_now_ms();
    let audit_at = u64_to_i64(audit_now_ms, "audit_event.at_unix_ms")?;
    let audit_action = requested_audit_action(kind);
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let sql = format!(
        "WITH updated_sb AS (\
             UPDATE mabox_sandboxes \
             SET desired = $3, \
                 fence_token = CASE \
                     WHEN $11::boolean AND EXISTS (\
                         SELECT 1 FROM mabox_operations o \
                         WHERE o.tenant_id = $1 \
                           AND o.sandbox_id = $2 \
                           AND o.generation = mabox_sandboxes.runtime_generation \
                           AND o.fence_token = mabox_sandboxes.fence_token \
                           AND o.phase IN ('Pending', 'Running') \
                           AND o.kind IN ('Pause', 'Snapshot', 'LiveDiskSnapshot', 'Resume')\
                     ) THEN fence_token + 1 \
                     ELSE fence_token \
                 END, \
                 revision = revision + 1 \
             WHERE tenant_id = $1 \
               AND sandbox_id = $2 \
               AND revision = $4 \
               AND assigned_node IS NOT NULL \
               AND observed = ANY($5) \
               AND NOT EXISTS (\
                   SELECT 1 FROM mabox_operations o \
                   WHERE o.tenant_id = $1 \
                     AND o.sandbox_id = $2 \
                     AND o.generation = mabox_sandboxes.runtime_generation \
                     AND o.fence_token = mabox_sandboxes.fence_token \
                     AND o.phase IN ('Pending', 'Running') \
                     AND (\
                         o.kind = 'Destroy' \
                         OR (NOT $11::boolean AND o.kind IN ('Pause', 'Snapshot', 'LiveDiskSnapshot', 'Resume'))\
                     )\
               ) \
               AND NOT EXISTS (\
                   SELECT 1 FROM mabox_idempotency_keys \
                   WHERE tenant_id = $1 AND idempotency_key = $6\
               ) \
             RETURNING {SELECT_SANDBOX_COLS}\
         ), preempt_ops AS (\
             UPDATE mabox_operations o \
             SET phase = 'Failed', error = 'preempted by destroy' \
             FROM updated_sb u \
             WHERE $11::boolean \
               AND o.tenant_id = $1 \
               AND o.sandbox_id = $2 \
               AND o.generation = u.runtime_generation \
               AND o.fence_token < u.fence_token \
               AND o.phase IN ('Pending', 'Running') \
               AND o.kind IN ('Pause', 'Snapshot', 'LiveDiskSnapshot', 'Resume')\
         ), seqs AS MATERIALIZED (\
             SELECT nextval('mabox_control_seq') AS op_seq, \
                    nextval('mabox_control_seq') AS audit_seq, \
                    nextval('mabox_order_seq') AS ord, \
                    nextval('mabox_revision_seq') AS rev, \
                    u.* \
             FROM updated_sb u\
         ), ins_idem AS (\
             INSERT INTO mabox_idempotency_keys (\
                 tenant_id, idempotency_key, operation_id, insert_order\
             ) \
             SELECT $1, $6, 'op-' || s.op_seq::text, s.ord \
             FROM seqs s\
         ), ins_op AS (\
             INSERT INTO mabox_operations (\
                 operation_id, kind, tenant_id, sandbox_id, phase, \
                 generation, fence_token, command, error, insert_order\
             ) \
             SELECT 'op-' || s.op_seq::text, $7, $1, $2, 'Running', \
                    s.runtime_generation, s.fence_token, $8, NULL, s.ord \
             FROM seqs s\
         ), ins_audit AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || s.audit_seq::text, $9, $1, $2, \
                    $10, 'control-plane', 'op-' || s.op_seq::text, \
                    '{{\"phase\":\"Running\"}}'::jsonb, s.ord \
             FROM seqs s{audit_guard}\
         ) \
         SELECT 'op-' || s.op_seq::text, {SELECT_SANDBOX_COLS} FROM seqs s"
    );
    let cte_stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;

    for _attempt in 0..2 {
        match client
            .query_opt(
                &cte_stmt,
                &[
                    &tenant,
                    &sandbox_id,
                    &desired_str,
                    &expected_i64,
                    &allowed,
                    &idem_key,
                    &kind_str,
                    &Json(command_kind),
                    &audit_at,
                    &audit_action,
                    &is_destroy,
                ],
            )
            .await
        {
            Ok(Some(row)) => {
                let operation_id: String = row.try_get(0).map_err(backend_err)?;
                let sandbox = decode_sandbox(&row, 1)?;
                let generation = sandbox.runtime_generation;
                let fence_token = sandbox.fence_token;
                let public_sandbox = sandbox.to_public()?;
                let operation = Operation {
                    id: operation_id.clone(),
                    kind,
                    sandbox: key.clone(),
                    phase: OperationPhase::Running,
                    generation,
                    fence_token,
                    error: None,
                };
                if let Some(sink) = external_audit {
                    sink.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms: audit_now_ms,
                        tenant: tenant.to_owned(),
                        sandbox: sandbox_id.to_owned(),
                        action: audit_action,
                        actor: "control-plane".to_owned(),
                        operation_id: Some(operation_id.clone()),
                        details: json!({"phase": "Running"}),
                    });
                }
                return Ok(OperationRef {
                    operation_id: operation_id.clone(),
                    sandbox: public_sandbox,
                    operation,
                    command: Some(NodeCommand {
                        operation_id,
                        sandbox: sandbox_id.to_owned(),
                        generation,
                        fence_token,
                        kind: command_kind.clone(),
                    }),
                    replayed: false,
                });
            }
            Ok(None) => {}
            Err(error) if is_unique_violation(&error, "mabox_idempotency_keys_pkey") => {}
            Err(error) => return Err(ControlError::Store(backend_err(error))),
        }

        if let Some(op_id) = fetch_idempotency(client, tenant, idem_key).await? {
            let operation = fetch_operation(client, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("idempotency record has no operation".into())
            })?;
            if operation.kind != kind {
                return Err(ControlError::IdempotencyConflict);
            }
            let sandbox = fetch_sandbox(client, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let op_ref = build_replay_op_ref(&operation, &sandbox)?;
            bump_revision(client).await?;
            return Ok(op_ref);
        }

        let sandbox = fetch_sandbox(client, key)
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
        let sb_gen = u64_to_i64(sandbox.runtime_generation, "sandbox.runtime_generation")?;
        let sb_fence = u64_to_i64(sandbox.fence_token, "sandbox.fence_token")?;
        let conflict_stmt = client
            .prepare_cached(
                "SELECT 1 FROM mabox_operations \
                 WHERE tenant_id = $1 \
                   AND sandbox_id = $2 \
                   AND generation = $3 \
                   AND fence_token = $4 \
                   AND phase IN ('Pending', 'Running') \
                   AND (\
                       kind = 'Destroy' \
                       OR (NOT $5::boolean AND kind IN ('Pause', 'Snapshot', 'LiveDiskSnapshot', 'Resume'))\
                   ) \
                 LIMIT 1",
            )
            .await
            .map_err(backend_err)?;
        if client
            .query_opt(
                &conflict_stmt,
                &[&tenant, &sandbox_id, &sb_gen, &sb_fence, &is_destroy],
            )
            .await
            .map_err(backend_err)?
            .is_some()
        {
            return Err(ControlError::InvalidNodeState(
                "conflicting lifecycle operation is already in flight for sandbox".into(),
            ));
        }
    }

    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_apply_node_event_at(
    client: &Client,
    key: &SandboxKey,
    event: &NodeEvent,
    at_unix_ms: u64,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<SandboxRecord, ControlError> {
    if event.sandbox != key.sandbox.as_str() {
        return Err(ControlError::InvalidNodeState(
            "node event sandbox does not match the target".into(),
        ));
    }

    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let expected_gen = u64_to_i64(event.generation, "generation")?;
    let expected_fence = u64_to_i64(event.fence_token, "fence_token")?;
    let observed_str = sandbox_state_to_str(event.observed);
    let phase = if event.error.is_some() {
        OperationPhase::Failed
    } else {
        OperationPhase::Succeeded
    };
    let phase_str = operation_phase_to_str(phase);
    let checkpoint_json = event.checkpoint.as_ref().map(Json);
    let audit_at = u64_to_i64(at_unix_ms, "audit_event.at_unix_ms")?;
    let audit_details = json!({"phase": phase, "error": event.error});
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let cte_sql = format!(
        "WITH prev_sb AS (\
                 SELECT observed AS prev_observed \
                 FROM mabox_sandboxes \
                 WHERE tenant_id = $2 \
                   AND sandbox_id = $3 \
                   AND runtime_generation = $4 \
                   AND fence_token = $5 \
                   AND NOT (observed = 'Paused' AND $6 = 'Dormant') \
                   AND NOT (observed = 'Stopped' AND $6 <> 'Stopped') \
                   AND NOT (observed = 'Failed' AND $6 NOT IN ('Stopping', 'Stopped', 'Failed'))\
             ), updated_op AS (\
                 UPDATE mabox_operations o \
                 SET phase = $7, error = $8 \
                 FROM prev_sb p \
                 WHERE o.operation_id = $1 \
                   AND o.tenant_id = $2 \
                   AND o.sandbox_id = $3 \
                   AND o.generation = $4 \
                   AND o.fence_token = $5 \
                   AND o.phase NOT IN ('Succeeded', 'Failed') \
                   AND NOT (o.kind = 'LiveDiskSnapshot' AND $7 = 'Succeeded' AND $6 <> 'Running') \
                 RETURNING o.kind, p.prev_observed, o.command\
             ), updated_sb AS (\
                 UPDATE mabox_sandboxes s \
                 SET observed = $6, \
                     desired = CASE \
                         WHEN $7 = 'Failed' AND $6 = 'Running' THEN 'Running' \
                         WHEN $7 = 'Failed' AND $6 = 'Paused' THEN 'Paused' \
                         WHEN $7 = 'Failed' AND $6 = 'Stopped' THEN 'Stopped' \
                         ELSE s.desired \
                     END, \
                     checkpoint = COALESCE($9, s.checkpoint), \
                     assigned_node = CASE \
                         WHEN $6 = 'Stopped' THEN NULL \
                         ELSE s.assigned_node \
                     END, \
                     last_activity_unix_ms = CASE \
                         WHEN $6 = 'Running' AND o.kind IN ('Resume', 'Restore') THEN $10 \
                         ELSE s.last_activity_unix_ms \
                     END, \
                     autopause_due_at_unix_ms = CASE \
                         WHEN $6 = 'Running' AND o.kind IN ('Resume', 'Restore') THEN \
                             CASE \
                                 WHEN NOT s.autopause_enabled THEN NULL \
                                 WHEN ($10::bigint::numeric + s.autopause_idle_ttl_ms::numeric) > 9223372036854775807 THEN NULL \
                                 ELSE $10::bigint + s.autopause_idle_ttl_ms \
                             END \
                         WHEN $6 = 'Running' AND s.autopause_enabled AND s.autopause_due_at_unix_ms IS NULL THEN \
                             CASE \
                                 WHEN (s.last_activity_unix_ms::numeric + s.autopause_idle_ttl_ms::numeric) > 9223372036854775807 THEN NULL \
                                 ELSE s.last_activity_unix_ms + s.autopause_idle_ttl_ms \
                             END \
                         ELSE s.autopause_due_at_unix_ms \
                     END, \
                     revision = s.revision + 1 \
                 FROM updated_op o \
                 WHERE s.tenant_id = $2 \
                   AND s.sandbox_id = $3 \
                   AND s.runtime_generation = $4 \
                   AND s.fence_token = $5 \
                 RETURNING \
                     s.tenant_id, s.sandbox_id, s.spec, s.desired, s.observed, \
                     s.runtime_generation, s.fence_token, s.assigned_node, s.checkpoint, \
                     s.lease_expires_at_unix_ms, s.lease_hard_deadline_unix_ms, \
                     s.lease_renewal_window_ms, s.revision, s.policy, \
                     s.last_activity_unix_ms, s.pending_assignment, o.kind AS op_kind, o.prev_observed, o.command AS op_command\
             ), ins_audit AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                        $10, $2, $3, \
                        'operation.' || lower(u.op_kind) || '.transitioned', \
                        'control-plane', $1, $11, nextval('mabox_order_seq') \
                 FROM updated_sb u{audit_guard} \
                 RETURNING event_id\
             ), ins_metering_audit AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                        $10, $2, $3, \
                        'metering.state_transition', \
                        'control-plane', $1, \
                        jsonb_build_object(\
                            'observed', u.observed, \
                            'vcpu_count', u.spec->'vcpu_count', \
                            'memory_mib', u.spec->'memory_mib', \
                            'generation', u.runtime_generation, \
                            'fence_token', u.fence_token\
                        ), \
                        nextval('mabox_order_seq') \
                 FROM updated_sb u \
                 CROSS JOIN ins_audit \
                 WHERE u.prev_observed <> u.observed\
             ) \
             SELECT u.tenant_id, u.sandbox_id, u.spec, u.desired, u.observed, \
                    u.runtime_generation, u.fence_token, u.assigned_node, u.checkpoint, \
                    u.lease_expires_at_unix_ms, u.lease_hard_deadline_unix_ms, \
                    u.lease_renewal_window_ms, u.revision, u.policy, \
                    u.last_activity_unix_ms, u.pending_assignment, \
                    CASE WHEN u.tenant_id IS NULL THEN (1::bigint / (CASE WHEN u.tenant_id IS NULL THEN 0::bigint ELSE 1::bigint END)) ELSE nextval('mabox_revision_seq') END, \
                    u.op_kind, u.prev_observed, u.op_command \
             FROM updated_op o \
             LEFT JOIN updated_sb u ON TRUE"
    );
    let cte_stmt = client.prepare_cached(&cte_sql).await.map_err(backend_err)?;

    match client
        .query_opt(
            &cte_stmt,
            &[
                &event.operation_id,
                &tenant,
                &sandbox_id,
                &expected_gen,
                &expected_fence,
                &observed_str,
                &phase_str,
                &event.error,
                &checkpoint_json,
                &audit_at,
                &audit_details,
            ],
        )
        .await
    {
        Ok(Some(row)) => {
            let persisted = decode_sandbox(&row, 0)?;
            let op_kind: String = row.try_get(17).map_err(backend_err)?;
            let prev_observed: String = row.try_get(18).map_err(backend_err)?;
            let op_command: Option<Json<NodeCommandKind>> = row.try_get(19).map_err(backend_err)?;
            if let Some(sink) = external_audit {
                sink.emit_background(AuditEvent {
                    event_id: String::new(),
                    at_unix_ms,
                    tenant: persisted.tenant.clone(),
                    sandbox: persisted.sandbox.clone(),
                    action: format!("operation.{}.transitioned", op_kind.to_ascii_lowercase()),
                    actor: "control-plane".to_owned(),
                    operation_id: Some(event.operation_id.clone()),
                    details: audit_details,
                });
                if prev_observed != observed_str {
                    sink.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms,
                        tenant: persisted.tenant.clone(),
                        sandbox: persisted.sandbox.clone(),
                        action: crate::METERING_STATE_TRANSITION_ACTION.to_owned(),
                        actor: "control-plane".to_owned(),
                        operation_id: Some(event.operation_id.clone()),
                        details: json!({
                            "observed": observed_str,
                            "vcpu_count": persisted.spec.vcpu_count,
                            "memory_mib": persisted.spec.memory_mib,
                            "generation": persisted.runtime_generation,
                            "fence_token": persisted.fence_token,
                        }),
                    });
                }
            }
            let is_live_disk_snapshot = op_kind == "LiveDiskSnapshot";
            let should_record_checkpoint = event.error.is_none()
                && (event.observed == SandboxStateWire::Paused
                    || (is_live_disk_snapshot && event.observed == SandboxStateWire::Running));
            if should_record_checkpoint && let Some(cp) = &event.checkpoint {
                let snapshot_kind = if is_live_disk_snapshot {
                    CheckpointKind::DiskOnly
                } else {
                    CheckpointKind::FullMemoryAndDisk
                };
                let metadata =
                    extract_live_disk_snapshot_metadata(op_command.as_ref().map(|j| &j.0));
                let compat_class_id = if is_live_disk_snapshot {
                    None
                } else {
                    persisted.policy.required_compat_class.clone()
                };
                let derived_gpu_compat = if !is_live_disk_snapshot
                    && persisted.policy.gpu_count > 0
                    && let Some(nid) = persisted.assigned_node.as_deref()
                {
                    let node_stmt = client
                        .prepare_cached(
                            "SELECT capabilities, gpu_vram_mib, cuda_driver_version, gpu_arch, cuda_checkpoint_available \
                             FROM mabox_nodes WHERE node_id = $1",
                        )
                        .await
                        .map_err(backend_err)?;
                    client
                        .query_opt(&node_stmt, &[&nid])
                        .await
                        .map_err(backend_err)?
                        .and_then(|nr| {
                            let caps = nr
                                .try_get::<_, Json<Vec<crate::RuntimeCapability>>>(0)
                                .ok()?
                                .0;
                            let vram =
                                u32::try_from(nr.try_get::<_, i32>(1).ok()?.max(0)).unwrap_or(0);
                            let drv: Option<String> = nr.try_get(2).ok()?;
                            let arch: Option<String> = nr.try_get(3).ok()?;
                            let cc_avail: bool = nr.try_get(4).ok()?;
                            if !cc_avail
                                || !crate::normalize_runtime_capabilities(caps)
                                    .contains(&crate::RuntimeCapability::GpuMemoryCheckpoint)
                            {
                                return None;
                            }
                            mabox_core::fsm::node::GpuCheckpointCompatSpec::from_raw(
                                drv.as_deref()?,
                                arch.as_deref()?,
                                vram,
                                persisted.policy.gpu_count,
                            )
                        })
                } else {
                    None
                };
                let cp_rec = CheckpointRecord {
                    tenant: persisted.tenant.clone(),
                    sandbox: cp.source_sandbox.clone(),
                    checkpoint_id: cp.checkpoint_id.clone(),
                    status: CheckpointStatus::Active,
                    pool: persisted.pool_id().to_owned(),
                    node_id: persisted.assigned_node.clone(),
                    storage_bytes: None,
                    compat_class_id,
                    gpu_compat: derived_gpu_compat,
                    created_unix_ms: at_unix_ms,
                    deleted_unix_ms: None,
                    error: None,
                    remote_state: crate::CheckpointRemoteState::Durable,
                    durable_unix_ms: None,
                    snapshot_kind,
                    metadata,
                    attestation: event.attestation.clone(),
                };
                let created_i64 = u64_to_i64(at_unix_ms, "checkpoint.created_unix_ms")?;
                let cp_stmt = client
                    .prepare_cached(
                        "INSERT INTO mabox_checkpoints \
                         (tenant_id, sandbox_id, checkpoint_id, status, pool, created_unix_ms, payload) \
                         VALUES ($1, $2, $3, 'active', $4, $5, $6) \
                         ON CONFLICT (tenant_id, sandbox_id, checkpoint_id) DO UPDATE SET \
                             status = 'active', \
                             pool = EXCLUDED.pool, \
                             payload = jsonb_set(\
                                 jsonb_set(EXCLUDED.payload, '{created_unix_ms}', to_jsonb(LEAST(mabox_checkpoints.created_unix_ms, EXCLUDED.created_unix_ms))), \
                                 '{storage_bytes}', COALESCE(mabox_checkpoints.payload->'storage_bytes', 'null'::jsonb)\
                             )",
                    )
                    .await
                    .map_err(backend_err)?;
                client
                    .execute(
                        &cp_stmt,
                        &[
                            &cp_rec.tenant,
                            &cp_rec.sandbox,
                            &cp_rec.checkpoint_id,
                            &cp_rec.pool,
                            &created_i64,
                            &Json(&cp_rec),
                        ],
                    )
                    .await
                    .map_err(backend_err)?;
            }
            return persisted.to_public();
        }
        Ok(None) => {}
        Err(error) if is_division_by_zero(&error) => {}
        Err(error) => return Err(ControlError::Store(backend_err(error))),
    }

    let operation = fetch_operation(client, &event.operation_id)
        .await?
        .ok_or_else(|| {
            ControlError::InvalidNodeState("node event references an unknown operation".into())
        })?;
    if operation.tenant != key.tenant || operation.sandbox != sandbox_id {
        return Err(ControlError::InvalidNodeState(
            "node event operation does not belong to the target".into(),
        ));
    }
    let sandbox = fetch_sandbox(client, key)
        .await?
        .ok_or_else(|| ControlError::NotFound(key.clone()))?;
    if mabox_core::fsm::sandbox::validate_node_event_fences(
        mabox_core::fsm::FenceStamp::new(sandbox.runtime_generation, sandbox.fence_token),
        mabox_core::fsm::FenceStamp::new(operation.generation, operation.fence_token),
        mabox_core::fsm::FenceStamp::new(event.generation, event.fence_token),
    )
    .is_err()
    {
        return Err(ControlError::StaleFence {
            expected_generation: sandbox.runtime_generation,
            expected_fence: sandbox.fence_token,
        });
    }
    if mabox_core::fsm::sandbox::validate_exec_completion(matches!(
        operation.phase,
        OperationPhase::Succeeded | OperationPhase::Failed
    ))
    .is_err()
    {
        let public = sandbox.to_public()?;
        bump_revision(client).await?;
        return Ok(public);
    }
    mabox_core::fsm::sandbox::evaluate_node_event_transition_with_op(
        sandbox.observed.into(),
        event.observed.into(),
        event.error.is_some(),
        matches!(
            operation.kind,
            OperationKind::Resume | OperationKind::Restore
        ),
        operation.kind == OperationKind::LiveDiskSnapshot,
    )
    .map_err(|err| map_node_event_fsm_error(err, event.observed))?;

    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_exec(
    client: &Client,
    key: &SandboxKey,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    request: &ExecRequest,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<ExecOperationRef, ControlError> {
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let now_ms = unix_now_ms();
    let now_i64 = u64_to_i64(now_ms, "last_activity_unix_ms")?;
    let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
    let idem_key = idempotency_key.0.as_str();
    let audit_at = now_i64;
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let sql = format!(
        "WITH updated_sb AS (\
             UPDATE mabox_sandboxes \
             SET last_activity_unix_ms = $3::bigint, \
                 autopause_due_at_unix_ms = CASE \
                     WHEN NOT autopause_enabled THEN NULL \
                     WHEN ($3::bigint::numeric + autopause_idle_ttl_ms::numeric) > 9223372036854775807 THEN NULL \
                     ELSE $3::bigint + autopause_idle_ttl_ms \
                 END, \
                 revision = revision + 1 \
             WHERE tenant_id = $1 \
               AND sandbox_id = $2 \
               AND revision = $4 \
               AND observed = 'Running' \
               AND assigned_node IS NOT NULL \
               AND NOT EXISTS (\
                   SELECT 1 FROM mabox_idempotency_keys \
                   WHERE tenant_id = $1 AND idempotency_key = $5\
               ) \
             RETURNING {SELECT_SANDBOX_COLS}\
         ), seqs AS MATERIALIZED (\
             SELECT nextval('mabox_control_seq') AS op_seq, \
                    nextval('mabox_control_seq') AS audit_seq, \
                    nextval('mabox_order_seq') AS ord, \
                    nextval('mabox_revision_seq') AS rev, \
                    u.* \
             FROM updated_sb u\
         ), ins_idem AS (\
             INSERT INTO mabox_idempotency_keys (\
                 tenant_id, idempotency_key, operation_id, insert_order\
             ) \
             SELECT $1, $5, 'op-' || s.op_seq::text, s.ord \
             FROM seqs s\
         ), ins_op AS (\
             INSERT INTO mabox_operations (\
                 operation_id, kind, tenant_id, sandbox_id, phase, \
                 generation, fence_token, command, error, insert_order\
             ) \
             SELECT 'op-' || s.op_seq::text, 'Exec', $1, $2, 'Running', \
                    s.runtime_generation, s.fence_token, NULL, NULL, s.ord \
             FROM seqs s\
         ), ins_req AS (\
             INSERT INTO mabox_exec_requests (\
                 operation_id, tenant_id, sandbox_id, request, insert_order\
             ) \
             SELECT 'op-' || s.op_seq::text, $1, $2, $6, s.ord \
             FROM seqs s\
         ), ins_audit AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || s.audit_seq::text, $7, $1, $2, \
                    'operation.exec.requested', 'control-plane', \
                    'op-' || s.op_seq::text, '{{\"phase\":\"Running\"}}'::jsonb, s.ord \
             FROM seqs s{audit_guard}\
         ) \
         SELECT 'op-' || s.op_seq::text, {SELECT_SANDBOX_COLS} FROM seqs s"
    );
    let cte_stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;

    for _attempt in 0..2 {
        match client
            .query_opt(
                &cte_stmt,
                &[
                    &tenant,
                    &sandbox_id,
                    &now_i64,
                    &expected_i64,
                    &idem_key,
                    &Json(request),
                    &audit_at,
                ],
            )
            .await
        {
            Ok(Some(row)) => {
                let operation_id: String = row.try_get(0).map_err(backend_err)?;
                let sandbox = decode_sandbox(&row, 1)?;
                let generation = sandbox.runtime_generation;
                let fence_token = sandbox.fence_token;
                let public_sandbox = sandbox.to_public()?;
                let operation = Operation {
                    id: operation_id.clone(),
                    kind: OperationKind::Exec,
                    sandbox: key.clone(),
                    phase: OperationPhase::Running,
                    generation,
                    fence_token,
                    error: None,
                };
                if let Some(sink) = external_audit {
                    sink.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms: now_ms,
                        tenant: tenant.to_owned(),
                        sandbox: sandbox_id.to_owned(),
                        action: "operation.exec.requested".to_owned(),
                        actor: "control-plane".to_owned(),
                        operation_id: Some(operation_id.clone()),
                        details: json!({"phase": "Running"}),
                    });
                }
                return Ok(ExecOperationRef {
                    operation_id: operation_id.clone(),
                    sandbox: public_sandbox,
                    operation,
                    request: NodeExecRequest {
                        operation_id,
                        sandbox: sandbox_id.to_owned(),
                        generation,
                        fence_token,
                        request: request.clone(),
                    },
                    replayed: false,
                });
            }
            Ok(None) => {}
            Err(error) if is_unique_violation(&error, "mabox_idempotency_keys_pkey") => {}
            Err(error) => return Err(ControlError::Store(backend_err(error))),
        }

        if let Some(op_id) = fetch_idempotency(client, tenant, idem_key).await? {
            let operation = fetch_operation(client, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("exec idempotency record has no operation".into())
            })?;
            if operation.kind != OperationKind::Exec {
                return Err(ControlError::IdempotencyConflict);
            }
            let sandbox = fetch_sandbox(client, key)
                .await?
                .ok_or_else(|| ControlError::NotFound(key.clone()))?;
            let req_stmt = client
                .prepare_cached(
                    "SELECT operation_id, tenant_id, sandbox_id, request \
                     FROM mabox_exec_requests WHERE operation_id = $1",
                )
                .await
                .map_err(backend_err)?;
            let req_row = client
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
            bump_revision(client).await?;
            return Ok(exec_ref);
        }

        let sandbox = fetch_sandbox(client, key)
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
    }

    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_apply_node_exec_result(
    client: &Client,
    key: &SandboxKey,
    result: &NodeExecResult,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<ExecRecord, ControlError> {
    if result.sandbox != key.sandbox.as_str() {
        return Err(ControlError::InvalidNodeState(
            "exec result sandbox does not match the target".into(),
        ));
    }

    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let expected_gen = u64_to_i64(result.generation, "generation")?;
    let expected_fence = u64_to_i64(result.fence_token, "fence_token")?;
    let req_id = u64_to_i64(result.request_id, "exec_result.request_id")?;
    let stdout = result.stdout.as_slice();
    let stderr = result.stderr.as_slice();
    let exit_code = if result.error.is_some() {
        None
    } else {
        Some(result.exit_code)
    };
    let phase = if result.error.is_some() {
        OperationPhase::Failed
    } else {
        OperationPhase::Succeeded
    };
    let phase_str = operation_phase_to_str(phase);
    let audit_now_ms = unix_now_ms();
    let audit_at = u64_to_i64(audit_now_ms, "audit_event.at_unix_ms")?;
    let audit_details = json!({"phase": phase, "error": result.error});
    let attestation = result.attestation.as_ref().map(Json);
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let cte_sql = format!(
        "WITH eligible AS MATERIALIZED (\
                 SELECT o.operation_id \
                 FROM mabox_operations o \
                 WHERE o.operation_id = $1 \
                   AND o.kind = 'Exec' \
                   AND o.tenant_id = $2 \
                   AND o.sandbox_id = $3 \
                   AND o.generation = $4 \
                   AND o.fence_token = $5 \
                   AND o.phase = 'Running' \
                   AND NOT EXISTS (\
                       SELECT 1 FROM mabox_exec_results r WHERE r.operation_id = $1\
                   )\
             ), ins_res AS (\
                 INSERT INTO mabox_exec_results (\
                     operation_id, request_id, stdout, stderr, exit_code, error, attestation, insert_order\
                 ) \
                 SELECT e.operation_id, $6, $7, $8, $9, $10, $14, nextval('mabox_order_seq') \
                 FROM eligible e \
                 ON CONFLICT (operation_id) DO NOTHING \
                 RETURNING operation_id, insert_order\
             ), upd_op AS (\
                 UPDATE mabox_operations o \
                 SET phase = $11, error = $10 \
                 FROM ins_res r \
                 WHERE o.operation_id = r.operation_id\
             ), upd_sb_act AS (\
                 UPDATE mabox_sandboxes s \
                 SET last_activity_unix_ms = GREATEST(s.last_activity_unix_ms, $12), \
                     autopause_due_at_unix_ms = CASE \
                         WHEN NOT s.autopause_enabled THEN NULL \
                         WHEN (GREATEST(s.last_activity_unix_ms, $12)::numeric + s.autopause_idle_ttl_ms::numeric) > 9223372036854775807 THEN NULL \
                         ELSE GREATEST(s.last_activity_unix_ms, $12) + s.autopause_idle_ttl_ms \
                     END \
                 FROM ins_res r \
                 WHERE s.tenant_id = $2 \
                   AND s.sandbox_id = $3 \
                   AND s.observed = 'Running'\
             ), ins_audit AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                        $12, $2, $3, 'operation.exec.transitioned', \
                        'control-plane', r.operation_id, $13, r.insert_order \
                 FROM ins_res r{audit_guard}\
             ) \
             SELECT r.operation_id, nextval('mabox_revision_seq') FROM ins_res r"
    );
    let cte_stmt = client.prepare_cached(&cte_sql).await.map_err(backend_err)?;

    if client
        .query_opt(
            &cte_stmt,
            &[
                &result.operation_id,
                &tenant,
                &sandbox_id,
                &expected_gen,
                &expected_fence,
                &req_id,
                &stdout,
                &stderr,
                &exit_code,
                &result.error,
                &phase_str,
                &audit_at,
                &audit_details,
                &attestation,
            ],
        )
        .await
        .map_err(backend_err)?
        .is_some()
    {
        if let Some(sink) = external_audit {
            sink.emit_background(AuditEvent {
                event_id: String::new(),
                at_unix_ms: audit_now_ms,
                tenant: tenant.to_owned(),
                sandbox: sandbox_id.to_owned(),
                action: "operation.exec.transitioned".to_owned(),
                actor: "control-plane".to_owned(),
                operation_id: Some(result.operation_id.clone()),
                details: audit_details,
            });
        }
        return Ok(ExecRecord {
            operation_id: result.operation_id.clone(),
            request_id: result.request_id,
            stdout: result.stdout.clone(),
            stderr: result.stderr.clone(),
            exit_code,
            error: result.error.clone(),
            attestation: result.attestation.clone(),
        });
    }

    let operation = fetch_operation(client, &result.operation_id)
        .await?
        .ok_or_else(|| {
            ControlError::InvalidNodeState("exec result references an unknown operation".into())
        })?;
    if operation.kind != OperationKind::Exec
        || operation.tenant != key.tenant
        || operation.sandbox != sandbox_id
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

    let select_existing_stmt = client
        .prepare_cached(
            "SELECT operation_id, request_id, stdout, stderr, exit_code, error, attestation \
             FROM mabox_exec_results WHERE operation_id = $1",
        )
        .await
        .map_err(backend_err)?;
    if let Some(row) = client
        .query_opt(&select_existing_stmt, &[&result.operation_id])
        .await
        .map_err(backend_err)?
    {
        let persisted = decode_exec_result(&row, 0)?;
        bump_revision(client).await?;
        return Ok(ExecRecord {
            operation_id: persisted.operation_id,
            request_id: persisted.request_id,
            stdout: persisted.stdout,
            stderr: persisted.stderr,
            exit_code: persisted.exit_code,
            error: persisted.error,
            attestation: persisted.attestation,
        });
    }
    if operation.phase != OperationPhase::Running {
        return Err(ControlError::InvalidNodeState(format!(
            "exec operation {} is no longer running ({:?})",
            operation.id, operation.phase
        )));
    }

    Err(ControlError::Store(StoreError::Conflict))
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn op_fork_from_checkpoint_with_options(
    client: &Client,
    source: &SandboxKey,
    child: &SandboxKey,
    idempotency_key: &IdempotencyKey,
    now_unix_ms: u64,
    policy_override: Option<&SandboxPolicy>,
    checkpoint_id: Option<&str>,
    options: &crate::RestoreOptions,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<OperationRef, ControlError> {
    if let Some(cp_id) = checkpoint_id {
        validate_checkpoint_id(cp_id)?;
    }
    let normalized_override = match policy_override {
        Some(override_policy) => {
            let mut normalized = override_policy.clone();
            normalized.validate()?;
            normalized.ensure_secret_placeholders();
            Some(normalized)
        }
        None => None,
    };

    let src_tenant = source.tenant.as_str();
    let src_sandbox = source.sandbox.as_str();
    let child_tenant = child.tenant.as_str();
    let child_name = child.sandbox.as_str();
    let idem_key = idempotency_key.0.as_str();
    let now_i64 = u64_to_i64(now_unix_ms, "last_activity_unix_ms")?;
    let audit_now_ms = unix_now_ms();
    let audit_at = u64_to_i64(audit_now_ms, "audit_event.at_unix_ms")?;
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let sql = format!(
        "WITH src AS MATERIALIZED (\
             SELECT runtime_generation \
             FROM mabox_sandboxes \
             WHERE tenant_id = $1 \
               AND sandbox_id = $2 \
               AND NOT EXISTS (\
                   SELECT 1 FROM mabox_idempotency_keys \
                   WHERE tenant_id = $3 AND idempotency_key = $5\
               ) \
               AND NOT EXISTS (\
                   SELECT 1 FROM mabox_sandboxes \
                   WHERE sandbox_id = $4\
               )\
         ), seqs AS MATERIALIZED (\
             SELECT nextval('mabox_control_seq') AS op_seq, \
                    nextval('mabox_control_seq') AS audit_seq, \
                    nextval('mabox_order_seq') AS ord, \
                    nextval('mabox_revision_seq') AS rev, \
                    s.runtime_generation + 1 AS child_gen \
             FROM src s\
         ), ins_idem AS (\
             INSERT INTO mabox_idempotency_keys (\
                 tenant_id, idempotency_key, operation_id, insert_order\
             ) \
             SELECT $3, $5, 'op-' || s.op_seq::text, s.ord \
             FROM seqs s\
         ), ins_sb AS (\
             INSERT INTO mabox_sandboxes (\
                 tenant_id, sandbox_id, spec, desired, observed, runtime_generation, \
                 fence_token, assigned_node, checkpoint, lease_expires_at_unix_ms, \
                 lease_hard_deadline_unix_ms, lease_renewal_window_ms, revision, \
                 autopause_enabled, autopause_idle_ttl_ms, autopause_grace_period_ms, \
                 autopause_due_at_unix_ms, policy, last_activity_unix_ms, pending_assignment, insert_order\
             ) \
             SELECT $3, $4, $8, 'Running', 'Creating', s.child_gen, \
                    0, NULL, $9, $10, \
                    $11, $12, 1, \
                    $13, $14, $15, \
                    $16, $17, $6, FALSE, s.ord \
             FROM seqs s \
             RETURNING {SELECT_SANDBOX_COLS}\
         ), ins_op AS (\
             INSERT INTO mabox_operations (\
                 operation_id, kind, tenant_id, sandbox_id, phase, \
                 generation, fence_token, command, error, insert_order\
             ) \
             SELECT 'op-' || s.op_seq::text, 'Fork', $3, $4, 'Succeeded', \
                    s.child_gen, 0, NULL, NULL, s.ord \
             FROM seqs s\
         ), ins_audit AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || s.audit_seq::text, $7, $3, $4, \
                    'operation.fork.requested', 'control-plane', \
                    'op-' || s.op_seq::text, '{{\"phase\":\"Succeeded\"}}'::jsonb, s.ord \
             FROM seqs s{audit_guard}\
         ) \
         SELECT 'op-' || s.op_seq::text, \
                b.tenant_id, b.sandbox_id, b.spec, b.desired, b.observed, b.runtime_generation, \
                b.fence_token, b.assigned_node, b.checkpoint, b.lease_expires_at_unix_ms, \
                b.lease_hard_deadline_unix_ms, b.lease_renewal_window_ms, b.revision, \
                b.policy, b.last_activity_unix_ms, b.pending_assignment \
         FROM seqs s \
         INNER JOIN ins_sb b ON TRUE"
    );
    let cte_stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    let exists_stmt = client
        .prepare_cached("SELECT 1 FROM mabox_sandboxes WHERE sandbox_id = $1")
        .await
        .map_err(backend_err)?;

    for _attempt in 0..2 {
        if let Some(op_id) = fetch_idempotency(client, child_tenant, idem_key).await? {
            let operation = fetch_operation(client, &op_id).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("fork idempotency record has no operation".into())
            })?;
            let sandbox = fetch_sandbox(client, child).await?.ok_or_else(|| {
                ControlError::InvalidNodeState("fork idempotency record has no sandbox".into())
            })?;
            let op_ref = build_replay_op_ref(&operation, &sandbox)?;
            bump_revision(client).await?;
            return Ok(op_ref);
        }

        if client
            .query_opt(&exists_stmt, &[&child_name])
            .await
            .map_err(backend_err)?
            .is_some()
        {
            return Err(ControlError::AlreadyExists(child.clone()));
        }
        if source.tenant != child.tenant {
            return Err(ControlError::InvalidNodeState(format!(
                "cross-tenant fork is forbidden: source tenant {:?} != child tenant {:?}",
                source.tenant, child.tenant
            )));
        }

        let src_sb = fetch_sandbox(client, source)
            .await?
            .ok_or_else(|| ControlError::NotFound(source.clone()))?;
        let is_dormant_fork =
            src_sb.observed == SandboxStateWire::Dormant && checkpoint_id.is_none();
        let (resolved_cp, snapshot_kind) = if is_dormant_fork {
            (None, CheckpointKind::DiskOnly)
        } else {
            let cp =
                resolve_pg_checkpoint(client, source, src_sb.checkpoint.as_ref(), checkpoint_id)
                    .await?;
            let kind = resolve_pg_checkpoint_snapshot_kind(client, &source.tenant, &cp).await?;
            (Some(cp), kind)
        };
        let mut child_spec = src_sb.spec.clone();
        let mut child_policy = if let Some(mut ov) = normalized_override.clone() {
            if ov.pool.trim().is_empty() || is_default_pool_id(&ov.pool) {
                ov.pool.clone_from(&src_sb.policy.pool);
            }
            ov
        } else {
            src_sb.policy.clone()
        };
        if is_dormant_fork {
            child_policy.lazy_compute = true;
        }
        child_policy.prepare_for_fork(
            child.sandbox.as_str(),
            src_sb.runtime_generation.saturating_add(1),
            normalized_override.is_some(),
        );
        if is_dormant_fork {
            child_policy.labels.insert(
                crate::DORMANT_FORK_SOURCE_LABEL.to_owned(),
                source.sandbox.as_str().to_owned(),
            );
            child_policy.labels.insert(
                crate::DORMANT_FORK_SOURCE_FENCE_LABEL.to_owned(),
                src_sb.fence_token.to_string(),
            );
            if let Some(node_id) = src_sb.assigned_node.as_ref() {
                child_policy.labels.insert(
                    crate::DORMANT_FORK_SOURCE_NODE_LABEL.to_owned(),
                    node_id.clone(),
                );
            }
        }
        options.validate_and_apply_for_snapshot_kind(
            &mut child_spec,
            &mut child_policy,
            snapshot_kind,
        )?;
        let lease = LeaseRecord::from_spec(&child_spec.to_spec()?, now_unix_ms);
        let lease_expires = lease
            .expires_at_unix_ms
            .map(|value| u64_to_i64(value, "lease.expires_at_unix_ms"))
            .transpose()?;
        let lease_hard = lease
            .hard_deadline_unix_ms
            .map(|value| u64_to_i64(value, "lease.hard_deadline_unix_ms"))
            .transpose()?;
        let lease_renewal = u64_to_i64(lease.renewal_window_ms, "lease.renewal_window_ms")?;
        let ap_enabled = child_policy.autopause.enabled;
        let ap_idle = u64_to_i64(child_policy.autopause.idle_ttl_ms, "autopause_idle_ttl_ms")?;
        let ap_grace = u64_to_i64(
            child_policy.autopause.grace_period_ms,
            "autopause_grace_period_ms",
        )?;
        let ap_due = if ap_enabled {
            now_unix_ms
                .checked_add(child_policy.autopause.idle_ttl_ms)
                .and_then(|v| i64::try_from(v).ok())
        } else {
            None
        };

        match client
            .query_opt(
                &cte_stmt,
                &[
                    &src_tenant,
                    &src_sandbox,
                    &child_tenant,
                    &child_name,
                    &idem_key,
                    &now_i64,
                    &audit_at,
                    &Json(&child_spec),
                    &resolved_cp.as_ref().map(Json),
                    &lease_expires,
                    &lease_hard,
                    &lease_renewal,
                    &ap_enabled,
                    &ap_idle,
                    &ap_grace,
                    &ap_due,
                    &Json(&child_policy),
                ],
            )
            .await
        {
            Ok(Some(row)) => {
                let operation_id: String = row.try_get(0).map_err(backend_err)?;
                let child_record = decode_sandbox(&row, 1)?;
                let generation = child_record.runtime_generation;
                let public_sandbox = child_record.to_public()?;
                let operation = Operation {
                    id: operation_id.clone(),
                    kind: OperationKind::Fork,
                    sandbox: child.clone(),
                    phase: OperationPhase::Succeeded,
                    generation,
                    fence_token: 0,
                    error: None,
                };
                if let Some(sink) = external_audit {
                    sink.emit_background(AuditEvent {
                        event_id: String::new(),
                        at_unix_ms: audit_now_ms,
                        tenant: child_tenant.to_owned(),
                        sandbox: child_name.to_owned(),
                        action: "operation.fork.requested".to_owned(),
                        actor: "control-plane".to_owned(),
                        operation_id: Some(operation_id.clone()),
                        details: json!({"phase": "Succeeded"}),
                    });
                }
                return Ok(OperationRef {
                    operation_id,
                    sandbox: public_sandbox,
                    operation,
                    command: None,
                    replayed: false,
                });
            }
            Ok(None) => {}
            Err(error)
                if is_sandbox_unique_violation(&error)
                    || is_unique_violation(&error, "mabox_idempotency_keys_pkey") => {}
            Err(error) => return Err(ControlError::Store(backend_err(error))),
        }
    }

    Err(ControlError::Store(StoreError::Conflict))
}

pub(crate) async fn resolve_pg_checkpoint_snapshot_kind(
    client: &Client,
    tenant: &str,
    checkpoint: &CheckpointRef,
) -> Result<CheckpointKind, ControlError> {
    let stmt = client
        .prepare_cached(
            "SELECT payload->>'snapshot_kind' FROM mabox_checkpoints \
             WHERE tenant_id = $1 AND sandbox_id = $2 AND checkpoint_id = $3",
        )
        .await
        .map_err(backend_err)?;
    let kind_str: Option<String> = client
        .query_opt(
            &stmt,
            &[
                &tenant,
                &checkpoint.source_sandbox,
                &checkpoint.checkpoint_id,
            ],
        )
        .await
        .map_err(backend_err)?
        .and_then(|row| row.try_get::<_, Option<String>>(0).ok().flatten());
    Ok(if kind_str.as_deref() == Some("disk_only") {
        CheckpointKind::DiskOnly
    } else {
        CheckpointKind::FullMemoryAndDisk
    })
}

pub(crate) async fn resolve_pg_checkpoint(
    client: &Client,
    key: &SandboxKey,
    current_checkpoint: Option<&CheckpointRef>,
    requested_checkpoint_id: Option<&str>,
) -> Result<CheckpointRef, ControlError> {
    if let Some(req_id) = requested_checkpoint_id {
        validate_checkpoint_id(req_id)?;
        let stmt = client
            .prepare_cached(
                "SELECT status, sandbox_id, checkpoint_id FROM mabox_checkpoints \
                 WHERE tenant_id = $1 AND sandbox_id = $2 AND checkpoint_id = $3",
            )
            .await
            .map_err(backend_err)?;
        if let Some(row) = client
            .query_opt(&stmt, &[&key.tenant, &key.sandbox.as_str(), &req_id])
            .await
            .map_err(backend_err)?
        {
            let status: String = row.try_get(0).map_err(backend_err)?;
            let fsm_status = if status == "deleting" {
                mabox_core::fsm::checkpoint::CheckpointLifecycleStatus::Deleting
            } else {
                mabox_core::fsm::checkpoint::CheckpointLifecycleStatus::Active
            };
            if mabox_core::fsm::checkpoint::evaluate_checkpoint_resolvable(fsm_status).is_err() {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {}/{req_id} is being deleted",
                    key.sandbox
                )));
            }
            return Ok(CheckpointRef {
                source_sandbox: row.try_get(1).map_err(backend_err)?,
                checkpoint_id: row.try_get(2).map_err(backend_err)?,
            });
        }
        if let Some(cur) = current_checkpoint
            && cur.checkpoint_id == req_id
        {
            let del_stmt = client
                .prepare_cached(
                    "SELECT 1 FROM mabox_checkpoints \
                     WHERE tenant_id = $1 AND sandbox_id = $2 AND checkpoint_id = $3 AND status = 'deleting' LIMIT 1",
                )
                .await
                .map_err(backend_err)?;
            if client
                .query_opt(
                    &del_stmt,
                    &[&key.tenant, &cur.source_sandbox, &cur.checkpoint_id],
                )
                .await
                .map_err(backend_err)?
                .is_some()
            {
                return Err(ControlError::InvalidNodeState(format!(
                    "checkpoint {}/{} is being deleted",
                    cur.source_sandbox, cur.checkpoint_id
                )));
            }
            return Ok(cur.clone());
        }
        return Err(ControlError::MissingCheckpoint(key.clone()));
    }

    let Some(cur) = current_checkpoint else {
        return Err(ControlError::MissingCheckpoint(key.clone()));
    };
    let del_stmt = client
        .prepare_cached(
            "SELECT 1 FROM mabox_checkpoints \
             WHERE tenant_id = $1 AND sandbox_id = $2 AND checkpoint_id = $3 AND status = 'deleting' LIMIT 1",
        )
        .await
        .map_err(backend_err)?;
    if client
        .query_opt(
            &del_stmt,
            &[&key.tenant, &cur.source_sandbox, &cur.checkpoint_id],
        )
        .await
        .map_err(backend_err)?
        .is_some()
    {
        return Err(ControlError::InvalidNodeState(format!(
            "checkpoint {}/{} is being deleted",
            cur.source_sandbox, cur.checkpoint_id
        )));
    }
    Ok(cur.clone())
}

async fn fail_pg_building_templates_for_node(
    client: &Client,
    node_id: &str,
    reason: &str,
    at_unix_ms: u64,
) -> Result<(), ControlError> {
    let select_stmt = client
        .prepare_cached(
            "SELECT tenant_id, template_id, payload \
             FROM mabox_templates \
             WHERE (status = 'building' AND payload->>'assigned_builder_node' = $1) \
                OR EXISTS ( \
                    SELECT 1 \
                    FROM jsonb_array_elements(COALESCE(payload->'builds', '[]'::jsonb)) b \
                    WHERE b->>'phase' IN ('building', 'publishing') \
                      AND b->>'assigned_builder_node' = $1 \
                )",
        )
        .await
        .map_err(backend_err)?;
    let rows = client
        .query(&select_stmt, &[&node_id])
        .await
        .map_err(backend_err)?;
    if rows.is_empty() {
        return Ok(());
    }
    let update_stmt = client
        .prepare_cached(
            "UPDATE mabox_templates \
             SET status = $3, updated_unix_ms = $4, payload = $5 \
             WHERE tenant_id = $1 AND template_id = $2",
        )
        .await
        .map_err(backend_err)?;
    for row in rows {
        let payload: Json<crate::TemplateRecord> = row.try_get(2).map_err(backend_err)?;
        let mut record = payload.0;
        if crate::fail_active_builds_for_node_on_record(&mut record, node_id, reason, at_unix_ms) {
            let status = record.status.as_str();
            let upd_i64 = u64_to_i64(record.updated_unix_ms, "template.updated_unix_ms")?;
            client
                .execute(
                    &update_stmt,
                    &[
                        &record.tenant,
                        &record.template_id,
                        &status,
                        &upd_i64,
                        &Json(&record),
                    ],
                )
                .await
                .map_err(backend_err)?;
        }
    }
    Ok(())
}

pub(crate) async fn op_reconcile_node_restart_at(
    client: &Client,
    node: &NodeId,
    at_unix_ms: u64,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<u64, ControlError> {
    let empty = HashSet::new();
    Ok(
        op_reconcile_node_restart_preserving_at(client, node, &empty, at_unix_ms, external_audit)
            .await?
            .failed_sandboxes,
    )
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_reconcile_node_restart_preserving_at(
    client: &Client,
    node: &NodeId,
    preserved_sandboxes: &HashSet<String>,
    at_unix_ms: u64,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<NodeRestartReconcileReport, ControlError> {
    let node_id = node.0.as_str();
    let err_msg = "node agent restarted before runtime reattach";
    let audit_at = u64_to_i64(at_unix_ms, "audit_event.at_unix_ms")?;
    let audit_details = json!({"phase": OperationPhase::Failed, "error": err_msg});
    let preserved_vec: Vec<String> = preserved_sandboxes.iter().cloned().collect();
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };
    let sql = format!(
        "WITH preserved_sb AS MATERIALIZED (\
             SELECT tenant_id, sandbox_id, observed, runtime_generation, fence_token \
             FROM mabox_sandboxes \
             WHERE assigned_node = $1 \
               AND observed IN ('Running', 'Paused') \
               AND sandbox_id = ANY($5::text[]) \
             ORDER BY insert_order ASC\
         ), ins_preserved_audits AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                    $3, p.tenant_id, p.sandbox_id, \
                    'node.reattached', \
                    'control-plane', NULL, \
                    jsonb_build_object(\
                        'node_id', $1, \
                        'observed', p.observed, \
                        'generation', p.runtime_generation, \
                        'fence_token', p.fence_token\
                    ), \
                    nextval('mabox_order_seq') \
             FROM preserved_sb p{audit_guard} \
             RETURNING sandbox_id\
         ), updated_sb AS (\
             UPDATE mabox_sandboxes \
             SET observed = 'Failed', \
                 desired = 'Stopped', \
                 assigned_node = NULL, \
                 runtime_generation = runtime_generation + 1, \
                 fence_token = fence_token + 1, \
                 revision = revision + 1, \
                 autopause_due_at_unix_ms = NULL \
             WHERE assigned_node = $1 \
               AND observed NOT IN ('Stopped', 'Failed') \
               AND NOT (observed IN ('Running', 'Paused') AND sandbox_id = ANY($5::text[])) \
             RETURNING tenant_id, sandbox_id, spec, runtime_generation, fence_token, insert_order\
         ), ordered_sb AS MATERIALIZED (\
             SELECT tenant_id, sandbox_id, spec, runtime_generation, fence_token \
             FROM updated_sb \
             ORDER BY insert_order ASC\
         ), updated_ops AS (\
             UPDATE mabox_operations o \
             SET phase = 'Failed', error = $2 \
             FROM updated_sb s \
             WHERE o.tenant_id = s.tenant_id \
               AND o.sandbox_id = s.sandbox_id \
               AND o.phase IN ('Pending', 'Running') \
             RETURNING o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.insert_order\
         ), ordered_ops AS MATERIALIZED (\
             SELECT operation_id, kind, tenant_id, sandbox_id \
             FROM updated_ops \
             ORDER BY insert_order ASC\
         ), ins_audits AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                    $3, o.tenant_id, o.sandbox_id, \
                    'operation.' || lower(o.kind) || '.transitioned', \
                    'control-plane', o.operation_id, $4, nextval('mabox_order_seq') \
             FROM ordered_ops o{audit_guard} \
             RETURNING event_id\
         ), ins_metering_audits AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                    $3, s.tenant_id, s.sandbox_id, \
                    'metering.state_transition', \
                    'control-plane', NULL, \
                    jsonb_build_object(\
                        'observed', 'Failed', \
                        'vcpu_count', s.spec->'vcpu_count', \
                        'memory_mib', s.spec->'memory_mib', \
                        'generation', s.runtime_generation, \
                        'fence_token', s.fence_token\
                    ), \
                    nextval('mabox_order_seq') \
             FROM ordered_sb s \
             CROSS JOIN (SELECT count(*) FROM ins_audits) AS _after_ops{audit_guard}\
         ) \
         SELECT (SELECT count(*)::bigint FROM updated_sb), \
                COALESCE((SELECT array_agg(sandbox_id) FROM preserved_sb), ARRAY[]::text[]), \
                COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id, sandbox_id)) FROM updated_sb), '[]'::jsonb), \
                nextval('mabox_revision_seq')"
    );
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    let row = client
        .query_one(
            &stmt,
            &[
                &node_id,
                &err_msg,
                &audit_at,
                &audit_details,
                &preserved_vec,
            ],
        )
        .await
        .map_err(backend_err)?;
    let affected = row.try_get::<_, i64>(0).map_err(backend_err)?;
    let preserved: Vec<String> = row.try_get(1).map_err(backend_err)?;
    fail_pg_building_templates_for_node(
        client,
        node_id,
        "builder node restarted before template build completed",
        at_unix_ms,
    )
    .await?;
    let failed_sandboxes = u64::try_from(affected)
        .map_err(|_| ControlError::Store(StoreError::Backend("negative reconcile count".into())))?;
    if (failed_sandboxes > 0 || !preserved.is_empty())
        && let Some(sink) = external_audit
    {
        sink.emit_background(AuditEvent {
            event_id: String::new(),
            at_unix_ms,
            tenant: "_system".to_owned(),
            sandbox: node_id.to_owned(),
            action: "node.restart_reconciled".to_owned(),
            actor: node_id.to_owned(),
            operation_id: None,
            details: json!({
                "node_id": node_id,
                "failed_closed_count": failed_sandboxes,
                "preserved_count": preserved.len(),
            }),
        });
    }
    Ok(NodeRestartReconcileReport {
        failed_sandboxes,
        preserved_sandboxes: preserved,
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_reconcile_node_reattach_at(
    client: &Client,
    node: &NodeId,
    reattached: &[crate::ReattachedSandbox],
    at_unix_ms: u64,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<crate::ReattachReconciliationReport, ControlError> {
    let node_id = node.0.as_str();
    let err_msg = "node restarted without verified shim reattach";
    let audit_at = u64_to_i64(at_unix_ms, "audit_event.at_unix_ms")?;
    let audit_details = json!({"phase": OperationPhase::Failed, "error": err_msg});
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };
    let audit_and_guard = if external_audit.is_some() {
        " AND FALSE"
    } else {
        ""
    };
    let verified_rows: Vec<serde_json::Value> = reattached
        .iter()
        .filter(|r| {
            matches!(
                r.observed,
                SandboxStateWire::Running | SandboxStateWire::Paused
            )
        })
        .map(|r| {
            json!({
                "tenant_id": r.tenant,
                "sandbox_id": r.sandbox,
                "generation": i64::try_from(r.generation).unwrap_or(i64::MAX),
                "fence_token": i64::try_from(r.fence_token).unwrap_or(i64::MAX),
            })
        })
        .collect();
    let verified_json = serde_json::Value::Array(verified_rows);

    let sql = format!(
        "WITH verified AS MATERIALIZED (\
                 SELECT tenant_id, sandbox_id, generation, fence_token \
                 FROM jsonb_to_recordset($5) AS x(tenant_id text, sandbox_id text, generation bigint, fence_token bigint)\
             ), preserved AS MATERIALIZED (\
                 SELECT s.tenant_id, s.sandbox_id \
                 FROM mabox_sandboxes s \
                 JOIN verified v \
                   ON s.tenant_id = v.tenant_id \
                  AND s.sandbox_id = v.sandbox_id \
                  AND s.runtime_generation = v.generation \
                  AND s.fence_token = v.fence_token \
                 WHERE s.assigned_node = $1 \
                   AND s.observed NOT IN ('Stopped', 'Failed')\
             ), updated_sb AS (\
                 UPDATE mabox_sandboxes s \
                 SET observed = 'Failed', \
                     desired = 'Stopped', \
                     assigned_node = NULL, \
                     runtime_generation = s.runtime_generation + 1, \
                     fence_token = s.fence_token + 1, \
                     revision = s.revision + 1, \
                     autopause_due_at_unix_ms = NULL \
                 WHERE s.assigned_node = $1 \
                   AND s.observed NOT IN ('Stopped', 'Failed') \
                   AND NOT EXISTS (\
                       SELECT 1 FROM preserved p \
                       WHERE p.tenant_id = s.tenant_id AND p.sandbox_id = s.sandbox_id\
                   ) \
                 RETURNING s.tenant_id, s.sandbox_id, s.spec, s.runtime_generation, s.fence_token, s.insert_order\
             ), ordered_sb AS MATERIALIZED (\
                 SELECT tenant_id, sandbox_id, spec, runtime_generation, fence_token \
                 FROM updated_sb \
                 ORDER BY insert_order ASC\
             ), updated_ops AS (\
                 UPDATE mabox_operations o \
                 SET phase = 'Failed', error = $2 \
                 FROM updated_sb s \
                 WHERE o.tenant_id = s.tenant_id \
                   AND o.sandbox_id = s.sandbox_id \
                   AND o.phase IN ('Pending', 'Running') \
                 RETURNING o.operation_id, o.kind, o.tenant_id, o.sandbox_id, o.insert_order\
             ), ordered_ops AS MATERIALIZED (\
                 SELECT operation_id, kind, tenant_id, sandbox_id \
                 FROM updated_ops \
                 ORDER BY insert_order ASC\
             ), ins_audits AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                        $3, o.tenant_id, o.sandbox_id, \
                        'operation.' || lower(o.kind) || '.transitioned', \
                        'control-plane', o.operation_id, $4, nextval('mabox_order_seq') \
                 FROM ordered_ops o{audit_guard} \
                 RETURNING event_id\
             ), ins_metering_audits AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                        $3, s.tenant_id, s.sandbox_id, \
                        'metering.state_transition', \
                        'control-plane', NULL, \
                        jsonb_build_object(\
                            'observed', 'Failed', \
                            'vcpu_count', s.spec->'vcpu_count', \
                            'memory_mib', s.spec->'memory_mib', \
                            'generation', s.runtime_generation, \
                            'fence_token', s.fence_token\
                        ), \
                        nextval('mabox_order_seq') \
                 FROM ordered_sb s \
                 CROSS JOIN (SELECT count(*) FROM ins_audits) AS _after_ops{audit_guard} \
                 RETURNING event_id\
             ), counts AS (\
                 SELECT (SELECT count(*)::bigint FROM preserved) AS p_cnt, \
                        (SELECT count(*)::bigint FROM updated_sb) AS f_cnt\
             ), ins_reattach_audit AS (\
                 INSERT INTO mabox_audit_events (\
                     event_id, at_unix_ms, tenant_id, sandbox_id, \
                     action, actor, operation_id, details, insert_order\
                 ) \
                 SELECT 'audit-' || nextval('mabox_control_seq')::text, \
                        $3, '_system', $1, 'node.reattach_reconciled', $1, NULL, \
                        jsonb_build_object('node_id', $1, 'preserved_count', c.p_cnt, 'failed_closed_count', c.f_cnt), \
                        nextval('mabox_order_seq') \
                 FROM counts c \
                 CROSS JOIN (SELECT count(*) FROM ins_metering_audits) AS _after_m \
                 WHERE (c.p_cnt > 0 OR c.f_cnt > 0){audit_and_guard}\
             ) \
             SELECT c.p_cnt, c.f_cnt, \
                    COALESCE((SELECT jsonb_agg(jsonb_build_array(tenant_id, sandbox_id)) FROM updated_sb), '[]'::jsonb), \
                    nextval('mabox_revision_seq') \
             FROM counts c"
    );
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    let row = client
        .query_one(
            &stmt,
            &[
                &node_id,
                &err_msg,
                &audit_at,
                &audit_details,
                &verified_json,
            ],
        )
        .await
        .map_err(backend_err)?;
    let preserved = u64::try_from(row.try_get::<_, i64>(0).map_err(backend_err)?)
        .map_err(|_| ControlError::Store(StoreError::Backend("negative preserved count".into())))?;
    let failed_closed =
        u64::try_from(row.try_get::<_, i64>(1).map_err(backend_err)?).map_err(|_| {
            ControlError::Store(StoreError::Backend("negative failed_closed count".into()))
        })?;
    fail_pg_building_templates_for_node(
        client,
        node_id,
        "builder node restarted before template build completed",
        at_unix_ms,
    )
    .await?;
    if (preserved > 0 || failed_closed > 0)
        && let Some(sink) = external_audit
    {
        sink.emit_background(AuditEvent {
            event_id: String::new(),
            at_unix_ms,
            tenant: "_system".to_owned(),
            sandbox: node_id.to_owned(),
            action: "node.reattach_reconciled".to_owned(),
            actor: node_id.to_owned(),
            operation_id: None,
            details: json!({
                "node_id": node_id,
                "preserved_count": preserved,
                "failed_closed_count": failed_closed,
            }),
        });
    }
    Ok(crate::ReattachReconciliationReport {
        preserved_count: preserved,
        failed_closed_count: failed_closed,
    })
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn op_expire_unassigned_sandbox(
    client: &Client,
    key: &SandboxKey,
    expected_revision: u64,
    idempotency_key: &IdempotencyKey,
    external_audit: Option<&dyn crate::AuditStore>,
) -> Result<Option<OperationRef>, ControlError> {
    let tenant = key.tenant.as_str();
    let sandbox_id = key.sandbox.as_str();
    let expected_i64 = u64_to_i64(expected_revision, "expected_revision")?;
    let idem_key = idempotency_key.0.as_str();
    let audit_now_ms = unix_now_ms();
    let audit_at = u64_to_i64(audit_now_ms, "audit_event.at_unix_ms")?;
    let audit_guard = if external_audit.is_some() {
        " WHERE FALSE"
    } else {
        ""
    };

    let sql = format!(
        "WITH updated_sb AS (\
             UPDATE mabox_sandboxes \
             SET desired = 'Stopped', \
                 observed = 'Stopped', \
                 assigned_node = NULL, \
                 autopause_due_at_unix_ms = NULL, \
                 fence_token = fence_token + 1, \
                 revision = revision + 1 \
             WHERE tenant_id = $1 \
               AND sandbox_id = $2 \
               AND revision = $3 \
               AND observed NOT IN ('Stopped', 'Failed') \
               AND NOT EXISTS (\
                   SELECT 1 FROM mabox_idempotency_keys \
                   WHERE tenant_id = $1 AND idempotency_key = $4\
               ) \
             RETURNING {SELECT_SANDBOX_COLS}\
         ), fail_ops AS (\
             UPDATE mabox_operations \
             SET phase = 'Failed', error = 'sandbox hard lease expired' \
             WHERE tenant_id = $1 \
               AND sandbox_id = $2 \
               AND phase IN ('Pending', 'Running') \
               AND EXISTS (SELECT 1 FROM updated_sb)\
         ), seqs AS MATERIALIZED (\
             SELECT nextval('mabox_control_seq') AS op_seq, \
                    nextval('mabox_control_seq') AS audit_seq, \
                    nextval('mabox_order_seq') AS ord, \
                    nextval('mabox_revision_seq') AS rev, \
                    u.* \
             FROM updated_sb u\
         ), ins_idem AS (\
             INSERT INTO mabox_idempotency_keys (\
                 tenant_id, idempotency_key, operation_id, insert_order\
             ) \
             SELECT $1, $4, 'op-' || s.op_seq::text, s.ord \
             FROM seqs s\
         ), ins_op AS (\
             INSERT INTO mabox_operations (\
                 operation_id, kind, tenant_id, sandbox_id, phase, \
                 generation, fence_token, command, error, insert_order\
             ) \
             SELECT 'op-' || s.op_seq::text, 'Destroy', $1, $2, 'Succeeded', \
                    s.runtime_generation, s.fence_token, NULL, NULL, s.ord \
             FROM seqs s\
         ), ins_audit AS (\
             INSERT INTO mabox_audit_events (\
                 event_id, at_unix_ms, tenant_id, sandbox_id, \
                 action, actor, operation_id, details, insert_order\
             ) \
             SELECT 'audit-' || s.audit_seq::text, $5, $1, $2, \
                    'operation.destroy.requested', 'control-plane', \
                    'op-' || s.op_seq::text, '{{\"phase\":\"Succeeded\"}}'::jsonb, s.ord \
             FROM seqs s{audit_guard}\
         ) \
         SELECT 'op-' || s.op_seq::text, {SELECT_SANDBOX_COLS} FROM seqs s"
    );
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    match client
        .query_opt(
            &stmt,
            &[&tenant, &sandbox_id, &expected_i64, &idem_key, &audit_at],
        )
        .await
    {
        Ok(Some(row)) => {
            let operation_id: String = row.try_get(0).map_err(backend_err)?;
            let sandbox = decode_sandbox(&row, 1)?;
            let generation = sandbox.runtime_generation;
            let fence_token = sandbox.fence_token;
            let public_sandbox = sandbox.to_public()?;
            let operation = Operation {
                id: operation_id.clone(),
                kind: OperationKind::Destroy,
                sandbox: key.clone(),
                phase: OperationPhase::Succeeded,
                generation,
                fence_token,
                error: None,
            };
            if let Some(sink) = external_audit {
                sink.emit_background(AuditEvent {
                    event_id: String::new(),
                    at_unix_ms: audit_now_ms,
                    tenant: tenant.to_owned(),
                    sandbox: sandbox_id.to_owned(),
                    action: "operation.destroy.requested".to_owned(),
                    actor: "control-plane".to_owned(),
                    operation_id: Some(operation_id.clone()),
                    details: json!({"phase": "Succeeded"}),
                });
            }
            Ok(Some(OperationRef {
                operation_id,
                sandbox: public_sandbox,
                operation,
                command: None,
                replayed: false,
            }))
        }
        Ok(None) => Ok(None),
        Err(error) if is_unique_violation(&error, "mabox_idempotency_keys_pkey") => Ok(None),
        Err(error) => Err(ControlError::Store(backend_err(error))),
    }
}

pub(crate) async fn op_prune_history(
    client: &Client,
    audit_before_unix_ms: Option<u64>,
    ops_before_unix_ms: Option<u64>,
    max_rows: u64,
) -> Result<PruneStats, StoreError> {
    let limit = u64_to_i64(max_rows.clamp(1, 50_000), "prune.max_rows")?;
    let mut stats = PruneStats::default();

    // Prune aged terminal operations and their dependent exec/idempotency rows
    // BEFORE sweeping audit events so per-operation timestamps remain visible.
    if let Some(ops_cutoff) = ops_before_unix_ms {
        let cutoff_i64 = u64_to_i64(ops_cutoff, "prune.ops_before_unix_ms")?;
        let ops_stmt = client
            .prepare_cached(
                "WITH aged_ops AS MATERIALIZED (\
                     SELECT o.operation_id \
                     FROM mabox_operations o \
                     INNER JOIN (\
                         SELECT operation_id, max(at_unix_ms) AS last_at \
                         FROM mabox_audit_events \
                         WHERE operation_id IS NOT NULL \
                         GROUP BY operation_id\
                     ) a ON a.operation_id = o.operation_id \
                     WHERE o.phase IN ('Succeeded', 'Failed') \
                       AND a.last_at < $1 \
                     ORDER BY o.insert_order ASC \
                     LIMIT $2\
                 ), del_req AS (\
                     DELETE FROM mabox_exec_requests \
                     WHERE operation_id IN (SELECT operation_id FROM aged_ops) \
                     RETURNING 1\
                 ), del_res AS (\
                     DELETE FROM mabox_exec_results \
                     WHERE operation_id IN (SELECT operation_id FROM aged_ops) \
                     RETURNING 1\
                 ), del_idem AS (\
                     DELETE FROM mabox_idempotency_keys \
                     WHERE operation_id IN (SELECT operation_id FROM aged_ops) \
                     RETURNING 1\
                 ), del_ops AS (\
                     DELETE FROM mabox_operations \
                     WHERE operation_id IN (SELECT operation_id FROM aged_ops) \
                     RETURNING 1\
                 ) \
                 SELECT (SELECT count(*)::bigint FROM del_ops), \
                        (SELECT count(*)::bigint FROM del_req), \
                        (SELECT count(*)::bigint FROM del_res), \
                        (SELECT count(*)::bigint FROM del_idem)",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_one(&ops_stmt, &[&cutoff_i64, &limit])
            .await
            .map_err(backend_err)?;
        stats.operations_deleted =
            u64::try_from(row.try_get::<_, i64>(0).map_err(backend_err)?).unwrap_or(0);
        stats.exec_requests_deleted =
            u64::try_from(row.try_get::<_, i64>(1).map_err(backend_err)?).unwrap_or(0);
        stats.exec_results_deleted =
            u64::try_from(row.try_get::<_, i64>(2).map_err(backend_err)?).unwrap_or(0);
        stats.idempotency_keys_deleted =
            u64::try_from(row.try_get::<_, i64>(3).map_err(backend_err)?).unwrap_or(0);
    }

    if let Some(audit_cutoff) = audit_before_unix_ms {
        let cutoff_i64 = u64_to_i64(audit_cutoff, "prune.audit_before_unix_ms")?;
        let audit_stmt = client
            .prepare_cached(
                "WITH aged AS (\
                     SELECT event_id \
                     FROM mabox_audit_events \
                     WHERE at_unix_ms < $1 \
                     ORDER BY insert_order ASC \
                     LIMIT $2\
                 ), del AS (\
                     DELETE FROM mabox_audit_events \
                     WHERE event_id IN (SELECT event_id FROM aged) \
                     RETURNING 1\
                 ) \
                 SELECT count(*)::bigint FROM del",
            )
            .await
            .map_err(backend_err)?;
        let row = client
            .query_one(&audit_stmt, &[&cutoff_i64, &limit])
            .await
            .map_err(backend_err)?;
        stats.audit_events_deleted =
            u64::try_from(row.try_get::<_, i64>(0).map_err(backend_err)?).unwrap_or(0);
    }

    Ok(stats)
}

#[cfg(test)]
mod tests {
    #[test]
    fn sql_line_continuations_preserve_whitespace_between_tokens() {
        let lines: Vec<&str> = include_str!("normalized_ops.rs").lines().collect();
        for (idx, pair) in lines.windows(2).enumerate() {
            let line = pair[0];
            let next = pair[1].trim_start();
            if line.trim_start().starts_with("//") {
                continue;
            }
            if line.ends_with("\\n\\") || line.ends_with("\\r\\n\\") || line.ends_with("\\t\\") {
                continue;
            }
            let Some(before_slash) = line.strip_suffix('\\') else {
                continue;
            };
            let prev_char = before_slash.chars().last();
            let next_char = next.chars().next();
            let glues_tokens = prev_char
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '\''))
                && next_char.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '\''));
            assert!(
                !glues_tokens,
                "normalized_ops.rs:{} glues SQL tokens across line continuation: {:?} + {:?}",
                idx + 1,
                before_slash.trim(),
                next
            );
        }
    }
}
