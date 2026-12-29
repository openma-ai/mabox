//! Stateless multi-replica PostgreSQL Serverless Service CRUD, routing, and
//! replica state operations for [`crate::NormalizedPostgresStore`] (Issue #195).
//!
//! Backed directly by the normalized relational tables `mabox_services`,
//! `mabox_service_domains`, `mabox_service_revisions`, and
//! `mabox_service_replicas` (V4 + V13 Expand migrations) so active-active
//! `mabox-control` replicas share one authoritative source of truth with zero
//! reliance on process-local `runtime.services` mirrors.

use std::collections::{BTreeMap, HashSet};

use deadpool_postgres::{Client, Transaction};
use mabox_core::fsm::{TenantScope, TenantScoped};
use mabox_core::{
    AntiAffinityPolicy, ConnectionParkingConfig, IsolationClass, IsolationRequirement,
    compute_promote_traffic_split,
};
use tokio_postgres::Row;
use tokio_postgres::types::Json;

use crate::normalized_postgres::{backend_err, i64_to_u64, u64_to_i64};
use crate::{
    ControlError, MAX_DOMAINS_PER_SERVICE, PersistedSpec, ReplicaHealthState, SandboxPolicy,
    ServiceAuthMode, ServiceHealthCheck, ServiceRecord, ServiceReplica, ServiceRevision,
    ServiceRevisionStatus, ServiceRouteSnapshot, ServiceScalingPolicy, ServiceStoreState,
    StoreError, TrafficTarget, build_service_route_snapshot, normalize_pool_id,
    normalize_service_domain, validate_pool_name, validate_service_id, validate_traffic_targets,
};

const SELECT_SERVICE_COLS: &str = "\
    tenant, service_id, pool, auth_mode, traffic_json, isolation_json, \
    route_version, created_at_ms, updated_at_ms, private_network_id, \
    default_anti_affinity_json";

const SELECT_REVISION_COLS: &str = "\
    tenant, service_id, revision_id, template_id, port, spec_json, \
    policy_json, scaling_json, status, created_at_ms, health_check_json, \
    connection_parking_json";

const SELECT_REPLICA_COLS: &str = "\
    tenant, service_id, revision_id, sandbox_id, node_id, isolation_class, \
    health_state, created_at_ms, last_active_ms";

fn is_pg_unique_violation(error: &tokio_postgres::Error) -> bool {
    error
        .as_db_error()
        .is_some_and(|db| db.code().code() == "23505")
}

fn decode_service_row(row: &Row, domains: Vec<String>) -> Result<ServiceRecord, StoreError> {
    let tenant: String = row.try_get(0).map_err(backend_err)?;
    let service_id: String = row.try_get(1).map_err(backend_err)?;
    let pool: String = row.try_get(2).map_err(backend_err)?;
    let auth_raw: String = row.try_get(3).map_err(backend_err)?;
    let auth_mode = ServiceAuthMode::parse_str(&auth_raw)
        .ok_or_else(|| StoreError::Backend(format!("unknown service auth_mode {auth_raw:?}")))?;
    let traffic: Json<Vec<TrafficTarget>> = row.try_get(4).map_err(backend_err)?;
    let default_isolation: Json<IsolationRequirement> = row.try_get(5).map_err(backend_err)?;
    let route_version = i64_to_u64(
        row.try_get::<_, i64>(6).map_err(backend_err)?,
        "service.route_version",
    )?;
    let created_unix_ms = i64_to_u64(
        row.try_get::<_, i64>(7).map_err(backend_err)?,
        "service.created_at_ms",
    )?;
    let updated_unix_ms = i64_to_u64(
        row.try_get::<_, i64>(8).map_err(backend_err)?,
        "service.updated_at_ms",
    )?;
    let private_network_id: Option<String> = row.try_get(9).map_err(backend_err)?;
    let default_anti_affinity: Option<Json<AntiAffinityPolicy>> =
        row.try_get(10).map_err(backend_err)?;
    Ok(ServiceRecord {
        tenant,
        service_id,
        pool,
        domains,
        traffic: traffic.0,
        auth_mode,
        default_isolation: default_isolation.0,
        private_network_id,
        default_anti_affinity: default_anti_affinity.map(|j| j.0),
        route_version,
        created_unix_ms,
        updated_unix_ms,
    })
}

fn decode_revision_row(row: &Row) -> Result<ServiceRevision, StoreError> {
    let tenant: String = row.try_get(0).map_err(backend_err)?;
    let service_id: String = row.try_get(1).map_err(backend_err)?;
    let revision_id: String = row.try_get(2).map_err(backend_err)?;
    let template_id: String = row.try_get(3).map_err(backend_err)?;
    let port_i32: i32 = row.try_get(4).map_err(backend_err)?;
    let port = u16::try_from(port_i32)
        .map_err(|_| StoreError::Backend(format!("invalid service port {port_i32}")))?;
    let spec: Json<PersistedSpec> = row.try_get(5).map_err(backend_err)?;
    let policy: Json<SandboxPolicy> = row.try_get(6).map_err(backend_err)?;
    let scaling: Json<ServiceScalingPolicy> = row.try_get(7).map_err(backend_err)?;
    let status_raw: String = row.try_get(8).map_err(backend_err)?;
    let status = ServiceRevisionStatus::parse_str(&status_raw).ok_or_else(|| {
        StoreError::Backend(format!("unknown service revision status {status_raw:?}"))
    })?;
    let created_unix_ms = i64_to_u64(
        row.try_get::<_, i64>(9).map_err(backend_err)?,
        "service_revision.created_at_ms",
    )?;
    let health_check: Json<ServiceHealthCheck> = row.try_get(10).map_err(backend_err)?;
    let connection_parking: Json<ConnectionParkingConfig> = row.try_get(11).map_err(backend_err)?;
    Ok(ServiceRevision {
        tenant,
        service_id,
        revision_id,
        template_id,
        port,
        spec: spec.0,
        policy: policy.0,
        scaling: scaling.0,
        health_check: health_check.0,
        connection_parking: connection_parking.0,
        status,
        created_unix_ms,
    })
}

fn decode_replica_row(row: &Row) -> Result<ServiceReplica, StoreError> {
    let tenant: String = row.try_get(0).map_err(backend_err)?;
    let service_id: String = row.try_get(1).map_err(backend_err)?;
    let revision_id: String = row.try_get(2).map_err(backend_err)?;
    let sandbox_id: String = row.try_get(3).map_err(backend_err)?;
    let node_id: Option<String> = row.try_get(4).map_err(backend_err)?;
    let iso_raw: String = row.try_get(5).map_err(backend_err)?;
    let isolation_class = IsolationClass::parse(&iso_raw).map_err(StoreError::Backend)?;
    let health_raw: String = row.try_get(6).map_err(backend_err)?;
    let health_state = ReplicaHealthState::parse_str(&health_raw).ok_or_else(|| {
        StoreError::Backend(format!("unknown replica health_state {health_raw:?}"))
    })?;
    let created_unix_ms = i64_to_u64(
        row.try_get::<_, i64>(7).map_err(backend_err)?,
        "service_replica.created_at_ms",
    )?;
    let last_active_unix_ms = i64_to_u64(
        row.try_get::<_, i64>(8).map_err(backend_err)?,
        "service_replica.last_active_ms",
    )?;
    Ok(ServiceReplica {
        tenant,
        service_id,
        revision_id,
        sandbox_id,
        node_id,
        isolation_class,
        health_state,
        created_unix_ms,
        last_active_unix_ms,
        gang_rank: None,
    })
}

async fn load_domains_for_service_tx(
    tx: &Transaction<'_>,
    tenant: &str,
    service_id: &str,
) -> Result<Vec<String>, StoreError> {
    let rows = tx
        .query(
            "SELECT domain FROM mabox_service_domains \
             WHERE tenant = $1 AND service_id = $2 \
             ORDER BY domain ASC",
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let mut domains = Vec::with_capacity(rows.len());
    for row in rows {
        domains.push(row.try_get::<_, String>(0).map_err(backend_err)?);
    }
    Ok(domains)
}

async fn load_domains_grouped_tx(
    tx: &Transaction<'_>,
    tenant_filter: Option<&str>,
) -> Result<BTreeMap<(String, String), Vec<String>>, StoreError> {
    let rows = if let Some(t) = tenant_filter {
        tx.query(
            "SELECT tenant, service_id, domain FROM mabox_service_domains \
             WHERE tenant = $1 \
             ORDER BY tenant ASC, service_id ASC, domain ASC",
            &[&t],
        )
        .await
        .map_err(backend_err)?
    } else {
        tx.query(
            "SELECT tenant, service_id, domain FROM mabox_service_domains \
             ORDER BY tenant ASC, service_id ASC, domain ASC",
            &[],
        )
        .await
        .map_err(backend_err)?
    };
    let mut map: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for row in rows {
        let tenant: String = row.try_get(0).map_err(backend_err)?;
        let service_id: String = row.try_get(1).map_err(backend_err)?;
        let domain: String = row.try_get(2).map_err(backend_err)?;
        map.entry((tenant, service_id)).or_default().push(domain);
    }
    Ok(map)
}

async fn bump_revision_seq_tx(tx: &Transaction<'_>) -> Result<(), StoreError> {
    let _ = tx
        .query_one("SELECT nextval('mabox_revision_seq')", &[])
        .await
        .map_err(backend_err)?;
    Ok(())
}

async fn replace_service_domains_tx(
    tx: &Transaction<'_>,
    tenant: &str,
    service_id: &str,
    domains: &[String],
) -> Result<(), ControlError> {
    if !domains.is_empty() {
        let rows = tx
            .query(
                "SELECT domain, tenant, service_id FROM mabox_service_domains \
                 WHERE domain = ANY($1) FOR UPDATE",
                &[&domains],
            )
            .await
            .map_err(backend_err)?;
        for row in rows {
            let domain: String = row.try_get(0).map_err(backend_err)?;
            let owner_tenant: String = row.try_get(1).map_err(backend_err)?;
            let owner_svc: String = row.try_get(2).map_err(backend_err)?;
            if owner_tenant != tenant || owner_svc != service_id {
                return Err(ControlError::InvalidSpec(format!(
                    "domain {domain:?} is already bound to another service"
                )));
            }
        }
    }

    let _ = tx
        .execute(
            "DELETE FROM mabox_service_domains \
             WHERE tenant = $1 AND service_id = $2 AND NOT (domain = ANY($3))",
            &[&tenant, &service_id, &domains],
        )
        .await
        .map_err(backend_err)?;

    for domain in domains {
        let inserted = tx
            .query_opt(
                "INSERT INTO mabox_service_domains (domain, tenant, service_id) \
                 VALUES ($1, $2, $3) \
                 ON CONFLICT (domain) DO UPDATE \
                   SET tenant = EXCLUDED.tenant \
                   WHERE mabox_service_domains.tenant = EXCLUDED.tenant \
                     AND mabox_service_domains.service_id = EXCLUDED.service_id \
                 RETURNING domain",
                &[&domain, &tenant, &service_id],
            )
            .await
            .map_err(|err| {
                if is_pg_unique_violation(&err) {
                    ControlError::InvalidSpec(format!(
                        "domain {domain:?} is already bound to another service"
                    ))
                } else {
                    ControlError::Store(backend_err(err))
                }
            })?;
        if inserted.is_none() {
            return Err(ControlError::InvalidSpec(format!(
                "domain {domain:?} is already bound to another service"
            )));
        }
    }
    Ok(())
}

async fn insert_service_revision_tx(
    tx: &Transaction<'_>,
    rev: &ServiceRevision,
) -> Result<(), StoreError> {
    let port_i32 = i32::from(rev.port);
    let created_i64 = u64_to_i64(rev.created_unix_ms, "service_revision.created_at_ms")?;
    let _ = tx
        .execute(
            "INSERT INTO mabox_service_revisions (\
                 tenant, service_id, revision_id, template_id, port, spec_json, \
                 policy_json, scaling_json, status, created_at_ms, \
                 health_check_json, connection_parking_json\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (tenant, service_id, revision_id) DO NOTHING",
            &[
                &rev.tenant,
                &rev.service_id,
                &rev.revision_id,
                &rev.template_id,
                &port_i32,
                &Json(&rev.spec),
                &Json(&rev.policy),
                &Json(&rev.scaling),
                &rev.status.as_str(),
                &created_i64,
                &Json(&rev.health_check),
                &Json(&rev.connection_parking),
            ],
        )
        .await
        .map_err(backend_err)?;
    Ok(())
}

async fn upsert_service_row_tx(
    tx: &Transaction<'_>,
    svc: &ServiceRecord,
) -> Result<(), StoreError> {
    let route_ver_i64 = u64_to_i64(svc.route_version, "service.route_version")?;
    let created_i64 = u64_to_i64(svc.created_unix_ms, "service.created_at_ms")?;
    let updated_i64 = u64_to_i64(svc.updated_unix_ms, "service.updated_at_ms")?;
    let anti_affinity_json = svc.default_anti_affinity.as_ref().map(Json);
    let _ = tx
        .execute(
            "INSERT INTO mabox_services (\
                 tenant, service_id, pool, auth_mode, traffic_json, isolation_json, \
                 route_version, created_at_ms, updated_at_ms, \
                 private_network_id, default_anti_affinity_json\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (tenant, service_id) DO UPDATE SET \
                 pool = EXCLUDED.pool, \
                 auth_mode = EXCLUDED.auth_mode, \
                 traffic_json = EXCLUDED.traffic_json, \
                 isolation_json = EXCLUDED.isolation_json, \
                 route_version = EXCLUDED.route_version, \
                 updated_at_ms = EXCLUDED.updated_at_ms, \
                 private_network_id = EXCLUDED.private_network_id, \
                 default_anti_affinity_json = EXCLUDED.default_anti_affinity_json",
            &[
                &svc.tenant,
                &svc.service_id,
                &svc.pool,
                &svc.auth_mode.as_str(),
                &Json(&svc.traffic),
                &Json(&svc.default_isolation),
                &route_ver_i64,
                &created_i64,
                &updated_i64,
                &svc.private_network_id,
                &anti_affinity_json,
            ],
        )
        .await
        .map_err(backend_err)?;
    Ok(())
}

pub(crate) async fn pg_load_service_store_state_from_tx(
    tx: &Transaction<'_>,
) -> Result<ServiceStoreState, StoreError> {
    let has_any: bool = tx
        .query_one("SELECT EXISTS (SELECT 1 FROM mabox_services LIMIT 1)", &[])
        .await
        .map_err(backend_err)?
        .try_get(0)
        .map_err(backend_err)?;
    if !has_any {
        return Ok(ServiceStoreState::default());
    }
    let mut domains_map = load_domains_grouped_tx(tx, None).await?;
    let svc_rows = tx
        .query(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 ORDER BY tenant ASC, service_id ASC"
            ),
            &[],
        )
        .await
        .map_err(backend_err)?;
    let mut services = Vec::with_capacity(svc_rows.len());
    for row in &svc_rows {
        let tenant: String = row.try_get(0).map_err(backend_err)?;
        let service_id: String = row.try_get(1).map_err(backend_err)?;
        let domains = domains_map
            .remove(&(tenant, service_id))
            .unwrap_or_default();
        services.push(decode_service_row(row, domains)?);
    }

    let revision_rows = tx
        .query(
            &format!(
                "SELECT {SELECT_REVISION_COLS} FROM mabox_service_revisions \
                 ORDER BY tenant ASC, service_id ASC, revision_id ASC"
            ),
            &[],
        )
        .await
        .map_err(backend_err)?;
    let mut revisions = Vec::with_capacity(revision_rows.len());
    for row in &revision_rows {
        revisions.push(decode_revision_row(row)?);
    }

    let replica_rows = tx
        .query(
            &format!(
                "SELECT {SELECT_REPLICA_COLS} FROM mabox_service_replicas \
                 ORDER BY tenant ASC, sandbox_id ASC"
            ),
            &[],
        )
        .await
        .map_err(backend_err)?;
    let mut replicas = Vec::with_capacity(replica_rows.len());
    for row in &replica_rows {
        replicas.push(decode_replica_row(row)?);
    }

    Ok(ServiceStoreState {
        services,
        revisions,
        replicas,
    })
}

pub(crate) async fn pg_load_service_store_state(
    client: &mut Client,
) -> Result<ServiceStoreState, StoreError> {
    // O(1) indexed fast path when no services exist.
    let exists_stmt = client
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM mabox_services LIMIT 1)")
        .await
        .map_err(backend_err)?;
    let has_any: bool = client
        .query_one(&exists_stmt, &[])
        .await
        .map_err(backend_err)?
        .try_get(0)
        .map_err(backend_err)?;
    if !has_any {
        return Ok(ServiceStoreState::default());
    }
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(backend_err)?;
    let state = pg_load_service_store_state_from_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(state)
}

pub(crate) async fn pg_next_service_replica_seq(client: &Client) -> Result<u64, StoreError> {
    let stmt = client
        .prepare_cached("SELECT nextval('mabox_control_seq')")
        .await
        .map_err(backend_err)?;
    let val: i64 = client
        .query_one(&stmt, &[])
        .await
        .map_err(backend_err)?
        .try_get(0)
        .map_err(backend_err)?;
    i64_to_u64(val, "mabox_control_seq")
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn pg_upsert_service(
    client: &mut Client,
    service: &ServiceRecord,
    initial_revision: Option<&ServiceRevision>,
    now_unix_ms: u64,
) -> Result<(ServiceRecord, Option<ServiceRevision>), ControlError> {
    let mut service = service.clone();
    if service.tenant.trim().is_empty() {
        return Err(ControlError::InvalidSpec(
            "service tenant must not be empty".into(),
        ));
    }
    validate_service_id(&service.service_id)?;
    service.pool = normalize_pool_id(&service.pool).to_owned();
    validate_pool_name(&service.pool)?;
    service
        .default_isolation
        .validate()
        .map_err(ControlError::InvalidSpec)?;
    if let Some(aa) = &service.default_anti_affinity {
        aa.validate().map_err(ControlError::InvalidSpec)?;
    }
    if service.domains.len() > MAX_DOMAINS_PER_SERVICE {
        return Err(ControlError::InvalidSpec(format!(
            "service domains count {} exceeds maximum {MAX_DOMAINS_PER_SERVICE}",
            service.domains.len()
        )));
    }
    let mut normalized_domains = Vec::with_capacity(service.domains.len());
    let mut seen_domains = HashSet::new();
    for raw in &service.domains {
        let norm = normalize_service_domain(raw)?;
        if seen_domains.insert(norm.clone()) {
            normalized_domains.push(norm);
        }
    }
    service.domains = normalized_domains;

    if let Some(rev) = initial_revision {
        if rev.tenant != service.tenant || rev.service_id != service.service_id {
            return Err(ControlError::InvalidSpec(
                "initial revision tenant/service_id must match service".into(),
            ));
        }
        rev.validate()?;
    }

    let tx = client.transaction().await.map_err(backend_err)?;
    let existing_row = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 WHERE tenant = $1 AND service_id = $2 FOR UPDATE"
            ),
            &[&service.tenant, &service.service_id],
        )
        .await
        .map_err(backend_err)?;
    let existing_service = match existing_row {
        Some(row) => {
            let domains =
                load_domains_for_service_tx(&tx, &service.tenant, &service.service_id).await?;
            Some(decode_service_row(&row, domains)?)
        }
        None => None,
    };

    let rev_rows = tx
        .query(
            &format!(
                "SELECT {SELECT_REVISION_COLS} FROM mabox_service_revisions \
                 WHERE tenant = $1 AND service_id = $2"
            ),
            &[&service.tenant, &service.service_id],
        )
        .await
        .map_err(backend_err)?;
    let mut known_revs = Vec::with_capacity(rev_rows.len() + 1);
    for row in &rev_rows {
        let rev = decode_revision_row(row)?;
        if let Some(init_rev) = initial_revision
            && rev.revision_id == init_rev.revision_id
            && &rev != init_rev
        {
            return Err(ControlError::InvalidSpec(format!(
                "revision {:?} is immutable and already exists with different spec",
                init_rev.revision_id
            )));
        }
        known_revs.push(rev.revision_id);
    }
    if let Some(rev) = initial_revision
        && !known_revs.iter().any(|r| r == &rev.revision_id)
    {
        known_revs.push(rev.revision_id.clone());
    }

    if service.traffic.is_empty() {
        if let Some(rev) = initial_revision {
            service.traffic.push(TrafficTarget {
                revision_id: rev.revision_id.clone(),
                weight: 100,
            });
        } else if let Some(prev) = existing_service.as_ref()
            && !prev.traffic.is_empty()
        {
            service.traffic.clone_from(&prev.traffic);
        }
    }
    if !service.traffic.is_empty() || (existing_service.is_some() && !known_revs.is_empty()) {
        let rev_set: HashSet<&str> = known_revs.iter().map(String::as_str).collect();
        validate_traffic_targets(&service.traffic, &rev_set)?;
    }

    if let Some(prev) = existing_service {
        service.created_unix_ms = prev.created_unix_ms;
        service.route_version = prev.route_version.saturating_add(1);
    } else {
        service.created_unix_ms = if service.created_unix_ms == 0 {
            now_unix_ms
        } else {
            service.created_unix_ms
        };
        service.route_version = service.route_version.max(1);
    }
    service.updated_unix_ms = now_unix_ms;

    replace_service_domains_tx(&tx, &service.tenant, &service.service_id, &service.domains).await?;
    if let Some(rev) = initial_revision {
        insert_service_revision_tx(&tx, rev).await?;
    }
    upsert_service_row_tx(&tx, &service).await?;
    bump_revision_seq_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok((service, initial_revision.cloned()))
}

pub(crate) async fn pg_get_service(
    client: &mut Client,
    tenant: &str,
    service_id: &str,
) -> Result<Option<ServiceRecord>, ControlError> {
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(backend_err)?;
    let row = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 WHERE tenant = $1 AND service_id = $2"
            ),
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let result = match row {
        Some(r) => {
            let domains = load_domains_for_service_tx(&tx, tenant, service_id).await?;
            Some(decode_service_row(&r, domains)?)
        }
        None => None,
    };
    tx.commit().await.map_err(backend_err)?;
    Ok(result)
}

pub(crate) async fn pg_list_services(
    client: &mut Client,
    tenant: Option<&str>,
) -> Result<Vec<ServiceRecord>, ControlError> {
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(backend_err)?;
    let mut domains_map = load_domains_grouped_tx(&tx, tenant).await?;
    let rows = if let Some(t) = tenant {
        tx.query(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 WHERE tenant = $1 ORDER BY tenant ASC, service_id ASC"
            ),
            &[&t],
        )
        .await
        .map_err(backend_err)?
    } else {
        tx.query(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 ORDER BY tenant ASC, service_id ASC"
            ),
            &[],
        )
        .await
        .map_err(backend_err)?
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let t: String = row.try_get(0).map_err(backend_err)?;
        let sid: String = row.try_get(1).map_err(backend_err)?;
        let domains = domains_map.remove(&(t, sid)).unwrap_or_default();
        out.push(decode_service_row(row, domains)?);
    }
    tx.commit().await.map_err(backend_err)?;
    Ok(out)
}

pub(crate) async fn pg_list_service_revisions(
    client: &Client,
    tenant: &str,
    service_id: &str,
) -> Result<Vec<ServiceRevision>, ControlError> {
    let sql = format!(
        "SELECT {SELECT_REVISION_COLS} FROM mabox_service_revisions \
         WHERE tenant = $1 AND service_id = $2 ORDER BY revision_id ASC"
    );
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    let rows = client
        .query(&stmt, &[&tenant, &service_id])
        .await
        .map_err(backend_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(decode_revision_row(row)?);
    }
    Ok(out)
}

pub(crate) async fn pg_list_service_replicas(
    client: &Client,
    tenant: &str,
    service_id: &str,
) -> Result<Vec<ServiceReplica>, ControlError> {
    let sql = format!(
        "SELECT {SELECT_REPLICA_COLS} FROM mabox_service_replicas \
         WHERE tenant = $1 AND service_id = $2 ORDER BY sandbox_id ASC"
    );
    let stmt = client.prepare_cached(&sql).await.map_err(backend_err)?;
    let rows = client
        .query(&stmt, &[&tenant, &service_id])
        .await
        .map_err(backend_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(decode_replica_row(row)?);
    }
    Ok(out)
}

pub(crate) async fn pg_delete_service(
    client: &mut Client,
    tenant: &str,
    service_id: &str,
) -> Result<Option<ServiceRecord>, ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let Some(row) = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 WHERE tenant = $1 AND service_id = $2 FOR UPDATE"
            ),
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?
    else {
        tx.commit().await.map_err(backend_err)?;
        return Ok(None);
    };
    let domains = load_domains_for_service_tx(&tx, tenant, service_id).await?;
    let removed = decode_service_row(&row, domains)?;
    let _ = tx
        .execute(
            "DELETE FROM mabox_service_replicas WHERE tenant = $1 AND service_id = $2",
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let _ = tx
        .execute(
            "DELETE FROM mabox_service_revisions WHERE tenant = $1 AND service_id = $2",
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let _ = tx
        .execute(
            "DELETE FROM mabox_service_domains WHERE tenant = $1 AND service_id = $2",
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let _ = tx
        .execute(
            "DELETE FROM mabox_services WHERE tenant = $1 AND service_id = $2",
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    bump_revision_seq_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(Some(removed))
}

pub(crate) async fn pg_publish_service_revision(
    client: &mut Client,
    revision: &ServiceRevision,
    now_unix_ms: u64,
) -> Result<ServiceRevision, ControlError> {
    revision.validate()?;
    let tx = client.transaction().await.map_err(backend_err)?;
    let exists = tx
        .query_opt(
            "SELECT 1 FROM mabox_services WHERE tenant = $1 AND service_id = $2 FOR UPDATE",
            &[&revision.tenant, &revision.service_id],
        )
        .await
        .map_err(backend_err)?
        .is_some();
    if !exists {
        return Err(ControlError::InvalidSpec(format!(
            "service {:?} not found for tenant {:?}",
            revision.service_id, revision.tenant
        )));
    }
    if let Some(existing_row) = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_REVISION_COLS} FROM mabox_service_revisions \
                 WHERE tenant = $1 AND service_id = $2 AND revision_id = $3"
            ),
            &[
                &revision.tenant,
                &revision.service_id,
                &revision.revision_id,
            ],
        )
        .await
        .map_err(backend_err)?
    {
        let existing = decode_revision_row(&existing_row)?;
        if &existing == revision {
            tx.commit().await.map_err(backend_err)?;
            return Ok(existing);
        }
        return Err(ControlError::InvalidSpec(format!(
            "revision {:?} already exists and is immutable",
            revision.revision_id
        )));
    }

    insert_service_revision_tx(&tx, revision).await?;
    let updated_i64 = u64_to_i64(now_unix_ms, "service.updated_at_ms")?;
    let _ = tx
        .execute(
            "UPDATE mabox_services \
             SET updated_at_ms = $3, route_version = route_version + 1 \
             WHERE tenant = $1 AND service_id = $2",
            &[&revision.tenant, &revision.service_id, &updated_i64],
        )
        .await
        .map_err(backend_err)?;
    bump_revision_seq_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(revision.clone())
}

pub(crate) async fn pg_set_service_traffic(
    client: &mut Client,
    tenant: &str,
    service_id: &str,
    targets: &[TrafficTarget],
    now_unix_ms: u64,
) -> Result<ServiceRecord, ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let Some(svc_row) = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 WHERE tenant = $1 AND service_id = $2 FOR UPDATE"
            ),
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?
    else {
        return Err(ControlError::InvalidSpec(format!(
            "service {service_id:?} not found for tenant {tenant:?}"
        )));
    };
    let rev_rows = tx
        .query(
            "SELECT revision_id FROM mabox_service_revisions \
             WHERE tenant = $1 AND service_id = $2",
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let known_revs: Vec<String> = rev_rows
        .iter()
        .map(|r| r.try_get::<_, String>(0).map_err(backend_err))
        .collect::<Result<_, _>>()?;
    let rev_set: HashSet<&str> = known_revs.iter().map(String::as_str).collect();
    validate_traffic_targets(targets, &rev_set)?;

    let domains = load_domains_for_service_tx(&tx, tenant, service_id).await?;
    let mut svc = decode_service_row(&svc_row, domains)?;
    svc.traffic = targets.to_vec();
    svc.updated_unix_ms = now_unix_ms;
    svc.route_version = svc.route_version.saturating_add(1);
    upsert_service_row_tx(&tx, &svc).await?;
    bump_revision_seq_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(svc)
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) async fn pg_promote_service_revision_with_traffic(
    client: &mut Client,
    caller_tenant: &TenantScope,
    service_defaults: &ServiceRecord,
    revision: &ServiceRevision,
    canary_percent: Option<u8>,
    replace_domains: bool,
    now_unix_ms: u64,
) -> Result<(ServiceRecord, ServiceRevision), ControlError> {
    let rev_owner =
        TenantScope::new(&revision.tenant).map_err(|e| ControlError::InvalidSpec(e.to_string()))?;
    let revision = TenantScoped::new(rev_owner, revision.clone())
        .into_inner(caller_tenant)
        .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;

    let svc_owner = TenantScope::new(&service_defaults.tenant)
        .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;
    let mut service_defaults = TenantScoped::new(svc_owner, service_defaults.clone())
        .into_inner(caller_tenant)
        .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;

    validate_service_id(&service_defaults.service_id)?;
    service_defaults.pool = normalize_pool_id(&service_defaults.pool).to_owned();
    validate_pool_name(&service_defaults.pool)?;
    service_defaults
        .default_isolation
        .validate()
        .map_err(ControlError::InvalidSpec)?;
    if let Some(aa) = &service_defaults.default_anti_affinity {
        aa.validate().map_err(ControlError::InvalidSpec)?;
    }
    if revision.service_id != service_defaults.service_id {
        return Err(ControlError::InvalidSpec(
            "promoted revision service_id must match target service".into(),
        ));
    }
    revision.validate()?;

    let mut normalized_requested_domains = Vec::with_capacity(service_defaults.domains.len());
    let mut seen_domains = HashSet::new();
    for raw in &service_defaults.domains {
        let norm = normalize_service_domain(raw)?;
        if seen_domains.insert(norm.clone()) {
            normalized_requested_domains.push(norm);
        }
    }
    if normalized_requested_domains.len() > MAX_DOMAINS_PER_SERVICE {
        return Err(ControlError::InvalidSpec(format!(
            "service domains count {} exceeds maximum {MAX_DOMAINS_PER_SERVICE}",
            normalized_requested_domains.len()
        )));
    }

    let tx = client.transaction().await.map_err(backend_err)?;
    let existing_row = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 WHERE tenant = $1 AND service_id = $2 FOR UPDATE"
            ),
            &[&service_defaults.tenant, &service_defaults.service_id],
        )
        .await
        .map_err(backend_err)?;
    let existing_service = match existing_row {
        Some(row) => {
            let domains = load_domains_for_service_tx(
                &tx,
                &service_defaults.tenant,
                &service_defaults.service_id,
            )
            .await?;
            Some(decode_service_row(&row, domains)?)
        }
        None => None,
    };

    let rev_rows = tx
        .query(
            &format!(
                "SELECT {SELECT_REVISION_COLS} FROM mabox_service_revisions \
                 WHERE tenant = $1 AND service_id = $2"
            ),
            &[&service_defaults.tenant, &service_defaults.service_id],
        )
        .await
        .map_err(backend_err)?;
    let mut known_revs = Vec::with_capacity(rev_rows.len() + 1);
    for row in &rev_rows {
        let existing_rev = decode_revision_row(row)?;
        if existing_rev.revision_id == revision.revision_id && existing_rev != revision {
            return Err(ControlError::InvalidSpec(format!(
                "revision {:?} is immutable and already exists with different spec",
                revision.revision_id
            )));
        }
        known_revs.push(existing_rev.revision_id);
    }
    if !known_revs.iter().any(|r| r == &revision.revision_id) {
        known_revs.push(revision.revision_id.clone());
    }

    let final_domains = if let Some(prev) = &existing_service {
        if replace_domains && !normalized_requested_domains.is_empty() {
            normalized_requested_domains
        } else {
            prev.domains.clone()
        }
    } else {
        normalized_requested_domains
    };

    let existing_pairs: Vec<(String, u8)> = existing_service.as_ref().map_or_default(|svc| {
        svc.traffic
            .iter()
            .map(|t| (t.revision_id.clone(), t.weight))
            .collect()
    });
    let next_pairs =
        compute_promote_traffic_split(&existing_pairs, &revision.revision_id, canary_percent)
            .map_err(|e| ControlError::InvalidSpec(e.to_string()))?;
    let next_traffic: Vec<TrafficTarget> = next_pairs
        .into_iter()
        .map(|(revision_id, weight)| TrafficTarget {
            revision_id,
            weight,
        })
        .collect();

    let rev_set: HashSet<&str> = known_revs.iter().map(String::as_str).collect();
    validate_traffic_targets(&next_traffic, &rev_set)?;

    let mut updated_service = if let Some(mut prev) = existing_service {
        prev.domains = final_domains;
        prev.traffic = next_traffic;
        prev.updated_unix_ms = now_unix_ms;
        prev.route_version = prev.route_version.saturating_add(1);
        prev
    } else {
        service_defaults.domains = final_domains;
        service_defaults.traffic = next_traffic;
        service_defaults.created_unix_ms = now_unix_ms;
        service_defaults.updated_unix_ms = now_unix_ms;
        service_defaults.route_version = service_defaults.route_version.max(1);
        service_defaults
    };
    updated_service.route_version = updated_service.route_version.max(1);

    replace_service_domains_tx(
        &tx,
        &updated_service.tenant,
        &updated_service.service_id,
        &updated_service.domains,
    )
    .await?;
    insert_service_revision_tx(&tx, &revision).await?;
    upsert_service_row_tx(&tx, &updated_service).await?;
    bump_revision_seq_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok((updated_service, revision))
}

pub(crate) async fn pg_validate_service_domains_available(
    client: &Client,
    tenant: &str,
    service_id: &str,
    domains: &[String],
) -> Result<(), ControlError> {
    if domains.len() > MAX_DOMAINS_PER_SERVICE {
        return Err(ControlError::InvalidSpec(format!(
            "service domains count {} exceeds maximum {MAX_DOMAINS_PER_SERVICE}",
            domains.len()
        )));
    }
    let mut normalized = Vec::with_capacity(domains.len());
    for raw in domains {
        normalized.push(normalize_service_domain(raw)?);
    }
    if normalized.is_empty() {
        return Ok(());
    }
    let stmt = client
        .prepare_cached(
            "SELECT domain, tenant, service_id FROM mabox_service_domains \
             WHERE domain = ANY($1)",
        )
        .await
        .map_err(backend_err)?;
    let rows = client
        .query(&stmt, &[&normalized])
        .await
        .map_err(backend_err)?;
    for row in rows {
        let domain: String = row.try_get(0).map_err(backend_err)?;
        let owner_tenant: String = row.try_get(1).map_err(backend_err)?;
        let owner_svc: String = row.try_get(2).map_err(backend_err)?;
        if owner_tenant != tenant || owner_svc != service_id {
            return Err(ControlError::InvalidSpec(format!(
                "domain {domain:?} is already bound to another service"
            )));
        }
    }
    Ok(())
}

pub(crate) async fn pg_upsert_service_replica(
    client: &mut Client,
    replica: &ServiceReplica,
    now_unix_ms: u64,
) -> Result<ServiceReplica, ControlError> {
    if replica.sandbox_id.trim().is_empty() {
        return Err(ControlError::InvalidSpec(
            "replica sandbox_id must not be empty".into(),
        ));
    }
    let tx = client.transaction().await.map_err(backend_err)?;
    let rev_exists = tx
        .query_opt(
            "SELECT 1 FROM mabox_service_revisions \
             WHERE tenant = $1 AND service_id = $2 AND revision_id = $3",
            &[&replica.tenant, &replica.service_id, &replica.revision_id],
        )
        .await
        .map_err(backend_err)?
        .is_some();
    if !rev_exists {
        return Err(ControlError::InvalidSpec(format!(
            "revision {:?} not found for service {:?}",
            replica.revision_id, replica.service_id
        )));
    }
    if let Some(existing) = tx
        .query_opt(
            "SELECT tenant, service_id FROM mabox_service_replicas \
             WHERE sandbox_id = $1 FOR UPDATE",
            &[&replica.sandbox_id],
        )
        .await
        .map_err(backend_err)?
    {
        let existing_tenant: String = existing.try_get(0).map_err(backend_err)?;
        let existing_svc: String = existing.try_get(1).map_err(backend_err)?;
        if existing_tenant != replica.tenant || existing_svc != replica.service_id {
            return Err(ControlError::InvalidSpec(format!(
                "replica sandbox {:?} is already owned by service {:?}",
                replica.sandbox_id, existing_svc
            )));
        }
    }

    let created_i64 = u64_to_i64(replica.created_unix_ms, "service_replica.created_at_ms")?;
    let last_active_i64 = u64_to_i64(
        replica.last_active_unix_ms,
        "service_replica.last_active_ms",
    )?;
    let _ = tx
        .execute(
            "INSERT INTO mabox_service_replicas (\
                 tenant, service_id, revision_id, sandbox_id, node_id, \
                 isolation_class, health_state, created_at_ms, last_active_ms\
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (sandbox_id) DO UPDATE SET \
                 revision_id = EXCLUDED.revision_id, \
                 node_id = EXCLUDED.node_id, \
                 isolation_class = EXCLUDED.isolation_class, \
                 health_state = EXCLUDED.health_state, \
                 last_active_ms = EXCLUDED.last_active_ms",
            &[
                &replica.tenant,
                &replica.service_id,
                &replica.revision_id,
                &replica.sandbox_id,
                &replica.node_id,
                &replica.isolation_class.as_str(),
                &replica.health_state.as_str(),
                &created_i64,
                &last_active_i64,
            ],
        )
        .await
        .map_err(backend_err)?;
    let updated_i64 = u64_to_i64(now_unix_ms, "service.updated_at_ms")?;
    let _ = tx
        .execute(
            "UPDATE mabox_services \
             SET updated_at_ms = $3, route_version = route_version + 1 \
             WHERE tenant = $1 AND service_id = $2",
            &[&replica.tenant, &replica.service_id, &updated_i64],
        )
        .await
        .map_err(backend_err)?;
    bump_revision_seq_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(replica.clone())
}

pub(crate) async fn pg_update_service_replica_health(
    client: &mut Client,
    tenant: &str,
    sandbox_id: &str,
    health_state: ReplicaHealthState,
    node_id: Option<&str>,
    isolation_class: Option<IsolationClass>,
    now_unix_ms: u64,
) -> Result<Option<ServiceReplica>, ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let Some(row) = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_REPLICA_COLS} FROM mabox_service_replicas \
                 WHERE tenant = $1 AND sandbox_id = $2 FOR UPDATE"
            ),
            &[&tenant, &sandbox_id],
        )
        .await
        .map_err(backend_err)?
    else {
        tx.commit().await.map_err(backend_err)?;
        return Ok(None);
    };
    let mut updated = decode_replica_row(&row)?;
    let changed = updated.health_state != health_state
        || node_id.is_some_and(|n| updated.node_id.as_deref() != Some(n))
        || isolation_class.is_some_and(|iso| updated.isolation_class != iso);
    updated.health_state = health_state;
    if let Some(node) = node_id {
        updated.node_id = Some(node.to_owned());
    }
    if let Some(iso) = isolation_class {
        updated.isolation_class = iso;
    }
    if changed {
        updated.last_active_unix_ms = now_unix_ms;
    }
    let last_active_i64 = u64_to_i64(
        updated.last_active_unix_ms,
        "service_replica.last_active_ms",
    )?;
    let _ = tx
        .execute(
            "UPDATE mabox_service_replicas \
             SET health_state = $3, node_id = $4, isolation_class = $5, last_active_ms = $6 \
             WHERE tenant = $1 AND sandbox_id = $2",
            &[
                &tenant,
                &sandbox_id,
                &updated.health_state.as_str(),
                &updated.node_id,
                &updated.isolation_class.as_str(),
                &last_active_i64,
            ],
        )
        .await
        .map_err(backend_err)?;
    if changed {
        let updated_i64 = u64_to_i64(now_unix_ms, "service.updated_at_ms")?;
        let _ = tx
            .execute(
                "UPDATE mabox_services \
                 SET updated_at_ms = $3, route_version = route_version + 1 \
                 WHERE tenant = $1 AND service_id = $2",
                &[&updated.tenant, &updated.service_id, &updated_i64],
            )
            .await
            .map_err(backend_err)?;
        bump_revision_seq_tx(&tx).await?;
    }
    tx.commit().await.map_err(backend_err)?;
    Ok(Some(updated))
}

pub(crate) async fn pg_record_service_replica_activity(
    client: &Client,
    tenant: &str,
    sandbox_id: &str,
    active_non_parked: u64,
    waking: u64,
    now_unix_ms: u64,
) -> Result<bool, ControlError> {
    if !mabox_core::fsm::tunnel::should_emit_activity_heartbeat(active_non_parked, waking) {
        return Ok(false);
    }
    let now_i64 = u64_to_i64(now_unix_ms, "service_replica.last_active_ms")?;
    let stmt = client
        .prepare_cached(
            "UPDATE mabox_service_replicas \
             SET last_active_ms = GREATEST(last_active_ms, $3) \
             WHERE tenant = $1 AND sandbox_id = $2",
        )
        .await
        .map_err(backend_err)?;
    let updated = client
        .execute(&stmt, &[&tenant, &sandbox_id, &now_i64])
        .await
        .map_err(backend_err)?;
    Ok(updated > 0)
}

pub(crate) async fn pg_remove_service_replica(
    client: &mut Client,
    tenant: &str,
    sandbox_id: &str,
    now_unix_ms: u64,
) -> Result<Option<ServiceReplica>, ControlError> {
    let tx = client.transaction().await.map_err(backend_err)?;
    let Some(row) = tx
        .query_opt(
            &format!(
                "DELETE FROM mabox_service_replicas \
                 WHERE tenant = $1 AND sandbox_id = $2 \
                 RETURNING {SELECT_REPLICA_COLS}"
            ),
            &[&tenant, &sandbox_id],
        )
        .await
        .map_err(backend_err)?
    else {
        tx.commit().await.map_err(backend_err)?;
        return Ok(None);
    };
    let removed = decode_replica_row(&row)?;
    let updated_i64 = u64_to_i64(now_unix_ms, "service.updated_at_ms")?;
    let _ = tx
        .execute(
            "UPDATE mabox_services \
             SET updated_at_ms = $3, route_version = route_version + 1 \
             WHERE tenant = $1 AND service_id = $2",
            &[&removed.tenant, &removed.service_id, &updated_i64],
        )
        .await
        .map_err(backend_err)?;
    bump_revision_seq_tx(&tx).await?;
    tx.commit().await.map_err(backend_err)?;
    Ok(Some(removed))
}

pub(crate) async fn pg_resolve_service_route(
    client: &mut Client,
    raw_host: &str,
) -> Result<Option<ServiceRouteSnapshot>, ControlError> {
    let Ok(host) = normalize_service_domain(raw_host) else {
        return Ok(None);
    };
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(backend_err)?;
    let Some(dom_row) = tx
        .query_opt(
            "SELECT tenant, service_id FROM mabox_service_domains WHERE domain = $1",
            &[&host],
        )
        .await
        .map_err(backend_err)?
    else {
        tx.commit().await.map_err(backend_err)?;
        return Ok(None);
    };
    let tenant: String = dom_row.try_get(0).map_err(backend_err)?;
    let service_id: String = dom_row.try_get(1).map_err(backend_err)?;
    let Some(svc_row) = tx
        .query_opt(
            &format!(
                "SELECT {SELECT_SERVICE_COLS} FROM mabox_services \
                 WHERE tenant = $1 AND service_id = $2"
            ),
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?
    else {
        tx.commit().await.map_err(backend_err)?;
        return Ok(None);
    };
    let domains = load_domains_for_service_tx(&tx, &tenant, &service_id).await?;
    let svc = decode_service_row(&svc_row, domains)?;

    let revision_rows = tx
        .query(
            &format!(
                "SELECT {SELECT_REVISION_COLS} FROM mabox_service_revisions \
                 WHERE tenant = $1 AND service_id = $2 ORDER BY revision_id ASC"
            ),
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let mut revisions = Vec::with_capacity(revision_rows.len());
    for row in &revision_rows {
        revisions.push(decode_revision_row(row)?);
    }

    let replica_rows = tx
        .query(
            &format!(
                "SELECT {SELECT_REPLICA_COLS} FROM mabox_service_replicas \
                 WHERE tenant = $1 AND service_id = $2 ORDER BY sandbox_id ASC"
            ),
            &[&tenant, &service_id],
        )
        .await
        .map_err(backend_err)?;
    let mut replicas = Vec::with_capacity(replica_rows.len());
    for row in &replica_rows {
        replicas.push(decode_replica_row(row)?);
    }

    tx.commit().await.map_err(backend_err)?;
    Ok(Some(build_service_route_snapshot(
        host, &svc, &revisions, &replicas,
    )))
}
