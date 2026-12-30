//! Genuine PostgreSQL v3 Wire Protocol Gateway for `mabox-duck` (RFC-0005 Phase 2, `#173`).
//!
//! Speaks standard PostgreSQL v3.0 TCP wire framing (`196608`) so `psql`,
//! `tokio-postgres`, `SQLAlchemy`, Metabase, and BI tools connect seamlessly while
//! transparently unlocking `#95` `mabox-edge-proxy` `ConnectionParkingMode::Postgres`:
//! - Tracks exact `ReadyForQuery` transaction state bytes (`'I'` idle outside tx,
//!   `'T'` inside explicit tx, `'E'` failed tx) via pure Sans-I/O [`PgWireParkingFsm`].
//! - Supports `SSLRequest` (`80877103`), `CancelRequest` (`80877102`),
//!   `StartupMessage`, optional cleartext password auth (`auth_token`),
//!   Simple Query (`'Q'`), Extended Query (`'P'`/`'B'`/`'D'`/`'E'`/`'S'`/`'C'`/`'H'`),
//!   and clean `Terminate ('X')` / TCP `FIN` teardown with zero backend wake.
//! - Parses `database` as `<lake>` or `<lake>@<branch>` and `user` as tenant identity,
//!   enforcing `INV-SEC8` multi-tenant non-interference and `INV-S19` WORM write barrier.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::DEFAULT_BRANCH;
use crate::fsm::{
    PgConnPhase, PgTxState, PgWireParkingEvent, PgWireParkingFsm, PgWireParkingState,
};
use crate::service::{CallerIdentity, DuckService, QueryLakeRequest};

/// PostgreSQL v3.0 protocol version (`3 << 16 | 0`).
pub const PG_PROTOCOL_V3: u32 = 196_608;
/// PostgreSQL `SSLRequest` magic code (`80877103`).
pub const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
/// PostgreSQL `CancelRequest` magic code (`80877102`).
pub const PG_CANCEL_REQUEST_CODE: u32 = 80_877_102;
/// Hard ceiling on single PG v3 client frame size (16 MiB, bounds allocation).
pub const MAX_PG_WIRE_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// PostgreSQL text OID (`25`) used for universal text wire encoding.
const PG_OID_TEXT: u32 = 25;
/// PostgreSQL int8 OID (`20`).
const PG_OID_INT8: u32 = 20;
/// PostgreSQL float8 OID (`701`).
const PG_OID_FLOAT8: u32 = 701;
/// PostgreSQL bool OID (`16`).
const PG_OID_BOOL: u32 = 16;

/// Configuration for the PostgreSQL v3 wire gateway listener.
#[derive(Clone, Debug)]
pub struct PgWireServerOptions {
    pub listen_addr: SocketAddr,
    pub default_tenant: String,
    /// Optional password required on `StartupMessage` when set (fail-closed).
    pub auth_token: Option<String>,
}

/// Parses `<lake>` or `<lake>@<branch>` from the PG `database` startup parameter.
#[must_use]
pub fn parse_lake_and_branch(database: &str) -> (String, String) {
    if let Some((lake, branch)) = database.split_once('@')
        && !lake.trim().is_empty()
        && !branch.trim().is_empty()
    {
        return (lake.trim().to_owned(), branch.trim().to_owned());
    }
    (database.trim().to_owned(), DEFAULT_BRANCH.to_owned())
}

/// Serves PostgreSQL v3 wire connections on an already-bound [`TcpListener`].
///
/// # Errors
///
/// Returns an I/O error if the TCP accept loop fails fatally.
pub async fn serve_pg_wire_on_listener(
    listener: TcpListener,
    service: Arc<DuckService>,
    options: Arc<PgWireServerOptions>,
) -> std::io::Result<()> {
    let mut next_pid: u32 = 1000;
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        next_pid = next_pid.wrapping_add(1).max(1000);
        let svc = Arc::clone(&service);
        let opts = Arc::clone(&options);
        tokio::spawn(async move {
            let _ = handle_pg_connection(stream, svc, opts, next_pid).await;
        });
    }
}

struct PreparedStmt {
    sql: String,
    param_oids: Vec<u32>,
    described_columns: Option<(Vec<String>, Vec<u32>)>,
}

struct BoundPortal {
    sql: String,
    params: Vec<Option<String>>,
    result_formats: Vec<u16>,
    described_columns: Option<(Vec<String>, Vec<u32>)>,
}

#[allow(clippy::too_many_lines)]
async fn handle_pg_connection(
    mut stream: TcpStream,
    service: Arc<DuckService>,
    options: Arc<PgWireServerOptions>,
    backend_pid: u32,
) -> std::io::Result<()> {
    let Some(startup_params) = read_startup_handshake(&mut stream).await? else {
        return Ok(());
    };

    let tenant = startup_params
        .get("user")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| options.default_tenant.clone(), ToOwned::to_owned);
    let database = startup_params
        .get("database")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    let (lake_id, branch) = parse_lake_and_branch(database);

    if let Some(expected_pw) = &options.auth_token {
        write_auth_cleartext(&mut stream).await?;
        let Some((tag, payload)) = read_frontend_message(&mut stream).await? else {
            return Ok(());
        };
        if tag != b'p' {
            write_error_response(&mut stream, "28P01", "password message required").await?;
            return Ok(());
        }
        let provided = cstr_prefix(&payload);
        if provided != expected_pw.as_str() {
            write_error_response(&mut stream, "28P01", "invalid password for mabox-duck").await?;
            return Ok(());
        }
    }

    let caller = CallerIdentity::tenant_user(tenant);

    // Send standard PostgreSQL v3 startup parameters so `psql` / `tokio-postgres` / BI tools work cleanly.
    write_auth_ok(&mut stream).await?;
    for (k, v) in [
        ("server_version", "16.0 (mabox-duck)"),
        ("server_encoding", "UTF8"),
        ("client_encoding", "UTF8"),
        ("DateStyle", "ISO, MDY"),
        ("standard_conforming_strings", "on"),
        ("integer_datetimes", "on"),
        ("TimeZone", "UTC"),
        ("mabox_duck_lake", lake_id.as_str()),
        ("mabox_duck_branch", branch.as_str()),
    ] {
        write_parameter_status(&mut stream, k, v).await?;
    }
    write_backend_key_data(&mut stream, backend_pid, backend_pid ^ 0x5A5A_1234).await?;

    let mut parking_state = PgWireParkingState::default();
    let mut prepared: BTreeMap<String, PreparedStmt> = BTreeMap::new();
    let mut portals: BTreeMap<String, BoundPortal> = BTreeMap::new();

    write_ready_for_query(&mut stream, ready_byte(parking_state.pg_tx)).await?;

    while let Some((tag, payload)) = read_frontend_message(&mut stream).await? {
        match tag {
            b'X' => {
                // Terminate: clean teardown with zero backend wake (`INV-S25`).
                if parking_state.conn_phase == PgConnPhase::Parked {
                    let _ = PgWireParkingFsm::step(
                        &parking_state,
                        PgWireParkingEvent::CloseParkedWithoutWake,
                    );
                }
                break;
            }
            b'Q' => {
                let raw_sql = cstr_prefix(&payload).trim().to_owned();
                if raw_sql.is_empty() {
                    write_empty_query(&mut stream).await?;
                    write_ready_for_query(&mut stream, ready_byte(parking_state.pg_tx)).await?;
                    continue;
                }
                execute_wire_statement(
                    &mut stream,
                    &service,
                    &caller,
                    &lake_id,
                    &branch,
                    &raw_sql,
                    &mut parking_state,
                    true,
                    &[],
                    None,
                )
                .await?;
                write_ready_for_query(&mut stream, ready_byte(parking_state.pg_tx)).await?;
            }
            b'P' => {
                // Parse: stmt_name\0 query\0 int16 num_param_types [int32 oid]...
                let (stmt_name, rest) = split_cstr(&payload);
                let (query_sql, mut oid_rest) = split_cstr(rest);
                let mut param_oids = Vec::new();
                if oid_rest.len() >= 2 {
                    let count = usize::from(u16::from_be_bytes([oid_rest[0], oid_rest[1]]));
                    oid_rest = &oid_rest[2..];
                    for _ in 0..count {
                        if oid_rest.len() < 4 {
                            break;
                        }
                        let oid = u32::from_be_bytes([
                            oid_rest[0],
                            oid_rest[1],
                            oid_rest[2],
                            oid_rest[3],
                        ]);
                        param_oids.push(if oid == 0 { PG_OID_TEXT } else { oid });
                        oid_rest = &oid_rest[4..];
                    }
                }
                if !stmt_name.is_empty()
                    && let Ok((dirty, _)) =
                        PgWireParkingFsm::step(&parking_state, PgWireParkingEvent::MarkSessionDirty)
                {
                    parking_state = dirty;
                }
                prepared.insert(
                    stmt_name.to_owned(),
                    PreparedStmt {
                        sql: query_sql.to_owned(),
                        param_oids,
                        described_columns: None,
                    },
                );
                write_simple_tag(&mut stream, b'1').await?; // ParseComplete
            }
            b'B' => {
                // Bind: portal\0 stmt\0 int16 fmt_cnt ... int16 param_cnt ... int16 res_fmt_cnt ...
                match parse_bind_message(&payload, &prepared) {
                    Ok((portal_name, bound)) => {
                        portals.insert(portal_name, bound);
                        write_simple_tag(&mut stream, b'2').await?; // BindComplete
                    }
                    Err(msg) => {
                        mark_tx_failed(&mut parking_state);
                        write_error_response(&mut stream, "08P01", &msg).await?;
                    }
                }
            }
            b'D' => {
                // Describe: 'S' (statement) or 'P' (portal) + name\0
                let kind = payload.first().copied().unwrap_or(b'S');
                let name = cstr_prefix(payload.get(1..).unwrap_or(&[]));
                if kind == b'S' {
                    if let Some(stmt) = prepared.get_mut(name) {
                        let placeholder_count = usize::from(count_dollar_placeholders(&stmt.sql));
                        let param_count = placeholder_count.max(stmt.param_oids.len());
                        let mut full_oids = stmt.param_oids.clone();
                        while full_oids.len() < param_count {
                            full_oids.push(PG_OID_TEXT);
                        }
                        write_parameter_description(&mut stream, &full_oids).await?;
                        if stmt.described_columns.is_none() {
                            stmt.described_columns = describe_statement_columns(
                                &service, &caller, &lake_id, &branch, &stmt.sql, &full_oids,
                            )
                            .await;
                        }
                        if let Some((cols, oids)) = &stmt.described_columns {
                            write_row_description(&mut stream, cols, oids, &[]).await?;
                        } else {
                            write_simple_tag(&mut stream, b'n').await?;
                        }
                    } else {
                        write_parameter_description(&mut stream, &[]).await?;
                        write_simple_tag(&mut stream, b'n').await?;
                    }
                } else if let Some(portal) = portals.get(name) {
                    if let Some((cols, oids)) = &portal.described_columns {
                        write_row_description(&mut stream, cols, oids, &portal.result_formats)
                            .await?;
                    } else {
                        write_simple_tag(&mut stream, b'n').await?;
                    }
                } else {
                    write_simple_tag(&mut stream, b'n').await?;
                }
            }
            b'E' => {
                // Execute: portal\0 int32 max_rows
                let portal_name = cstr_prefix(&payload);
                let Some(portal) = portals.get(portal_name) else {
                    mark_tx_failed(&mut parking_state);
                    write_error_response(
                        &mut stream,
                        "34000",
                        &format!("unknown portal `{portal_name}`"),
                    )
                    .await?;
                    continue;
                };
                let rendered_sql = substitute_pg_params(&portal.sql, &portal.params);
                let described_oids = portal
                    .described_columns
                    .as_ref()
                    .map(|(_, oids)| oids.as_slice());
                // PG v3 extended protocol: RowDescription was already sent in Describe('S'/'P');
                // Execute MUST emit DataRow('D') + CommandComplete('C') only.
                execute_wire_statement(
                    &mut stream,
                    &service,
                    &caller,
                    &lake_id,
                    &branch,
                    &rendered_sql,
                    &mut parking_state,
                    false,
                    &portal.result_formats,
                    described_oids,
                )
                .await?;
            }
            b'C' => {
                let kind = payload.first().copied().unwrap_or(b'S');
                let name = cstr_prefix(payload.get(1..).unwrap_or(&[]));
                if kind == b'S' {
                    prepared.remove(name);
                } else {
                    portals.remove(name);
                }
                write_simple_tag(&mut stream, b'3').await?; // CloseComplete
            }
            b'H' => {
                stream.flush().await?;
            }
            b'S' => {
                write_ready_for_query(&mut stream, ready_byte(parking_state.pg_tx)).await?;
            }
            _ => {
                write_error_response(
                    &mut stream,
                    "0A000",
                    &format!("unsupported PostgreSQL frontend message tag 0x{tag:02x}"),
                )
                .await?;
                write_ready_for_query(&mut stream, ready_byte(parking_state.pg_tx)).await?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn execute_wire_statement(
    stream: &mut TcpStream,
    service: &DuckService,
    caller: &CallerIdentity,
    lake_id: &str,
    branch: &str,
    sql: &str,
    parking_state: &mut PgWireParkingState,
    emit_row_desc: bool,
    result_formats: &[u16],
    described_oids: Option<&[u32]>,
) -> std::io::Result<()> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();

    // Handle explicit transaction boundary statements so `#95` `PgParkingFsm`
    // sees exact `'I'` / `'T'` / `'E'` `ReadyForQuery` bytes.
    if upper == "BEGIN" || upper.starts_with("BEGIN ") || upper == "START TRANSACTION" {
        if parking_state.pg_tx == PgTxState::IdleOutsideTx
            && let Ok((next, _)) =
                PgWireParkingFsm::step(parking_state, PgWireParkingEvent::BeginTx)
        {
            *parking_state = next;
        }
        write_command_complete(stream, "BEGIN").await?;
        return Ok(());
    }
    if upper == "COMMIT" || upper == "END" || upper.starts_with("COMMIT ") {
        if matches!(
            parking_state.pg_tx,
            PgTxState::InTransaction | PgTxState::FailedTransaction
        ) && let Ok((next, _)) = PgWireParkingFsm::step(parking_state, PgWireParkingEvent::EndTx)
        {
            *parking_state = next;
        }
        write_command_complete(stream, "COMMIT").await?;
        return Ok(());
    }
    if upper == "ROLLBACK" || upper == "ABORT" || upper.starts_with("ROLLBACK ") {
        if matches!(
            parking_state.pg_tx,
            PgTxState::InTransaction | PgTxState::FailedTransaction
        ) && let Ok((next, _)) = PgWireParkingFsm::step(parking_state, PgWireParkingEvent::EndTx)
        {
            *parking_state = next;
        }
        write_command_complete(stream, "ROLLBACK").await?;
        return Ok(());
    }

    if parking_state.pg_tx == PgTxState::FailedTransaction {
        write_error_response(
            stream,
            "25P02",
            "current transaction is aborted, commands ignored until end of transaction block",
        )
        .await?;
        return Ok(());
    }

    // Lightweight driver probe statements (`psql` / SQLAlchemy / BI handshake).
    if upper == "SELECT VERSION()" {
        write_single_text_row(
            stream,
            "version",
            "PostgreSQL 16.0 (mabox-duck RFC-0005)",
            emit_row_desc,
        )
        .await?;
        return Ok(());
    }
    if upper == "SELECT CURRENT_DATABASE()" {
        write_single_text_row(stream, "current_database", lake_id, emit_row_desc).await?;
        return Ok(());
    }
    if upper == "SELECT CURRENT_SCHEMA()" {
        write_single_text_row(stream, "current_schema", "main", emit_row_desc).await?;
        return Ok(());
    }
    if upper.starts_with("SHOW ") {
        let param = trimmed[5..].trim();
        let val = match param.to_ascii_lowercase().as_str() {
            "server_version" => "16.0 (mabox-duck)",
            "transaction_isolation" => "read committed",
            "client_encoding" => "UTF8",
            _ => "on",
        };
        write_single_text_row(stream, param, val, emit_row_desc).await?;
        return Ok(());
    }
    if upper.starts_with("SET ") {
        // Security-sensitive SET statements still go through the fail-closed SQL guard!
        if upper.contains("LOCK_CONFIGURATION")
            || upper.contains("ENABLE_EXTERNAL_ACCESS")
            || upper.contains("ALLOWED_DIRECTORIES")
        {
            mark_tx_failed(parking_state);
            write_error_response(
                stream,
                "42501",
                "SQL security violation (INV-SEC8): mutating locked DuckDB security parameters is forbidden",
            )
            .await?;
            return Ok(());
        }
        if let Ok((dirty, _)) =
            PgWireParkingFsm::step(parking_state, PgWireParkingEvent::MarkSessionDirty)
        {
            *parking_state = dirty;
        }
        write_command_complete(stream, "SET").await?;
        return Ok(());
    }

    let was_idle = parking_state.pg_tx == PgTxState::IdleOutsideTx;
    if was_idle
        && let Ok((inflight, _)) =
            PgWireParkingFsm::step(parking_state, PgWireParkingEvent::StartInFlightQuery)
    {
        *parking_state = inflight;
    }

    let resp = service
        .query_lake(
            caller,
            lake_id,
            QueryLakeRequest {
                sql: sql.to_owned(),
                branch: Some(branch.to_owned()),
                read_only: false,
                estimated_scan_bytes: 0,
                requested_memory_mib: None,
            },
        )
        .await;

    if was_idle
        && let Ok((idle_again, _)) =
            PgWireParkingFsm::step(parking_state, PgWireParkingEvent::FinishInFlightQuery)
    {
        *parking_state = idle_again;
    }

    match resp {
        Ok(qresp) => {
            if qresp.result.columns.is_empty() {
                write_command_complete(stream, &format!("OK {}", qresp.result.rows_affected))
                    .await?;
            } else {
                let inferred_oids = infer_column_oids(&qresp.result.columns, &qresp.result.rows);
                let col_oids: Vec<u32> = described_oids.map_or(inferred_oids, |d| {
                    if d.len() == qresp.result.columns.len() {
                        d.to_vec()
                    } else {
                        infer_column_oids(&qresp.result.columns, &qresp.result.rows)
                    }
                });
                if emit_row_desc {
                    write_row_description(stream, &qresp.result.columns, &col_oids, result_formats)
                        .await?;
                }
                for row in &qresp.result.rows {
                    let cells: Vec<Option<Vec<u8>>> = qresp
                        .result
                        .columns
                        .iter()
                        .enumerate()
                        .map(|(idx, c)| {
                            let fmt = match result_formats {
                                [] => 0,
                                [single] => *single,
                                many => many.get(idx).copied().unwrap_or(0),
                            };
                            let oid = col_oids.get(idx).copied().unwrap_or(PG_OID_TEXT);
                            row.get(c).and_then(|v| encode_pg_cell(v, oid, fmt))
                        })
                        .collect();
                    write_data_row_bytes(stream, &cells).await?;
                }
                write_command_complete(stream, &format!("SELECT {}", qresp.result.rows.len()))
                    .await?;
            }
        }
        Err(err) => {
            mark_tx_failed(parking_state);
            let sqlstate = match err.status_code() {
                403 => "42501",
                404 => "3D000",
                400 => "42601",
                _ => "XX000",
            };
            write_error_response(stream, sqlstate, &err.to_string()).await?;
        }
    }

    Ok(())
}

fn mark_tx_failed(state: &mut PgWireParkingState) {
    if state.pg_tx == PgTxState::InTransaction
        && let Ok((failed, _)) = PgWireParkingFsm::step(state, PgWireParkingEvent::FailTx)
    {
        *state = failed;
    }
}

const fn ready_byte(tx: PgTxState) -> u8 {
    match tx {
        PgTxState::IdleOutsideTx | PgTxState::QueryInFlight => b'I',
        PgTxState::InTransaction => b'T',
        PgTxState::FailedTransaction => b'E',
    }
}

fn infer_column_oids(columns: &[String], rows: &[Value]) -> Vec<u32> {
    columns
        .iter()
        .map(|col| {
            for row in rows {
                if let Some(v) = row.get(col)
                    && !v.is_null()
                {
                    return match v {
                        Value::Bool(_) => PG_OID_BOOL,
                        Value::Number(n) if n.is_i64() || n.is_u64() => PG_OID_INT8,
                        Value::Number(_) => PG_OID_FLOAT8,
                        _ => PG_OID_TEXT,
                    };
                }
            }
            PG_OID_TEXT
        })
        .collect()
}

fn encode_pg_cell(val: &Value, oid: u32, format_code: u16) -> Option<Vec<u8>> {
    if val.is_null() {
        return None;
    }
    if format_code == 1 {
        match oid {
            PG_OID_BOOL => {
                let b = val
                    .as_bool()
                    .or_else(|| val.as_i64().map(|n| n != 0))
                    .unwrap_or(false);
                return Some(vec![u8::from(b)]);
            }
            PG_OID_INT8 => {
                if let Some(n) = val
                    .as_i64()
                    .or_else(|| val.as_u64().and_then(|u| i64::try_from(u).ok()))
                {
                    return Some(n.to_be_bytes().to_vec());
                }
            }
            PG_OID_FLOAT8 => {
                if let Some(f) = val.as_f64() {
                    return Some(f.to_be_bytes().to_vec());
                }
            }
            _ => {}
        }
    }
    json_cell_to_pg_text(val).map(String::into_bytes)
}

fn relax_where_clause_for_probe(sql: &str) -> Option<String> {
    let upper = sql.to_ascii_uppercase();
    let where_idx = upper.find(" WHERE ")?;
    let after_where = &upper[where_idx + 7..];
    let tail_offset = [" GROUP BY ", " ORDER BY ", " LIMIT ", " HAVING "]
        .iter()
        .filter_map(|kw| after_where.find(kw))
        .min();
    let mut out = String::with_capacity(sql.len() + 8);
    out.push_str(&sql[..where_idx]);
    out.push_str(" WHERE 1 = 1");
    if let Some(off) = tail_offset {
        out.push_str(&sql[where_idx + 7 + off..]);
    }
    Some(out)
}

async fn describe_statement_columns(
    service: &DuckService,
    caller: &CallerIdentity,
    lake_id: &str,
    branch: &str,
    sql: &str,
    param_oids: &[u32],
) -> Option<(Vec<String>, Vec<u32>)> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper == "SELECT VERSION()" {
        return Some((vec!["version".to_owned()], vec![PG_OID_TEXT]));
    }
    if upper == "SELECT CURRENT_DATABASE()" {
        return Some((vec!["current_database".to_owned()], vec![PG_OID_TEXT]));
    }
    if upper == "SELECT CURRENT_SCHEMA()" {
        return Some((vec!["current_schema".to_owned()], vec![PG_OID_TEXT]));
    }
    if upper.starts_with("SHOW ") {
        let param = trimmed[5..].trim().to_owned();
        return Some((vec![param], vec![PG_OID_TEXT]));
    }
    if !(upper.starts_with("SELECT ") || upper.starts_with("WITH ") || upper.starts_with("VALUES "))
    {
        return None;
    }

    let dummy_params: Vec<Option<String>> = param_oids
        .iter()
        .map(|&oid| match oid {
            PG_OID_INT8 | PG_OID_FLOAT8 => Some("0".to_owned()),
            PG_OID_BOOL => Some("false".to_owned()),
            _ => Some(String::new()),
        })
        .collect();
    let probe_sql = substitute_pg_params(trimmed, &dummy_params);
    let wrapped = format!("SELECT * FROM ({probe_sql}) AS _mabox_desc LIMIT 1");
    let resp = service
        .query_lake(
            caller,
            lake_id,
            QueryLakeRequest {
                sql: wrapped,
                branch: Some(branch.to_owned()),
                read_only: true,
                estimated_scan_bytes: 0,
                requested_memory_mib: None,
            },
        )
        .await
        .ok()?;
    if resp.result.columns.is_empty() {
        return None;
    }
    if !resp.result.rows.is_empty() {
        let oids = infer_column_oids(&resp.result.columns, &resp.result.rows);
        return Some((resp.result.columns, oids));
    }

    // If dummy parameter filtered out all rows, sample 1 unfiltered row to infer real column OIDs.
    if let Some(relaxed) = relax_where_clause_for_probe(&probe_sql) {
        let wrapped_relaxed = format!("SELECT * FROM ({relaxed}) AS _mabox_desc LIMIT 1");
        if let Ok(sample_resp) = service
            .query_lake(
                caller,
                lake_id,
                QueryLakeRequest {
                    sql: wrapped_relaxed,
                    branch: Some(branch.to_owned()),
                    read_only: true,
                    estimated_scan_bytes: 0,
                    requested_memory_mib: None,
                },
            )
            .await
            && !sample_resp.result.rows.is_empty()
            && sample_resp.result.columns.len() == resp.result.columns.len()
        {
            let oids = infer_column_oids(&sample_resp.result.columns, &sample_resp.result.rows);
            return Some((resp.result.columns, oids));
        }
    }

    let oids = infer_column_oids(&resp.result.columns, &resp.result.rows);
    Some((resp.result.columns, oids))
}

fn json_cell_to_pg_text(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { "t" } else { "f" }.to_owned()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

async fn read_startup_handshake(
    stream: &mut TcpStream,
) -> std::io::Result<Option<BTreeMap<String, String>>> {
    loop {
        let mut len_buf = [0_u8; 4];
        match stream.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let total_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(0);
        if !(8..=65_536).contains(&total_len) {
            return Ok(None);
        }
        let mut body = vec![0_u8; total_len - 4];
        stream.read_exact(&mut body).await?;
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        if code == PG_SSL_REQUEST_CODE {
            // Respond 'N' (plaintext internal mesh / proxy-terminated TLS) and await StartupMessage.
            stream.write_all(b"N").await?;
            stream.flush().await?;
            continue;
        }
        if code == PG_CANCEL_REQUEST_CODE {
            return Ok(None);
        }
        if code != PG_PROTOCOL_V3 {
            return Ok(None);
        }

        let mut params = BTreeMap::new();
        let mut rest = &body[4..];
        while !rest.is_empty() && rest[0] != 0 {
            let (k, after_k) = split_cstr(rest);
            let (v, after_v) = split_cstr(after_k);
            if !k.is_empty() {
                params.insert(k.to_owned(), v.to_owned());
            }
            rest = after_v;
        }
        return Ok(Some(params));
    }
}

async fn read_frontend_message(stream: &mut TcpStream) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0_u8; 5];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let tag = header[0];
    let msg_len = usize::try_from(u32::from_be_bytes([
        header[1], header[2], header[3], header[4],
    ]))
    .unwrap_or(0);
    if !(4..=MAX_PG_WIRE_MESSAGE_BYTES).contains(&msg_len) {
        return Ok(None);
    }
    let mut payload = vec![0_u8; msg_len - 4];
    stream.read_exact(&mut payload).await?;
    Ok(Some((tag, payload)))
}

fn cstr_prefix(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

fn split_cstr(bytes: &[u8]) -> (&str, &[u8]) {
    if let Some(pos) = bytes.iter().position(|&b| b == 0) {
        let s = std::str::from_utf8(&bytes[..pos]).unwrap_or("");
        (s, &bytes[pos + 1..])
    } else {
        (std::str::from_utf8(bytes).unwrap_or(""), &[])
    }
}

fn parse_bind_message(
    payload: &[u8],
    prepared: &BTreeMap<String, PreparedStmt>,
) -> Result<(String, BoundPortal), String> {
    let (portal_name, rest) = split_cstr(payload);
    let (stmt_name, mut rest) = split_cstr(rest);
    let Some(stmt) = prepared.get(stmt_name) else {
        return Err(format!("unknown prepared statement `{stmt_name}`"));
    };
    if rest.len() < 2 {
        return Err("truncated Bind parameter format count".to_owned());
    }
    let fmt_count = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    rest = &rest[2..];
    if rest.len() < fmt_count * 2 + 2 {
        return Err("truncated Bind parameter format codes".to_owned());
    }
    let mut param_formats = Vec::with_capacity(fmt_count);
    for _ in 0..fmt_count {
        param_formats.push(u16::from_be_bytes([rest[0], rest[1]]));
        rest = &rest[2..];
    }
    let param_count = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    rest = &rest[2..];

    let mut params = Vec::with_capacity(param_count);
    for idx in 0..param_count {
        if rest.len() < 4 {
            return Err("truncated Bind parameter length".to_owned());
        }
        let plen = i32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        rest = &rest[4..];
        if plen < 0 {
            params.push(None);
        } else {
            let ulen = usize::try_from(plen).unwrap_or(0);
            if rest.len() < ulen {
                return Err("truncated Bind parameter bytes".to_owned());
            }
            let raw = &rest[..ulen];
            rest = &rest[ulen..];
            let pfmt = match param_formats.as_slice() {
                [] => 0,
                [single] => *single,
                many => many.get(idx).copied().unwrap_or(0),
            };
            let decoded = if pfmt == 1 {
                let poid = stmt.param_oids.get(idx).copied().unwrap_or(PG_OID_TEXT);
                match (poid, raw.len()) {
                    (PG_OID_INT8, 8) => i64::from_be_bytes([
                        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                    ])
                    .to_string(),
                    (PG_OID_FLOAT8, 8) => f64::from_be_bytes([
                        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                    ])
                    .to_string(),
                    (PG_OID_BOOL, 1) => {
                        if raw[0] != 0 {
                            "true".to_owned()
                        } else {
                            "false".to_owned()
                        }
                    }
                    _ => String::from_utf8_lossy(raw).into_owned(),
                }
            } else {
                String::from_utf8_lossy(raw).into_owned()
            };
            params.push(Some(decoded));
        }
    }

    let mut result_formats = Vec::new();
    if rest.len() >= 2 {
        let res_fmt_count = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        rest = &rest[2..];
        for _ in 0..res_fmt_count {
            if rest.len() < 2 {
                break;
            }
            result_formats.push(u16::from_be_bytes([rest[0], rest[1]]));
            rest = &rest[2..];
        }
    }

    Ok((
        portal_name.to_owned(),
        BoundPortal {
            sql: stmt.sql.clone(),
            params,
            result_formats,
            described_columns: stmt.described_columns.clone(),
        },
    ))
}

fn count_dollar_placeholders(sql: &str) -> u16 {
    let bytes = sql.as_bytes();
    let mut max_idx: u16 = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && let Ok(n) = sql[start..end].parse::<u16>()
            {
                max_idx = max_idx.max(n);
            }
            i = end;
        } else {
            i += 1;
        }
    }
    max_idx
}

fn substitute_pg_params(sql: &str, params: &[Option<String>]) -> String {
    if params.is_empty() {
        return sql.to_owned();
    }
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + params.len() * 8);
    let mut i = 0;
    let mut in_single_quote = false;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            in_single_quote = !in_single_quote;
            out.push('\'');
            i += 1;
            continue;
        }
        if !in_single_quote && bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > start
                && let Ok(idx) = sql[start..end].parse::<usize>()
                && idx >= 1
                && idx <= params.len()
            {
                match &params[idx - 1] {
                    None => out.push_str("NULL"),
                    Some(v) => {
                        out.push('\'');
                        out.push_str(&v.replace('\'', "''"));
                        out.push('\'');
                    }
                }
                i = end;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

async fn write_framed(stream: &mut TcpStream, tag: u8, body: &[u8]) -> std::io::Result<()> {
    let total_len = u32::try_from(body.len() + 4).unwrap_or(u32::MAX);
    let mut buf = Vec::with_capacity(5 + body.len());
    buf.push(tag);
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(body);
    stream.write_all(&buf).await
}

async fn write_simple_tag(stream: &mut TcpStream, tag: u8) -> std::io::Result<()> {
    write_framed(stream, tag, &[]).await
}

async fn write_auth_ok(stream: &mut TcpStream) -> std::io::Result<()> {
    write_framed(stream, b'R', &0_u32.to_be_bytes()).await
}

async fn write_auth_cleartext(stream: &mut TcpStream) -> std::io::Result<()> {
    write_framed(stream, b'R', &3_u32.to_be_bytes()).await?;
    stream.flush().await
}

async fn write_parameter_status(
    stream: &mut TcpStream,
    key: &str,
    val: &str,
) -> std::io::Result<()> {
    let mut body = Vec::with_capacity(key.len() + val.len() + 2);
    body.extend_from_slice(key.as_bytes());
    body.push(0);
    body.extend_from_slice(val.as_bytes());
    body.push(0);
    write_framed(stream, b'S', &body).await
}

async fn write_backend_key_data(
    stream: &mut TcpStream,
    pid: u32,
    secret_key: u32,
) -> std::io::Result<()> {
    let mut body = [0_u8; 8];
    body[..4].copy_from_slice(&pid.to_be_bytes());
    body[4..].copy_from_slice(&secret_key.to_be_bytes());
    write_framed(stream, b'K', &body).await
}

async fn write_ready_for_query(stream: &mut TcpStream, tx_byte: u8) -> std::io::Result<()> {
    write_framed(stream, b'Z', &[tx_byte]).await?;
    stream.flush().await
}

async fn write_empty_query(stream: &mut TcpStream) -> std::io::Result<()> {
    write_simple_tag(stream, b'I').await
}

async fn write_parameter_description(stream: &mut TcpStream, oids: &[u32]) -> std::io::Result<()> {
    let count = u16::try_from(oids.len()).unwrap_or(u16::MAX);
    let mut body = Vec::with_capacity(2 + usize::from(count) * 4);
    body.extend_from_slice(&count.to_be_bytes());
    for &oid in oids {
        body.extend_from_slice(&oid.to_be_bytes());
    }
    write_framed(stream, b't', &body).await
}

async fn write_row_description(
    stream: &mut TcpStream,
    columns: &[String],
    oids: &[u32],
    result_formats: &[u16],
) -> std::io::Result<()> {
    let count = u16::try_from(columns.len()).unwrap_or(u16::MAX);
    let mut body = Vec::new();
    body.extend_from_slice(&count.to_be_bytes());
    for (idx, col) in columns.iter().enumerate() {
        body.extend_from_slice(col.as_bytes());
        body.push(0);
        body.extend_from_slice(&0_u32.to_be_bytes()); // table OID
        body.extend_from_slice(&0_u16.to_be_bytes()); // column attr num
        let oid = oids.get(idx).copied().unwrap_or(PG_OID_TEXT);
        body.extend_from_slice(&oid.to_be_bytes()); // data type OID
        let type_len: i16 = match oid {
            PG_OID_BOOL => 1,
            PG_OID_INT8 | PG_OID_FLOAT8 => 8,
            _ => -1,
        };
        body.extend_from_slice(&type_len.to_be_bytes());
        body.extend_from_slice(&(-1_i32).to_be_bytes()); // type modifier
        let fmt = match result_formats {
            [] => 0,
            [single] => *single,
            many => many.get(idx).copied().unwrap_or(0),
        };
        body.extend_from_slice(&fmt.to_be_bytes());
    }
    write_framed(stream, b'T', &body).await
}

async fn write_data_row_bytes(
    stream: &mut TcpStream,
    cells: &[Option<Vec<u8>>],
) -> std::io::Result<()> {
    let count = u16::try_from(cells.len()).unwrap_or(u16::MAX);
    let mut body = Vec::new();
    body.extend_from_slice(&count.to_be_bytes());
    for cell in cells {
        match cell {
            None => body.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
                body.extend_from_slice(&len.to_be_bytes());
                body.extend_from_slice(bytes);
            }
        }
    }
    write_framed(stream, b'D', &body).await
}

async fn write_command_complete(stream: &mut TcpStream, tag: &str) -> std::io::Result<()> {
    let mut body = Vec::with_capacity(tag.len() + 1);
    body.extend_from_slice(tag.as_bytes());
    body.push(0);
    write_framed(stream, b'C', &body).await
}

async fn write_error_response(
    stream: &mut TcpStream,
    sqlstate: &str,
    message: &str,
) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'V');
    body.extend_from_slice(b"ERROR\0");
    body.push(b'C');
    body.extend_from_slice(sqlstate.as_bytes());
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    write_framed(stream, b'E', &body).await
}

async fn write_single_text_row(
    stream: &mut TcpStream,
    col_name: &str,
    value: &str,
    emit_row_desc: bool,
) -> std::io::Result<()> {
    if emit_row_desc {
        write_row_description(stream, &[col_name.to_owned()], &[PG_OID_TEXT], &[]).await?;
    }
    write_data_row_bytes(stream, &[Some(value.as_bytes().to_vec())]).await?;
    write_command_complete(stream, "SELECT 1").await
}
