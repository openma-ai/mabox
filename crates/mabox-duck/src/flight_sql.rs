//! Columnar Arrow-Aligned Flight Query & Protocol Descriptor Module
//! (RFC-0005 Phase 2, `#173`).
//!
//! Converts row-oriented execution results into dense typed columnar vectors
//! (`Int64`, `Float64`, `Utf8`, `Boolean`, `Null`), eliminating repeated per-row
//! JSON key overhead on analytical queries and advertising live PG v3 Wire,
//! `#95` `ConnectionParkingMode::Postgres`, and HTTP/Flight endpoints.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::service::QueryLakeResponse;
use crate::store::SnapshotRecord;

/// Arrow-aligned logical scalar column type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnDataType {
    Int64,
    Float64,
    Utf8,
    Boolean,
    Null,
}

/// Column schema descriptor in a columnar Flight batch.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ColumnField {
    pub name: String,
    pub data_type: ColumnDataType,
    pub nullable: bool,
}

/// Typed dense columnar vector (Arrow-aligned layout without per-row key duplication).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "values", rename_all = "snake_case")]
pub enum ColumnVector {
    Int64(Vec<Option<i64>>),
    Float64(Vec<Option<f64>>),
    Utf8(Vec<Option<String>>),
    Boolean(Vec<Option<bool>>),
    Null(usize),
}

/// Response payload for `POST /v1/lakes/{lake_id}/flight/query`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ColumnarFlightResponse {
    pub lake_id: String,
    pub tenant: String,
    pub branch: String,
    pub session_epoch: u64,
    pub snapshot: u64,
    pub engine_backend: String,
    pub row_count: usize,
    pub rows_affected: u64,
    pub schema: Vec<ColumnField>,
    pub columns: Vec<ColumnVector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_snapshot: Option<SnapshotRecord>,
}

/// Protocol & connection-parking descriptor returned by `GET /v1/lakes/{lake_id}/flight/info`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LakeProtocolInfo {
    pub lake_id: String,
    pub tenant: String,
    pub http_query_path: String,
    pub flight_columnar_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_wire_listen: Option<String>,
    pub pg_connection_parking: Value,
    pub pg_database_format: String,
}

fn infer_column_type(col_name: &str, rows: &[Value]) -> (ColumnDataType, bool) {
    let mut seen_null = false;
    let mut inferred: Option<ColumnDataType> = None;

    for row in rows {
        match row.get(col_name) {
            None | Some(Value::Null) => seen_null = true,
            Some(Value::Bool(_)) => {
                inferred = Some(match inferred {
                    None | Some(ColumnDataType::Boolean) => ColumnDataType::Boolean,
                    _ => ColumnDataType::Utf8,
                });
            }
            Some(Value::Number(n)) => {
                let num_ty = if n.is_i64() {
                    ColumnDataType::Int64
                } else {
                    ColumnDataType::Float64
                };
                inferred = Some(match (inferred, num_ty) {
                    (None, t) => t,
                    (Some(ColumnDataType::Int64), ColumnDataType::Int64) => ColumnDataType::Int64,
                    (
                        Some(ColumnDataType::Int64 | ColumnDataType::Float64),
                        ColumnDataType::Float64,
                    )
                    | (Some(ColumnDataType::Float64), ColumnDataType::Int64) => {
                        ColumnDataType::Float64
                    }
                    _ => ColumnDataType::Utf8,
                });
            }
            Some(_) => inferred = Some(ColumnDataType::Utf8),
        }
    }

    (inferred.unwrap_or(ColumnDataType::Null), seen_null)
}

/// Converts a standard [`QueryLakeResponse`] into a dense typed [`ColumnarFlightResponse`].
#[must_use]
pub fn to_columnar_flight_response(resp: QueryLakeResponse) -> ColumnarFlightResponse {
    let row_count = resp.result.rows.len();
    let mut schema = Vec::with_capacity(resp.result.columns.len());
    let mut columns = Vec::with_capacity(resp.result.columns.len());

    for col_name in &resp.result.columns {
        let (data_type, nullable) = infer_column_type(col_name, &resp.result.rows);
        schema.push(ColumnField {
            name: col_name.clone(),
            data_type,
            nullable,
        });

        let vec = match data_type {
            ColumnDataType::Int64 => ColumnVector::Int64(
                resp.result
                    .rows
                    .iter()
                    .map(|r| r.get(col_name).and_then(Value::as_i64))
                    .collect(),
            ),
            ColumnDataType::Float64 => ColumnVector::Float64(
                resp.result
                    .rows
                    .iter()
                    .map(|r| r.get(col_name).and_then(Value::as_f64))
                    .collect(),
            ),
            ColumnDataType::Boolean => ColumnVector::Boolean(
                resp.result
                    .rows
                    .iter()
                    .map(|r| r.get(col_name).and_then(Value::as_bool))
                    .collect(),
            ),
            ColumnDataType::Utf8 => ColumnVector::Utf8(
                resp.result
                    .rows
                    .iter()
                    .map(|r| match r.get(col_name) {
                        None | Some(Value::Null) => None,
                        Some(Value::String(s)) => Some(s.clone()),
                        Some(other) => Some(other.to_string()),
                    })
                    .collect(),
            ),
            ColumnDataType::Null => ColumnVector::Null(row_count),
        };
        columns.push(vec);
    }

    ColumnarFlightResponse {
        lake_id: resp.lake_id,
        tenant: resp.tenant,
        branch: resp.branch,
        session_epoch: resp.session_epoch,
        snapshot: resp.snapshot,
        engine_backend: resp.result.engine_backend,
        row_count,
        rows_affected: resp.result.rows_affected,
        schema,
        columns,
        committed_snapshot: resp.committed_snapshot,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::{QueryExecutionResult, SqlIntent};
    use serde_json::json;

    #[test]
    fn row_response_packs_into_typed_columnar_vectors() {
        let resp = QueryLakeResponse {
            lake_id: "sales".to_owned(),
            tenant: "acme".to_owned(),
            branch: "main".to_owned(),
            session_epoch: 1,
            snapshot: 3,
            intent: SqlIntent::ReadOnly,
            result: QueryExecutionResult {
                engine_backend: "embedded_sqlite_compat".to_owned(),
                columns: vec!["region".to_owned(), "amount".to_owned()],
                rows: vec![
                    json!({"region": "eu", "amount": 250}),
                    json!({"region": "us", "amount": 100}),
                ],
                rows_affected: 0,
                written_parquet_path: None,
                written_parquet_sha256: None,
            },
            committed_snapshot: None,
            attestation: None,
        };
        let batch = to_columnar_flight_response(resp);
        assert_eq!(batch.row_count, 2);
        assert_eq!(batch.schema[0].data_type, ColumnDataType::Utf8);
        assert_eq!(batch.schema[1].data_type, ColumnDataType::Int64);
        assert_eq!(
            batch.columns[0],
            ColumnVector::Utf8(vec![Some("eu".to_owned()), Some("us".to_owned())])
        );
        assert_eq!(
            batch.columns[1],
            ColumnVector::Int64(vec![Some(250), Some(100)])
        );
    }
}
