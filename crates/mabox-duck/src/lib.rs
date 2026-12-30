//! `mabox-duck`: RFC-0005 Serverless `DuckDB` + `DuckLake` engine layered
//! strictly non-invasively over `mabox`'s public HTTP APIs, WORM `mabox-vfs`
//! `ObjectStore` mounts, `#95` PostgreSQL v3 connection parking, `#90` HA PG
//! catalog coordination, out-of-band orphan Parquet GC, and Scale-to-Zero sandboxes.
//!
//! Zero core crate intrusion: `mabox-core`, `mabox-control`, `mabox-node`,
//! `mabox-storage`, `mabox-proxy`, and `mabox-vfs` remain 100% DuckDB-agnostic.

#![forbid(unsafe_code)]

pub mod config;
pub mod executor;
pub mod flight_sql;
pub mod fsm;
pub mod gc;
pub mod lance;
pub mod mabox_api;
pub mod mount_plan;
pub mod pg_catalog;
pub mod pg_wire;
pub mod phase3;
pub mod server;
pub mod service;
pub mod store;

pub use config::{
    CatalogConfig, CatalogMode, ComputeConfig, ConfigError, DEFAULT_BRANCH,
    DEFAULT_DATA_INLINING_ROW_LIMIT, DEFAULT_DUCK_LISTEN_ADDR, DEFAULT_IDLE_PAUSE_MS,
    DEFAULT_LAKE_MOUNT_PATH, DEFAULT_MEMORY_MIB, DEFAULT_TEMP_DIR, DEFAULT_VCPU, IsolationTier,
    LakeConfig, MIN_MEMORY_MIB, MaboxDuckConfig, ObjectStoreAddressingStyle, parse_duck_toml,
    validate_identifier, validate_object_prefix, validate_object_store_endpoint,
};
pub use executor::{
    DuckQueryExecutor, EmbeddedSqlExecutor, ExecutorError, LocalDuckCliExecutor,
    QueryExecutionResult, SandboxDuckExecutor, SqlIntent, classify_and_guard_sql, sha256_hex,
};
pub use flight_sql::{
    ColumnDataType, ColumnField, ColumnVector, ColumnarFlightResponse, LakeProtocolInfo,
    to_columnar_flight_response,
};
pub use fsm::{
    BlobDurability, DuckSessionEffect, DuckSessionError, DuckSessionEvent, DuckSessionFsm,
    DuckSessionState, LakeOperation, LeaseState, MAX_COALESCED_WAKE_WAITERS,
    MAX_CONCURRENT_SESSION_QUERIES, OrphanGcCandidate, OrphanGcDecision,
    PG_WIRE_MAX_WAKE_BUFFER_BYTES, PgConnPhase, PgTxState, PgWireParkingEffect, PgWireParkingEvent,
    PgWireParkingFsm, PgWireParkingState, SessionPhase, TxPhase, WormMountCheck,
    bfs_verify_duck_session_fsm, bfs_verify_pg_wire_parking_fsm, evaluate_orphan_parquet_sweep,
    evaluate_tenant_access, validate_worm_mount_spec,
};
pub use gc::{
    DEFAULT_ORPHAN_GC_GRACE_MS, GcError, LocalWormPrefixStore, ObjectPrefixStore, OrphanGcReport,
    OrphanParquetCompactor, RemoteObjectPrefixStore,
};
pub use lance::{
    DEFAULT_LANCE_MOUNT_PATH, DualEngineSandboxPlan, LanceBranchCommitEffect,
    LanceBranchCommitEvent, LanceBranchCommitState, LanceCommitBranchError, LanceCommitBranchFsm,
    LanceSandboxPlan, LanceWriterPhase, bfs_verify_lance_branch_commit_fsm,
    build_dual_engine_sandbox_plan, build_lance_sandbox_plan, canonical_lance_branch_prefix,
};
pub use mabox_api::{
    BoxFuture, HttpMaboxControlClient, InMemoryMaboxControlClient, MaboxApiError,
    MaboxControlClient, SandboxExecOutput, SandboxInfo,
};
pub use mount_plan::{
    SandboxMountPlan, build_create_sandbox_command, build_sandbox_mount_plan,
    canonical_branch_data_prefix, canonical_lake_prefix, canonical_lance_sibling_prefix,
};
pub use pg_catalog::{
    PgCatalogError, PgCatalogProvisionReceipt, PgDuckLakeCatalogClient, canonical_pg_catalog_schema,
};
pub use pg_wire::{
    MAX_PG_WIRE_MESSAGE_BYTES, PG_CANCEL_REQUEST_CODE, PG_PROTOCOL_V3, PG_SSL_REQUEST_CODE,
    PgWireServerOptions, parse_lake_and_branch, serve_pg_wire_on_listener,
};
pub use phase3::{
    AttestationProgress, DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES, DEFAULT_MAX_CONCURRENT_QUERIES,
    DEFAULT_MAX_SCAN_BYTES, DEFAULT_MAX_TENANT_MEMORY_MIB, DEFAULT_QUERY_MEMORY_MIB,
    DuckRbacQuotaHybridEffect, DuckRbacQuotaHybridError, DuckRbacQuotaHybridEvent,
    DuckRbacQuotaHybridFsm, DuckRbacQuotaHybridState, HybridExecutionRoute, HybridQueryPlan,
    HybridQueryRequest, MaboxLakeUri, PgCommitProgress, PushdownCapability,
    QUERY_ATTESTATION_ALGORITHM_HMAC_SHA256, QUERY_ATTESTATION_SCHEMA_VERSION, QueryAccessKind,
    QueryAttestationPayload, QueryAttestationSigner, QuotaSlotPhase, ReplicaId, ReplicaSlotState,
    SignedQueryAttestation, TenantQuotaPolicy, TenantRole, bfs_verify_duck_rbac_quota_hybrid_fsm,
    decide_hybrid_execution_route, evaluate_rbac_access, hmac_sha256_hex, parse_mabox_lake_uri,
    sha256_hex_bytes,
};
pub use server::{MAX_REQUEST_BODY_BYTES, ServerCliConfig, ServerOptions, serve_on_listener};
pub use service::{
    CallerIdentity, CreateBranchRequest, CreateLakeRequest, DuckService, HealthResponse,
    HybridQueryResponse, LakeDetailResponse, PauseSessionRequest, QueryLakeRequest,
    QueryLakeResponse, RunOrphanGcRequest, ServiceError,
};
pub use store::{
    BranchRecord, DuckStore, LakeRecord, PgDuckStore, QueryAuditRecord, SnapshotRecord,
    SqliteDuckStore, StoreError,
};
