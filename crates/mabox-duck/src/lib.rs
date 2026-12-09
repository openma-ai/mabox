//! `mabox-duck`: RFC-0005 Phase 1 Serverless `DuckDB` + `DuckLake` engine layered
//! strictly non-invasively over `mabox`'s public HTTP APIs, WORM `mabox-vfs`
//! `ObjectStore` mounts, and Scale-to-Zero sandboxes.
//!
//! Zero core crate intrusion: `mabox-core`, `mabox-control`, `mabox-node`,
//! `mabox-storage`, `mabox-proxy`, and `mabox-vfs` remain 100% DuckDB-agnostic.

#![forbid(unsafe_code)]

pub mod config;
pub mod executor;
pub mod fsm;
pub mod mabox_api;
pub mod mount_plan;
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
pub use fsm::{
    BlobDurability, DuckSessionEffect, DuckSessionError, DuckSessionEvent, DuckSessionFsm,
    DuckSessionState, LakeOperation, LeaseState, MAX_COALESCED_WAKE_WAITERS,
    MAX_CONCURRENT_SESSION_QUERIES, SessionPhase, TxPhase, WormMountCheck,
    bfs_verify_duck_session_fsm, evaluate_tenant_access, validate_worm_mount_spec,
};
pub use mabox_api::{
    BoxFuture, HttpMaboxControlClient, InMemoryMaboxControlClient, MaboxApiError,
    MaboxControlClient, SandboxExecOutput, SandboxInfo,
};
pub use mount_plan::{
    SandboxMountPlan, build_create_sandbox_command, build_sandbox_mount_plan,
    canonical_branch_data_prefix, canonical_lake_prefix, canonical_lance_sibling_prefix,
};
pub use server::{MAX_REQUEST_BODY_BYTES, ServerOptions, serve_on_listener};
pub use service::{
    CallerIdentity, CreateBranchRequest, CreateLakeRequest, DuckService, HealthResponse,
    LakeDetailResponse, PauseSessionRequest, QueryLakeRequest, QueryLakeResponse, ServiceError,
};
pub use store::{
    BranchRecord, LakeRecord, QueryAuditRecord, SnapshotRecord, SqliteDuckStore, StoreError,
};
