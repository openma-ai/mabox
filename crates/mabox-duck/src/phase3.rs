//! RFC-0005 Phase 3 Pure Sans-I/O Core (`#174`, `INV-S49`, `INV-L37`, `INV-SEC15`):
//! - Per-tenant RBAC (`ReadOnly | Writer | Admin`) & tenant non-interference;
//! - Per-tenant query concurrency, scan-byte, and memory quotas;
//! - Workload-gated MotherDuck-style Hybrid / Dual Execution (`mabox://` URI
//!   parser + deterministic `LocalOnly` vs `CloudPushdownArrowStream` gate);
//! - Host-signed `#125` Execution Attestation Receipts (canonical JSON SHA-256
//!   + RFC 2104 HMAC-SHA256 with constant-time signature verification);
//! - Pure Sans-I/O [`DuckRbacQuotaHybridFsm`] isomorphic to
//!   `formal/ilvm/duck_rbac_quota_hybrid.ilvm` (31/31 = 100% ILVM mutant kill).

use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{DEFAULT_BRANCH, validate_identifier};
use crate::fsm::LakeOperation;

/// Default maximum concurrent queries admitted per tenant across a replica.
pub const DEFAULT_MAX_CONCURRENT_QUERIES: u32 = 8;
/// Default maximum estimated remote Parquet scan bytes per query (`10 GiB`).
pub const DEFAULT_MAX_SCAN_BYTES: u64 = 10_737_418_240;
/// Default maximum per-tenant aggregate memory reservation (`4096 MiB`).
pub const DEFAULT_MAX_TENANT_MEMORY_MIB: u32 = 4096;
/// Default MotherDuck-style Hybrid pushdown threshold (`4 MiB`).
///
/// Remote scans at or below this threshold stay `LocalOnly`; scans strictly
/// above this threshold with pushdown-compatible SQL offload to cloud sandboxes
/// (`CloudPushdownArrowStream`) to avoid shipping large Parquet partitions over WAN.
pub const DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES: u64 = 4_194_304;
/// Default per-query memory reservation (`256 MiB`) when callers omit an estimate.
pub const DEFAULT_QUERY_MEMORY_MIB: u32 = 256;
/// Canonical schema version for `#125`-aligned query execution attestation receipts.
pub const QUERY_ATTESTATION_SCHEMA_VERSION: u32 = 1;
/// Canonical HMAC-SHA256 signing algorithm label for `mabox-duck` receipts.
pub const QUERY_ATTESTATION_ALGORITHM_HMAC_SHA256: &str = "hmac-sha256";

/// Per-tenant RBAC role enforced on every HTTP & PG v3 request (`INV-SEC15`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TenantRole {
    /// Inspect lakes, run read-only SQL/Flight/Hybrid queries, and fetch mount/dual-engine plans.
    ReadOnly,
    /// All `ReadOnly` operations plus write SQL commits, O(1) branching, and session pause.
    #[default]
    Writer,
    /// Full tenant & cross-tenant administrative operations including lake creation and orphan GC.
    Admin,
}

impl TenantRole {
    /// Parses a case-insensitive role header (`readonly` / `read_only` / `writer` / `admin`).
    #[must_use]
    pub fn parse_header(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "readonly" | "read_only" | "reader" => Some(Self::ReadOnly),
            "writer" | "read_write" | "user" => Some(Self::Writer),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Returns the canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Writer => "writer",
            Self::Admin => "admin",
        }
    }
}

/// Evaluates fail-closed enterprise RBAC & multi-tenant non-interference (`INV-SEC15`).
///
/// # Errors
///
/// Returns a deterministic error reason if authentication is missing, tenant
/// boundaries are crossed by a non-admin, or the caller's [`TenantRole`] lacks
/// permission for `op`.
pub fn evaluate_rbac_access(
    caller_authenticated: bool,
    caller_tenant: &str,
    caller_role: TenantRole,
    owner_tenant: &str,
    op: LakeOperation,
) -> Result<(), &'static str> {
    if !caller_authenticated {
        return Err("INV-SEC15: unauthenticated caller rejected fail-closed");
    }
    if caller_tenant.trim().is_empty() || owner_tenant.trim().is_empty() {
        return Err("INV-SEC15: empty tenant identifier rejected");
    }
    if caller_tenant != owner_tenant && caller_role != TenantRole::Admin {
        return Err("INV-SEC15: cross-tenant lake access denied");
    }
    match (caller_role, op) {
        (TenantRole::Admin, _)
        | (
            TenantRole::Writer,
            LakeOperation::Inspect
            | LakeOperation::QueryRead
            | LakeOperation::QueryWrite
            | LakeOperation::CreateBranch
            | LakeOperation::PauseSession,
        )
        | (TenantRole::ReadOnly, LakeOperation::Inspect | LakeOperation::QueryRead) => Ok(()),
        (TenantRole::ReadOnly, _) => Err("INV-SEC15: ReadOnly role cannot mutate or manage lake"),
        (TenantRole::Writer, LakeOperation::RunOrphanGc) => {
            Err("INV-SEC15: Writer role cannot invoke administrative orphan GC")
        }
    }
}

/// Per-tenant query admission quota & workload-gated Hybrid threshold (`INV-S49`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TenantQuotaPolicy {
    pub max_concurrent_queries: u32,
    pub max_scan_bytes: u64,
    pub max_memory_mib: u32,
    pub hybrid_pushdown_threshold_bytes: u64,
}

impl Default for TenantQuotaPolicy {
    fn default() -> Self {
        Self {
            max_concurrent_queries: DEFAULT_MAX_CONCURRENT_QUERIES,
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            max_memory_mib: DEFAULT_MAX_TENANT_MEMORY_MIB,
            hybrid_pushdown_threshold_bytes: DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES,
        }
    }
}

impl TenantQuotaPolicy {
    /// Validates quota bounds fail-closed.
    ///
    /// # Errors
    ///
    /// Returns an error description if any ceiling is zero.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_concurrent_queries == 0 {
            return Err("max_concurrent_queries must be >= 1");
        }
        if self.max_scan_bytes == 0 {
            return Err("max_scan_bytes must be >= 1");
        }
        if self.max_memory_mib == 0 {
            return Err("max_memory_mib must be >= 1");
        }
        Ok(())
    }
}

/// Parsed, validated `mabox://<tenant>/<lake_id>[@<branch>]` remote lake URI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MaboxLakeUri {
    pub tenant: String,
    pub lake_id: String,
    pub branch: String,
}

impl MaboxLakeUri {
    /// Formats the canonical `mabox://` URI string.
    #[must_use]
    pub fn to_canonical_uri(&self) -> String {
        if self.branch == DEFAULT_BRANCH {
            format!("mabox://{}/{}", self.tenant, self.lake_id)
        } else {
            format!("mabox://{}/{}@{}", self.tenant, self.lake_id, self.branch)
        }
    }
}

/// Parses and validates `mabox://<tenant>/<lake_id>[@<branch>]` fail-closed (`INV-SEC15`).
///
/// Rejects embedded credentials, path traversal, extra path segments, query strings,
/// and invalid identifiers.
///
/// # Errors
///
/// Returns a descriptive parse error if the URI is malformed.
pub fn parse_mabox_lake_uri(raw: &str) -> Result<MaboxLakeUri, String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("mabox://") else {
        return Err("URI must start with `mabox://`".to_owned());
    };
    if rest.contains('?') || rest.contains('#') || rest.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("mabox:// URI must not contain whitespace, query, or fragment".to_owned());
    }
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 2 {
        return Err(
            "mabox:// URI must have exact form `mabox://<tenant>/<lake>[@<branch>]`".to_owned(),
        );
    }
    let tenant = parts[0];
    if tenant.contains('@') || tenant.contains(':') {
        return Err("mabox:// URI must never embed credentials in tenant authority".to_owned());
    }
    validate_identifier("tenant", tenant).map_err(|e| e.to_string())?;

    let (lake_id, branch) = if let Some((lake, br)) = parts[1].split_once('@') {
        validate_identifier("lake_id", lake).map_err(|e| e.to_string())?;
        validate_identifier("branch", br).map_err(|e| e.to_string())?;
        (lake.to_owned(), br.to_owned())
    } else {
        validate_identifier("lake_id", parts[1]).map_err(|e| e.to_string())?;
        (parts[1].to_owned(), DEFAULT_BRANCH.to_owned())
    };
    Ok(MaboxLakeUri {
        tenant: tenant.to_owned(),
        lake_id,
        branch,
    })
}

/// MotherDuck-style workload-gated Hybrid / Dual Execution decision (`#174`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HybridExecutionRoute {
    /// Execute directly in the local client `DuckDB` (remote slice `<= threshold` or pushdown unsupported).
    #[default]
    LocalOnly,
    /// Push heavy OSS Parquet scan/filter/aggregation to cloud `mabox` sandbox and stream compact
    /// Arrow-aligned columnar results back for local join with small CSV/DataFrames.
    CloudPushdownArrowStream,
}

/// Pure Pareto-frontier decision gate for MotherDuck-style Hybrid Execution (`INV-S49`).
#[must_use]
pub const fn decide_hybrid_execution_route(
    estimated_remote_scan_bytes: u64,
    pushdown_supported: bool,
    pushdown_threshold_bytes: u64,
) -> HybridExecutionRoute {
    if pushdown_supported && estimated_remote_scan_bytes > pushdown_threshold_bytes {
        HybridExecutionRoute::CloudPushdownArrowStream
    } else {
        HybridExecutionRoute::LocalOnly
    }
}

/// Request payload for `POST /v1/lakes/{id}/hybrid/plan` and `/hybrid/query`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HybridQueryRequest {
    /// Remote SQL query to plan/push down against the attached `mabox://` lake.
    pub sql: String,
    /// Optional `mabox://<tenant>/<lake_id>[@<branch>]` URI validated against route target.
    #[serde(default)]
    pub remote_uri: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub estimated_remote_scan_bytes: u64,
    #[serde(default)]
    pub estimated_local_input_bytes: u64,
    #[serde(default = "default_query_mem_mib")]
    pub requested_memory_mib: u32,
    #[serde(default = "default_true")]
    pub pushdown_supported: bool,
    #[serde(default)]
    pub read_only: bool,
}

const fn default_query_mem_mib() -> u32 {
    DEFAULT_QUERY_MEMORY_MIB
}

const fn default_true() -> bool {
    true
}

/// Workload-gated Hybrid / Dual Execution plan returned by `POST /v1/lakes/{id}/hybrid/plan`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HybridQueryPlan {
    pub remote_uri: String,
    pub tenant: String,
    pub lake_id: String,
    pub branch: String,
    pub route: HybridExecutionRoute,
    pub estimated_remote_scan_bytes: u64,
    pub estimated_local_input_bytes: u64,
    pub pushdown_threshold_bytes: u64,
    pub pushdown_supported: bool,
    pub rationale: String,
}

/// Canonical, host-generated execution attestation payload for a `mabox-duck` query (`#125`, `INV-SEC15`).
///
/// Never contains raw SQL literal values or cloud credentials — stores SHA-256 digests only.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueryAttestationPayload {
    pub schema_version: u32,
    pub replica_id: String,
    pub tenant: String,
    pub caller_role: TenantRole,
    pub lake_id: String,
    pub branch: String,
    pub sandbox_id: String,
    pub execution_route: HybridExecutionRoute,
    pub sql_sha256: String,
    pub is_write: bool,
    pub session_epoch: u64,
    pub snapshot: u64,
    pub rows_returned: u64,
    pub rows_affected: u64,
    pub estimated_scan_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parquet_sha256: Option<String>,
    pub executed_at_ms: u64,
}

impl QueryAttestationPayload {
    /// Serializes this payload into canonical deterministic JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`serde_json::Error`] if serialization fails.
    pub fn canonical_json_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let value = serde_json::to_value(self)?;
        serde_json::to_vec(&value)
    }
}

/// Host-signed execution attestation receipt attached to query responses (`#125`, `INV-SEC15`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedQueryAttestation {
    pub key_id: String,
    pub algorithm: String,
    pub payload: QueryAttestationPayload,
    pub payload_sha256: String,
    pub signature_hex: String,
}

/// Computes lowercase hex-encoded SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Pure RFC 2104 HMAC-SHA256 using workspace `sha2` (zero extra crate dependencies).
#[must_use]
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0_u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36_u8; BLOCK_SIZE];
    let mut opad = [0x5c_u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac = outer.finalize();

    let mut out = String::with_capacity(64);
    for byte in mac {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Constant-time equality check over ASCII hex digests to avoid timing leaks.
#[must_use]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Host-side execution attestation receipt signer (`#125`, `INV-SEC15`).
#[derive(Clone)]
pub struct QueryAttestationSigner {
    key_id: String,
    secret: Vec<u8>,
}

impl fmt::Debug for QueryAttestationSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryAttestationSigner")
            .field("key_id", &self.key_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl QueryAttestationSigner {
    /// Creates a new host signer with explicit `key_id` and non-empty signing secret.
    ///
    /// # Errors
    ///
    /// Returns an error if `key_id` or `secret` is empty.
    pub fn new(key_id: impl Into<String>, secret: impl Into<Vec<u8>>) -> Result<Self, String> {
        let key_id = key_id.into();
        let secret = secret.into();
        if key_id.trim().is_empty() {
            return Err("attestation key_id must not be empty".to_owned());
        }
        if secret.is_empty() {
            return Err("attestation signing secret must not be empty".to_owned());
        }
        Ok(Self { key_id, secret })
    }

    /// Returns the non-secret `key_id` advertised to verifiers.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Signs a canonical [`QueryAttestationPayload`].
    ///
    /// # Errors
    ///
    /// Returns an error if canonical serialization fails.
    pub fn sign(&self, payload: QueryAttestationPayload) -> Result<SignedQueryAttestation, String> {
        let bytes = payload
            .canonical_json_bytes()
            .map_err(|e| format!("canonicalize attestation payload: {e}"))?;
        let payload_sha256 = sha256_hex_bytes(&bytes);
        let signature_hex = hmac_sha256_hex(&self.secret, &bytes);
        Ok(SignedQueryAttestation {
            key_id: self.key_id.clone(),
            algorithm: QUERY_ATTESTATION_ALGORITHM_HMAC_SHA256.to_owned(),
            payload,
            payload_sha256,
            signature_hex,
        })
    }

    /// Verifies a [`SignedQueryAttestation`] fail-closed in constant time.
    #[must_use]
    pub fn verify(&self, receipt: &SignedQueryAttestation) -> bool {
        if receipt.key_id != self.key_id
            || receipt.algorithm != QUERY_ATTESTATION_ALGORITHM_HMAC_SHA256
        {
            return false;
        }
        let Ok(bytes) = receipt.payload.canonical_json_bytes() else {
            return false;
        };
        let expected_sha = sha256_hex_bytes(&bytes);
        if !constant_time_eq(expected_sha.as_bytes(), receipt.payload_sha256.as_bytes()) {
            return false;
        }
        let expected_sig = hmac_sha256_hex(&self.secret, &bytes);
        constant_time_eq(expected_sig.as_bytes(), receipt.signature_hex.as_bytes())
    }
}

// ============================================================================
// Pure Sans-I/O DuckRbacQuotaHybridFsm (Isomorphic to ILVM spec, INV-S49/L37)
// ============================================================================

/// Execution slot phase inside [`DuckRbacQuotaHybridFsm`].
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSlotPhase {
    #[default]
    Idle,
    ExecutingLocal,
    ExecutingCloudPushdown,
    PgCommitting,
    Attesting,
    AttestedDone,
    ConflictRetry,
}

/// Whether a query is read-only or performs a `DuckLake` write mutation.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum QueryAccessKind {
    #[default]
    ReadOnly,
    WriteMutation,
}

/// Whether the client/SQL query supports cloud Parquet pushdown.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PushdownCapability {
    #[default]
    Unsupported,
    Supported,
}

/// Two-stage explicit `PgDuckStore` CAS commit durability progress.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PgCommitProgress {
    #[default]
    None,
    Committed,
    Acked,
}

/// Two-stage explicit `#125` host attestation signing progress.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum AttestationProgress {
    #[default]
    Unsigned,
    Signed,
    Acked,
}

/// Pure per-replica execution slot inside [`DuckRbacQuotaHybridState`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ReplicaSlotState {
    pub phase: QuotaSlotPhase,
    pub role: TenantRole,
    pub access_kind: QueryAccessKind,
    pub mem_units: u32,
    pub scan_tier: u8,
    pub pushdown: PushdownCapability,
    pub pg_commit: PgCommitProgress,
    pub attestation: AttestationProgress,
}

/// Pure state of two stateless HA replicas sharing `PgDuckStore` + tenant quotas.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DuckRbacQuotaHybridState {
    pub pg_snapshot_version: u64,
    pub replica_a_cached_ver: u64,
    pub replica_b_cached_ver: u64,
    pub active_queries: u32,
    pub reserved_mem_units: u32,
    pub max_concurrent_queries: u32,
    pub max_memory_units: u32,
    pub max_scan_tier: u8,
    pub pushdown_threshold_tier: u8,
    pub slot_a: ReplicaSlotState,
    pub slot_b: ReplicaSlotState,
    pub caller_authenticated: bool,
    pub same_tenant: bool,
    pub needs_reconcile: bool,
}

impl Default for DuckRbacQuotaHybridState {
    fn default() -> Self {
        Self {
            pg_snapshot_version: 0,
            replica_a_cached_ver: 0,
            replica_b_cached_ver: 0,
            active_queries: 0,
            reserved_mem_units: 0,
            max_concurrent_queries: 2,
            max_memory_units: 2,
            max_scan_tier: 2,
            pushdown_threshold_tier: 1,
            slot_a: ReplicaSlotState::default(),
            slot_b: ReplicaSlotState::default(),
            caller_authenticated: true,
            same_tenant: true,
            needs_reconcile: false,
        }
    }
}

/// Replica selector (`A` or `B`) for multi-replica stateless HA transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReplicaId {
    A,
    B,
}

/// Deterministic input events driving [`DuckRbacQuotaHybridFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DuckRbacQuotaHybridEvent {
    SetCallerAuthenticated(bool),
    SetSameTenant(bool),
    AdmitQuery {
        replica: ReplicaId,
        role: TenantRole,
        is_write: bool,
        mem_units: u32,
        scan_tier: u8,
        pushdown_supported: bool,
    },
    BeginReadAttestation {
        replica: ReplicaId,
    },
    BeginPgCommit {
        replica: ReplicaId,
    },
    PgCommitSucceeded {
        replica: ReplicaId,
    },
    PgCommitConflictOrRejected {
        replica: ReplicaId,
    },
    PgCommitAmbiguous {
        replica: ReplicaId,
    },
    AttestationSigned {
        replica: ReplicaId,
    },
    AttestationFailedOrAmbiguous {
        replica: ReplicaId,
        ambiguous: bool,
    },
    ReleaseSlot {
        replica: ReplicaId,
    },
    ReconcileFromPg,
}

/// Declarative effects emitted by [`DuckRbacQuotaHybridFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DuckRbacQuotaHybridEffect {
    ExecuteQuery {
        replica: ReplicaId,
        route: HybridExecutionRoute,
    },
    ExecutePgCasCommit {
        replica: ReplicaId,
        expected_version: u64,
    },
    SignAttestationReceipt {
        replica: ReplicaId,
    },
    DeliverAttestedResponse {
        replica: ReplicaId,
    },
    ReleaseQuotaSlot {
        replica: ReplicaId,
        freed_mem_units: u32,
    },
    RefreshReplicasFromPg,
}

/// Deterministic rejections from [`DuckRbacQuotaHybridFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DuckRbacQuotaHybridError {
    Unauthenticated,
    CrossTenantDenied,
    RbacForbidden,
    QuotaExceeded,
    ScanTierExceeded,
    SlotBusy,
    ReconcilePending,
    InvalidPhase,
    InvalidQuotaRequest,
}

impl fmt::Display for DuckRbacQuotaHybridError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthenticated => f.write_str("INV-SEC15: caller is not authenticated"),
            Self::CrossTenantDenied => f.write_str("INV-SEC15: cross-tenant access denied"),
            Self::RbacForbidden => f.write_str("INV-SEC15: role lacks permission for operation"),
            Self::QuotaExceeded => {
                f.write_str("INV-S49: tenant concurrency or memory quota exceeded")
            }
            Self::ScanTierExceeded => {
                f.write_str("INV-S49: estimated scan bytes exceed tenant quota")
            }
            Self::SlotBusy => f.write_str("replica execution slot is already busy"),
            Self::ReconcilePending => f.write_str("ambiguous PG reconciliation pending"),
            Self::InvalidPhase => f.write_str("invalid FSM phase for requested event"),
            Self::InvalidQuotaRequest => f.write_str("mem_units and scan_tier must be >= 1"),
        }
    }
}

impl std::error::Error for DuckRbacQuotaHybridError {}

impl DuckRbacQuotaHybridState {
    fn slot(&self, replica: ReplicaId) -> &ReplicaSlotState {
        match replica {
            ReplicaId::A => &self.slot_a,
            ReplicaId::B => &self.slot_b,
        }
    }

    fn slot_mut(&mut self, replica: ReplicaId) -> &mut ReplicaSlotState {
        match replica {
            ReplicaId::A => &mut self.slot_a,
            ReplicaId::B => &mut self.slot_b,
        }
    }

    /// Evaluates every safety & security invariant (`INV-S49`, `INV-SEC15`).
    ///
    /// # Errors
    ///
    /// Returns a descriptive violation string if any invariant is breached.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.active_queries > self.max_concurrent_queries {
            return Err("INV-S49: active_queries exceeds max_concurrent_queries");
        }
        if self.reserved_mem_units > self.max_memory_units {
            return Err("INV-S49: reserved_mem_units exceeds max_memory_units");
        }
        if self.reserved_mem_units != self.slot_a.mem_units.saturating_add(self.slot_b.mem_units) {
            return Err("INV-S49: reserved_mem_units accounting mismatch");
        }
        let expected_active = u32::from(self.slot_a.phase != QuotaSlotPhase::Idle)
            + u32::from(self.slot_b.phase != QuotaSlotPhase::Idle);
        if self.active_queries != expected_active {
            return Err("INV-S49: active_queries count diverges from active slots");
        }
        if self.replica_a_cached_ver > self.pg_snapshot_version
            || self.replica_b_cached_ver > self.pg_snapshot_version
        {
            return Err("INV-S49: stateless replica diverged ahead of PgDuckStore");
        }
        for slot in [&self.slot_a, &self.slot_b] {
            if slot.phase == QuotaSlotPhase::Idle {
                if slot.mem_units != 0 || slot.scan_tier != 0 {
                    return Err("INV-S49: Idle slot retains leaked quota units");
                }
            } else {
                if !self.caller_authenticated {
                    return Err("INV-SEC15: active slot without authenticated caller");
                }
                if !self.same_tenant && slot.role != TenantRole::Admin {
                    return Err("INV-SEC15: non-admin active on cross-tenant request");
                }
                if slot.access_kind == QueryAccessKind::WriteMutation
                    && slot.role == TenantRole::ReadOnly
                {
                    return Err("INV-SEC15: ReadOnly role active on write query");
                }
                if slot.mem_units == 0 || slot.scan_tier == 0 || slot.scan_tier > self.max_scan_tier
                {
                    return Err("INV-S49: active slot violates memory or scan-tier quota");
                }
            }
            if slot.phase == QuotaSlotPhase::ExecutingCloudPushdown
                && (slot.scan_tier <= self.pushdown_threshold_tier
                    || slot.pushdown != PushdownCapability::Supported)
            {
                return Err("INV-S49: CloudPushdown entered below threshold or unsupported");
            }
            if slot.phase == QuotaSlotPhase::ExecutingLocal
                && slot.scan_tier > self.pushdown_threshold_tier
                && slot.pushdown == PushdownCapability::Supported
            {
                return Err("INV-S49: ExecutingLocal entered when CloudPushdown was required");
            }
            let attested = matches!(
                slot.attestation,
                AttestationProgress::Signed | AttestationProgress::Acked
            );
            let committed = matches!(
                slot.pg_commit,
                PgCommitProgress::Committed | PgCommitProgress::Acked
            );
            if slot.phase == QuotaSlotPhase::AttestedDone
                && (!attested || (slot.access_kind == QueryAccessKind::WriteMutation && !committed))
            {
                return Err(
                    "INV-SEC15: AttestedDone reached without signed attestation or PG commit",
                );
            }
            if slot.pg_commit == PgCommitProgress::Acked
                && slot.phase == QuotaSlotPhase::PgCommitting
            {
                return Err("INV-S49: pg_commit Acked while still in PgCommitting");
            }
        }
        Ok(())
    }
}

/// Pure Sans-I/O state machine for RFC-0005 Phase 3 (`INV-S49`, `INV-L37`, `INV-SEC15`).
pub struct DuckRbacQuotaHybridFsm;

impl DuckRbacQuotaHybridFsm {
    /// Applies one deterministic event to `state` and validates all safety invariants.
    ///
    /// # Errors
    ///
    /// Returns [`DuckRbacQuotaHybridError`] on guard rejection.
    #[allow(clippy::too_many_lines)]
    pub fn step(
        state: &DuckRbacQuotaHybridState,
        event: DuckRbacQuotaHybridEvent,
    ) -> Result<(DuckRbacQuotaHybridState, Vec<DuckRbacQuotaHybridEffect>), DuckRbacQuotaHybridError>
    {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            DuckRbacQuotaHybridEvent::SetCallerAuthenticated(auth) => {
                if next.active_queries != 0 || next.needs_reconcile {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                next.caller_authenticated = auth;
            }
            DuckRbacQuotaHybridEvent::SetSameTenant(same) => {
                if next.active_queries != 0 || next.needs_reconcile {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                next.same_tenant = same;
            }
            DuckRbacQuotaHybridEvent::AdmitQuery {
                replica,
                role,
                is_write,
                mem_units,
                scan_tier,
                pushdown_supported,
            } => {
                if next.needs_reconcile {
                    return Err(DuckRbacQuotaHybridError::ReconcilePending);
                }
                if !next.caller_authenticated {
                    return Err(DuckRbacQuotaHybridError::Unauthenticated);
                }
                if !next.same_tenant && role != TenantRole::Admin {
                    return Err(DuckRbacQuotaHybridError::CrossTenantDenied);
                }
                if is_write && role == TenantRole::ReadOnly {
                    return Err(DuckRbacQuotaHybridError::RbacForbidden);
                }
                if mem_units == 0 || scan_tier == 0 {
                    return Err(DuckRbacQuotaHybridError::InvalidQuotaRequest);
                }
                if scan_tier > next.max_scan_tier {
                    return Err(DuckRbacQuotaHybridError::ScanTierExceeded);
                }
                if next.slot(replica).phase != QuotaSlotPhase::Idle {
                    return Err(DuckRbacQuotaHybridError::SlotBusy);
                }
                if next.active_queries >= next.max_concurrent_queries
                    || next.reserved_mem_units.saturating_add(mem_units) > next.max_memory_units
                {
                    return Err(DuckRbacQuotaHybridError::QuotaExceeded);
                }

                let route = decide_hybrid_execution_route(
                    u64::from(scan_tier),
                    pushdown_supported,
                    u64::from(next.pushdown_threshold_tier),
                );
                next.active_queries = next.active_queries.saturating_add(1);
                next.reserved_mem_units = next.reserved_mem_units.saturating_add(mem_units);
                let slot = next.slot_mut(replica);
                slot.role = role;
                slot.access_kind = if is_write {
                    QueryAccessKind::WriteMutation
                } else {
                    QueryAccessKind::ReadOnly
                };
                slot.mem_units = mem_units;
                slot.scan_tier = scan_tier;
                slot.pushdown = if pushdown_supported {
                    PushdownCapability::Supported
                } else {
                    PushdownCapability::Unsupported
                };
                slot.pg_commit = PgCommitProgress::None;
                slot.attestation = AttestationProgress::Unsigned;
                slot.phase = match route {
                    HybridExecutionRoute::LocalOnly => QuotaSlotPhase::ExecutingLocal,
                    HybridExecutionRoute::CloudPushdownArrowStream => {
                        QuotaSlotPhase::ExecutingCloudPushdown
                    }
                };
                effects.push(DuckRbacQuotaHybridEffect::ExecuteQuery { replica, route });
            }
            DuckRbacQuotaHybridEvent::BeginReadAttestation { replica } => {
                if next.needs_reconcile {
                    return Err(DuckRbacQuotaHybridError::ReconcilePending);
                }
                let slot = next.slot_mut(replica);
                if slot.access_kind == QueryAccessKind::WriteMutation
                    || !matches!(
                        slot.phase,
                        QuotaSlotPhase::ExecutingLocal | QuotaSlotPhase::ExecutingCloudPushdown
                    )
                {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                slot.phase = QuotaSlotPhase::Attesting;
                slot.attestation = AttestationProgress::Unsigned;
                effects.push(DuckRbacQuotaHybridEffect::SignAttestationReceipt { replica });
            }
            DuckRbacQuotaHybridEvent::BeginPgCommit { replica } => {
                if next.needs_reconcile {
                    return Err(DuckRbacQuotaHybridError::ReconcilePending);
                }
                let expected_version = match replica {
                    ReplicaId::A => next.replica_a_cached_ver,
                    ReplicaId::B => next.replica_b_cached_ver,
                };
                let slot = next.slot_mut(replica);
                if slot.access_kind != QueryAccessKind::WriteMutation
                    || !matches!(
                        slot.phase,
                        QuotaSlotPhase::ExecutingLocal | QuotaSlotPhase::ExecutingCloudPushdown
                    )
                {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                slot.phase = QuotaSlotPhase::PgCommitting;
                slot.pg_commit = PgCommitProgress::None;
                effects.push(DuckRbacQuotaHybridEffect::ExecutePgCasCommit {
                    replica,
                    expected_version,
                });
            }
            DuckRbacQuotaHybridEvent::PgCommitSucceeded { replica } => {
                let expected = match replica {
                    ReplicaId::A => next.replica_a_cached_ver,
                    ReplicaId::B => next.replica_b_cached_ver,
                };
                if next.slot(replica).phase != QuotaSlotPhase::PgCommitting {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                if expected == next.pg_snapshot_version {
                    next.pg_snapshot_version = next.pg_snapshot_version.saturating_add(1);
                    match replica {
                        ReplicaId::A => next.replica_a_cached_ver = next.pg_snapshot_version,
                        ReplicaId::B => next.replica_b_cached_ver = next.pg_snapshot_version,
                    }
                    let slot = next.slot_mut(replica);
                    slot.pg_commit = PgCommitProgress::Acked;
                    slot.phase = QuotaSlotPhase::Attesting;
                    effects.push(DuckRbacQuotaHybridEffect::SignAttestationReceipt { replica });
                } else {
                    next.slot_mut(replica).phase = QuotaSlotPhase::ConflictRetry;
                }
            }
            DuckRbacQuotaHybridEvent::PgCommitConflictOrRejected { replica } => {
                let slot = next.slot_mut(replica);
                if slot.phase != QuotaSlotPhase::PgCommitting {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                slot.phase = QuotaSlotPhase::ConflictRetry;
            }
            DuckRbacQuotaHybridEvent::PgCommitAmbiguous { replica } => {
                if next.slot(replica).phase != QuotaSlotPhase::PgCommitting {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                next.needs_reconcile = true;
                effects.push(DuckRbacQuotaHybridEffect::RefreshReplicasFromPg);
            }
            DuckRbacQuotaHybridEvent::AttestationSigned { replica } => {
                let slot = next.slot_mut(replica);
                if slot.phase != QuotaSlotPhase::Attesting {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                slot.attestation = AttestationProgress::Acked;
                slot.phase = QuotaSlotPhase::AttestedDone;
                effects.push(DuckRbacQuotaHybridEffect::DeliverAttestedResponse { replica });
            }
            DuckRbacQuotaHybridEvent::AttestationFailedOrAmbiguous { replica, ambiguous } => {
                if next.slot(replica).phase != QuotaSlotPhase::Attesting {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                if ambiguous {
                    next.needs_reconcile = true;
                    effects.push(DuckRbacQuotaHybridEffect::RefreshReplicasFromPg);
                } else {
                    let freed = Self::clear_slot(&mut next, replica);
                    effects.push(DuckRbacQuotaHybridEffect::ReleaseQuotaSlot {
                        replica,
                        freed_mem_units: freed,
                    });
                }
            }
            DuckRbacQuotaHybridEvent::ReleaseSlot { replica } => {
                if next.needs_reconcile {
                    return Err(DuckRbacQuotaHybridError::ReconcilePending);
                }
                let phase = next.slot(replica).phase;
                if !matches!(
                    phase,
                    QuotaSlotPhase::AttestedDone
                        | QuotaSlotPhase::ConflictRetry
                        | QuotaSlotPhase::ExecutingLocal
                        | QuotaSlotPhase::ExecutingCloudPushdown
                ) {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                if phase == QuotaSlotPhase::ConflictRetry {
                    match replica {
                        ReplicaId::A => next.replica_a_cached_ver = next.pg_snapshot_version,
                        ReplicaId::B => next.replica_b_cached_ver = next.pg_snapshot_version,
                    }
                }
                let freed = Self::clear_slot(&mut next, replica);
                effects.push(DuckRbacQuotaHybridEffect::ReleaseQuotaSlot {
                    replica,
                    freed_mem_units: freed,
                });
            }
            DuckRbacQuotaHybridEvent::ReconcileFromPg => {
                if !next.needs_reconcile {
                    return Err(DuckRbacQuotaHybridError::InvalidPhase);
                }
                next.replica_a_cached_ver = next.pg_snapshot_version;
                next.replica_b_cached_ver = next.pg_snapshot_version;
                for rep in [ReplicaId::A, ReplicaId::B] {
                    match next.slot(rep).phase {
                        QuotaSlotPhase::PgCommitting => {
                            let s = next.slot_mut(rep);
                            s.phase = QuotaSlotPhase::ConflictRetry;
                            s.pg_commit = PgCommitProgress::None;
                        }
                        QuotaSlotPhase::Attesting => {
                            let freed = Self::clear_slot(&mut next, rep);
                            effects.push(DuckRbacQuotaHybridEffect::ReleaseQuotaSlot {
                                replica: rep,
                                freed_mem_units: freed,
                            });
                        }
                        _ => {}
                    }
                }
                next.needs_reconcile = false;
            }
        }

        debug_assert!(
            next.check_invariants().is_ok(),
            "DuckRbacQuotaHybridFsm invariant violation: {:?}",
            next.check_invariants()
        );
        Ok((next, effects))
    }

    fn clear_slot(state: &mut DuckRbacQuotaHybridState, replica: ReplicaId) -> u32 {
        let freed = state.slot(replica).mem_units;
        state.active_queries = state.active_queries.saturating_sub(1);
        state.reserved_mem_units = state.reserved_mem_units.saturating_sub(freed);
        *state.slot_mut(replica) = ReplicaSlotState::default();
        freed
    }
}

/// Bounded exhaustive BFS state-space verifier over [`DuckRbacQuotaHybridFsm`] (`INV-S49`, `INV-SEC15`).
///
/// # Errors
///
/// Returns an error string if any reachable state violates invariants or exceeds `max_states`.
pub fn bfs_verify_duck_rbac_quota_hybrid_fsm(max_states: usize) -> Result<usize, String> {
    const MAX_PG_VERSION: u64 = 2;

    let init = DuckRbacQuotaHybridState::default();
    init.check_invariants()
        .map_err(|e| format!("init invariant: {e}"))?;

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(init.clone());
    queue.push_back(init);

    while let Some(cur) = queue.pop_front() {
        let mut events = vec![
            DuckRbacQuotaHybridEvent::SetCallerAuthenticated(!cur.caller_authenticated),
            DuckRbacQuotaHybridEvent::SetSameTenant(!cur.same_tenant),
            DuckRbacQuotaHybridEvent::ReconcileFromPg,
        ];
        for replica in [ReplicaId::A, ReplicaId::B] {
            events.push(DuckRbacQuotaHybridEvent::AdmitQuery {
                replica,
                role: TenantRole::ReadOnly,
                is_write: false,
                mem_units: 1,
                scan_tier: 1,
                pushdown_supported: false,
            });
            events.push(DuckRbacQuotaHybridEvent::AdmitQuery {
                replica,
                role: TenantRole::ReadOnly,
                is_write: false,
                mem_units: 1,
                scan_tier: 2,
                pushdown_supported: true,
            });
            if cur.pg_snapshot_version < MAX_PG_VERSION {
                events.push(DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica,
                    role: TenantRole::Writer,
                    is_write: true,
                    mem_units: 1,
                    scan_tier: 2,
                    pushdown_supported: true,
                });
            }
            events.push(DuckRbacQuotaHybridEvent::AdmitQuery {
                replica,
                role: TenantRole::Admin,
                is_write: false,
                mem_units: 2,
                scan_tier: 2,
                pushdown_supported: false,
            });
            events.push(DuckRbacQuotaHybridEvent::BeginReadAttestation { replica });
            events.push(DuckRbacQuotaHybridEvent::BeginPgCommit { replica });
            events.push(DuckRbacQuotaHybridEvent::PgCommitSucceeded { replica });
            events.push(DuckRbacQuotaHybridEvent::PgCommitConflictOrRejected { replica });
            events.push(DuckRbacQuotaHybridEvent::PgCommitAmbiguous { replica });
            events.push(DuckRbacQuotaHybridEvent::AttestationSigned { replica });
            events.push(DuckRbacQuotaHybridEvent::AttestationFailedOrAmbiguous {
                replica,
                ambiguous: false,
            });
            events.push(DuckRbacQuotaHybridEvent::AttestationFailedOrAmbiguous {
                replica,
                ambiguous: true,
            });
            events.push(DuckRbacQuotaHybridEvent::ReleaseSlot { replica });
        }

        for ev in events {
            if let Ok((next, _)) = DuckRbacQuotaHybridFsm::step(&cur, ev) {
                next.check_invariants()
                    .map_err(|e| format!("invariant failed after {ev:?}: {e}"))?;
                if visited.insert(next.clone()) {
                    if visited.len() > max_states {
                        return Err(format!("BFS exceeded max_states={max_states}"));
                    }
                    queue.push_back(next);
                }
            }
        }
    }
    Ok(visited.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rbac_matrix_and_tenant_non_interference_fail_closed() {
        assert_eq!(
            TenantRole::parse_header("readonly"),
            Some(TenantRole::ReadOnly)
        );
        assert_eq!(
            TenantRole::parse_header("READ_ONLY"),
            Some(TenantRole::ReadOnly)
        );
        assert_eq!(
            TenantRole::parse_header("reader"),
            Some(TenantRole::ReadOnly)
        );
        assert_eq!(TenantRole::parse_header("writer"), Some(TenantRole::Writer));
        assert_eq!(
            TenantRole::parse_header("read_write"),
            Some(TenantRole::Writer)
        );
        assert_eq!(TenantRole::parse_header("user"), Some(TenantRole::Writer));
        assert_eq!(TenantRole::parse_header("admin"), Some(TenantRole::Admin));
        assert_eq!(TenantRole::parse_header("superuser"), None);
        assert_eq!(TenantRole::ReadOnly.as_str(), "read_only");
        assert_eq!(TenantRole::Writer.as_str(), "writer");
        assert_eq!(TenantRole::Admin.as_str(), "admin");

        // Unauthenticated fails closed
        assert!(
            evaluate_rbac_access(
                false,
                "acme",
                TenantRole::Admin,
                "acme",
                LakeOperation::Inspect
            )
            .is_err()
        );
        // Empty tenant fails closed
        assert!(
            evaluate_rbac_access(true, " ", TenantRole::Admin, "acme", LakeOperation::Inspect)
                .is_err()
        );
        assert!(
            evaluate_rbac_access(true, "acme", TenantRole::Admin, "", LakeOperation::Inspect)
                .is_err()
        );

        // ReadOnly: Inspect & QueryRead OK; Write/Branch/Pause/GC denied
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::ReadOnly,
                "acme",
                LakeOperation::Inspect
            )
            .is_ok()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::ReadOnly,
                "acme",
                LakeOperation::QueryRead
            )
            .is_ok()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::ReadOnly,
                "acme",
                LakeOperation::QueryWrite
            )
            .is_err()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::ReadOnly,
                "acme",
                LakeOperation::CreateBranch
            )
            .is_err()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::ReadOnly,
                "acme",
                LakeOperation::PauseSession
            )
            .is_err()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::ReadOnly,
                "acme",
                LakeOperation::RunOrphanGc
            )
            .is_err()
        );

        // Writer: Inspect/Read/Write/Branch/Pause OK; OrphanGc & cross-tenant denied
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::Writer,
                "acme",
                LakeOperation::QueryWrite
            )
            .is_ok()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::Writer,
                "acme",
                LakeOperation::CreateBranch
            )
            .is_ok()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::Writer,
                "acme",
                LakeOperation::PauseSession
            )
            .is_ok()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "acme",
                TenantRole::Writer,
                "acme",
                LakeOperation::RunOrphanGc
            )
            .is_err()
        );
        assert!(
            evaluate_rbac_access(
                true,
                "beta",
                TenantRole::Writer,
                "acme",
                LakeOperation::QueryRead
            )
            .is_err()
        );

        // Admin: cross-tenant and GC allowed
        assert!(
            evaluate_rbac_access(
                true,
                "ops",
                TenantRole::Admin,
                "acme",
                LakeOperation::RunOrphanGc
            )
            .is_ok()
        );
    }

    #[test]
    fn mabox_lake_uri_parser_and_hybrid_decision_gate_boundaries() {
        let u1 = parse_mabox_lake_uri("mabox://acme/analytics").expect("main uri");
        assert_eq!(u1.tenant, "acme");
        assert_eq!(u1.lake_id, "analytics");
        assert_eq!(u1.branch, DEFAULT_BRANCH);
        assert_eq!(u1.to_canonical_uri(), "mabox://acme/analytics");

        let u2 = parse_mabox_lake_uri("mabox://acme/analytics@pr-42").expect("branch uri");
        assert_eq!(u2.branch, "pr-42");
        assert_eq!(u2.to_canonical_uri(), "mabox://acme/analytics@pr-42");

        for bad_ws in [
            "mabox://acme/analytics?foo=1",
            "mabox://acme/analytics#frag",
            "mabox://acme/analytics extra",
        ] {
            let err = parse_mabox_lake_uri(bad_ws).expect_err("must reject query/frag/ws");
            assert!(
                err.contains("whitespace, query, or fragment"),
                "unexpected err for {bad_ws}: {err}"
            );
        }
        for bad_cred in [
            "mabox://user:pass@acme/analytics",
            "mabox://user@acme/analytics",
            "mabox://user:pass/analytics",
        ] {
            let err = parse_mabox_lake_uri(bad_cred).expect_err("must reject creds");
            assert!(
                err.contains("never embed credentials"),
                "unexpected err for {bad_cred}: {err}"
            );
        }
        for bad in [
            "http://acme/analytics",
            "mabox://acme",
            "mabox://acme/analytics/extra",
            "mabox://../analytics",
            "mabox://acme/analytics@../evil",
            "mabox://acme/",
        ] {
            assert!(parse_mabox_lake_uri(bad).is_err(), "must reject {bad}");
        }
        assert_eq!(DEFAULT_MAX_SCAN_BYTES, 10_737_418_240);
        assert_eq!(DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES, 4_194_304);

        // Exact boundary: <= threshold stays LocalOnly; > threshold + supported => CloudPushdown
        assert_eq!(
            decide_hybrid_execution_route(
                DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES,
                true,
                DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES
            ),
            HybridExecutionRoute::LocalOnly
        );
        assert_eq!(
            decide_hybrid_execution_route(
                DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES + 1,
                true,
                DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES
            ),
            HybridExecutionRoute::CloudPushdownArrowStream
        );
        assert_eq!(
            decide_hybrid_execution_route(
                DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES + 1,
                false,
                DEFAULT_HYBRID_PUSHDOWN_THRESHOLD_BYTES
            ),
            HybridExecutionRoute::LocalOnly
        );

        let policy = TenantQuotaPolicy::default();
        assert!(policy.validate().is_ok());
        assert!(
            TenantQuotaPolicy {
                max_concurrent_queries: 0,
                ..policy
            }
            .validate()
            .is_err()
        );
        assert!(
            TenantQuotaPolicy {
                max_scan_bytes: 0,
                ..policy
            }
            .validate()
            .is_err()
        );
        assert!(
            TenantQuotaPolicy {
                max_memory_mib: 0,
                ..policy
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn signed_query_attestation_hmac_and_tamper_detection() {
        assert!(QueryAttestationSigner::new("", b"secret".to_vec()).is_err());
        assert!(QueryAttestationSigner::new("k1", Vec::new()).is_err());

        // Test both short key and >64-byte key (exercises SHA-256 key-hashing path in RFC 2104)
        let long_secret = vec![0xAB_u8; 80];
        let signer = QueryAttestationSigner::new("mabox-duck-k1", long_secret).expect("signer");
        assert_eq!(signer.key_id(), "mabox-duck-k1");
        assert!(format!("{signer:?}").contains("<redacted>"));

        let payload = QueryAttestationPayload {
            schema_version: QUERY_ATTESTATION_SCHEMA_VERSION,
            replica_id: "replica-a".to_owned(),
            tenant: "acme".to_owned(),
            caller_role: TenantRole::Writer,
            lake_id: "sales".to_owned(),
            branch: "main".to_owned(),
            sandbox_id: "duck-sales-123".to_owned(),
            execution_route: HybridExecutionRoute::CloudPushdownArrowStream,
            sql_sha256: sha256_hex_bytes(b"SELECT count(*) FROM events"),
            is_write: false,
            session_epoch: 1,
            snapshot: 4,
            rows_returned: 1,
            rows_affected: 0,
            estimated_scan_bytes: 64 * 1024 * 1024,
            parquet_sha256: None,
            executed_at_ms: 1_798_640_000_000,
        };
        let receipt = signer.sign(payload).expect("sign");
        assert!(signer.verify(&receipt));

        // Tampering payload, payload_sha256, signature, key_id, or algorithm MUST fail closed!
        let mut tampered_payload = receipt.clone();
        tampered_payload.payload.rows_returned = 999;
        assert!(!signer.verify(&tampered_payload));

        let mut tampered_sha = receipt.clone();
        tampered_sha.payload_sha256 = "0".repeat(64);
        assert!(!signer.verify(&tampered_sha));

        let mut tampered_sig = receipt.clone();
        tampered_sig.signature_hex = "f".repeat(64);
        assert!(!signer.verify(&tampered_sig));

        let mut wrong_len_sig = receipt.clone();
        wrong_len_sig.signature_hex = "abc".to_owned();
        assert!(!signer.verify(&wrong_len_sig));

        let mut wrong_key = receipt.clone();
        wrong_key.key_id = "other".to_owned();
        assert!(!signer.verify(&wrong_key));

        let mut wrong_alg = receipt.clone();
        wrong_alg.algorithm = "none".to_owned();
        assert!(!signer.verify(&wrong_alg));

        // Official NIST SHA-256 + RFC 4231 HMAC-SHA256 test vectors (short, exact-64B, and >64B keys)
        assert_eq!(
            sha256_hex_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        let key_64 = [0xAA_u8; 64];
        let key_65 = [0xAA_u8; 65];
        assert_eq!(
            hmac_sha256_hex(&key_64, b"boundary"),
            "75eb5ffe3a1f602eab7e09004e78064769aa0eed261e4a3888dfe62d6a945b4e"
        );
        assert_ne!(
            hmac_sha256_hex(&key_64, b"boundary"),
            hmac_sha256_hex(&key_65, b"boundary")
        );
        assert_eq!(
            hmac_sha256_hex(
                &[0xAA_u8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // Two-byte identical XOR diff kills `diff |= x ^ y` -> `diff ^= x ^ y` (which cancels out to 0!)
        let mut two_byte_same_xor = receipt.clone();
        let mut sig_bytes = two_byte_same_xor.signature_hex.into_bytes();
        sig_bytes[0] ^= 0x01;
        sig_bytes[1] ^= 0x01;
        two_byte_same_xor.signature_hex = String::from_utf8(sig_bytes).expect("ascii");
        assert!(!signer.verify(&two_byte_same_xor));

        // Verify serde defaults on HybridQueryRequest (`default_query_mem_mib` & `default_true`)
        let default_req: HybridQueryRequest =
            serde_json::from_str(r#"{"sql":"SELECT 1"}"#).expect("serde default hybrid req");
        assert_eq!(default_req.requested_memory_mib, DEFAULT_QUERY_MEMORY_MIB);
        assert!(default_req.pushdown_supported);
        assert!(!default_req.read_only);
        assert_eq!(default_req.estimated_remote_scan_bytes, 0);

        let mut first_byte_flip = receipt.clone();
        let flipped_first = if first_byte_flip.signature_hex.starts_with('0') {
            "1"
        } else {
            "0"
        };
        first_byte_flip.signature_hex = format!("{flipped_first}{}", &receipt.signature_hex[1..]);
        assert!(!signer.verify(&first_byte_flip));

        let other_signer =
            QueryAttestationSigner::new("mabox-duck-k1", b"different".to_vec()).expect("other");
        assert!(!other_signer.verify(&receipt));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fsm_guard_errors_multi_replica_cas_and_exhaustive_bfs() {
        let s0 = DuckRbacQuotaHybridState::default();
        // Invalid quota / scan tier / unauthenticated / cross-tenant / ReadOnly write
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::ReadOnly,
                    is_write: true,
                    mem_units: 1,
                    scan_tier: 1,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::RbacForbidden
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::Writer,
                    is_write: false,
                    mem_units: 0,
                    scan_tier: 1,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidQuotaRequest
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::Writer,
                    is_write: false,
                    mem_units: 1,
                    scan_tier: 0,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidQuotaRequest
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::Writer,
                    is_write: false,
                    mem_units: 1,
                    scan_tier: 3,
                    pushdown_supported: true
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::ScanTierExceeded
        );
        let (unauth, _) = DuckRbacQuotaHybridFsm::step(
            &s0,
            DuckRbacQuotaHybridEvent::SetCallerAuthenticated(false),
        )
        .unwrap();
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &unauth,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::Admin,
                    is_write: false,
                    mem_units: 1,
                    scan_tier: 1,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::Unauthenticated
        );
        let (xtenant, _) =
            DuckRbacQuotaHybridFsm::step(&s0, DuckRbacQuotaHybridEvent::SetSameTenant(false))
                .unwrap();
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &xtenant,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::Writer,
                    is_write: false,
                    mem_units: 1,
                    scan_tier: 1,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::CrossTenantDenied
        );
        // Idle errors
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(&s0, DuckRbacQuotaHybridEvent::ReconcileFromPg)
                .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::ReleaseSlot {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::BeginReadAttestation {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::BeginPgCommit {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::PgCommitSucceeded {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::PgCommitConflictOrRejected {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::PgCommitAmbiguous {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::AttestationSigned {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s0,
                DuckRbacQuotaHybridEvent::AttestationFailedOrAmbiguous {
                    replica: ReplicaId::A,
                    ambiguous: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );

        // Concurrent Replica A & B writes -> A commits v1, B conflicts on stale v0 and refreshes cleanly!
        let (s1, eff1) = DuckRbacQuotaHybridFsm::step(
            &s0,
            DuckRbacQuotaHybridEvent::AdmitQuery {
                replica: ReplicaId::A,
                role: TenantRole::Writer,
                is_write: true,
                mem_units: 1,
                scan_tier: 2,
                pushdown_supported: true,
            },
        )
        .unwrap();
        assert_eq!(
            eff1,
            vec![DuckRbacQuotaHybridEffect::ExecuteQuery {
                replica: ReplicaId::A,
                route: HybridExecutionRoute::CloudPushdownArrowStream
            }]
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s1,
                DuckRbacQuotaHybridEvent::SetCallerAuthenticated(false)
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(&s1, DuckRbacQuotaHybridEvent::SetSameTenant(false))
                .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s1,
                DuckRbacQuotaHybridEvent::BeginReadAttestation {
                    replica: ReplicaId::A
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s1,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::ReadOnly,
                    is_write: false,
                    mem_units: 1,
                    scan_tier: 1,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::SlotBusy
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &s1,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::B,
                    role: TenantRole::Admin,
                    is_write: false,
                    mem_units: 2,
                    scan_tier: 1,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::QuotaExceeded
        );
        let (s2, _) = DuckRbacQuotaHybridFsm::step(
            &s1,
            DuckRbacQuotaHybridEvent::AdmitQuery {
                replica: ReplicaId::B,
                role: TenantRole::Writer,
                is_write: true,
                mem_units: 1,
                scan_tier: 2,
                pushdown_supported: true,
            },
        )
        .unwrap();
        let (s3, eff3) = DuckRbacQuotaHybridFsm::step(
            &s2,
            DuckRbacQuotaHybridEvent::BeginPgCommit {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        assert_eq!(
            eff3,
            vec![DuckRbacQuotaHybridEffect::ExecutePgCasCommit {
                replica: ReplicaId::A,
                expected_version: 0
            }]
        );
        let (s4, _) = DuckRbacQuotaHybridFsm::step(
            &s3,
            DuckRbacQuotaHybridEvent::BeginPgCommit {
                replica: ReplicaId::B,
            },
        )
        .unwrap();
        let (s5, eff5) = DuckRbacQuotaHybridFsm::step(
            &s4,
            DuckRbacQuotaHybridEvent::PgCommitSucceeded {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        assert_eq!(
            eff5,
            vec![DuckRbacQuotaHybridEffect::SignAttestationReceipt {
                replica: ReplicaId::A
            }]
        );
        assert_eq!(s5.pg_snapshot_version, 1);
        assert_eq!(s5.replica_a_cached_ver, 1);
        // B's cached version is still 0 -> deterministic ConflictRetry!
        let (s6, _) = DuckRbacQuotaHybridFsm::step(
            &s5,
            DuckRbacQuotaHybridEvent::PgCommitSucceeded {
                replica: ReplicaId::B,
            },
        )
        .unwrap();
        assert_eq!(s6.slot_b.phase, QuotaSlotPhase::ConflictRetry);
        let (s7, eff7) = DuckRbacQuotaHybridFsm::step(
            &s6,
            DuckRbacQuotaHybridEvent::ReleaseSlot {
                replica: ReplicaId::B,
            },
        )
        .unwrap();
        assert_eq!(
            eff7,
            vec![DuckRbacQuotaHybridEffect::ReleaseQuotaSlot {
                replica: ReplicaId::B,
                freed_mem_units: 1
            }]
        );
        assert_eq!(s7.replica_b_cached_ver, 1);
        assert_eq!(s7.active_queries, 1);
        assert_eq!(s7.reserved_mem_units, 1);

        // Complete A attestation & release; also test read-attest ambiguous + reconcile + PG ambiguous + reconcile
        let (s8, eff8) = DuckRbacQuotaHybridFsm::step(
            &s7,
            DuckRbacQuotaHybridEvent::AttestationSigned {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        assert_eq!(
            eff8,
            vec![DuckRbacQuotaHybridEffect::DeliverAttestedResponse {
                replica: ReplicaId::A
            }]
        );
        let (s9, _) = DuckRbacQuotaHybridFsm::step(
            &s8,
            DuckRbacQuotaHybridEvent::ReleaseSlot {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        assert_eq!(s9.active_queries, 0);
        assert_eq!(s9.reserved_mem_units, 0);

        let (r1, eff_r1) = DuckRbacQuotaHybridFsm::step(
            &s9,
            DuckRbacQuotaHybridEvent::AdmitQuery {
                replica: ReplicaId::B,
                role: TenantRole::ReadOnly,
                is_write: false,
                mem_units: 1,
                scan_tier: 1,
                pushdown_supported: false,
            },
        )
        .unwrap();
        assert_eq!(
            eff_r1,
            vec![DuckRbacQuotaHybridEffect::ExecuteQuery {
                replica: ReplicaId::B,
                route: HybridExecutionRoute::LocalOnly
            }]
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &r1,
                DuckRbacQuotaHybridEvent::BeginPgCommit {
                    replica: ReplicaId::B
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        let (r2, eff_r2) = DuckRbacQuotaHybridFsm::step(
            &r1,
            DuckRbacQuotaHybridEvent::BeginReadAttestation {
                replica: ReplicaId::B,
            },
        )
        .unwrap();
        assert_eq!(
            eff_r2,
            vec![DuckRbacQuotaHybridEffect::SignAttestationReceipt {
                replica: ReplicaId::B
            }]
        );
        let (r3, eff_r3) = DuckRbacQuotaHybridFsm::step(
            &r2,
            DuckRbacQuotaHybridEvent::AttestationFailedOrAmbiguous {
                replica: ReplicaId::B,
                ambiguous: true,
            },
        )
        .unwrap();
        assert_eq!(
            eff_r3,
            vec![DuckRbacQuotaHybridEffect::RefreshReplicasFromPg]
        );
        assert!(r3.needs_reconcile);
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &r3,
                DuckRbacQuotaHybridEvent::AdmitQuery {
                    replica: ReplicaId::A,
                    role: TenantRole::ReadOnly,
                    is_write: false,
                    mem_units: 1,
                    scan_tier: 1,
                    pushdown_supported: false
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::ReconcilePending
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &r3,
                DuckRbacQuotaHybridEvent::BeginReadAttestation {
                    replica: ReplicaId::B
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::ReconcilePending
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &r3,
                DuckRbacQuotaHybridEvent::BeginPgCommit {
                    replica: ReplicaId::B
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::ReconcilePending
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &r3,
                DuckRbacQuotaHybridEvent::ReleaseSlot {
                    replica: ReplicaId::B
                }
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::ReconcilePending
        );
        let (r4, eff_r4) =
            DuckRbacQuotaHybridFsm::step(&r3, DuckRbacQuotaHybridEvent::ReconcileFromPg).unwrap();
        assert_eq!(
            eff_r4,
            vec![DuckRbacQuotaHybridEffect::ReleaseQuotaSlot {
                replica: ReplicaId::B,
                freed_mem_units: 1
            }]
        );
        assert!(!r4.needs_reconcile);
        assert_eq!(r4.active_queries, 0);

        // PG commit ambiguous & explicit rejection paths
        let (w1, _) = DuckRbacQuotaHybridFsm::step(
            &r4,
            DuckRbacQuotaHybridEvent::AdmitQuery {
                replica: ReplicaId::A,
                role: TenantRole::Writer,
                is_write: true,
                mem_units: 1,
                scan_tier: 2,
                pushdown_supported: true,
            },
        )
        .unwrap();
        let (w2, _) = DuckRbacQuotaHybridFsm::step(
            &w1,
            DuckRbacQuotaHybridEvent::BeginPgCommit {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        let (w3, pg_amb_eff) = DuckRbacQuotaHybridFsm::step(
            &w2,
            DuckRbacQuotaHybridEvent::PgCommitAmbiguous {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        assert_eq!(
            pg_amb_eff,
            vec![DuckRbacQuotaHybridEffect::RefreshReplicasFromPg]
        );
        let (w4, _) =
            DuckRbacQuotaHybridFsm::step(&w3, DuckRbacQuotaHybridEvent::ReconcileFromPg).unwrap();
        assert_eq!(w4.slot_a.phase, QuotaSlotPhase::ConflictRetry);
        let (w5, _) = DuckRbacQuotaHybridFsm::step(
            &w4,
            DuckRbacQuotaHybridEvent::ReleaseSlot {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        let (w6, _) = DuckRbacQuotaHybridFsm::step(
            &w5,
            DuckRbacQuotaHybridEvent::AdmitQuery {
                replica: ReplicaId::B,
                role: TenantRole::Writer,
                is_write: true,
                mem_units: 1,
                scan_tier: 2,
                pushdown_supported: true,
            },
        )
        .unwrap();
        let (w7, _) = DuckRbacQuotaHybridFsm::step(
            &w6,
            DuckRbacQuotaHybridEvent::BeginPgCommit {
                replica: ReplicaId::B,
            },
        )
        .unwrap();
        let (w8, _) = DuckRbacQuotaHybridFsm::step(
            &w7,
            DuckRbacQuotaHybridEvent::PgCommitConflictOrRejected {
                replica: ReplicaId::B,
            },
        )
        .unwrap();
        assert_eq!(w8.slot_b.phase, QuotaSlotPhase::ConflictRetry);
        let (w9, _) = DuckRbacQuotaHybridFsm::step(
            &w8,
            DuckRbacQuotaHybridEvent::ReleaseSlot {
                replica: ReplicaId::B,
            },
        )
        .unwrap();
        // Attestation explicit failure (non-ambiguous) releases slot immediately
        let (a1, _) = DuckRbacQuotaHybridFsm::step(
            &w9,
            DuckRbacQuotaHybridEvent::AdmitQuery {
                replica: ReplicaId::A,
                role: TenantRole::ReadOnly,
                is_write: false,
                mem_units: 1,
                scan_tier: 1,
                pushdown_supported: false,
            },
        )
        .unwrap();
        let (a2, _) = DuckRbacQuotaHybridFsm::step(
            &a1,
            DuckRbacQuotaHybridEvent::BeginReadAttestation {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        let (a3, attest_fail_eff) = DuckRbacQuotaHybridFsm::step(
            &a2,
            DuckRbacQuotaHybridEvent::AttestationFailedOrAmbiguous {
                replica: ReplicaId::A,
                ambiguous: false,
            },
        )
        .unwrap();
        assert_eq!(
            attest_fail_eff,
            vec![DuckRbacQuotaHybridEffect::ReleaseQuotaSlot {
                replica: ReplicaId::A,
                freed_mem_units: 1
            }]
        );
        assert_eq!(a3.active_queries, 0);

        // SetCallerAuthenticated & SetSameTenant also reject when needs_reconcile=true even if active_queries==0
        let rec_only = DuckRbacQuotaHybridState {
            needs_reconcile: true,
            ..DuckRbacQuotaHybridState::default()
        };
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(
                &rec_only,
                DuckRbacQuotaHybridEvent::SetCallerAuthenticated(false)
            )
            .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );
        assert_eq!(
            DuckRbacQuotaHybridFsm::step(&rec_only, DuckRbacQuotaHybridEvent::SetSameTenant(false))
                .unwrap_err(),
            DuckRbacQuotaHybridError::InvalidPhase
        );

        // Stale Replica A conflict retry refreshes replica_a_cached_ver on ReleaseSlot
        let mut stale_a = DuckRbacQuotaHybridState {
            pg_snapshot_version: 2,
            replica_a_cached_ver: 1,
            replica_b_cached_ver: 2,
            active_queries: 1,
            reserved_mem_units: 1,
            slot_a: ReplicaSlotState {
                phase: QuotaSlotPhase::PgCommitting,
                role: TenantRole::Writer,
                access_kind: QueryAccessKind::WriteMutation,
                mem_units: 1,
                scan_tier: 2,
                pushdown: PushdownCapability::Supported,
                pg_commit: PgCommitProgress::None,
                attestation: AttestationProgress::Unsigned,
            },
            ..DuckRbacQuotaHybridState::default()
        };
        assert!(stale_a.check_invariants().is_ok());
        let (stale_a_conflict, _) = DuckRbacQuotaHybridFsm::step(
            &stale_a,
            DuckRbacQuotaHybridEvent::PgCommitSucceeded {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        assert_eq!(stale_a_conflict.slot_a.phase, QuotaSlotPhase::ConflictRetry);
        let (stale_a_done, _) = DuckRbacQuotaHybridFsm::step(
            &stale_a_conflict,
            DuckRbacQuotaHybridEvent::ReleaseSlot {
                replica: ReplicaId::A,
            },
        )
        .unwrap();
        assert_eq!(stale_a_done.replica_a_cached_ver, 2);
        stale_a.slot_a.mem_units = 0;
        stale_a.reserved_mem_units = 0;
        assert!(stale_a.check_invariants().is_err());

        // Exhaustive BFS over the entire bounded state graph — pin exact state count for 100% mutant kill!
        let expected_states: usize = 2_616;
        let states = bfs_verify_duck_rbac_quota_hybrid_fsm(20_000).expect("BFS must succeed");
        assert_eq!(states, expected_states);
        assert!(bfs_verify_duck_rbac_quota_hybrid_fsm(expected_states).is_ok());
        assert!(bfs_verify_duck_rbac_quota_hybrid_fsm(expected_states - 1).is_err());
    }

    #[test]
    fn check_invariants_anti_vacuity_catches_every_safety_and_security_breach() {
        let mut s = DuckRbacQuotaHybridState::default();
        assert!(s.check_invariants().is_ok());

        s.active_queries = 3;
        assert!(s.check_invariants().is_err());
        s = DuckRbacQuotaHybridState::default();

        s.reserved_mem_units = 3;
        assert!(s.check_invariants().is_err());
        s = DuckRbacQuotaHybridState::default();

        s.reserved_mem_units = 1;
        assert!(s.check_invariants().is_err());
        s = DuckRbacQuotaHybridState::default();

        s.active_queries = 1;
        assert!(s.check_invariants().is_err());
        s = DuckRbacQuotaHybridState::default();

        s.replica_a_cached_ver = 1;
        assert!(s.check_invariants().is_err());
        s = DuckRbacQuotaHybridState::default();

        s.replica_b_cached_ver = 1;
        assert!(s.check_invariants().is_err());
        s = DuckRbacQuotaHybridState::default();

        s.slot_a.mem_units = 1;
        s.reserved_mem_units = 1;
        assert!(s.check_invariants().is_err());
        s = DuckRbacQuotaHybridState::default();

        s.slot_a.scan_tier = 1;
        assert!(s.check_invariants().is_err());

        // Active slot violations (also verify boundary: ExecutingLocal at scan_tier == threshold with Supported IS valid!)
        let active = DuckRbacQuotaHybridState {
            active_queries: 1,
            reserved_mem_units: 1,
            slot_a: ReplicaSlotState {
                phase: QuotaSlotPhase::ExecutingLocal,
                mem_units: 1,
                scan_tier: 1,
                pushdown: PushdownCapability::Supported,
                ..ReplicaSlotState::default()
            },
            ..DuckRbacQuotaHybridState::default()
        };
        assert!(active.check_invariants().is_ok());

        let mut bad = active.clone();
        bad.caller_authenticated = false;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.same_tenant = false;
        bad.slot_a.role = TenantRole::Writer;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.role = TenantRole::ReadOnly;
        bad.slot_a.access_kind = QueryAccessKind::WriteMutation;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.scan_tier = 3;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.mem_units = 0;
        bad.reserved_mem_units = 0;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.scan_tier = 0;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.phase = QuotaSlotPhase::ExecutingCloudPushdown;
        bad.slot_a.scan_tier = 1;
        bad.slot_a.pushdown = PushdownCapability::Supported;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.phase = QuotaSlotPhase::ExecutingCloudPushdown;
        bad.slot_a.scan_tier = 2;
        bad.slot_a.pushdown = PushdownCapability::Unsupported;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.phase = QuotaSlotPhase::ExecutingLocal;
        bad.slot_a.scan_tier = 2;
        bad.slot_a.pushdown = PushdownCapability::Supported;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.phase = QuotaSlotPhase::AttestedDone;
        bad.slot_a.attestation = AttestationProgress::Unsigned;
        assert!(bad.check_invariants().is_err());

        let mut bad = active.clone();
        bad.slot_a.phase = QuotaSlotPhase::AttestedDone;
        bad.slot_a.access_kind = QueryAccessKind::WriteMutation;
        bad.slot_a.role = TenantRole::Writer;
        bad.slot_a.attestation = AttestationProgress::Acked;
        bad.slot_a.pg_commit = PgCommitProgress::None;
        assert!(bad.check_invariants().is_err());

        let mut bad = active;
        bad.slot_a.phase = QuotaSlotPhase::PgCommitting;
        bad.slot_a.pg_commit = PgCommitProgress::Acked;
        assert!(bad.check_invariants().is_err());
    }
}
