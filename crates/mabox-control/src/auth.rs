//! Multi-tenant API keys, HS256 JWT verification, RBAC roles, and strict
//! server-side tenant binding for `mabox-control-server`.
//!
//! Security invariants:
//! - API key secrets are hashed with SHA-256 before persistence; plaintext
//!   tokens (`mbx_<key_id>.<secret>`) are returned once on creation and never
//!   stored or logged.
//! - Token comparisons and HS256 MAC checks use constant-time `openssl::memcmp::eq`.
//! - JWT verification strictly requires `alg == "HS256"` and rejects `"none"`
//!   or algorithm confusion, checks `exp` (required), `nbf`, optional `iss`/`aud`,
//!   and requires a non-empty `tenant` claim for every non-`admin` role.
//! - Non-`admin` principals are cryptographically bound to a single tenant: any
//!   request targeting a different tenant fails closed with `403 Forbidden`.

use std::fmt;

use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use openssl::sha::sha256;
use openssl::sign::Signer;
use serde::{Deserialize, Serialize};

use crate::ControlError;

/// Prefix for scoped multi-tenant API keys (`mbx_<key_id>.<secret_hex>`).
pub const API_KEY_TOKEN_PREFIX: &str = "mbx_";

/// RBAC role bound to an API key, JWT, static token, or mTLS client identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Full cluster-wide administrative privileges across all tenants, nodes,
    /// edges, autoscaler, and API key management.
    Admin,
    /// Full sandbox, template, and checkpoint lifecycle within one bound tenant.
    Tenant,
    /// Scoped to building, listing, inspecting, and deleting templates within one bound tenant.
    Builder,
    /// Strictly read-only inspection (`GET` endpoints + `op: "get"`) within one bound tenant.
    ReadOnly,
}

impl Role {
    /// Returns the wire/SQL lowercase identifier for this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Tenant => "tenant",
            Self::Builder => "builder",
            Self::ReadOnly => "read_only",
        }
    }

    /// Parses a role name (`admin`, `tenant`, `builder`, `readonly` / `read_only`).
    ///
    /// # Errors
    ///
    /// Returns [`ControlError::InvalidSpec`] when the role string is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, ControlError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(Self::Admin),
            "tenant" => Ok(Self::Tenant),
            "builder" => Ok(Self::Builder),
            "readonly" | "read_only" | "read-only" => Ok(Self::ReadOnly),
            other => Err(ControlError::InvalidSpec(format!(
                "invalid role {other:?}; use admin, tenant, builder, or readonly"
            ))),
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Persisted multi-tenant API key metadata (stores SHA-256 hash only; never plaintext).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub key_id: String,
    pub tenant: String,
    pub role: Role,
    /// Hex-encoded SHA-256 digest of the full bearer token (`mbx_<key_id>.<secret>`).
    pub key_hash: String,
    /// Non-secret display prefix (e.g. `mbx_<key_id>`).
    pub key_prefix: String,
    #[serde(default)]
    pub description: String,
    pub created_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
}

impl ApiKeyRecord {
    /// Converts to the HTTP-safe view that omits `key_hash`.
    #[must_use]
    pub fn to_public_view(&self) -> ApiKeyPublicView {
        ApiKeyPublicView {
            key_id: self.key_id.clone(),
            tenant: self.tenant.clone(),
            role: self.role,
            key_prefix: self.key_prefix.clone(),
            description: self.description.clone(),
            created_unix_ms: self.created_unix_ms,
            expires_at_unix_ms: self.expires_at_unix_ms,
            revoked: self.revoked,
        }
    }

    /// Returns whether the key is active (not revoked and not expired at `now_unix_ms`).
    #[must_use]
    pub fn is_active_at(&self, now_unix_ms: u64) -> bool {
        if self.revoked {
            return false;
        }
        self.expires_at_unix_ms.is_none_or(|exp| now_unix_ms < exp)
    }
}

/// Safe API key metadata returned over HTTP (never includes `key_hash` or secret).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApiKeyPublicView {
    pub key_id: String,
    pub tenant: String,
    pub role: Role,
    pub key_prefix: String,
    #[serde(default)]
    pub description: String,
    pub created_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
}

/// Response returned once by `POST /v1/keys` containing the newly minted plaintext token.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CreatedApiKey {
    pub key: ApiKeyPublicView,
    pub plaintext_token: String,
}

/// Static/GitOps API key bootstrap entry parsed from `MABOX_API_KEYS_JSON`.
#[derive(Clone, Debug, Deserialize)]
pub struct BootstrapApiKeySpec {
    pub key_id: String,
    #[serde(default)]
    pub tenant: String,
    pub role: String,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub key_hash: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,
}

/// Authentication / authorization failure mapped to HTTP `401` or `403`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthError {
    Unauthorized(String),
    Forbidden(String),
}

impl AuthError {
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        match self {
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) => 403,
        }
    }

    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Unauthorized(msg) | Self::Forbidden(msg) => msg,
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

/// Authenticated caller identity attached to every control-plane HTTP request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthPrincipal {
    pub subject: String,
    pub role: Role,
    /// `None` for cluster-wide `Admin`; `Some(tenant)` for tenant-bound principals.
    pub tenant: Option<String>,
    pub auth_method: &'static str,
}

impl AuthPrincipal {
    /// Creates a cluster-wide admin principal.
    #[must_use]
    pub fn admin(subject: impl Into<String>, auth_method: &'static str) -> Self {
        Self {
            subject: subject.into(),
            role: Role::Admin,
            tenant: None,
            auth_method,
        }
    }

    /// Creates a tenant-scoped principal.
    #[must_use]
    pub fn scoped(
        subject: impl Into<String>,
        role: Role,
        tenant: impl Into<String>,
        auth_method: &'static str,
    ) -> Self {
        Self {
            subject: subject.into(),
            role,
            tenant: if role == Role::Admin {
                None
            } else {
                Some(tenant.into())
            },
            auth_method,
        }
    }

    #[must_use]
    pub const fn is_admin(&self) -> bool {
        matches!(self.role, Role::Admin) && self.tenant.is_none()
    }

    #[must_use]
    pub fn bound_tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    fn as_policy_principal(&self) -> mabox_core::fsm::policy::PolicyPrincipal {
        let role = match self.role {
            Role::Admin => mabox_core::fsm::policy::PolicyRole::Admin,
            Role::Tenant => mabox_core::fsm::policy::PolicyRole::Tenant,
            Role::Builder => mabox_core::fsm::policy::PolicyRole::Builder,
            Role::ReadOnly => mabox_core::fsm::policy::PolicyRole::ReadOnly,
        };
        mabox_core::fsm::policy::PolicyPrincipal {
            authenticated: true,
            role,
            bound_tenant: self.tenant.clone(),
        }
    }

    /// Resolves the effective tenant for an inbound request, strictly enforcing
    /// server-side tenant binding for non-admin callers via the formally
    /// verified `mabox_core::fsm::policy::evaluate_authorization` kernel.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Forbidden`] if a tenant-scoped caller specifies a
    /// different tenant than the one cryptographically bound to their credential.
    pub fn resolve_tenant(&self, requested: Option<&str>) -> Result<String, AuthError> {
        use mabox_core::fsm::policy::{AuthDecision, PolicyAction, evaluate_authorization};

        match evaluate_authorization(&self.as_policy_principal(), PolicyAction::Read, requested) {
            AuthDecision::Allow { effective_tenant } => {
                Ok(effective_tenant.unwrap_or_else(|| crate::DEFAULT_TENANT.to_owned()))
            }
            AuthDecision::Deny(_) => Err(AuthError::Forbidden(format!(
                "tenant mismatch: principal {} ({}) is bound to tenant {:?}, cannot access tenant {:?}",
                self.subject, self.role, self.tenant, requested
            ))),
        }
    }

    /// Resolves an optional list filter tenant: returns `Some(bound)` for scoped
    /// principals (rejecting cross-tenant filters with `403`) or the caller's
    /// optional filter for admins.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Forbidden`] if a scoped caller filters by another tenant.
    pub fn resolve_list_tenant(
        &self,
        requested: Option<&str>,
    ) -> Result<Option<String>, AuthError> {
        use mabox_core::fsm::policy::{AuthDecision, PolicyAction, evaluate_authorization};

        match evaluate_authorization(&self.as_policy_principal(), PolicyAction::Read, requested) {
            AuthDecision::Allow { effective_tenant } => Ok(effective_tenant),
            AuthDecision::Deny(_) => Err(AuthError::Forbidden(format!(
                "tenant mismatch: principal {} ({}) is bound to tenant {:?}, cannot list tenant {:?}",
                self.subject, self.role, self.tenant, requested
            ))),
        }
    }

    /// Verifies that the caller is permitted to access an existing resource
    /// belonging to `resource_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Forbidden`] when a scoped caller accesses another tenant's resource.
    pub fn check_tenant_access(&self, resource_tenant: &str) -> Result<(), AuthError> {
        use mabox_core::fsm::policy::{AuthDecision, PolicyAction, evaluate_authorization};

        match evaluate_authorization(
            &self.as_policy_principal(),
            PolicyAction::Read,
            Some(resource_tenant),
        ) {
            AuthDecision::Allow { .. } => Ok(()),
            AuthDecision::Deny(_) => Err(AuthError::Forbidden(format!(
                "cross-tenant access denied: principal {} is bound to tenant {:?}",
                self.subject, self.tenant
            ))),
        }
    }
}

/// HS256 JWT verification settings loaded from `MABOX_JWT_*`.
#[derive(Clone, Debug)]
pub struct JwtConfig {
    pub secret: String,
    pub issuer: Option<String>,
    pub audience: Option<String>,
}

/// Standard JWT claims accepted by `mabox-control-server`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JwtClaims {
    pub sub: String,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
}

/// Validates an API key identifier (`1..=64` ASCII `[a-zA-Z0-9._-]`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when invalid.
pub fn validate_api_key_id(key_id: &str) -> Result<(), ControlError> {
    if key_id.is_empty() || key_id.len() > 64 {
        return Err(ControlError::InvalidSpec(format!(
            "key_id {key_id:?} must be 1..=64 characters"
        )));
    }
    if key_id == "."
        || key_id == ".."
        || key_id.contains("..")
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "key_id {key_id:?} must contain only ASCII [a-zA-Z0-9._-] without '..'"
        )));
    }
    Ok(())
}

/// Validates an API key record before persisting.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `key_id`, `tenant`, or `key_hash` is invalid.
pub fn validate_api_key_record(record: &ApiKeyRecord) -> Result<(), ControlError> {
    validate_api_key_id(&record.key_id)?;
    if record.role != Role::Admin && record.tenant.trim().is_empty() {
        return Err(ControlError::InvalidSpec(format!(
            "non-admin API key {} ({}) must specify a non-empty tenant",
            record.key_id, record.role
        )));
    }
    if record.key_hash.len() != 64 || !record.key_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ControlError::InvalidSpec(format!(
            "API key {} key_hash must be 64 hexadecimal SHA-256 characters",
            record.key_id
        )));
    }
    Ok(())
}

/// Constant-time byte-slice equality using OpenSSL `CRYPTO_memcmp`.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && memcmp::eq(a, b)
}

/// Computes the lowercase hex SHA-256 digest of a bearer API key token.
#[must_use]
pub fn hash_api_key_token(token: &str) -> String {
    hex_encode(&sha256(token.as_bytes()))
}

/// Generates a new cryptographically random scoped API key (`mbx_<key_id>.<48-hex>`)
/// and its hash-only [`ApiKeyRecord`].
///
/// # Errors
///
/// Returns [`ControlError`] when validation fails or the OS CSPRNG fails.
pub fn generate_api_key(
    key_id: &str,
    tenant: &str,
    role: Role,
    description: String,
    created_unix_ms: u64,
    expires_at_unix_ms: Option<u64>,
) -> Result<(ApiKeyRecord, String), ControlError> {
    let key_id = if key_id.trim().is_empty() {
        let mut id_bytes = [0_u8; 8];
        rand_bytes(&mut id_bytes)
            .map_err(|err| ControlError::InvalidSpec(format!("CSPRNG failed: {err}")))?;
        format!("k_{}", hex_encode(&id_bytes))
    } else {
        key_id.trim().to_owned()
    };
    validate_api_key_id(&key_id)?;
    let normalized_tenant = if role == Role::Admin && tenant.trim().is_empty() {
        "*".to_owned()
    } else {
        tenant.trim().to_owned()
    };
    if role != Role::Admin && normalized_tenant.is_empty() {
        return Err(ControlError::InvalidSpec(format!(
            "non-admin API key ({role}) requires a non-empty tenant"
        )));
    }
    let mut secret_bytes = [0_u8; 24];
    rand_bytes(&mut secret_bytes)
        .map_err(|err| ControlError::InvalidSpec(format!("CSPRNG failed: {err}")))?;
    let plaintext_token = format!(
        "{API_KEY_TOKEN_PREFIX}{key_id}.{}",
        hex_encode(&secret_bytes)
    );
    let key_hash = hash_api_key_token(&plaintext_token);
    let record = ApiKeyRecord {
        key_prefix: format!("{API_KEY_TOKEN_PREFIX}{key_id}"),
        key_id,
        tenant: normalized_tenant,
        role,
        key_hash,
        description,
        created_unix_ms,
        expires_at_unix_ms,
        revoked: false,
    };
    validate_api_key_record(&record)?;
    Ok((record, plaintext_token))
}

/// Parses `MABOX_API_KEYS_JSON` into hash-only [`ApiKeyRecord`] entries.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when the JSON or any entry is invalid.
pub fn parse_bootstrap_api_keys(raw_json: &str) -> Result<Vec<ApiKeyRecord>, ControlError> {
    let specs: Vec<BootstrapApiKeySpec> = serde_json::from_str(raw_json)
        .map_err(|err| ControlError::InvalidSpec(format!("invalid MABOX_API_KEYS_JSON: {err}")))?;
    let mut records = Vec::with_capacity(specs.len());
    for spec in specs {
        let role = Role::parse(&spec.role)?;
        let key_hash = match (spec.token.as_deref(), spec.key_hash.as_deref()) {
            (Some(tok), _) if !tok.trim().is_empty() => hash_api_key_token(tok.trim()),
            (_, Some(hash)) if !hash.trim().is_empty() => hash.trim().to_ascii_lowercase(),
            _ => {
                return Err(ControlError::InvalidSpec(format!(
                    "bootstrap API key {} must specify either `token` or `key_hash`",
                    spec.key_id
                )));
            }
        };
        let tenant = if role == Role::Admin && spec.tenant.trim().is_empty() {
            "*".to_owned()
        } else {
            spec.tenant.trim().to_owned()
        };
        let record = ApiKeyRecord {
            key_prefix: format!("{API_KEY_TOKEN_PREFIX}{}", spec.key_id),
            key_id: spec.key_id,
            tenant,
            role,
            key_hash,
            description: spec.description,
            created_unix_ms: 0,
            expires_at_unix_ms: spec.expires_at_unix_ms,
            revoked: false,
        };
        validate_api_key_record(&record)?;
        records.push(record);
    }
    Ok(records)
}

/// Verifies a candidate bearer token against a slice of [`ApiKeyRecord`]s in
/// constant time on the SHA-256 hash.
#[must_use]
pub fn verify_api_key_against_records(
    token: &str,
    records: &[ApiKeyRecord],
    now_unix_ms: u64,
) -> Option<AuthPrincipal> {
    let candidate_hash = hash_api_key_token(token);
    for record in records {
        if constant_time_eq(candidate_hash.as_bytes(), record.key_hash.as_bytes()) {
            if !record.is_active_at(now_unix_ms) {
                return None;
            }
            return Some(if record.role == Role::Admin {
                AuthPrincipal::admin(record.key_id.clone(), "api_key")
            } else {
                AuthPrincipal::scoped(
                    record.key_id.clone(),
                    record.role,
                    record.tenant.clone(),
                    "api_key",
                )
            });
        }
    }
    None
}

/// Signs an HS256 compact JWT (`header.payload.signature`).
///
/// # Errors
///
/// Returns an error if serialization or OpenSSL HMAC signing fails.
pub fn sign_jwt_hs256(secret: &str, claims: &JwtClaims) -> Result<String, String> {
    if secret.is_empty() {
        return Err("JWT signing secret must not be empty".to_owned());
    }
    let header = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_bytes = serde_json::to_vec(claims).map_err(|err| err.to_string())?;
    let payload = base64url_encode(&payload_bytes);
    let signing_input = format!("{header}.{payload}");
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
}

/// Verifies a compact HS256 JWT and maps it into an [`AuthPrincipal`].
///
/// # Errors
///
/// Returns [`AuthError::Unauthorized`] on malformed syntax, invalid signature,
/// unsupported algorithm, expired/not-yet-valid token, issuer/audience mismatch,
/// or missing tenant claim on non-admin roles.
pub fn verify_jwt_hs256(
    token: &str,
    config: &JwtConfig,
    now_unix_s: u64,
) -> Result<AuthPrincipal, AuthError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AuthError::Unauthorized("malformed JWT token".to_owned()));
    };
    let header_bytes = base64url_decode(header_b64)
        .map_err(|err| AuthError::Unauthorized(format!("invalid JWT header encoding: {err}")))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|err| AuthError::Unauthorized(format!("invalid JWT header JSON: {err}")))?;
    if header.alg != "HS256" {
        return Err(AuthError::Unauthorized(format!(
            "unsupported JWT alg {:?}; only HS256 is permitted",
            header.alg
        )));
    }
    if let Some(typ) = &header.typ
        && !typ.eq_ignore_ascii_case("JWT")
    {
        return Err(AuthError::Unauthorized(format!(
            "unsupported JWT typ {typ:?}"
        )));
    }

    let signing_input = format!("{header_b64}.{payload_b64}");
    let expected_sig = hmac_sha256(config.secret.as_bytes(), signing_input.as_bytes())
        .map_err(|err| AuthError::Unauthorized(format!("JWT verification error: {err}")))?;
    let provided_sig = base64url_decode(sig_b64)
        .map_err(|err| AuthError::Unauthorized(format!("invalid JWT signature encoding: {err}")))?;
    if !constant_time_eq(&expected_sig, &provided_sig) {
        return Err(AuthError::Unauthorized("invalid JWT signature".to_owned()));
    }

    let payload_bytes = base64url_decode(payload_b64)
        .map_err(|err| AuthError::Unauthorized(format!("invalid JWT payload encoding: {err}")))?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|err| AuthError::Unauthorized(format!("invalid JWT claims JSON: {err}")))?;
    if claims.sub.trim().is_empty() {
        return Err(AuthError::Unauthorized(
            "JWT sub claim must not be empty".to_owned(),
        ));
    }
    if now_unix_s >= claims.exp {
        return Err(AuthError::Unauthorized("JWT token has expired".to_owned()));
    }
    if let Some(nbf) = claims.nbf
        && now_unix_s < nbf
    {
        return Err(AuthError::Unauthorized(
            "JWT token is not yet valid".to_owned(),
        ));
    }
    if let Some(expected_iss) = config.issuer.as_deref()
        && claims.iss.as_deref() != Some(expected_iss)
    {
        return Err(AuthError::Unauthorized("JWT issuer mismatch".to_owned()));
    }
    if let Some(expected_aud) = config.audience.as_deref()
        && claims.aud.as_deref() != Some(expected_aud)
    {
        return Err(AuthError::Unauthorized("JWT audience mismatch".to_owned()));
    }
    if claims.role == Role::Admin {
        Ok(AuthPrincipal::admin(claims.sub, "jwt"))
    } else {
        let tenant = claims
            .tenant
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                AuthError::Unauthorized(format!(
                    "non-admin JWT ({}) requires a non-empty tenant claim",
                    claims.role
                ))
            })?;
        Ok(AuthPrincipal::scoped(
            claims.sub,
            claims.role,
            tenant,
            "jwt",
        ))
    }
}

/// Evaluates the fail-closed RBAC matrix for `(principal.role, method, route_path, command_op)`.
///
/// # Errors
///
/// Returns [`AuthError::Forbidden`] when the role is not permitted to invoke the route.
pub fn authorize_route(
    principal: &AuthPrincipal,
    method: &str,
    route_path: &str,
    command_op: Option<&str>,
) -> Result<(), AuthError> {
    if principal.role == Role::Admin {
        return Ok(());
    }
    // Cluster/worker/admin routes are strictly forbidden to non-admin API roles.
    let is_admin_only = route_path == "/v1/state"
        || route_path == "/metrics"
        || route_path == "/v1/nodes"
        || route_path == "/v1/schedule"
        || route_path == "/v1/node/poll"
        || route_path == "/v1/node/emergency-checkpoint"
        || route_path == "/v1/node/handoff-status"
        || (method == "POST" && route_path == "/v1/audit")
        || route_path == "/v1/releases"
        || route_path.starts_with("/v1/releases/")
        || route_path == "/v1/rollouts"
        || route_path.starts_with("/v1/rollouts/")
        || route_path.starts_with("/v1/node/data-rpc/")
        || route_path.starts_with("/v1/node/template-blobs/")
        || route_path == "/v1/event"
        || route_path == "/v1/exec/event"
        || route_path == "/v1/exec/chunk"
        || route_path == "/v1/exec/signal/event"
        || route_path == "/v1/templates/event"
        || route_path == "/v1/checkpoints/event"
        || route_path == "/v1/checkpoints/durability"
        || route_path == "/v1/edge/heartbeat"
        || route_path.starts_with("/v1/edge/")
        || route_path == "/v1/edges"
        || route_path.starts_with("/v1/nodes/")
        || route_path.starts_with("/v1/autoscaler/")
        || route_path == "/v1/autopause/due"
        || route_path == "/v1/autopause/reconcile"
        || route_path == "/v1/leases/reconcile"
        || route_path == "/v1/maintenance/prune"
        || route_path == "/v1/keys"
        || route_path.starts_with("/v1/keys/")
        || (method == "POST" && route_path == "/v1/harnesses")
        || (method == "DELETE" && route_path.starts_with("/v1/harnesses/"));
    if is_admin_only {
        return Err(AuthError::Forbidden(format!(
            "role {} is not authorized for admin route {method} {route_path}",
            principal.role
        )));
    }

    match principal.role {
        Role::Admin => Ok(()),
        Role::Tenant => {
            if method == "POST"
                && route_path == "/v1/command"
                && matches!(command_op, Some("heartbeat" | "reconcile_restart"))
            {
                return Err(AuthError::Forbidden(format!(
                    "role tenant cannot invoke cluster command op {:?}",
                    command_op.unwrap_or_default()
                )));
            }
            Ok(())
        }
        Role::Builder => {
            let allowed = (method == "GET"
                && (route_path == "/v1/profiles"
                    || route_path == "/v1/quotas"
                    || route_path == "/v1/harnesses"
                    || route_path.starts_with("/v1/harnesses/")
                    || route_path == "/v1/package-caches"
                    || route_path.starts_with("/v1/package-caches/")))
                || route_path == "/v1/templates"
                || route_path.starts_with("/v1/templates/");
            if allowed {
                Ok(())
            } else {
                Err(AuthError::Forbidden(format!(
                    "role builder is restricted to template routes; denied {method} {route_path}"
                )))
            }
        }
        Role::ReadOnly => {
            if method == "GET" {
                return Ok(());
            }
            if method == "POST" && route_path == "/v1/command" && command_op == Some("get") {
                return Ok(());
            }
            Err(AuthError::Forbidden(format!(
                "role read_only cannot perform mutating request {method} {route_path}"
            )))
        }
    }
}

fn hmac_sha256(secret: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let key = PKey::hmac(secret).map_err(|err| err.to_string())?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key).map_err(|err| err.to_string())?;
    signer.update(data).map_err(|err| err.to_string())?;
    signer.sign_to_vec().map_err(|err| err.to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64URL[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64URL[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL[((triple >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL[(triple & 0x3F) as usize] as char);
        }
    }
    out
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err("invalid base64url length".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let mut vals = [0_u32; 4];
        for (idx, &ch) in chunk.iter().enumerate() {
            vals[idx] = match ch {
                b'A'..=b'Z' => u32::from(ch - b'A'),
                b'a'..=b'z' => u32::from(ch - b'a') + 26,
                b'0'..=b'9' => u32::from(ch - b'0') + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err(format!("invalid base64url byte 0x{ch:02x}")),
            };
        }
        let n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
        out.push(u8::try_from((n >> 16) & 0xFF).unwrap_or(0));
        if chunk.len() >= 3 {
            out.push(u8::try_from((n >> 8) & 0xFF).unwrap_or(0));
        }
        if chunk.len() == 4 {
            out.push(u8::try_from(n & 0xFF).unwrap_or(0));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_scoped_api_key_with_expiry_and_revocation() {
        let (mut record, plaintext) = generate_api_key(
            "ci-key",
            "acme",
            Role::Tenant,
            "CI key".to_owned(),
            1_000,
            Some(5_000),
        )
        .expect("generate key");
        assert!(plaintext.starts_with("mbx_ci-key."));
        assert_ne!(record.key_hash, plaintext);
        assert_eq!(record.key_hash.len(), 64);

        let principal = verify_api_key_against_records(&plaintext, &[record.clone()], 2_000)
            .expect("valid at t=2000");
        assert_eq!(principal.role, Role::Tenant);
        assert_eq!(principal.bound_tenant(), Some("acme"));
        assert_eq!(
            principal.resolve_tenant(None).expect("default bound"),
            "acme"
        );
        assert!(principal.resolve_tenant(Some("other")).is_err());

        // Expired at t=5000 fails closed.
        assert!(verify_api_key_against_records(&plaintext, &[record.clone()], 5_000).is_none());

        // Revoked fails closed even before expiry.
        record.revoked = true;
        assert!(verify_api_key_against_records(&plaintext, &[record], 2_000).is_none());
    }

    #[test]
    fn jwt_hs256_round_trips_and_enforces_alg_exp_iss_aud_and_tenant() {
        let cfg = JwtConfig {
            secret: "super-secret-jwt-key".to_owned(),
            issuer: Some("mabox-auth".to_owned()),
            audience: Some("mabox-api".to_owned()),
        };
        let claims = JwtClaims {
            sub: "user-1".to_owned(),
            role: Role::Builder,
            tenant: Some("acme".to_owned()),
            exp: 2_000,
            nbf: Some(1_000),
            iss: Some("mabox-auth".to_owned()),
            aud: Some("mabox-api".to_owned()),
        };
        let token = sign_jwt_hs256(&cfg.secret, &claims).expect("sign jwt");
        let principal = verify_jwt_hs256(&token, &cfg, 1_500).expect("verify jwt");
        assert_eq!(principal.subject, "user-1");
        assert_eq!(principal.role, Role::Builder);
        assert_eq!(principal.bound_tenant(), Some("acme"));

        // Expired token rejected.
        assert!(verify_jwt_hs256(&token, &cfg, 2_000).is_err());
        // Not-yet-valid token rejected.
        assert!(verify_jwt_hs256(&token, &cfg, 999).is_err());
        // Tampered signature rejected.
        let tampered = format!("{token}x");
        assert!(verify_jwt_hs256(&tampered, &cfg, 1_500).is_err());
        // `alg: none` rejected.
        let none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_b64 = token.split('.').nth(1).expect("payload");
        assert!(verify_jwt_hs256(&format!("{none_hdr}.{payload_b64}."), &cfg, 1_500).is_err());

        // Non-admin JWT missing tenant claim fails closed.
        let no_tenant_jwt = sign_jwt_hs256(
            &cfg.secret,
            &JwtClaims {
                tenant: None,
                ..claims
            },
        )
        .expect("sign");
        assert!(verify_jwt_hs256(&no_tenant_jwt, &cfg, 1_500).is_err());
    }

    #[test]
    fn rbac_matrix_enforces_role_boundaries() {
        let admin = AuthPrincipal::admin("root", "static_token");
        let tenant = AuthPrincipal::scoped("k1", Role::Tenant, "acme", "api_key");
        let builder = AuthPrincipal::scoped("k2", Role::Builder, "acme", "api_key");
        let readonly = AuthPrincipal::scoped("k3", Role::ReadOnly, "acme", "api_key");

        assert!(authorize_route(&admin, "POST", "/v1/keys", None).is_ok());
        assert!(authorize_route(&tenant, "POST", "/v1/keys", None).is_err());
        assert!(authorize_route(&tenant, "POST", "/v1/command", Some("create")).is_ok());
        assert!(authorize_route(&tenant, "POST", "/v1/command", Some("heartbeat")).is_err());
        assert!(authorize_route(&builder, "POST", "/v1/templates", None).is_ok());
        assert!(authorize_route(&builder, "POST", "/v1/command", Some("create")).is_err());
        assert!(authorize_route(&readonly, "GET", "/v1/checkpoints", None).is_ok());
        assert!(authorize_route(&readonly, "POST", "/v1/command", Some("get")).is_ok());
        assert!(authorize_route(&readonly, "POST", "/v1/command", Some("create")).is_err());
        assert!(authorize_route(&readonly, "DELETE", "/v1/templates/t1", None).is_err());

        // POST /v1/audit and POST /v1/node/handoff-status are strictly admin-only.
        assert!(authorize_route(&admin, "POST", "/v1/audit", None).is_ok());
        assert!(authorize_route(&admin, "POST", "/v1/node/handoff-status", None).is_ok());
        assert!(authorize_route(&tenant, "POST", "/v1/audit", None).is_err());
        assert!(authorize_route(&tenant, "POST", "/v1/node/handoff-status", None).is_err());
        assert!(authorize_route(&builder, "POST", "/v1/audit", None).is_err());
        assert!(authorize_route(&readonly, "POST", "/v1/audit", None).is_err());

        // Harness catalog mutations (POST/DELETE) are admin-only; reads are allowed for all roles.
        assert!(authorize_route(&admin, "POST", "/v1/harnesses", None).is_ok());
        assert!(authorize_route(&admin, "DELETE", "/v1/harnesses/codex@0.48.0", None).is_ok());
        assert!(authorize_route(&tenant, "POST", "/v1/harnesses", None).is_err());
        assert!(authorize_route(&tenant, "DELETE", "/v1/harnesses/codex@0.48.0", None).is_err());
        assert!(authorize_route(&builder, "POST", "/v1/harnesses", None).is_err());
        assert!(authorize_route(&readonly, "POST", "/v1/harnesses", None).is_err());
        assert!(authorize_route(&tenant, "GET", "/v1/harnesses", None).is_ok());
        assert!(authorize_route(&tenant, "GET", "/v1/harnesses/codex", None).is_ok());
        assert!(authorize_route(&builder, "GET", "/v1/harnesses", None).is_ok());
        assert!(authorize_route(&builder, "GET", "/v1/harnesses/codex@0.48.0", None).is_ok());
        assert!(authorize_route(&readonly, "GET", "/v1/harnesses", None).is_ok());
        // Package cache catalog: reads allowed for all roles; POST/DELETE allowed for admin & tenant (scope-checked in handler), denied for builder/read_only.
        assert!(authorize_route(&admin, "POST", "/v1/package-caches", None).is_ok());
        assert!(authorize_route(&admin, "DELETE", "/v1/package-caches/uv@1.0", None).is_ok());
        assert!(authorize_route(&tenant, "POST", "/v1/package-caches", None).is_ok());
        assert!(authorize_route(&tenant, "DELETE", "/v1/package-caches/acme@1.0", None).is_ok());
        assert!(authorize_route(&builder, "POST", "/v1/package-caches", None).is_err());
        assert!(authorize_route(&builder, "DELETE", "/v1/package-caches/uv@1.0", None).is_err());
        assert!(authorize_route(&readonly, "POST", "/v1/package-caches", None).is_err());
        assert!(authorize_route(&tenant, "GET", "/v1/package-caches", None).is_ok());
        assert!(authorize_route(&builder, "GET", "/v1/package-caches", None).is_ok());
        assert!(authorize_route(&builder, "GET", "/v1/package-caches/uv@1.0", None).is_ok());
        assert!(authorize_route(&readonly, "GET", "/v1/package-caches", None).is_ok());
        // Tenants and read_only may still read their own scoped audit log via GET /v1/audit.
        assert!(authorize_route(&tenant, "GET", "/v1/audit", None).is_ok());
        assert!(authorize_route(&readonly, "GET", "/v1/audit", None).is_ok());

        // Worker-internal data-rpc and template-blob routes are strictly admin-only.
        let blob_path = format!("/v1/node/template-blobs/{}", "a".repeat(64));
        assert!(authorize_route(&admin, "GET", &blob_path, None).is_ok());
        assert!(authorize_route(&tenant, "GET", &blob_path, None).is_err());
        assert!(authorize_route(&builder, "GET", &blob_path, None).is_err());
        assert!(authorize_route(&readonly, "GET", &blob_path, None).is_err());
        assert!(authorize_route(&admin, "POST", "/v1/node/data-rpc/rpc-1/complete", None).is_ok());
        assert!(
            authorize_route(&tenant, "POST", "/v1/node/data-rpc/rpc-1/complete", None).is_err()
        );
        assert!(authorize_route(&readonly, "GET", "/v1/node/data-rpc/rpc-1/upload", None).is_err());
    }
}
