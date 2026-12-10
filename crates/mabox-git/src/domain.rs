//! Pure Sans-I/O domain types for `mabox-git` (RFC-0003 & RFC-0004 §7).
//!
//! Embeds the 4 lightweight RFC-0004 §7 extension slots without premature
//! over-abstraction:
//! 1. [`StagedEffect`] — tagged enum (`GitPatch`, extensible to other domains)
//! 2. [`Grant`] — `Principal ∩ Ceiling ∩ Capabilities ∩ TTL` with monotonic attenuation
//! 3. [`Intent`] & [`Attempt`] — first-class entities independent of Git branch names
//! 4. Domain-agnostic `ExecutableTrajectory` (defined in [`crate::trajectory`])

use std::collections::BTreeMap;
use std::fmt;

pub use mabox_protocol::attestation::{
    ATTESTATION_ALGORITHM_ED25519, ATTESTATION_SCHEMA_VERSION, AttestationKeySet, AttestationKind,
    AttestationPublicKey as ProtocolAttestationPublicKey, AttestationVerificationError,
    ExecutionAttestationPayload, SignedExecutionAttestation, canonical_json_value_bytes,
    decode_base64_standard, encode_base64_standard,
};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Pure domain validation or state-transition error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DomainError {
    InvalidInput(String),
    GrantExpired,
    GrantEscalation(String),
    InvalidTransition { from: String, to: String },
    ConflictedChange(String),
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => write!(f, "invalid domain input: {msg}"),
            Self::GrantExpired => write!(f, "grant TTL has expired (zero standing privileges)"),
            Self::GrantEscalation(msg) => write!(f, "grant attenuation rejected: {msg}"),
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid change transition from {from} to {to}")
            }
            Self::ConflictedChange(id) => {
                write!(f, "change {id} has unresolved conflicts (fail-closed)")
            }
        }
    }
}

impl std::error::Error for DomainError {}

/// Computes lowercase hex SHA-256 of arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Deterministically derives a canonical UUIDv5-like identifier string from
/// a namespace and seed bytes (pure, Sans-I/O, zero randomness required).
#[must_use]
pub fn deterministic_uuid(namespace: &str, seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update(b":");
    hasher.update(seed.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-5{:01x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0],
        digest[1],
        digest[2],
        digest[3],
        digest[4],
        digest[5],
        digest[6] & 0x0f,
        digest[7],
        (digest[8] & 0x3f) | 0x80,
        digest[9],
        digest[10],
        digest[11],
        digest[12],
        digest[13],
        digest[14],
        digest[15],
    )
}

/// Validates a GitHub `owner/repo` slug fail-closed.
///
/// # Errors
///
/// Returns [`DomainError::InvalidInput`] if `owner` or `repo` contains invalid
/// path characters, traversal sequences, or whitespace.
pub fn parse_repo_slug(slug: &str) -> Result<(String, String), DomainError> {
    let trimmed = slug
        .trim()
        .trim_start_matches("https://github.com/")
        .trim_start_matches("http://github.com/")
        .trim_start_matches("github.com/")
        .trim_end_matches(".git")
        .trim_matches('/');
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(DomainError::InvalidInput(format!(
            "expected <owner>/<repo>, got {slug:?}"
        )));
    };
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return Err(DomainError::InvalidInput(format!(
            "invalid repository slug {slug:?}"
        )));
    }
    let valid_segment = |s: &str| {
        s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_segment(owner) || !valid_segment(repo) {
        return Err(DomainError::InvalidInput(format!(
            "repository slug contains disallowed characters: {slug:?}"
        )));
    }
    Ok((owner.to_owned(), repo.to_owned()))
}

// ============================================================================
// RFC-0004 §7 Slot 1: Tagged `StagedEffect` enum
// ============================================================================

/// Immutable staged side effect produced by an [`Attempt`] before commit/merge.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StagedEffect {
    /// Clean source code patch staged for a Git repository.
    GitPatch {
        repo_id: String,
        base_commit_sha: String,
        head_commit_sha: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        patch_cas_ref: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        files_changed: Vec<String>,
    },
    /// Domain-agnostic extension point for future non-code Layer 3 adapters.
    Generic {
        domain: String,
        action: String,
        payload_cas_ref: String,
    },
}

// ============================================================================
// RFC-0004 §7 Slot 2: Independent `Grant` (`Principal ∩ Ceiling ∩ Caps ∩ TTL`)
// ============================================================================

/// First-class actor identity (`Human` or `Agent`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Principal {
    Human {
        subject: String,
        tenant: String,
    },
    Agent {
        harness: String,
        model: String,
        version: String,
        owner_subject: String,
    },
}

/// Ordered capability lattice (`Deny < Read < StageWrite < DirectWrite`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityLevel {
    #[default]
    Deny = 0,
    Read = 1,
    StageWrite = 2,
    DirectWrite = 3,
}

/// Delegated capability lease enforcing:
/// 1. Delegation != inheritance (`effective = min(ceiling, capability)`)
/// 2. Zero standing privileges (`now_ms >= issued_at_ms + ttl_ms => Deny`)
/// 3. Monotonic child attenuation (`Child_Grant ⊆ Parent_Grant`)
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub grant_id: String,
    pub principal: Principal,
    pub ceiling: CapabilityLevel,
    pub capabilities: BTreeMap<String, CapabilityLevel>,
    pub issued_at_ms: u64,
    pub ttl_ms: u64,
}

impl Grant {
    /// Returns the expiration timestamp (saturating).
    #[must_use]
    pub const fn expires_at_ms(&self) -> u64 {
        self.issued_at_ms.saturating_add(self.ttl_ms)
    }

    /// Returns whether this grant is still valid at `now_ms`.
    #[must_use]
    pub const fn is_active_at(&self, now_ms: u64) -> bool {
        self.ttl_ms > 0 && now_ms >= self.issued_at_ms && now_ms < self.expires_at_ms()
    }

    /// Computes effective capability for `scope` as `Principal ∩ Ceiling ∩ Capabilities ∩ TTL`.
    #[must_use]
    pub fn effective_capability(&self, scope: &str, now_ms: u64) -> CapabilityLevel {
        if !self.is_active_at(now_ms) {
            return CapabilityLevel::Deny;
        }
        let granted = self
            .capabilities
            .get(scope)
            .copied()
            .unwrap_or(CapabilityLevel::Deny);
        self.ceiling.min(granted)
    }

    /// Enforces that this grant is active at `now_ms` and authorizes at least
    /// `required` capability on `scope` (fail-closed).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::GrantExpired`] if expired or
    /// [`DomainError::GrantEscalation`] if effective capability is below `required`.
    pub fn require_capability(
        &self,
        scope: &str,
        required: CapabilityLevel,
        now_ms: u64,
    ) -> Result<(), DomainError> {
        if !self.is_active_at(now_ms) {
            return Err(DomainError::GrantExpired);
        }
        let eff = self.effective_capability(scope, now_ms);
        if eff < required {
            return Err(DomainError::GrantEscalation(format!(
                "grant {} has {:?} on scope {scope:?}, requires {:?}",
                self.grant_id, eff, required
            )));
        }
        Ok(())
    }

    /// Enforces that this grant belongs to a [`Principal::Human`] and satisfies
    /// `required` capability on `scope` at `now_ms` (fail-closed).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::GrantExpired`] if expired or
    /// [`DomainError::GrantEscalation`] if the principal is not Human or lacks capability.
    pub fn require_human_capability(
        &self,
        scope: &str,
        required: CapabilityLevel,
        now_ms: u64,
    ) -> Result<&str, DomainError> {
        self.require_capability(scope, required, now_ms)?;
        match &self.principal {
            Principal::Human { subject, .. } => Ok(subject.as_str()),
            Principal::Agent { harness, .. } => Err(DomainError::GrantEscalation(format!(
                "scope {scope:?} requires a Human principal; Agent principal ({harness}) denied"
            ))),
        }
    }

    /// Returns remaining milliseconds before this grant expires at `now_ms`.
    #[must_use]
    pub const fn remaining_ttl_ms(&self, now_ms: u64) -> u64 {
        if self.is_active_at(now_ms) {
            self.expires_at_ms().saturating_sub(now_ms)
        } else {
            0
        }
    }

    /// Computes effective capability map across all declared scopes at `now_ms`.
    #[must_use]
    pub fn effective_capabilities(&self, now_ms: u64) -> BTreeMap<String, CapabilityLevel> {
        self.capabilities
            .keys()
            .map(|scope| (scope.clone(), self.effective_capability(scope, now_ms)))
            .collect()
    }

    /// Derives a child grant enforcing strict monotonic attenuation:
    /// `child.ceiling <= parent.ceiling`, every child capability `<=` parent effective
    /// capability, and child expiry `<=` parent expiry.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::GrantExpired`] if parent is expired or
    /// [`DomainError::GrantEscalation`] if the child attempts to expand scope,
    /// capability level, or TTL beyond the parent grant.
    pub fn attenuate(
        &self,
        child_grant_id: String,
        child_principal: Principal,
        child_ceiling: CapabilityLevel,
        child_capabilities: BTreeMap<String, CapabilityLevel>,
        child_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<Self, DomainError> {
        if !self.is_active_at(now_ms) {
            return Err(DomainError::GrantExpired);
        }
        if child_ceiling > self.ceiling {
            return Err(DomainError::GrantEscalation(format!(
                "child ceiling {child_ceiling:?} exceeds parent ceiling {:?}",
                self.ceiling
            )));
        }
        let parent_exp = self.expires_at_ms();
        let child_exp = now_ms.saturating_add(child_ttl_ms);
        if child_ttl_ms == 0 || child_exp > parent_exp {
            return Err(DomainError::GrantEscalation(
                "child grant TTL exceeds parent grant expiration".to_owned(),
            ));
        }
        let mut bounded = BTreeMap::new();
        for (scope, req_level) in child_capabilities {
            let parent_eff = self.effective_capability(&scope, now_ms);
            if req_level > parent_eff {
                return Err(DomainError::GrantEscalation(format!(
                    "scope {scope:?} requested {req_level:?} > parent effective {parent_eff:?}"
                )));
            }
            bounded.insert(scope, req_level.min(child_ceiling));
        }
        Ok(Self {
            grant_id: child_grant_id,
            principal: child_principal,
            ceiling: child_ceiling,
            capabilities: bounded,
            issued_at_ms: now_ms,
            ttl_ms: child_ttl_ms,
        })
    }
}

// ============================================================================
// RFC-0004 §7 Slot 3: `Intent` & `Attempt` independent of Git branch names
// ============================================================================

/// Structured work intent (e.g. a GitHub Issue or verification task).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Intent {
    pub intent_id: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_intent_id: Option<String>,
    pub external_ref: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifiers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_checkpoint_id: Option<String>,
    pub owner: String,
    pub budget_max_attempts: u32,
    pub created_at_ms: u64,
}

/// Active agent claim lease on an [`Intent`] (RFC-0004).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IntentClaim {
    pub intent_id: String,
    pub claimant: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub claimed_at_ms: u64,
    pub lease_expires_at_ms: u64,
}

impl IntentClaim {
    /// Returns whether the claim lease is still active at `now_ms`.
    #[must_use]
    pub const fn is_active_at(&self, now_ms: u64) -> bool {
        now_ms < self.lease_expires_at_ms
    }
}

/// Explicit lifecycle phase for an [`Attempt`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    Pending,
    Running,
    Verified,
    Failed,
    Selected,
    Abandoned,
}

impl AttemptStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Selected => "selected",
            Self::Abandoned => "abandoned",
        }
    }

    /// Parses a persisted attempt status string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] for unknown statuses.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "pending" => Ok(Self::Pending),
            "running" => Ok(Self::Running),
            "verified" => Ok(Self::Verified),
            "failed" => Ok(Self::Failed),
            "selected" => Ok(Self::Selected),
            "abandoned" => Ok(Self::Abandoned),
            other => Err(DomainError::InvalidInput(format!(
                "unknown attempt status {other:?}"
            ))),
        }
    }
}

/// Cryptographically signed execution receipt returned by `mabox` (`#125`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExecutionAttestation {
    pub attestation_id: String,
    pub key_id: String,
    pub algorithm: String,
    pub template_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_checkpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_checkpoint: Option<String>,
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    pub exit_code: i32,
    pub signature_hex: String,
    pub issued_at_ms: u64,
    /// Full canonical [`mabox_protocol::SignedExecutionAttestation`] envelope
    /// returned by `mabox-control` / `mabox-node` for offline Ed25519 verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_envelope: Option<SignedExecutionAttestation>,
}

/// Cryptographically verifies a [`SignedExecutionAttestation`] against a 32-byte
/// Ed25519 public key using canonical JSON bytes (`mabox-protocol::attestation`)
/// and `ring::signature::ED25519`.
///
/// # Errors
///
/// Returns [`AttestationVerificationError`] on schema/algorithm mismatch,
/// payload hash tamper, bad base64 encoding, or invalid Ed25519 signature.
pub fn verify_signed_attestation_ed25519(
    envelope: &SignedExecutionAttestation,
    public_key_bytes: &[u8],
) -> Result<(), AttestationVerificationError> {
    if envelope.payload.schema_version != ATTESTATION_SCHEMA_VERSION {
        return Err(AttestationVerificationError::UnsupportedSchemaVersion(
            envelope.payload.schema_version,
        ));
    }
    if envelope.algorithm != ATTESTATION_ALGORITHM_ED25519 {
        return Err(AttestationVerificationError::UnsupportedAlgorithm(
            envelope.algorithm.clone(),
        ));
    }
    if public_key_bytes.len() != 32 {
        return Err(AttestationVerificationError::InvalidPublicKeyEncoding(
            format!(
                "expected 32-byte Ed25519 public key, got {} bytes",
                public_key_bytes.len()
            ),
        ));
    }
    let canonical_bytes = envelope
        .payload
        .canonical_json_bytes()
        .map_err(|e| AttestationVerificationError::CanonicalizationFailed(e.to_string()))?;
    let actual_sha256 = sha256_hex(&canonical_bytes);
    if !actual_sha256.eq_ignore_ascii_case(&envelope.payload_sha256) {
        return Err(AttestationVerificationError::PayloadHashMismatch {
            expected: envelope.payload_sha256.clone(),
            actual: actual_sha256,
        });
    }
    let sig_bytes = decode_base64_standard(&envelope.signature_base64)
        .map_err(AttestationVerificationError::InvalidSignatureEncoding)?;
    let verifier = UnparsedPublicKey::new(&ED25519, public_key_bytes);
    verifier
        .verify(&canonical_bytes, &sig_bytes)
        .map_err(|_| AttestationVerificationError::InvalidSignature)
}

/// Decodes a lowercase/uppercase hex string into raw bytes.
#[must_use]
pub fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// One speculative sandbox execution attempt for an [`Intent`].
///
/// Git branch names are optional projections (`projected_git_ref`); the
/// attempt's identity (`attempt_id`) is completely decoupled from branch names.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Attempt {
    pub attempt_id: String,
    pub intent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_attempt_id: Option<String>,
    pub grant_id: String,
    pub harness_ref: String,
    pub base_template_id: String,
    pub sandbox_id: String,
    pub head_commit_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_effects: Vec<StagedEffect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_git_ref: Option<String>,
    pub status: AttemptStatus,
    pub created_at_ms: u64,
}

// ============================================================================
// RFC-0003 Forge Records (`github_mirrors`, `git_refs`, `changes`, `change_bindings`)
// ============================================================================

/// Synchronization direction for a GitHub shadow mirror.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MirrorSyncMode {
    #[default]
    Bidirectional,
    PullOnly,
}

impl MirrorSyncMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bidirectional => "bidirectional",
            Self::PullOnly => "pull_only",
        }
    }

    /// Parses a mirror sync mode string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] for unknown values.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bidirectional" => Ok(Self::Bidirectional),
            "pull_only" | "pull-only" => Ok(Self::PullOnly),
            other => Err(DomainError::InvalidInput(format!(
                "invalid mirror sync mode {other:?} (expected bidirectional or pull_only)"
            ))),
        }
    }
}

/// Registered GitHub repository mirror paired with a Living Repo Golden Snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitHubMirror {
    pub repo_id: String,
    pub owner: String,
    pub repo: String,
    pub default_branch: String,
    pub sync_mode: MirrorSyncMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_main_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_main_template_id: Option<String>,
    pub last_synced_at_ms: u64,
    pub created_at_ms: u64,
}

/// Per-ref compare-and-swap pointer (RFC-0003 §9.1 `git_refs`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitRefRecord {
    pub repo_id: String,
    pub ref_name: String,
    pub oid: String,
    pub version: u64,
}

/// Immutable pack/WAL entry (RFC-0003 §9.1 `git_wal`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitWalEntry {
    pub repo_id: String,
    pub seq: u64,
    pub pack_cas_ref: String,
    pub ref_ops_json: String,
    pub created_at_ms: u64,
}

/// Multi-Pack Index (MIDX) entry mapping a Git object OID to its exact byte
/// span `[entry_offset .. entry_offset + entry_len)` inside an immutable
/// `mabox-storage` pack blob for O(1) `Range-GET` reads & zero-decompress
/// packfile entry splicing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GitObjectIndexEntry {
    pub repo_id: String,
    pub oid: String,
    pub pack_cas_ref: String,
    pub entry_offset: u64,
    pub entry_len: u64,
    pub object_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_base_oid: Option<String>,
    pub cohort: String,
}

/// First-class JJ-style conflict status on a change (fail-closed merge gate).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictState {
    #[default]
    Clean,
    Conflicted,
}

impl ConflictState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Conflicted => "conflicted",
        }
    }

    /// Parses a persisted conflict state string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] on unknown strings.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "clean" => Ok(Self::Clean),
            "conflicted" => Ok(Self::Conflicted),
            other => Err(DomainError::InvalidInput(format!(
                "unknown conflict_state {other:?}"
            ))),
        }
    }
}

/// Explicit FSM status for a `Change` / Verifiable Proposal (RFC-0003 §9.1).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeStatus {
    #[default]
    Draft,
    Verifying,
    Ready,
    Queued,
    Merged,
    Abandoned,
}

impl ChangeStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Verifying => "verifying",
            Self::Ready => "ready",
            Self::Queued => "queued",
            Self::Merged => "merged",
            Self::Abandoned => "abandoned",
        }
    }

    /// Parses a persisted change status string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] on unknown values.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw {
            "draft" => Ok(Self::Draft),
            "verifying" => Ok(Self::Verifying),
            "ready" => Ok(Self::Ready),
            "queued" => Ok(Self::Queued),
            "merged" => Ok(Self::Merged),
            "abandoned" => Ok(Self::Abandoned),
            other => Err(DomainError::InvalidInput(format!(
                "unknown change status {other:?}"
            ))),
        }
    }

    /// Pure FSM transition guard for a Verifiable Proposal.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Draft | Self::Verifying | Self::Abandoned)
                | (
                    Self::Verifying,
                    Self::Verifying | Self::Ready | Self::Draft | Self::Abandoned
                )
                | (
                    Self::Ready,
                    Self::Ready | Self::Verifying | Self::Queued | Self::Merged | Self::Abandoned
                )
                | (
                    Self::Queued,
                    Self::Verifying | Self::Ready | Self::Merged | Self::Abandoned
                )
        )
    }
}

/// Immutable Change-ID record (RFC-0003 §9.1 `changes`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub change_id: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_change_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    pub head_commit_sha: String,
    pub base_commit_sha: String,
    pub conflict_state: ConflictState,
    pub status: ChangeStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_effects: Vec<StagedEffect>,
    pub updated_at_ms: u64,
}

impl ChangeRecord {
    /// Transitions this change's status fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::ConflictedChange`] if trying to mark `Ready`, `Queued`,
    /// or `Merged` while `conflict_state == Conflicted`, or
    /// [`DomainError::InvalidTransition`] if the transition is disallowed.
    pub fn transition(&mut self, next: ChangeStatus, now_ms: u64) -> Result<(), DomainError> {
        if !self.status.can_transition_to(next) {
            return Err(DomainError::InvalidTransition {
                from: self.status.as_str().to_owned(),
                to: next.as_str().to_owned(),
            });
        }
        if matches!(
            next,
            ChangeStatus::Ready | ChangeStatus::Queued | ChangeStatus::Merged
        ) && self.conflict_state == ConflictState::Conflicted
        {
            return Err(DomainError::ConflictedChange(self.change_id.clone()));
        }
        self.status = next;
        self.updated_at_ms = now_ms;
        Ok(())
    }
}

/// Execution binding attaching `(change_id, commit_sha)` to its warm template,
/// live sandbox, verified checkpoint, Scale-to-Zero preview, and signed attestation
/// (RFC-0003 §9.1 `change_bindings`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChangeBinding {
    pub change_id: String,
    pub commit_sha: String,
    pub base_template_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_service_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_revision_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_sig: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
    pub updated_at_ms: u64,
}

/// Persisted trajectory metadata row (RFC-0003 §9.1 `trajectories`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryRecord {
    pub trace_id: String,
    pub change_id: String,
    pub base_template_cas: String,
    pub harness_ref: String,
    pub blob_cas_ref: String,
    pub attempts_summary_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_diff_cas_ref: Option<String>,
    pub training_opt_in: bool,
    pub created_at_ms: u64,
}

// ============================================================================
// RFC-0004 Headless Agent-First Protocol Types (Verify, Review, Decision, Guard)
// ============================================================================

/// Structured independent cross-verification verdict attached to a [`ChangeRecord`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerificationVerdict {
    pub verdict_id: String,
    pub change_id: String,
    pub verifier_agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_checkpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_git_ref: Option<String>,
    pub verify_cmd: String,
    pub exit_code: i32,
    pub passed: bool,
    pub attestation_key_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation: Option<ExecutionAttestation>,
    pub output_summary: String,
    pub created_at_ms: u64,
}

/// Review decision kind recorded on a [`ChangeRecord`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    Approve,
    RequestChanges,
    Comment,
    Reject,
}

impl ReviewDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::RequestChanges => "request_changes",
            Self::Comment => "comment",
            Self::Reject => "reject",
        }
    }

    /// Parses a persisted review decision string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] for unknown decisions.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "approve" | "approved" => Ok(Self::Approve),
            "request_changes" | "changes_requested" => Ok(Self::RequestChanges),
            "comment" => Ok(Self::Comment),
            "reject" | "rejected" => Ok(Self::Reject),
            other => Err(DomainError::InvalidInput(format!(
                "unknown review decision {other:?} (expected approve | request_changes | comment | reject)"
            ))),
        }
    }
}

/// Structured critique/approval review persisted for a [`ChangeRecord`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChangeReview {
    pub review_id: String,
    pub change_id: String,
    pub reviewer: String,
    pub decision: ReviewDecision,
    pub comment: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takeover_acp_diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    pub created_at_ms: u64,
}

/// Explicit lifecycle state of a [`DecisionRecord`] (`NeedsDecision`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    #[default]
    Open,
    Resolved,
    Cancelled,
}

impl DecisionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses a persisted decision status string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidInput`] for unknown statuses.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "resolved" => Ok(Self::Resolved),
            "cancelled" | "canceled" => Ok(Self::Cancelled),
            other => Err(DomainError::InvalidInput(format!(
                "unknown decision status {other:?}"
            ))),
        }
    }
}

/// Machine-readable escalation gate (`NeedsDecision`, RFC-0004) requiring
/// explicit Human resolution before an autonomous commit/deploy proceeds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub decision_id: String,
    pub repo_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_id: Option<String>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repro_checkpoint_id: Option<String>,
    pub status: DecisionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_option: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_note: Option<String>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_ms: Option<u64>,
}

/// Declarative per-repository `CommitGuard` policy evaluated fail-closed on
/// `POST /v1/changes/{id}/merge` and `POST /v1/changes/{id}/deploy`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct CommitGuardPolicy {
    pub repo_id: String,
    #[serde(default)]
    pub require_verified_attestation: bool,
    #[serde(default)]
    pub require_cross_verify: bool,
    #[serde(default)]
    pub require_human_approval: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub require_prod_deploy_quorum: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Target action evaluated by [`evaluate_commit_guard`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitGuardAction {
    Merge,
    Deploy { prod: bool },
}

/// Pure Sans-I/O violation returned when a [`CommitGuardPolicy`] or open
/// [`DecisionRecord`] blocks autonomous commit/deploy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitGuardViolation {
    /// An already-open [`DecisionRecord`] blocks this change/intent.
    ExistingOpenDecision(Box<DecisionRecord>),
    /// A policy rule fired and requires creating/resolving a `NeedsDecision` gate.
    GuardTriggered { guard_id: String, reason: String },
}

/// Pure Sans-I/O `CommitGuard` evaluator.
///
/// Low-risk verified changes pass autonomously (`Ok(())`); open decisions or
/// high-risk policy triggers return `Err(CommitGuardViolation)` fail-closed
/// unless an authorized Human resolved the corresponding guard with `"approve"`.
///
/// # Errors
///
/// Returns [`CommitGuardViolation`] when an open decision or guard rule blocks execution.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn evaluate_commit_guard(
    action: CommitGuardAction,
    policy: Option<&CommitGuardPolicy>,
    change: &ChangeRecord,
    binding: Option<&ChangeBinding>,
    verifications: &[VerificationVerdict],
    reviews: &[ChangeReview],
    decisions: &[DecisionRecord],
) -> Result<(), CommitGuardViolation> {
    // 1. Any currently open NeedsDecision linked to this change or intent blocks immediately.
    if let Some(open) = decisions.iter().find(|d| {
        d.status == DecisionStatus::Open
            && (d.change_id.as_deref() == Some(change.change_id.as_str())
                || (change.intent_id.is_some() && d.intent_id == change.intent_id))
    }) {
        return Err(CommitGuardViolation::ExistingOpenDecision(Box::new(
            open.clone(),
        )));
    }

    // 2. Any explicitly rejected NeedsDecision on this change blocks fail-closed.
    if let Some(rejected) = decisions.iter().find(|d| {
        d.status == DecisionStatus::Resolved
            && d.change_id.as_deref() == Some(change.change_id.as_str())
            && d.selected_option
                .as_deref()
                .is_some_and(|opt| opt.eq_ignore_ascii_case("reject"))
    }) {
        return Err(CommitGuardViolation::GuardTriggered {
            guard_id: rejected
                .guard_id
                .clone()
                .unwrap_or_else(|| "decision_rejected".to_owned()),
            reason: format!(
                "decision {} was resolved with \"reject\" by {}",
                rejected.decision_id,
                rejected.resolved_by.as_deref().unwrap_or("human")
            ),
        });
    }

    let Some(policy) = policy else {
        return Ok(());
    };

    let is_guard_approved = |guard_id: &str| {
        decisions.iter().any(|d| {
            d.status == DecisionStatus::Resolved
                && d.change_id.as_deref() == Some(change.change_id.as_str())
                && d.guard_id.as_deref() == Some(guard_id)
                && d.selected_option
                    .as_deref()
                    .is_some_and(|opt| opt.eq_ignore_ascii_case("approve"))
        })
    };

    // 3. Required verified ExecutionAttestation.
    if policy.require_verified_attestation && !is_guard_approved("require_verified_attestation") {
        let has_verified_att = binding
            .and_then(|b| b.attestation.as_ref())
            .is_some_and(|a| a.exit_code == 0 && !a.signature_hex.trim().is_empty())
            || verifications
                .iter()
                .any(|v| v.passed && v.attestation_key_verified);
        if !has_verified_att {
            return Err(CommitGuardViolation::GuardTriggered {
                guard_id: "require_verified_attestation".to_owned(),
                reason: format!(
                    "change {} lacks a verified passing ExecutionAttestation",
                    change.change_id
                ),
            });
        }
    }

    // 4. Required independent cross-verification.
    if policy.require_cross_verify && !is_guard_approved("require_cross_verify") {
        let has_cross_verify = verifications.iter().any(|v| v.passed);
        if !has_cross_verify {
            return Err(CommitGuardViolation::GuardTriggered {
                guard_id: "require_cross_verify".to_owned(),
                reason: format!(
                    "change {} requires an independent passing cross-verification (/v1/changes/{}/verify)",
                    change.change_id, change.change_id
                ),
            });
        }
    }

    // 5. Protected paths check (applies to merge & prod deploy).
    if !policy.protected_paths.is_empty() && !is_guard_approved("protected_paths") {
        let mut matched: Vec<String> = Vec::new();
        for effect in &change.staged_effects {
            if let StagedEffect::GitPatch { files_changed, .. } = effect {
                for file in files_changed {
                    let norm_file = file.trim_matches('/');
                    if policy.protected_paths.iter().any(|pat| {
                        let norm_pat = pat.trim_matches('/');
                        !norm_pat.is_empty()
                            && (norm_file == norm_pat
                                || norm_file.starts_with(&format!("{norm_pat}/")))
                    }) && !matched.iter().any(|m| m == norm_file)
                    {
                        matched.push(norm_file.to_owned());
                    }
                }
            }
        }
        if !matched.is_empty() {
            return Err(CommitGuardViolation::GuardTriggered {
                guard_id: "protected_paths".to_owned(),
                reason: format!(
                    "change {} modifies protected path(s): {}",
                    change.change_id,
                    matched.join(", ")
                ),
            });
        }
    }

    // 6. Required Human approval review.
    if policy.require_human_approval && !is_guard_approved("require_human_approval") {
        let approved = reviews
            .iter()
            .any(|r| r.decision == ReviewDecision::Approve);
        if !approved {
            return Err(CommitGuardViolation::GuardTriggered {
                guard_id: "require_human_approval".to_owned(),
                reason: format!(
                    "change {} requires an explicit approval review before {:?}",
                    change.change_id, action
                ),
            });
        }
    }

    // 7. Production deploy quorum gate.
    if matches!(action, CommitGuardAction::Deploy { prod: true })
        && policy.require_prod_deploy_quorum
        && !is_guard_approved("prod_deploy_quorum")
    {
        return Err(CommitGuardViolation::GuardTriggered {
            guard_id: "prod_deploy_quorum".to_owned(),
            reason: format!(
                "production deploy of change {} requires explicit Human quorum approval",
                change.change_id
            ),
        });
    }

    Ok(())
}
