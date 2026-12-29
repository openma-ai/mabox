//! Pure Sans-I/O policy, authorization, and attach/teardown state machine for
//! shared host-managed read-only package-manager cache layers (Issue #106,
//! `INV-SEC10` / `INV-L32`).
//!
//! Mirrors `formal/ilvm/package_cache_layer.ilvm`:
//! - `PublicImmutable` cache layers are content-addressed (mandatory 64-hex
//!   SHA-256 digest), verified before attach, and strictly immutable beneath
//!   per-sandbox private writable overlay `upperdir`s.
//! - `TenantPrivate` cache layers are strictly confined to `owner_tenant` and
//!   fail closed against cross-tenant listing, resolution, mutation, or attach.
//! - Mount paths stay strictly outside `/workspace`, `/run/mabox-vaults`, and
//!   `/.mabox/harness`, and never overlap each other.
//! - Explicit ecosystem environment wiring (`UV_CACHE_DIR`, `PIP_CACHE_DIR`,
//!   `PNPM_STORE_DIR`, `npm_config_store_dir`, `npm_config_cache`,
//!   `CARGO_HOME`, `GOMODCACHE`) merges without overwriting user-supplied env.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Default guest mount root for read-only package cache overlays.
pub const DEFAULT_PACKAGE_CACHE_ROOT: &str = "/.mabox/pkg-cache";
/// Maximum number of package cache layers attached to a single sandbox.
pub const MAX_PACKAGE_CACHES_PER_SANDBOX: usize = 8;
/// Maximum number of custom `env_defaults` entries per package cache manifest.
pub const MAX_PACKAGE_CACHE_ENV_ENTRIES: usize = 32;

/// Package-manager ecosystem defining canonical default mount path and
/// explicit environment-variable wiring (zero silent heuristics).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageCacheEcosystem {
    Uv,
    Pip,
    Pnpm,
    Npm,
    Cargo,
    Go,
    Custom,
}

impl PackageCacheEcosystem {
    /// Returns the canonical lowercase identifier for this ecosystem.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uv => "uv",
            Self::Pip => "pip",
            Self::Pnpm => "pnpm",
            Self::Npm => "npm",
            Self::Cargo => "cargo",
            Self::Go => "go",
            Self::Custom => "custom",
        }
    }

    /// Returns the canonical guest mountpoint outside `/workspace`.
    #[must_use]
    pub const fn default_mount_path(self) -> &'static str {
        match self {
            Self::Uv => "/.mabox/pkg-cache/uv",
            Self::Pip => "/.mabox/pkg-cache/pip",
            Self::Pnpm => "/.mabox/pkg-cache/pnpm",
            Self::Npm => "/.mabox/pkg-cache/npm",
            Self::Cargo => "/.mabox/pkg-cache/cargo",
            Self::Go => "/.mabox/pkg-cache/go",
            Self::Custom => "/.mabox/pkg-cache/custom",
        }
    }

    /// Returns explicit canonical package-manager cache environment variables
    /// wired to `mount_path`. `Custom` returns an empty map so callers declare
    /// exact env wiring explicitly without silent heuristics.
    #[must_use]
    pub fn default_env_entries(self, mount_path: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        match self {
            Self::Uv => {
                out.insert("UV_CACHE_DIR".to_owned(), mount_path.to_owned());
            }
            Self::Pip => {
                out.insert("PIP_CACHE_DIR".to_owned(), mount_path.to_owned());
            }
            Self::Pnpm => {
                out.insert("PNPM_STORE_DIR".to_owned(), mount_path.to_owned());
                out.insert("npm_config_store_dir".to_owned(), mount_path.to_owned());
            }
            Self::Npm => {
                out.insert("npm_config_cache".to_owned(), mount_path.to_owned());
            }
            Self::Cargo => {
                out.insert("CARGO_HOME".to_owned(), mount_path.to_owned());
            }
            Self::Go => {
                out.insert("GOMODCACHE".to_owned(), mount_path.to_owned());
            }
            Self::Custom => {}
        }
        out
    }
}

/// Multi-tenant visibility and isolation scope of a package cache layer.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PackageCacheScope {
    /// Content-addressed (mandatory SHA-256), immutable public registry cache
    /// shareable read-only across tenants beneath per-sandbox private overlays.
    PublicImmutable,
    /// Strictly tenant-scoped private/internal registry cache (`owner_tenant`),
    /// never listed, resolved, mutated, or mounted by any other tenant.
    TenantPrivate { owner_tenant: String },
}

impl PackageCacheScope {
    /// Returns `true` when this layer is a shared public immutable cache.
    #[must_use]
    pub const fn is_public_immutable(&self) -> bool {
        matches!(self, Self::PublicImmutable)
    }

    /// Returns the owning tenant slug for `TenantPrivate`, or `None` for
    /// `PublicImmutable`.
    #[must_use]
    pub fn owner_tenant(&self) -> Option<&str> {
        match self {
            Self::PublicImmutable => None,
            Self::TenantPrivate { owner_tenant } => Some(owner_tenant.as_str()),
        }
    }
}

/// Fail-closed validation, authorization, and state-transition errors for
/// package cache layers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PackageCacheError {
    EmptyTenantOwner,
    DigestRequiredForPublicImmutable,
    InvalidSha256Digest,
    CrossTenantAccessDenied,
    InvalidMountPath,
    OverlappingMountPath,
    TooManyCacheLayers,
    InvalidTransition,
}

impl fmt::Display for PackageCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyTenantOwner => {
                f.write_str("tenant_private package cache must specify non-empty owner_tenant")
            }
            Self::DigestRequiredForPublicImmutable => f.write_str(
                "public_immutable package cache requires a 64-hex SHA-256 content digest",
            ),
            Self::InvalidSha256Digest => {
                f.write_str("package cache sha256 digest must be exactly 64 ASCII hex digits")
            }
            Self::CrossTenantAccessDenied => {
                f.write_str("cross-tenant access to tenant_private package cache denied")
            }
            Self::InvalidMountPath => f.write_str(
                "package cache mount_path must be a normalized absolute path outside /workspace, /run/mabox-vaults, and /.mabox/harness",
            ),
            Self::OverlappingMountPath => {
                f.write_str("package cache mount paths must not duplicate or overlap each other")
            }
            Self::TooManyCacheLayers => {
                f.write_str("sandbox exceeds maximum package cache layer limit")
            }
            Self::InvalidTransition => f.write_str("illegal package cache attach transition"),
        }
    }
}

impl std::error::Error for PackageCacheError {}

/// Returns `true` when `raw` is exactly 64 ASCII hexadecimal characters.
#[must_use]
pub fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates and normalizes an optional `sha256:`-prefixed 64-hex digest to
/// lowercase ASCII hex.
///
/// # Errors
///
/// Returns [`PackageCacheError::InvalidSha256Digest`] when malformed.
pub fn normalize_sha256_hex(raw: &str) -> Result<String, PackageCacheError> {
    let stripped = raw.trim();
    let hex = stripped.strip_prefix("sha256:").unwrap_or(stripped);
    if !is_valid_sha256_hex(hex) {
        return Err(PackageCacheError::InvalidSha256Digest);
    }
    Ok(hex.to_ascii_lowercase())
}

/// Authorizes attaching a package cache layer to a sandbox belonging to
/// `sandbox_tenant` (`INV-SEC10`, `MultiTenantIsolation`).
///
/// - `PublicImmutable` requires a valid 64-hex SHA-256 digest (`Some(hex)`).
/// - `TenantPrivate { owner_tenant }` strictly requires `owner_tenant` to be
///   non-empty AND `sandbox_tenant == Some(owner_tenant)` (even admins cannot
///   mount Tenant A's private cache into Tenant B's sandbox).
///
/// # Errors
///
/// Returns [`PackageCacheError`] fail-closed on any scope or digest violation.
pub fn authorize_package_cache_for_sandbox(
    scope: &PackageCacheScope,
    sandbox_tenant: Option<&str>,
    sha256: Option<&str>,
) -> Result<(), PackageCacheError> {
    match scope {
        PackageCacheScope::PublicImmutable => {
            let Some(raw) = sha256 else {
                return Err(PackageCacheError::DigestRequiredForPublicImmutable);
            };
            normalize_sha256_hex(raw)?;
            Ok(())
        }
        PackageCacheScope::TenantPrivate { owner_tenant } => {
            let owner = owner_tenant.trim();
            if owner.is_empty() {
                return Err(PackageCacheError::EmptyTenantOwner);
            }
            if let Some(raw) = sha256 {
                normalize_sha256_hex(raw)?;
            }
            if sandbox_tenant.map(str::trim) != Some(owner) {
                return Err(PackageCacheError::CrossTenantAccessDenied);
            }
            Ok(())
        }
    }
}

/// Returns `true` when `caller_tenant` (or an admin) may list or read a
/// catalog manifest with `scope` (`INV-SEC10`).
#[must_use]
pub fn authorize_package_cache_catalog_read(
    scope: &PackageCacheScope,
    caller_tenant: Option<&str>,
    is_admin: bool,
) -> bool {
    match scope {
        PackageCacheScope::PublicImmutable => true,
        PackageCacheScope::TenantPrivate { owner_tenant } => {
            let owner = owner_tenant.trim();
            !owner.is_empty() && (is_admin || caller_tenant.map(str::trim) == Some(owner))
        }
    }
}

/// Returns `true` when `caller_tenant` (or an admin) may register or delete a
/// catalog manifest with `scope` (`INV-SEC10`).
///
/// - Only cluster admins may publish or delete `PublicImmutable` cache layers.
/// - Tenant principals may publish or delete strictly their own `TenantPrivate`
///   layers (`owner_tenant == caller_tenant`).
#[must_use]
pub fn authorize_package_cache_catalog_write(
    scope: &PackageCacheScope,
    caller_tenant: Option<&str>,
    is_admin: bool,
) -> bool {
    match scope {
        PackageCacheScope::PublicImmutable => is_admin,
        PackageCacheScope::TenantPrivate { owner_tenant } => {
            let owner = owner_tenant.trim();
            !owner.is_empty() && (is_admin || caller_tenant.map(str::trim) == Some(owner))
        }
    }
}

/// Validates a package cache guest mount path fail-closed.
///
/// Must be a normalized non-root absolute path (`2..=256` bytes), contain no
/// traversal segments or boot-arg metacharacters (`:`, `,`, `=`, `"`), and
/// stay strictly outside `/workspace`, `/run/mabox-vaults`, and
/// `/.mabox/harness`.
///
/// # Errors
///
/// Returns [`PackageCacheError::InvalidMountPath`] when invalid.
pub fn validate_package_cache_mount_path(path: &str) -> Result<(), PackageCacheError> {
    if !path.starts_with('/') || path.len() > 256 || path.ends_with('/') {
        return Err(PackageCacheError::InvalidMountPath);
    }
    if path.bytes().any(|b| {
        b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b':' | b',' | b'=' | 0x22)
    }) {
        return Err(PackageCacheError::InvalidMountPath);
    }
    if path
        .split('/')
        .skip(1)
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(PackageCacheError::InvalidMountPath);
    }
    for reserved in ["/workspace", "/run/mabox-vaults", "/.mabox/harness"] {
        if path == reserved || path.starts_with(&format!("{reserved}/")) {
            return Err(PackageCacheError::InvalidMountPath);
        }
    }
    Ok(())
}

/// Validates a set of package cache mount paths attached to a single sandbox,
/// enforcing [`MAX_PACKAGE_CACHES_PER_SANDBOX`] and rejecting duplicate or
/// parent/child overlapping mountpoints.
///
/// # Errors
///
/// Returns [`PackageCacheError::TooManyCacheLayers`],
/// [`PackageCacheError::InvalidMountPath`], or
/// [`PackageCacheError::OverlappingMountPath`].
pub fn validate_package_cache_mount_set(paths: &[&str]) -> Result<(), PackageCacheError> {
    if paths.len() > MAX_PACKAGE_CACHES_PER_SANDBOX {
        return Err(PackageCacheError::TooManyCacheLayers);
    }
    for (i, &path) in paths.iter().enumerate() {
        validate_package_cache_mount_path(path)?;
        for &other in &paths[i + 1..] {
            if path == other
                || path.starts_with(&format!("{other}/"))
                || other.starts_with(&format!("{path}/"))
            {
                return Err(PackageCacheError::OverlappingMountPath);
            }
        }
    }
    Ok(())
}

/// Builds the full explicit environment variable map for a package cache layer
/// by combining `ecosystem`'s canonical variables with caller-declared
/// `extra_env_defaults`.
#[must_use]
pub fn build_package_cache_env(
    ecosystem: PackageCacheEcosystem,
    mount_path: &str,
    extra_env_defaults: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut out = ecosystem.default_env_entries(mount_path);
    for (key, value) in extra_env_defaults {
        out.insert(key.clone(), value.clone());
    }
    out
}

/// Merges package cache `env_defaults` into `target_env` without overwriting
/// any explicitly configured user/template environment variables.
pub fn apply_package_cache_env(
    env_defaults: &BTreeMap<String, String>,
    target_env: &mut BTreeMap<String, String>,
) {
    for (key, value) in env_defaults {
        target_env
            .entry(key.clone())
            .or_insert_with(|| value.clone());
    }
}

/// Attach lifecycle phase for one sandbox's package cache overlay mount.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub enum PackageCacheAttachPhase {
    #[default]
    Detached,
    Verifying,
    Attached,
    TearingDown,
}

/// Pure host-level state mirroring `formal/ilvm/package_cache_layer.ilvm`
/// across two sandboxes in distinct tenants (`t1 = 1`, `t2 = 2`) sharing one
/// `PublicImmutable` cache layer alongside a `TenantPrivate` layer owned by
/// `t1`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PackageCacheHostState {
    pub pub_lower_version: u64,
    pub pub_sha_verified: bool,
    pub pub_tampered: bool,
    pub priv_t1_owner: u64,
    pub priv_t1_lower_version: u64,
    pub s1_tenant: u64,
    pub s1_phase: PackageCacheAttachPhase,
    pub s1_pub_attached: bool,
    pub s1_priv_t1_attached: bool,
    pub s1_upper_dirty: bool,
    pub s2_tenant: u64,
    pub s2_phase: PackageCacheAttachPhase,
    pub s2_pub_attached: bool,
    pub s2_priv_t1_attached: bool,
    pub s2_upper_dirty: bool,
    pub s1_attach_gen: u64,
    pub s2_attach_gen: u64,
}

impl Default for PackageCacheHostState {
    fn default() -> Self {
        Self {
            pub_lower_version: 1,
            pub_sha_verified: false,
            pub_tampered: false,
            priv_t1_owner: 1,
            priv_t1_lower_version: 1,
            s1_tenant: 1,
            s1_phase: PackageCacheAttachPhase::Detached,
            s1_pub_attached: false,
            s1_priv_t1_attached: false,
            s1_upper_dirty: false,
            s2_tenant: 2,
            s2_phase: PackageCacheAttachPhase::Detached,
            s2_pub_attached: false,
            s2_priv_t1_attached: false,
            s2_upper_dirty: false,
            s1_attach_gen: 0,
            s2_attach_gen: 0,
        }
    }
}

/// Pure events accepted by [`PackageCacheAttachFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PackageCacheEvent {
    TamperUnverifiedPublicBlob,
    RestoreValidPublicBlob,
    VerifyPublicDigest,
    BeginAttach { sandbox: u8 },
    CompleteAttach { sandbox: u8, request_priv_t1: bool },
    AbortAttach { sandbox: u8 },
    WriteUncachedPackage { sandbox: u8 },
    BeginTeardown { sandbox: u8 },
    CompleteTeardown { sandbox: u8 },
}

/// Pure side-effect intents emitted by [`PackageCacheAttachFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PackageCacheEffect {
    DigestVerified,
    DigestMismatchRejected,
    CrossTenantPrivateRejected { sandbox: u8 },
    MountPrivateOverlay { sandbox: u8, with_priv_t1: bool },
    RecordUpperWrite { sandbox: u8 },
    UnmountAndDeleteUpper { sandbox: u8 },
}

/// Pure Sans-I/O state machine enforcing `INV-SEC10` and `INV-L32`.
#[derive(Clone, Copy, Debug, Default)]
pub struct PackageCacheAttachFsm;

impl PureStateMachine for PackageCacheAttachFsm {
    type State = PackageCacheHostState;
    type Event = PackageCacheEvent;
    type Effect = PackageCacheEffect;
    type Error = PackageCacheError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let outcome =
            |state: Self::State, effects: Vec<Self::Effect>| Ok(StepOutcome { state, effects });
        match *event {
            PackageCacheEvent::TamperUnverifiedPublicBlob => {
                if state.pub_sha_verified || state.pub_tampered {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.pub_tampered = true;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::RestoreValidPublicBlob => {
                if !state.pub_tampered
                    || state.s1_phase == PackageCacheAttachPhase::Verifying
                    || state.s2_phase == PackageCacheAttachPhase::Verifying
                {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.pub_tampered = false;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::VerifyPublicDigest => {
                if state.pub_sha_verified {
                    return Err(PackageCacheError::InvalidTransition);
                }
                if state.pub_tampered {
                    outcome(next, vec![PackageCacheEffect::DigestMismatchRejected])
                } else {
                    next.pub_sha_verified = true;
                    outcome(next, vec![PackageCacheEffect::DigestVerified])
                }
            }
            PackageCacheEvent::BeginAttach { sandbox: 1 } => {
                if state.s1_phase != PackageCacheAttachPhase::Detached {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s1_attach_gen = state.s1_attach_gen.saturating_add(1);
                next.s1_phase = PackageCacheAttachPhase::Verifying;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::BeginAttach { sandbox: 2 } => {
                if state.s2_phase != PackageCacheAttachPhase::Detached {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s2_attach_gen = state.s2_attach_gen.saturating_add(1);
                next.s2_phase = PackageCacheAttachPhase::Verifying;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::CompleteAttach {
                sandbox: 1,
                request_priv_t1,
            } => {
                if state.s1_phase != PackageCacheAttachPhase::Verifying {
                    return Err(PackageCacheError::InvalidTransition);
                }
                if !state.pub_sha_verified || state.pub_tampered {
                    next.s1_phase = PackageCacheAttachPhase::Detached;
                    return outcome(next, vec![PackageCacheEffect::DigestMismatchRejected]);
                }
                next.s1_pub_attached = true;
                next.s1_priv_t1_attached = request_priv_t1;
                next.s1_upper_dirty = false;
                next.s1_phase = PackageCacheAttachPhase::Attached;
                outcome(
                    next,
                    vec![PackageCacheEffect::MountPrivateOverlay {
                        sandbox: 1,
                        with_priv_t1: request_priv_t1,
                    }],
                )
            }
            PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1,
            } => {
                if state.s2_phase != PackageCacheAttachPhase::Verifying {
                    return Err(PackageCacheError::InvalidTransition);
                }
                if request_priv_t1 && state.s2_tenant != state.priv_t1_owner {
                    next.s2_phase = PackageCacheAttachPhase::Detached;
                    return outcome(
                        next,
                        vec![PackageCacheEffect::CrossTenantPrivateRejected { sandbox: 2 }],
                    );
                }
                if !state.pub_sha_verified || state.pub_tampered {
                    next.s2_phase = PackageCacheAttachPhase::Detached;
                    return outcome(next, vec![PackageCacheEffect::DigestMismatchRejected]);
                }
                next.s2_pub_attached = true;
                next.s2_priv_t1_attached = false;
                next.s2_upper_dirty = false;
                next.s2_phase = PackageCacheAttachPhase::Attached;
                outcome(
                    next,
                    vec![PackageCacheEffect::MountPrivateOverlay {
                        sandbox: 2,
                        with_priv_t1: false,
                    }],
                )
            }
            PackageCacheEvent::AbortAttach { sandbox: 1 } => {
                if state.s1_phase != PackageCacheAttachPhase::Verifying {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s1_phase = PackageCacheAttachPhase::Detached;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::AbortAttach { sandbox: 2 } => {
                if state.s2_phase != PackageCacheAttachPhase::Verifying {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s2_phase = PackageCacheAttachPhase::Detached;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::WriteUncachedPackage { sandbox: 1 } => {
                if state.s1_phase != PackageCacheAttachPhase::Attached {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s1_upper_dirty = true;
                outcome(
                    next,
                    vec![PackageCacheEffect::RecordUpperWrite { sandbox: 1 }],
                )
            }
            PackageCacheEvent::WriteUncachedPackage { sandbox: 2 } => {
                if state.s2_phase != PackageCacheAttachPhase::Attached {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s2_upper_dirty = true;
                outcome(
                    next,
                    vec![PackageCacheEffect::RecordUpperWrite { sandbox: 2 }],
                )
            }
            PackageCacheEvent::BeginTeardown { sandbox: 1 } => {
                if state.s1_phase != PackageCacheAttachPhase::Attached {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s1_phase = PackageCacheAttachPhase::TearingDown;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::BeginTeardown { sandbox: 2 } => {
                if state.s2_phase != PackageCacheAttachPhase::Attached {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s2_phase = PackageCacheAttachPhase::TearingDown;
                outcome(next, Vec::new())
            }
            PackageCacheEvent::CompleteTeardown { sandbox: 1 } => {
                if state.s1_phase != PackageCacheAttachPhase::TearingDown {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s1_pub_attached = false;
                next.s1_priv_t1_attached = false;
                next.s1_upper_dirty = false;
                next.s1_phase = PackageCacheAttachPhase::Detached;
                outcome(
                    next,
                    vec![PackageCacheEffect::UnmountAndDeleteUpper { sandbox: 1 }],
                )
            }
            PackageCacheEvent::CompleteTeardown { sandbox: 2 } => {
                if state.s2_phase != PackageCacheAttachPhase::TearingDown {
                    return Err(PackageCacheError::InvalidTransition);
                }
                next.s2_pub_attached = false;
                next.s2_priv_t1_attached = false;
                next.s2_upper_dirty = false;
                next.s2_phase = PackageCacheAttachPhase::Detached;
                outcome(
                    next,
                    vec![PackageCacheEffect::UnmountAndDeleteUpper { sandbox: 2 }],
                )
            }
            _ => Err(PackageCacheError::InvalidTransition),
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.pub_lower_version != 1
            || state.priv_t1_lower_version != 1
            || state.priv_t1_owner != 1
            || state.s1_tenant != 1
            || state.s2_tenant != 2
        {
            return Err("INV_PUBLIC_LOWER_IMMUTABLE violated");
        }
        if state.s2_priv_t1_attached {
            return Err("INV_TENANT_PRIVATE_ISOLATION violated: tenant 2 attached tenant 1 cache");
        }
        if (state.s1_pub_attached || state.s2_pub_attached)
            && (!state.pub_sha_verified || state.pub_tampered)
        {
            return Err("INV_SHA256_VERIFIED_BEFORE_ATTACH violated");
        }
        let s1_ok = match state.s1_phase {
            PackageCacheAttachPhase::Attached => state.s1_pub_attached,
            PackageCacheAttachPhase::Detached => {
                !state.s1_pub_attached && !state.s1_priv_t1_attached && !state.s1_upper_dirty
            }
            PackageCacheAttachPhase::Verifying => !state.s1_pub_attached && !state.s1_upper_dirty,
            PackageCacheAttachPhase::TearingDown => true,
        };
        let s2_ok = match state.s2_phase {
            PackageCacheAttachPhase::Attached => state.s2_pub_attached,
            PackageCacheAttachPhase::Detached => {
                !state.s2_pub_attached && !state.s2_priv_t1_attached && !state.s2_upper_dirty
            }
            PackageCacheAttachPhase::Verifying => !state.s2_pub_attached && !state.s2_upper_dirty,
            PackageCacheAttachPhase::TearingDown => true,
        };
        if !s1_ok || !s2_ok {
            return Err("INV_ZERO_CROSS_SANDBOX_WRITE_LEAK violated");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    const VALID_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn ecosystem_defaults_and_explicit_env_wiring_cover_all_toolchains() {
        let cases = [
            (
                PackageCacheEcosystem::Uv,
                "uv",
                "/.mabox/pkg-cache/uv",
                vec![("UV_CACHE_DIR", "/.mabox/pkg-cache/uv")],
            ),
            (
                PackageCacheEcosystem::Pip,
                "pip",
                "/.mabox/pkg-cache/pip",
                vec![("PIP_CACHE_DIR", "/.mabox/pkg-cache/pip")],
            ),
            (
                PackageCacheEcosystem::Pnpm,
                "pnpm",
                "/.mabox/pkg-cache/pnpm",
                vec![
                    ("PNPM_STORE_DIR", "/.mabox/pkg-cache/pnpm"),
                    ("npm_config_store_dir", "/.mabox/pkg-cache/pnpm"),
                ],
            ),
            (
                PackageCacheEcosystem::Npm,
                "npm",
                "/.mabox/pkg-cache/npm",
                vec![("npm_config_cache", "/.mabox/pkg-cache/npm")],
            ),
            (
                PackageCacheEcosystem::Cargo,
                "cargo",
                "/.mabox/pkg-cache/cargo",
                vec![("CARGO_HOME", "/.mabox/pkg-cache/cargo")],
            ),
            (
                PackageCacheEcosystem::Go,
                "go",
                "/.mabox/pkg-cache/go",
                vec![("GOMODCACHE", "/.mabox/pkg-cache/go")],
            ),
            (
                PackageCacheEcosystem::Custom,
                "custom",
                "/.mabox/pkg-cache/custom",
                vec![],
            ),
        ];

        for (eco, name, default_mount, expected_env) in cases {
            assert_eq!(eco.as_str(), name);
            assert_eq!(eco.default_mount_path(), default_mount);
            let env = eco.default_env_entries(default_mount);
            assert_eq!(env.len(), expected_env.len());
            for (k, v) in expected_env {
                assert_eq!(env.get(k).map(String::as_str), Some(v));
            }
        }

        let mut extra = BTreeMap::new();
        extra.insert(
            "PIP_FIND_LINKS".to_owned(),
            "/.mabox/pkg-cache/pip".to_owned(),
        );
        let built =
            build_package_cache_env(PackageCacheEcosystem::Pip, "/.mabox/pkg-cache/pip", &extra);
        assert_eq!(
            built.get("PIP_CACHE_DIR").map(String::as_str),
            Some("/.mabox/pkg-cache/pip")
        );
        assert_eq!(
            built.get("PIP_FIND_LINKS").map(String::as_str),
            Some("/.mabox/pkg-cache/pip")
        );

        let mut target = BTreeMap::new();
        target.insert(
            "PIP_CACHE_DIR".to_owned(),
            "/custom/user-override".to_owned(),
        );
        apply_package_cache_env(&built, &mut target);
        assert_eq!(
            target.get("PIP_CACHE_DIR").map(String::as_str),
            Some("/custom/user-override"),
            "caller-provided env must never be overwritten"
        );
        assert_eq!(
            target.get("PIP_FIND_LINKS").map(String::as_str),
            Some("/.mabox/pkg-cache/pip")
        );
    }

    #[test]
    fn scope_authorization_enforces_multi_tenant_isolation_and_sha256() {
        let pub_scope = PackageCacheScope::PublicImmutable;
        let priv_t1 = PackageCacheScope::TenantPrivate {
            owner_tenant: "tenant-a".to_owned(),
        };
        let priv_blank = PackageCacheScope::TenantPrivate {
            owner_tenant: "   ".to_owned(),
        };

        assert!(pub_scope.is_public_immutable());
        assert_eq!(pub_scope.owner_tenant(), None);
        assert!(!priv_t1.is_public_immutable());
        assert_eq!(priv_t1.owner_tenant(), Some("tenant-a"));

        // PublicImmutable requires valid 64-hex SHA-256.
        assert_eq!(
            authorize_package_cache_for_sandbox(&pub_scope, Some("tenant-a"), None),
            Err(PackageCacheError::DigestRequiredForPublicImmutable)
        );
        assert_eq!(
            authorize_package_cache_for_sandbox(&pub_scope, Some("tenant-a"), Some("short")),
            Err(PackageCacheError::InvalidSha256Digest)
        );
        assert!(
            authorize_package_cache_for_sandbox(
                &pub_scope,
                Some("tenant-b"),
                Some(&format!("sha256:{}", VALID_SHA.to_ascii_uppercase()))
            )
            .is_ok()
        );
        assert_eq!(
            normalize_sha256_hex(&format!("  sha256:{}  ", VALID_SHA.to_ascii_uppercase())),
            Ok(VALID_SHA.to_owned())
        );
        assert!(!is_valid_sha256_hex("zzzz"));
        assert!(!is_valid_sha256_hex(&"a".repeat(63)));
        assert!(!is_valid_sha256_hex(&"z".repeat(64)));

        // TenantPrivate fails closed on empty owner, cross-tenant, or missing sandbox tenant.
        assert_eq!(
            authorize_package_cache_for_sandbox(&priv_blank, Some("tenant-a"), None),
            Err(PackageCacheError::EmptyTenantOwner)
        );
        assert_eq!(
            authorize_package_cache_for_sandbox(&priv_t1, Some("tenant-b"), None),
            Err(PackageCacheError::CrossTenantAccessDenied)
        );
        assert_eq!(
            authorize_package_cache_for_sandbox(&priv_t1, None, None),
            Err(PackageCacheError::CrossTenantAccessDenied)
        );
        assert_eq!(
            authorize_package_cache_for_sandbox(&priv_t1, Some("tenant-a"), Some("not-hex")),
            Err(PackageCacheError::InvalidSha256Digest)
        );
        assert!(authorize_package_cache_for_sandbox(&priv_t1, Some("tenant-a"), None).is_ok());
        assert!(
            authorize_package_cache_for_sandbox(&priv_t1, Some("tenant-a"), Some(VALID_SHA))
                .is_ok()
        );

        // Catalog read/write RBAC + tenant boundaries.
        assert!(authorize_package_cache_catalog_read(
            &pub_scope,
            Some("tenant-b"),
            false
        ));
        assert!(authorize_package_cache_catalog_read(
            &priv_t1,
            Some("tenant-a"),
            false
        ));
        assert!(!authorize_package_cache_catalog_read(
            &priv_t1,
            Some("tenant-b"),
            false
        ));
        assert!(authorize_package_cache_catalog_read(&priv_t1, None, true));
        assert!(!authorize_package_cache_catalog_read(
            &priv_blank,
            None,
            true
        ));

        assert!(authorize_package_cache_catalog_write(
            &pub_scope, None, true
        ));
        assert!(!authorize_package_cache_catalog_write(
            &pub_scope,
            Some("tenant-a"),
            false
        ));
        assert!(authorize_package_cache_catalog_write(
            &priv_t1,
            Some("tenant-a"),
            false
        ));
        assert!(!authorize_package_cache_catalog_write(
            &priv_t1,
            Some("tenant-b"),
            false
        ));
        assert!(authorize_package_cache_catalog_write(&priv_t1, None, true));
        assert!(!authorize_package_cache_catalog_write(
            &priv_blank,
            None,
            true
        ));
    }

    #[test]
    fn mount_path_and_set_validation_reject_reserved_traversal_and_overlaps() {
        assert!(validate_package_cache_mount_path("/.mabox/pkg-cache/uv").is_ok());
        let exact_256 = format!("/{}", "a".repeat(255));
        assert!(validate_package_cache_mount_path(&exact_256).is_ok());
        let too_long_257 = format!("/{}", "a".repeat(256));
        assert_eq!(
            validate_package_cache_mount_path(&too_long_257),
            Err(PackageCacheError::InvalidMountPath)
        );
        for bad in [
            "",
            "/",
            "relative/path",
            "/.mabox/pkg-cache/uv/",
            "/.mabox/pkg-cache//uv",
            "/.mabox/pkg-cache/./uv",
            "/.mabox/pkg-cache/../etc",
            "/.mabox/pkg-cache/uv:ro",
            "/.mabox/pkg-cache/uv,x",
            "/.mabox/pkg-cache/uv=1",
            "/.mabox/pkg-cache/uv\"x",
            "/.mabox/pkg-cache/uv cache",
            "/.mabox/pkg-cache/uv\n",
            "/workspace",
            "/workspace/cache",
            "/run/mabox-vaults",
            "/run/mabox-vaults/cache",
            "/.mabox/harness",
            "/.mabox/harness/cache",
        ] {
            assert_eq!(
                validate_package_cache_mount_path(bad),
                Err(PackageCacheError::InvalidMountPath),
                "expected invalid mount path: {bad:?}"
            );
        }

        // Disjoint valid set up to MAX_PACKAGE_CACHES_PER_SANDBOX.
        let eight = [
            "/.mabox/pkg-cache/c0",
            "/.mabox/pkg-cache/c1",
            "/.mabox/pkg-cache/c2",
            "/.mabox/pkg-cache/c3",
            "/.mabox/pkg-cache/c4",
            "/.mabox/pkg-cache/c5",
            "/.mabox/pkg-cache/c6",
            "/.mabox/pkg-cache/c7",
        ];
        assert!(validate_package_cache_mount_set(&eight).is_ok());
        let nine = [
            "/.mabox/pkg-cache/c0",
            "/.mabox/pkg-cache/c1",
            "/.mabox/pkg-cache/c2",
            "/.mabox/pkg-cache/c3",
            "/.mabox/pkg-cache/c4",
            "/.mabox/pkg-cache/c5",
            "/.mabox/pkg-cache/c6",
            "/.mabox/pkg-cache/c7",
            "/.mabox/pkg-cache/c8",
        ];
        assert_eq!(
            validate_package_cache_mount_set(&nine),
            Err(PackageCacheError::TooManyCacheLayers)
        );
        assert_eq!(
            validate_package_cache_mount_set(&["/.mabox/pkg-cache/uv", "/.mabox/pkg-cache/uv"]),
            Err(PackageCacheError::OverlappingMountPath)
        );
        assert_eq!(
            validate_package_cache_mount_set(
                &["/.mabox/pkg-cache/uv", "/.mabox/pkg-cache/uv/sub",]
            ),
            Err(PackageCacheError::OverlappingMountPath)
        );
        assert_eq!(
            validate_package_cache_mount_set(
                &["/.mabox/pkg-cache/uv/sub", "/.mabox/pkg-cache/uv",]
            ),
            Err(PackageCacheError::OverlappingMountPath)
        );
        // Sibling prefix sharing characters without '/' boundary is allowed.
        assert!(
            validate_package_cache_mount_set(&["/.mabox/pkg-cache/uv", "/.mabox/pkg-cache/uv2",])
                .is_ok()
        );
        assert_eq!(
            validate_package_cache_mount_set(&["/workspace/bad"]),
            Err(PackageCacheError::InvalidMountPath)
        );
    }

    #[test]
    fn error_display_messages_are_non_empty_and_distinct() {
        let errs = [
            PackageCacheError::EmptyTenantOwner,
            PackageCacheError::DigestRequiredForPublicImmutable,
            PackageCacheError::InvalidSha256Digest,
            PackageCacheError::CrossTenantAccessDenied,
            PackageCacheError::InvalidMountPath,
            PackageCacheError::OverlappingMountPath,
            PackageCacheError::TooManyCacheLayers,
            PackageCacheError::InvalidTransition,
        ];
        let mut rendered = std::collections::BTreeSet::new();
        for err in errs {
            let msg = err.to_string();
            assert_ne!(msg, "");
            assert!(rendered.insert(msg));
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn package_cache_attach_fsm_exhaustive_bfs_and_anti_vacuity() {
        let events = [
            PackageCacheEvent::TamperUnverifiedPublicBlob,
            PackageCacheEvent::RestoreValidPublicBlob,
            PackageCacheEvent::VerifyPublicDigest,
            PackageCacheEvent::BeginAttach { sandbox: 1 },
            PackageCacheEvent::BeginAttach { sandbox: 2 },
            PackageCacheEvent::CompleteAttach {
                sandbox: 1,
                request_priv_t1: false,
            },
            PackageCacheEvent::CompleteAttach {
                sandbox: 1,
                request_priv_t1: true,
            },
            PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1: false,
            },
            PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1: true,
            },
            PackageCacheEvent::AbortAttach { sandbox: 1 },
            PackageCacheEvent::AbortAttach { sandbox: 2 },
            PackageCacheEvent::WriteUncachedPackage { sandbox: 1 },
            PackageCacheEvent::WriteUncachedPackage { sandbox: 2 },
            PackageCacheEvent::BeginTeardown { sandbox: 1 },
            PackageCacheEvent::BeginTeardown { sandbox: 2 },
            PackageCacheEvent::CompleteTeardown { sandbox: 1 },
            PackageCacheEvent::CompleteTeardown { sandbox: 2 },
        ];

        let report = bfs_verify::<PackageCacheAttachFsm, _>(
            PackageCacheHostState::default(),
            |state| {
                events
                    .iter()
                    .copied()
                    .filter(|ev| match ev {
                        PackageCacheEvent::BeginAttach { sandbox: 1 } => state.s1_attach_gen < 2,
                        PackageCacheEvent::BeginAttach { sandbox: 2 } => state.s2_attach_gen < 2,
                        _ => true,
                    })
                    .collect()
            },
            10_000,
        );
        assert!(report.is_ok(), "BFS failed: {report:?}");
        let report = report.expect("verified");
        assert!(report.states_explored > 50);

        // Concrete lifecycle trace verifying effects, generations, cross-tenant rejection,
        // digest mismatch rejection, private upperdir writes, and teardown cleanup.
        let s0 = PackageCacheHostState::default();
        assert_eq!(
            PackageCacheAttachFsm::step(&s0, &PackageCacheEvent::BeginAttach { sandbox: 3 }),
            Err(PackageCacheError::InvalidTransition)
        );
        assert_eq!(
            PackageCacheAttachFsm::step(&s0, &PackageCacheEvent::RestoreValidPublicBlob),
            Err(PackageCacheError::InvalidTransition)
        );

        // Tamper before verification -> verify rejects -> restore -> verify succeeds.
        let StepOutcome {
            state: s1,
            effects: fx,
        } = PackageCacheAttachFsm::step(&s0, &PackageCacheEvent::TamperUnverifiedPublicBlob)
            .expect("tamper");
        assert_eq!(fx, Vec::new());
        assert!(s1.pub_tampered);
        assert_eq!(
            PackageCacheAttachFsm::step(&s1, &PackageCacheEvent::TamperUnverifiedPublicBlob),
            Err(PackageCacheError::InvalidTransition)
        );
        let StepOutcome {
            state: s1v,
            effects: fx,
        } = PackageCacheAttachFsm::step(&s1, &PackageCacheEvent::VerifyPublicDigest)
            .expect("verify tampered");
        assert_eq!(fx, vec![PackageCacheEffect::DigestMismatchRejected]);
        assert!(!s1v.pub_sha_verified);

        // BeginAttach on tampered blob fails closed on CompleteAttach.
        let StepOutcome { state: s1a, .. } =
            PackageCacheAttachFsm::step(&s1v, &PackageCacheEvent::BeginAttach { sandbox: 1 })
                .expect("s1 begin");
        assert_eq!(s1a.s1_attach_gen, 1);
        assert_eq!(
            PackageCacheAttachFsm::step(&s1a, &PackageCacheEvent::RestoreValidPublicBlob),
            Err(PackageCacheError::InvalidTransition)
        );
        let StepOutcome {
            state: s1b,
            effects: fx,
        } = PackageCacheAttachFsm::step(
            &s1a,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 1,
                request_priv_t1: true,
            },
        )
        .expect("s1 fail closed on tampered");
        assert_eq!(fx, vec![PackageCacheEffect::DigestMismatchRejected]);
        assert_eq!(s1b.s1_phase, PackageCacheAttachPhase::Detached);

        // Restore valid blob and verify SHA-256.
        let StepOutcome { state: s2, .. } =
            PackageCacheAttachFsm::step(&s1b, &PackageCacheEvent::RestoreValidPublicBlob)
                .expect("restore");
        let StepOutcome {
            state: s3,
            effects: fx,
        } = PackageCacheAttachFsm::step(&s2, &PackageCacheEvent::VerifyPublicDigest)
            .expect("verify valid");
        assert_eq!(fx, vec![PackageCacheEffect::DigestVerified]);
        assert!(s3.pub_sha_verified);
        assert_eq!(
            PackageCacheAttachFsm::step(&s3, &PackageCacheEvent::VerifyPublicDigest),
            Err(PackageCacheError::InvalidTransition)
        );

        // S1 (tenant 1) attaches public + tenant-1 private, writes to private upperdir.
        let StepOutcome { state: s4, .. } =
            PackageCacheAttachFsm::step(&s3, &PackageCacheEvent::BeginAttach { sandbox: 1 })
                .expect("s1 begin");
        let StepOutcome {
            state: s5,
            effects: fx,
        } = PackageCacheAttachFsm::step(
            &s4,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 1,
                request_priv_t1: true,
            },
        )
        .expect("s1 attach");
        assert_eq!(
            fx,
            vec![PackageCacheEffect::MountPrivateOverlay {
                sandbox: 1,
                with_priv_t1: true
            }]
        );
        assert!(s5.s1_pub_attached && s5.s1_priv_t1_attached && !s5.s1_upper_dirty);
        let StepOutcome {
            state: s6,
            effects: fx,
        } = PackageCacheAttachFsm::step(
            &s5,
            &PackageCacheEvent::WriteUncachedPackage { sandbox: 1 },
        )
        .expect("s1 write");
        assert_eq!(
            fx,
            vec![PackageCacheEffect::RecordUpperWrite { sandbox: 1 }]
        );
        assert!(s6.s1_upper_dirty && !s6.s2_upper_dirty);
        assert_eq!(s6.pub_lower_version, 1);

        // S2 (tenant 2) trying to attach tenant-1 private fails closed!
        let StepOutcome { state: s7, .. } =
            PackageCacheAttachFsm::step(&s6, &PackageCacheEvent::BeginAttach { sandbox: 2 })
                .expect("s2 begin");
        let StepOutcome {
            state: s8,
            effects: fx,
        } = PackageCacheAttachFsm::step(
            &s7,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1: true,
            },
        )
        .expect("s2 cross-tenant fail closed");
        assert_eq!(
            fx,
            vec![PackageCacheEffect::CrossTenantPrivateRejected { sandbox: 2 }]
        );
        assert_eq!(s8.s2_phase, PackageCacheAttachPhase::Detached);
        assert!(!s8.s2_priv_t1_attached);

        // S2 attaches public-only cleanly, writes its own upperdir, and both tear down.
        let StepOutcome { state: s9, .. } =
            PackageCacheAttachFsm::step(&s8, &PackageCacheEvent::BeginAttach { sandbox: 2 })
                .expect("s2 begin public");
        let StepOutcome {
            state: s10,
            effects: fx,
        } = PackageCacheAttachFsm::step(
            &s9,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1: false,
            },
        )
        .expect("s2 attach public");
        assert_eq!(
            fx,
            vec![PackageCacheEffect::MountPrivateOverlay {
                sandbox: 2,
                with_priv_t1: false
            }]
        );
        let StepOutcome {
            state: s11,
            effects: fx,
        } = PackageCacheAttachFsm::step(
            &s10,
            &PackageCacheEvent::WriteUncachedPackage { sandbox: 2 },
        )
        .expect("s2 write");
        assert_eq!(
            fx,
            vec![PackageCacheEffect::RecordUpperWrite { sandbox: 2 }]
        );
        assert!(s11.s2_upper_dirty);

        let StepOutcome { state: s12, .. } =
            PackageCacheAttachFsm::step(&s11, &PackageCacheEvent::BeginTeardown { sandbox: 1 })
                .expect("s1 begin teardown");
        let StepOutcome {
            state: s13,
            effects: fx,
        } = PackageCacheAttachFsm::step(&s12, &PackageCacheEvent::CompleteTeardown { sandbox: 1 })
            .expect("s1 complete teardown");
        assert_eq!(
            fx,
            vec![PackageCacheEffect::UnmountAndDeleteUpper { sandbox: 1 }]
        );
        assert!(!s13.s1_pub_attached && !s13.s1_priv_t1_attached && !s13.s1_upper_dirty);
        assert!(s13.s2_pub_attached && s13.s2_upper_dirty);

        let StepOutcome { state: s14, .. } =
            PackageCacheAttachFsm::step(&s13, &PackageCacheEvent::BeginTeardown { sandbox: 2 })
                .expect("s2 begin teardown");
        let StepOutcome {
            state: s15,
            effects: fx,
        } = PackageCacheAttachFsm::step(&s14, &PackageCacheEvent::CompleteTeardown { sandbox: 2 })
            .expect("s2 complete teardown");
        assert_eq!(
            fx,
            vec![PackageCacheEffect::UnmountAndDeleteUpper { sandbox: 2 }]
        );
        assert!(!s15.s2_pub_attached && !s15.s2_upper_dirty);

        // Also cover AbortAttach for both sandboxes and invalid-state rejections.
        let StepOutcome { state: s16, .. } =
            PackageCacheAttachFsm::step(&s15, &PackageCacheEvent::BeginAttach { sandbox: 1 })
                .expect("s1 begin abort");
        let StepOutcome { state: s17, .. } =
            PackageCacheAttachFsm::step(&s16, &PackageCacheEvent::AbortAttach { sandbox: 1 })
                .expect("s1 abort");
        assert_eq!(s17.s1_phase, PackageCacheAttachPhase::Detached);
        assert_eq!(
            PackageCacheAttachFsm::step(&s17, &PackageCacheEvent::AbortAttach { sandbox: 1 }),
            Err(PackageCacheError::InvalidTransition)
        );
        let StepOutcome { state: s18, .. } =
            PackageCacheAttachFsm::step(&s17, &PackageCacheEvent::BeginAttach { sandbox: 2 })
                .expect("s2 begin abort");
        let StepOutcome { state: s19, .. } =
            PackageCacheAttachFsm::step(&s18, &PackageCacheEvent::AbortAttach { sandbox: 2 })
                .expect("s2 abort");
        assert_eq!(s19.s2_phase, PackageCacheAttachPhase::Detached);
        assert_eq!(
            PackageCacheAttachFsm::step(&s19, &PackageCacheEvent::AbortAttach { sandbox: 2 }),
            Err(PackageCacheError::InvalidTransition)
        );
        // S2 fails closed on tampered/unverified blob too; also test RestoreValidPublicBlob
        // rejection while s2 is Verifying, and synthetic pub_tampered + pub_sha_verified guards.
        let StepOutcome { state: s2_u, .. } =
            PackageCacheAttachFsm::step(&s1v, &PackageCacheEvent::BeginAttach { sandbox: 2 })
                .expect("s2 unverified begin");
        assert_eq!(s2_u.s2_attach_gen, 1);
        assert_eq!(
            PackageCacheAttachFsm::step(&s2_u, &PackageCacheEvent::RestoreValidPublicBlob),
            Err(PackageCacheError::InvalidTransition)
        );
        let StepOutcome {
            state: s2_r,
            effects: fx,
        } = PackageCacheAttachFsm::step(
            &s2_u,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1: false,
            },
        )
        .expect("s2 unverified reject");
        assert_eq!(fx, vec![PackageCacheEffect::DigestMismatchRejected]);
        assert_eq!(s2_r.s2_phase, PackageCacheAttachPhase::Detached);

        // Synthetic tampered-while-verified checks kill `|| state.pub_tampered` mutants.
        let mut synth_s1 = PackageCacheHostState {
            pub_sha_verified: true,
            pub_tampered: true,
            s1_phase: PackageCacheAttachPhase::Verifying,
            s2_phase: PackageCacheAttachPhase::Verifying,
            ..PackageCacheHostState::default()
        };
        let StepOutcome { effects: fx1, .. } = PackageCacheAttachFsm::step(
            &synth_s1,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 1,
                request_priv_t1: false,
            },
        )
        .expect("synth s1 reject");
        assert_eq!(fx1, vec![PackageCacheEffect::DigestMismatchRejected]);
        let StepOutcome { effects: fx2, .. } = PackageCacheAttachFsm::step(
            &synth_s1,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1: false,
            },
        )
        .expect("synth s2 reject");
        assert_eq!(fx2, vec![PackageCacheEffect::DigestMismatchRejected]);
        synth_s1.pub_tampered = false;
        synth_s1.s2_tenant = 1;
        let StepOutcome {
            state: synth_s2_same_tenant,
            ..
        } = PackageCacheAttachFsm::step(
            &synth_s1,
            &PackageCacheEvent::CompleteAttach {
                sandbox: 2,
                request_priv_t1: true,
            },
        )
        .expect("same-tenant synthetic passes tenant guard");
        assert_eq!(
            synth_s2_same_tenant.s2_phase,
            PackageCacheAttachPhase::Attached
        );

        // Negative anti-vacuity counterexamples proving EVERY invariant clause bites!
        for mutate in [
            |st: &mut PackageCacheHostState| st.pub_lower_version = 2,
            |st: &mut PackageCacheHostState| st.priv_t1_lower_version = 2,
            |st: &mut PackageCacheHostState| st.priv_t1_owner = 2,
            |st: &mut PackageCacheHostState| st.s1_tenant = 2,
            |st: &mut PackageCacheHostState| st.s2_tenant = 1,
            |st: &mut PackageCacheHostState| st.s2_priv_t1_attached = true,
            |st: &mut PackageCacheHostState| {
                st.s1_pub_attached = true;
                st.s1_phase = PackageCacheAttachPhase::Attached;
            },
            |st: &mut PackageCacheHostState| {
                st.s2_pub_attached = true;
                st.s2_phase = PackageCacheAttachPhase::Attached;
            },
            |st: &mut PackageCacheHostState| {
                st.pub_sha_verified = true;
                st.pub_tampered = true;
                st.s2_pub_attached = true;
                st.s2_phase = PackageCacheAttachPhase::Attached;
            },
            |st: &mut PackageCacheHostState| {
                st.pub_sha_verified = true;
                st.s1_phase = PackageCacheAttachPhase::Attached;
            },
            |st: &mut PackageCacheHostState| {
                st.pub_sha_verified = true;
                st.s1_pub_attached = true;
            },
            |st: &mut PackageCacheHostState| {
                st.s1_priv_t1_attached = true;
            },
            |st: &mut PackageCacheHostState| {
                st.s1_upper_dirty = true;
            },
            |st: &mut PackageCacheHostState| {
                st.pub_sha_verified = true;
                st.s1_phase = PackageCacheAttachPhase::Verifying;
                st.s1_pub_attached = true;
            },
            |st: &mut PackageCacheHostState| {
                st.s1_phase = PackageCacheAttachPhase::Verifying;
                st.s1_upper_dirty = true;
            },
            |st: &mut PackageCacheHostState| {
                st.pub_sha_verified = true;
                st.s2_phase = PackageCacheAttachPhase::Attached;
            },
            |st: &mut PackageCacheHostState| {
                st.pub_sha_verified = true;
                st.s2_pub_attached = true;
            },
            |st: &mut PackageCacheHostState| {
                st.s2_upper_dirty = true;
            },
            |st: &mut PackageCacheHostState| {
                st.pub_sha_verified = true;
                st.s2_phase = PackageCacheAttachPhase::Verifying;
                st.s2_pub_attached = true;
            },
            |st: &mut PackageCacheHostState| {
                st.s2_phase = PackageCacheAttachPhase::Verifying;
                st.s2_upper_dirty = true;
            },
        ] as [fn(&mut PackageCacheHostState); 20]
        {
            let mut st = PackageCacheHostState::default();
            mutate(&mut st);
            assert!(
                PackageCacheAttachFsm::check_invariants(&st).is_err(),
                "expected check_invariants to reject mutated state: {st:?}"
            );
        }
        // TearingDown permits dirty upper while still detaching.
        let td = PackageCacheHostState {
            pub_sha_verified: true,
            s1_phase: PackageCacheAttachPhase::TearingDown,
            s1_pub_attached: true,
            s1_upper_dirty: true,
            s2_phase: PackageCacheAttachPhase::TearingDown,
            s2_pub_attached: true,
            s2_upper_dirty: true,
            ..PackageCacheHostState::default()
        };
        assert!(PackageCacheAttachFsm::check_invariants(&td).is_ok());
    }
}
