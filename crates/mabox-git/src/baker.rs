//! Living Repo Golden Snapshot Baker (RFC-0003 §6.1 & ADR-011).
//!
//! On every `main` push/merge, incrementally bakes a warm Golden Snapshot via
//! `POST /v1/templates` with `base_template_id = previous_main_template_id`
//! (#123), enforcing strict build/runtime policy separation:
//! - `build_allow_hosts` is attached ONLY to the template build request.
//! - Runtime sandboxes receive [`runtime_policy_from_config`], which NEVER
//!   inherits `build_allow_hosts` or build credentials.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, ResolvedRepoConfig, resolve_repo_config_from_files};
use crate::domain::GitHubMirror;
use crate::git_gateway::{GitGateway, GitGatewayError};
use crate::github::{GitHubApiClient, GitHubError};
use crate::mabox_api::{
    CreateTemplateRequest, MaboxApiError, MaboxPublicApiClient, SandboxRuntimePolicy,
    TemplateBuildStep, TemplateResponse,
};
use crate::pack_store::PackStore;
use crate::store::{SqliteForgeStore, StoreError};

const TEMPLATE_POLL_INTERVAL_MS: u64 = 50;
const TEMPLATE_POLL_TIMEOUT_MS: u64 = 180_000;

/// Standard root manifest files inspected when resolving a mirrored repository's
/// deterministic toolchain configuration.
pub const REPO_CONFIG_CANDIDATE_FILES: &[&str] = &[
    ".mabox/git.toml",
    "Cargo.toml",
    "Cargo.lock",
    "package.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "bun.lock",
    "package-lock.json",
    "pyproject.toml",
    "uv.lock",
    "Dockerfile",
];

/// Error returned by the Golden Snapshot Baker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BakerError {
    Config(ConfigError),
    GitGateway(GitGatewayError),
    GitHub(GitHubError),
    MaboxApi(MaboxApiError),
    Store(StoreError),
    TemplateBuildFailed { template_id: String, status: String },
}

impl fmt::Display for BakerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(e) => write!(f, "baker config error: {e}"),
            Self::GitGateway(e) => write!(f, "baker PackStore read error: {e}"),
            Self::GitHub(e) => write!(f, "baker GitHub fetch error: {e}"),
            Self::MaboxApi(e) => write!(f, "baker mabox API error: {e}"),
            Self::Store(e) => write!(f, "baker store error: {e}"),
            Self::TemplateBuildFailed {
                template_id,
                status,
            } => write!(
                f,
                "baker template {template_id:?} did not reach ready state (status={status:?})"
            ),
        }
    }
}

impl std::error::Error for BakerError {}

/// Outcome of a `main` Golden Snapshot bake operation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BakeResult {
    pub repo_id: String,
    pub commit_sha: String,
    pub template: TemplateResponse,
    pub incremental_from: Option<String>,
    pub resolved_config: ResolvedRepoConfig,
}

/// Derives the strictly runtime-only [`SandboxRuntimePolicy`] from a
/// [`ResolvedRepoConfig`].
///
/// **ADR-011 Invariant**: `build_allow_hosts` is structurally excluded so
/// runtime sandboxes never inherit build-time network egress or registry access.
#[must_use]
pub fn runtime_policy_from_config(resolved: &ResolvedRepoConfig) -> SandboxRuntimePolicy {
    SandboxRuntimePolicy {
        min_isolation: resolved.config.security.min_isolation,
        allow_hosts: resolved.config.security.allow_hosts.clone(),
        hide_paths: resolved.config.security.hide.clone(),
        secrets: resolved.config.secrets.clone(),
    }
}

/// Builds a deterministic `POST /v1/templates` request for `commit_sha`,
/// chaining `base_template_id = previous_main_template_id` for incremental `CoW` baking.
///
/// Defaults the Git clone origin to `https://github.com/{owner}/{repo}.git`; use
/// [`build_bake_template_request_with_origin`] to clone from a self-hosted
/// `mabox-git-server` Smart HTTP origin.
#[must_use]
pub fn build_bake_template_request(
    mirror: &GitHubMirror,
    commit_sha: &str,
    resolved: &ResolvedRepoConfig,
) -> CreateTemplateRequest {
    build_bake_template_request_with_origin(mirror, commit_sha, resolved, None)
}

/// Builds a deterministic `POST /v1/templates` request for `commit_sha` using
/// either a self-hosted `mabox-git-server` base URL (when `git_clone_base_url` is
/// `Some`) or GitHub (`None`), chaining `base_template_id` for incremental `CoW` baking.
#[must_use]
pub fn build_bake_template_request_with_origin(
    mirror: &GitHubMirror,
    commit_sha: &str,
    resolved: &ResolvedRepoConfig,
    git_clone_base_url: Option<&str>,
) -> CreateTemplateRequest {
    let short_sha = &commit_sha[..commit_sha.len().min(12)];
    let slug = format!(
        "{}-{}",
        sanitize_label(&mirror.owner),
        sanitize_label(&mirror.repo)
    );
    let template_id = format!("git-{slug}-main-{short_sha}");
    let previous = mirror.current_main_template_id.clone();

    let (clone_url, origin_host) = match git_clone_base_url
        .map(str::trim)
        .filter(|base| !base.is_empty())
    {
        Some(base) => {
            let trimmed = base.trim_end_matches('/');
            (
                format!("{trimmed}/git/{}/{}.git", mirror.owner, mirror.repo),
                extract_url_host(trimmed),
            )
        }
        None => (
            format!("https://github.com/{}/{}.git", mirror.owner, mirror.repo),
            Some("github.com".to_owned()),
        ),
    };

    let mut steps = vec![TemplateBuildStep::Workdir {
        path: "/workspace".to_owned(),
    }];
    let sync_cmd = if previous.is_some() {
        format!(
            "git -c core.hooksPath=/dev/null -c protocol.file.allow=never fetch --depth=1 origin {commit_sha} && git -c core.hooksPath=/dev/null checkout --force {commit_sha}"
        )
    } else {
        format!(
            "git -c core.hooksPath=/dev/null -c protocol.file.allow=never clone --depth=1 {clone_url} /workspace && git -c core.hooksPath=/dev/null -C /workspace checkout --force {commit_sha}"
        )
    };
    steps.push(TemplateBuildStep::Run {
        cmd: sync_cmd,
        cwd: Some("/workspace".to_owned()),
    });
    if let Some(setup_cmd) = &resolved.setup {
        steps.push(TemplateBuildStep::Run {
            cmd: setup_cmd.clone(),
            cwd: Some("/workspace".to_owned()),
        });
    }
    if let Some(start) = &resolved.config.env.start_cmd {
        steps.push(TemplateBuildStep::StartCmd {
            args: vec!["sh".to_owned(), "-lc".to_owned(), start.clone()],
            cwd: Some("/workspace".to_owned()),
        });
    }
    if let Some(ready) = &resolved.config.env.ready_cmd {
        steps.push(TemplateBuildStep::ReadyCmd {
            cmd: ready.clone(),
            timeout_ms: Some(30_000),
        });
    }

    let mut build_hosts = resolved.build_allow_hosts.clone();
    if let Some(host) = origin_host
        && !build_hosts.iter().any(|h| h == &host)
    {
        build_hosts.push(host);
    }

    let mut labels = BTreeMap::new();
    labels.insert("mabox.git/repo".to_owned(), mirror.repo_id.clone());
    labels.insert("mabox.git/branch".to_owned(), mirror.default_branch.clone());
    labels.insert("mabox.git/commit".to_owned(), commit_sha.to_owned());

    CreateTemplateRequest {
        template_id,
        base_image: if previous.is_some() {
            String::new()
        } else {
            resolved.image.clone()
        },
        base_template_id: previous,
        isolation_class: resolved.config.security.min_isolation,
        steps,
        build_network_allowed_hosts: build_hosts,
        bake_snapshot: true,
        labels,
    }
}

/// Fetches repository manifest files at `commit_sha`, resolves deterministic
/// config, invokes `POST /v1/templates` (incrementally from `previous_main_template_id`
/// when present), waits for terminal `ready` status, and persists the updated mirror
/// & per-ref CAS state.
///
/// # Errors
///
/// Returns [`BakerError`] if fetching manifests, config validation, template
/// baking (including non-`ready` terminal status), or store persistence fails.
pub async fn bake_main_golden_snapshot(
    store: &SqliteForgeStore,
    mabox: &dyn MaboxPublicApiClient,
    github: &dyn GitHubApiClient,
    mirror: &GitHubMirror,
    commit_sha: &str,
    now_ms: u64,
) -> Result<BakeResult, BakerError> {
    bake_main_golden_snapshot_from_sources(
        store, None, mabox, github, mirror, commit_sha, None, now_ms,
    )
    .await
}

/// Resolves repository manifest files at `commit_sha` directly from [`PackStore`]
/// first (zero GitHub API calls for self-hosted Spaces) with fallback to `github`,
/// triggers `POST /v1/templates` using `git_clone_base_url` when backed by
/// `PackStore`, polls `GET /v1/templates/{id}` fail-closed until terminal `ready`
/// or `failed`, and persists mirror metadata only on `ready`.
///
/// # Errors
///
/// Returns [`BakerError`] if `PackStore`/GitHub manifest reads, config resolution,
/// template creation/polling (including `failed` or timeout), or store updates fail.
#[allow(clippy::too_many_arguments)]
pub async fn bake_main_golden_snapshot_from_sources(
    store: &SqliteForgeStore,
    pack_store: Option<&PackStore>,
    mabox: &dyn MaboxPublicApiClient,
    github: &dyn GitHubApiClient,
    mirror: &GitHubMirror,
    commit_sha: &str,
    git_clone_base_url: Option<&str>,
    now_ms: u64,
) -> Result<BakeResult, BakerError> {
    let candidate_paths: Vec<String> = REPO_CONFIG_CANDIDATE_FILES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    let (files, clone_origin) = if let Some(ps) = pack_store
        && let Some(pack_files) =
            GitGateway::read_commit_files(store, ps, &mirror.repo_id, commit_sha, &candidate_paths)
                .await
                .map_err(BakerError::GitGateway)?
    {
        (pack_files, git_clone_base_url)
    } else {
        let gh_files = github
            .fetch_repo_files(&mirror.owner, &mirror.repo, commit_sha, &candidate_paths)
            .await
            .map_err(BakerError::GitHub)?;
        (gh_files, None)
    };

    let resolved = resolve_repo_config_from_files(&files).map_err(BakerError::Config)?;
    let req = build_bake_template_request_with_origin(mirror, commit_sha, &resolved, clone_origin);
    let incremental_from = req.base_template_id.clone();

    let created = mabox
        .create_template(req)
        .await
        .map_err(BakerError::MaboxApi)?;
    let template = wait_for_template_ready(mabox, created).await?;

    // Update mirror state and per-ref CAS pointer only after terminal `ready`.
    let mut updated_mirror = mirror.clone();
    let expected_oid = store
        .get_git_ref(
            &mirror.repo_id,
            &format!("refs/heads/{}", mirror.default_branch),
        )
        .map_err(BakerError::Store)?
        .map(|r| r.oid);

    updated_mirror.current_main_sha = Some(commit_sha.to_owned());
    updated_mirror.current_main_template_id = Some(template.template_id.clone());
    updated_mirror.last_synced_at_ms = now_ms;
    store
        .upsert_mirror(&updated_mirror)
        .map_err(BakerError::Store)?;

    let ref_name = format!("refs/heads/{}", mirror.default_branch);
    let pack_cas = template
        .rootfs_digest
        .clone()
        .unwrap_or_else(|| format!("cas://git/packs/{commit_sha}"));
    if expected_oid.as_deref() != Some(commit_sha) {
        let _ = store
            .cas_update_git_ref(
                &mirror.repo_id,
                &ref_name,
                expected_oid.as_deref(),
                commit_sha,
                &pack_cas,
                now_ms,
            )
            .map_err(BakerError::Store)?;
    }

    Ok(BakeResult {
        repo_id: mirror.repo_id.clone(),
        commit_sha: commit_sha.to_owned(),
        template,
        incremental_from,
        resolved_config: resolved,
    })
}

async fn wait_for_template_ready(
    mabox: &dyn MaboxPublicApiClient,
    mut current: TemplateResponse,
) -> Result<TemplateResponse, BakerError> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(TEMPLATE_POLL_TIMEOUT_MS);
    loop {
        if current.status.eq_ignore_ascii_case("ready") {
            return Ok(current);
        }
        if !is_template_in_progress(&current.status) {
            return Err(BakerError::TemplateBuildFailed {
                template_id: current.template_id,
                status: current.status,
            });
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(BakerError::TemplateBuildFailed {
                template_id: current.template_id,
                status: format!("timeout({})", current.status),
            });
        }
        tokio::time::sleep(Duration::from_millis(TEMPLATE_POLL_INTERVAL_MS)).await;
        current = mabox
            .get_template(&current.template_id)
            .await
            .map_err(BakerError::MaboxApi)?;
    }
}

fn is_template_in_progress(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "pending" | "building" | "running" | "queued" | "initializing"
    )
}

fn extract_url_host(url: &str) -> Option<String> {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let authority = without_scheme.split('/').next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, right)| right);
    if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .filter(|h| h.len() > 2)
    } else {
        let host = host_port.split(':').next().unwrap_or_default().trim();
        (!host.is_empty()).then(|| host.to_owned())
    }
}

fn sanitize_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b.to_ascii_lowercase()));
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "repo".to_owned()
    } else {
        trimmed.to_owned()
    }
}
