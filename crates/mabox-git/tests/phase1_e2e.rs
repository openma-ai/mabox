//! Comprehensive unit & mock-HTTP end-to-end test suite for RFC-0003 Phase 1
//! (`mabox-git` & `mabox-git-server`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use mabox_git::{
    AttemptStatus, AttestationPublicKey, CapabilityLevel, CasBlobStore, ChangeRecord, ChangeStatus,
    CheckpointResponse, CommitStatusPayload, ConfigError, ConflictState, CreateSandboxRequest,
    CreateTemplateRequest, DistillError, DistillInput, DistillTier, DomainError,
    ExecCommandRequest, ExecCommandResponse, ExecutionAttestation, ForgeCompanion, GitHubApiClient,
    GitHubCommentReceipt, GitHubError, GitHubIssue, GitHubPullRequest, GitHubRepoInfo, Grant,
    HumanFeedback, InMemoryCasStore, IsolationFloor, LocalDirCasStore, MaboxApiError,
    MaboxPublicApiClient, MirrorSyncMode, OutputRuntime, POSTGRES_SCHEMA_SQL, Principal,
    PromoteSandboxRequest, PromoteSandboxResponse, RegisterMirrorRequest, RunIssueRequest,
    SandboxResponse, ServiceResponse, SqliteForgeStore, StagedEffect, StoreError, TemplateResponse,
    ToolchainSource, TrajectoryError, UpsertServiceRequest, compute_github_webhook_signature,
    parse_git_toml, redact_secrets, resolve_repo_config_from_files, server,
    translate_authoritative_manifest, translate_workspace_dir, verify_github_webhook_signature,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

// ============================================================================
// Mock `MaboxPublicApiClient` & `GitHubApiClient`
// ============================================================================

#[derive(Default)]
struct MockMaboxState {
    template_requests: Vec<CreateTemplateRequest>,
    sandbox_requests: Vec<CreateSandboxRequest>,
    exec_requests: Vec<ExecCommandRequest>,
    service_requests: Vec<UpsertServiceRequest>,
    promote_requests: Vec<(String, PromoteSandboxRequest)>,
    fail_harness: Option<String>,
}

struct MockMaboxClient {
    endpoint: String,
    state: Mutex<MockMaboxState>,
}

impl MockMaboxClient {
    fn new(fail_harness: Option<&str>) -> Self {
        Self {
            endpoint: "http://127.0.0.1:8080".to_owned(),
            state: Mutex::new(MockMaboxState {
                fail_harness: fail_harness.map(str::to_owned),
                ..MockMaboxState::default()
            }),
        }
    }
}

impl MaboxPublicApiClient for MockMaboxClient {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn create_template(
        &self,
        req: CreateTemplateRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<TemplateResponse, MaboxApiError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.template_requests.push(req.clone());
            Ok(TemplateResponse {
                template_id: req.template_id.clone(),
                status: "ready".to_owned(),
                base_template_id: req.base_template_id,
                rootfs_digest: Some(format!("cas://rootfs/{}", req.template_id)),
                golden_snapshot_cas: Some(format!("cas://golden/{}", req.template_id)),
            })
        })
    }

    fn get_template(
        &self,
        template_id: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<TemplateResponse, MaboxApiError>> {
        let tid = template_id.to_owned();
        Box::pin(async move {
            Ok(TemplateResponse {
                template_id: tid.clone(),
                status: "ready".to_owned(),
                base_template_id: None,
                rootfs_digest: Some(format!("cas://rootfs/{tid}")),
                golden_snapshot_cas: Some(format!("cas://golden/{tid}")),
            })
        })
    }

    fn create_sandbox(
        &self,
        req: CreateSandboxRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<SandboxResponse, MaboxApiError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.sandbox_requests.push(req.clone());
            Ok(SandboxResponse {
                sandbox_id: req.sandbox_id,
                template_id: req.template_id,
                harness: req.harness,
                isolation_class: req.policy.min_isolation,
                status: "running".to_owned(),
            })
        })
    }

    fn exec_command(
        &self,
        req: ExecCommandRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<ExecCommandResponse, MaboxApiError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.exec_requests.push(req.clone());
            let fail = guard
                .fail_harness
                .as_deref()
                .is_some_and(|h| req.sandbox_id.contains(h));
            let exit_code = i32::from(fail);
            let stdout = if fail {
                // Deliberately include a secret-like pattern to prove redaction!
                "build failed while contacting ghp_superSecretToken1234567890".to_owned()
            } else {
                "all tests passed (placeholder MABOX_SECRET_DATABASE_URL)".to_owned()
            };
            let att = ExecutionAttestation {
                attestation_id: format!("att-{}", req.sandbox_id),
                key_id: "node-ed25519-k1".to_owned(),
                algorithm: "ed25519".to_owned(),
                template_digest: "sha256:aaaa1111".to_owned(),
                harness_digest: Some("sha256:bbbb2222".to_owned()),
                input_checkpoint: None,
                output_checkpoint: Some(format!("cp-{}", req.sandbox_id)),
                egress_hosts: Vec::new(),
                exit_code,
                signature_hex: "deadbeefcafebabe0123456789abcdef0123456789abcdef".to_owned(),
                issued_at_ms: 1_700_000_000_000,
                signed_envelope: None,
            };
            Ok(ExecCommandResponse {
                exit_code,
                stdout,
                stderr: String::new(),
                attestation: Some(att),
            })
        })
    }

    fn checkpoint_sandbox(
        &self,
        sandbox_id: &str,
        _label: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<CheckpointResponse, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        Box::pin(async move {
            Ok(CheckpointResponse {
                checkpoint_id: format!("cp-{sb}"),
                sandbox_id: sb,
                cas_digest: Some("cas://checkpoints/verified".to_owned()),
            })
        })
    }

    fn promote_sandbox(
        &self,
        sandbox_id: &str,
        req: PromoteSandboxRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<PromoteSandboxResponse, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.promote_requests.push((sb.clone(), req.clone()));
            let domain = req
                .domain
                .unwrap_or_else(|| format!("{}.preview.mabox.local", req.service_id));
            Ok(PromoteSandboxResponse {
                service_id: req.service_id,
                revision_id: format!("rev-{sb}"),
                mode: req.mode,
                url: format!("https://{domain}"),
                traffic_weight_pct: req.canary_weight_pct,
                artifact_cas_digest: Some("cas://distilled/sha256-1234".to_owned()),
                checkpoint_id: Some(format!("cp-{sb}")),
            })
        })
    }

    fn upsert_service(
        &self,
        req: UpsertServiceRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<ServiceResponse, MaboxApiError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.service_requests.push(req.clone());
            Ok(ServiceResponse {
                service_id: req.service_id,
                revision_id: req.revision_id,
                url: format!("https://{}", req.domain),
                min_replicas: req.min_replicas,
                isolation_class: req.min_isolation,
            })
        })
    }

    fn get_attestation_public_keys(
        &self,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<AttestationPublicKey>, MaboxApiError>> {
        Box::pin(async move {
            Ok(vec![AttestationPublicKey {
                key_id: "node-ed25519-k1".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: "0011223344556677".to_owned(),
            }])
        })
    }
}

struct MockGitHubState {
    head_sha: String,
    repo_files: BTreeMap<String, String>,
    open_prs: Vec<GitHubPullRequest>,
    posted_comments: Vec<(u64, String)>,
    commit_statuses: Vec<(String, CommitStatusPayload)>,
}

struct MockGitHubClient {
    state: Mutex<MockGitHubState>,
}

impl MockGitHubClient {
    fn new(head_sha: &str, repo_files: BTreeMap<String, String>) -> Self {
        Self {
            state: Mutex::new(MockGitHubState {
                head_sha: head_sha.to_owned(),
                repo_files,
                open_prs: Vec::new(),
                posted_comments: Vec::new(),
                commit_statuses: Vec::new(),
            }),
        }
    }
}

impl GitHubApiClient for MockGitHubClient {
    fn fetch_repo_info(
        &self,
        owner: &str,
        repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubRepoInfo, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            Ok(GitHubRepoInfo {
                owner: o,
                repo: r,
                default_branch: "main".to_owned(),
                head_sha: guard.head_sha.clone(),
            })
        })
    }

    fn fetch_repo_files(
        &self,
        _owner: &str,
        _repo: &str,
        _git_ref: &str,
        paths: &[String],
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<BTreeMap<String, String>, GitHubError>> {
        let wanted = paths.to_vec();
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            let mut out = BTreeMap::new();
            for p in wanted {
                if let Some(content) = guard.repo_files.get(&p) {
                    out.insert(p, content.clone());
                }
            }
            Ok(out)
        })
    }

    fn fetch_issue(
        &self,
        _owner: &str,
        _repo: &str,
        issue_number: u64,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubIssue, GitHubError>> {
        Box::pin(async move {
            Ok(GitHubIssue {
                number: issue_number,
                title: format!("Fix checkout bug #{issue_number}"),
                body: "Ensure totals never underflow and add regression tests.".to_owned(),
                author: "alice".to_owned(),
            })
        })
    }

    fn list_open_pull_requests(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<GitHubPullRequest>, GitHubError>> {
        Box::pin(async move {
            let guard = self.state.lock().expect("lock");
            Ok(guard.open_prs.clone())
        })
    }

    fn post_pr_comment(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        body: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubCommentReceipt, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        let b = body.to_owned();
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.posted_comments.push((pr_number, b));
            let id = u64::try_from(guard.posted_comments.len()).unwrap_or(1);
            Ok(GitHubCommentReceipt {
                comment_id: id,
                url: format!("https://github.com/{o}/{r}/pull/{pr_number}#issuecomment-{id}"),
            })
        })
    }

    fn set_commit_status(
        &self,
        _owner: &str,
        _repo: &str,
        sha: &str,
        status: CommitStatusPayload,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<(), GitHubError>> {
        let commit = sha.to_owned();
        Box::pin(async move {
            let mut guard = self.state.lock().expect("lock");
            guard.commit_statuses.push((commit, status));
            Ok(())
        })
    }
}

// ============================================================================
// 1. `.mabox/git.toml` Parsing, Fail-Closed Defaults & Toolchain Inference
// ============================================================================

#[test]
fn config_defaults_are_fail_closed_and_secrets_reject_plaintext() {
    let minimal = parse_git_toml("version = 1\n").expect("valid minimal config");
    assert_eq!(minimal.security.min_isolation, IsolationFloor::MicroVm);
    assert_eq!(minimal.security.allow_hosts, Vec::<String>::new());
    assert!(!minimal.trajectory.export_for_training);
    assert!(minimal.security.hide.iter().any(|h| h == ".env"));
    assert!(minimal.security.hide.iter().any(|h| h == ".git/hooks"));
    assert!(minimal.security.hide.iter().any(|h| h == "*.pem"));
    assert!(minimal.security.hide.iter().any(|h| h == "*.key"));

    // Reject plaintext secret value fail-closed.
    let bad_secret = r#"
version = 1
[secrets]
DATABASE_URL = { ref = "postgres://admin:plaintext@db.internal/prod", hosts = ["db.internal"] }
"#;
    let err = parse_git_toml(bad_secret).expect_err("plaintext secret must fail closed");
    assert!(matches!(err, ConfigError::InvalidSecretSpec { .. }));

    // Reject unknown fields fail-closed.
    let unknown_field = "version = 1\n[security]\nmagic_preset = \"fast\"\n";
    assert!(parse_git_toml(unknown_field).is_err());

    // Valid host-side secret ref passes.
    let good = r#"
version = 1
[env]
build_allow_hosts = ["registry.npmjs.org"]
[secrets]
DATABASE_URL = { ref = "vault://prod/db", hosts = ["db.internal"] }
"#;
    let parsed = parse_git_toml(good).expect("valid config");
    assert_eq!(parsed.secrets["DATABASE_URL"].secret_ref, "vault://prod/db");
    assert!(!parsed.trajectory.export_for_training);
}

#[test]
fn deterministic_toolchain_inference_covers_all_4_manifests_and_fails_closed() {
    // 1. Rust (`Cargo.toml` + `Cargo.lock`)
    let mut rust_files = BTreeMap::new();
    rust_files.insert(
        "Cargo.toml".to_owned(),
        "[package]\nname = \"demo\"\n".to_owned(),
    );
    rust_files.insert("Cargo.lock".to_owned(), String::new());
    let rust_cfg = resolve_repo_config_from_files(&rust_files).expect("rust");
    assert_eq!(rust_cfg.source, ToolchainSource::CargoToml);
    assert_eq!(rust_cfg.setup.as_deref(), Some("cargo fetch --locked"));
    assert_eq!(rust_cfg.verify.as_deref(), Some("cargo test --locked"));

    // 2. Node (`package.json` + `pnpm-lock.yaml`)
    let mut node_files = BTreeMap::new();
    node_files.insert(
        "package.json".to_owned(),
        r#"{"name":"web","scripts":{"test":"vitest run","typecheck":"tsc --noEmit"}}"#.to_owned(),
    );
    node_files.insert(
        "pnpm-lock.yaml".to_owned(),
        "lockfileVersion: 9\n".to_owned(),
    );
    let node_cfg = resolve_repo_config_from_files(&node_files).expect("node");
    assert_eq!(node_cfg.source, ToolchainSource::PackageJson);
    assert_eq!(
        node_cfg.setup.as_deref(),
        Some("pnpm install --frozen-lockfile")
    );
    assert_eq!(
        node_cfg.verify.as_deref(),
        Some("pnpm test && pnpm run typecheck")
    );

    // 3. Python (`pyproject.toml` + `uv.lock`)
    let mut py_files = BTreeMap::new();
    py_files.insert(
        "pyproject.toml".to_owned(),
        "[project]\nname = \"ml\"\n".to_owned(),
    );
    py_files.insert("uv.lock".to_owned(), String::new());
    let py_cfg = resolve_repo_config_from_files(&py_files).expect("python");
    assert_eq!(py_cfg.source, ToolchainSource::PyprojectToml);
    assert_eq!(py_cfg.setup.as_deref(), Some("uv sync --frozen"));
    assert_eq!(py_cfg.verify.as_deref(), Some("uv run pytest"));

    // 4. Dockerfile
    let mut docker_files = BTreeMap::new();
    docker_files.insert(
        "Dockerfile".to_owned(),
        "FROM golang:1.23 AS builder\nFROM debian:bookworm-slim\n".to_owned(),
    );
    let docker_cfg = resolve_repo_config_from_files(&docker_files).expect("dockerfile");
    assert_eq!(docker_cfg.source, ToolchainSource::Dockerfile);
    assert_eq!(docker_cfg.image, "debian:bookworm-slim");

    // 5. Empty repo -> fail closed (no silent heuristics!)
    let err = resolve_repo_config_from_files(&BTreeMap::new()).expect_err("must fail closed");
    assert_eq!(err, ConfigError::NoDeterministicToolchain);
}

// ============================================================================
// 2. All 5 Tier-2 Authoritative Framework Manifest Translators + Fail-Closed
// ============================================================================

#[test]
fn distill_translates_all_five_tier2_manifests_and_rejects_unknown_fail_closed() {
    // Tier 2.1: `.wrangler/deploy/config.json` -> `dist/server/wrangler.json`
    let mut wrangler_input = DistillInput::default();
    wrangler_input.files.insert(
        ".wrangler/deploy/config.json".to_owned(),
        r#"{"configPath":"../../dist/server/wrangler.json"}"#.to_owned(),
    );
    wrangler_input.files.insert(
        "dist/server/wrangler.json".to_owned(),
        r#"{"main":"./index.js","compatibility_date":"2026-01-01","assets":{"directory":"../client"}}"#
            .to_owned(),
    );
    let res1 = translate_authoritative_manifest(&wrangler_input).expect("wrangler redirect");
    assert_eq!(res1.tier, DistillTier::Tier2WranglerRedirect);
    assert_eq!(res1.manifest.runtime, OutputRuntime::Workerd);
    assert_eq!(res1.manifest.bundle_root, "dist/server");
    assert_eq!(res1.manifest.entry, "index.js");
    assert_eq!(res1.manifest.assets.as_deref(), Some("dist/client"));
    assert_eq!(res1.manifest.compat_date.as_deref(), Some("2026-01-01"));
    assert!(!res1.static_assets_only);

    // Tier 2.2: Next.js OpenNext (`.open-next/worker.js` + `.open-next/assets/` + `wrangler.jsonc`)
    let mut opennext_input = DistillInput::default();
    opennext_input
        .existing_paths
        .insert(".open-next/worker.js".to_owned());
    opennext_input
        .existing_paths
        .insert(".open-next/assets".to_owned());
    opennext_input.files.insert(
        "wrangler.jsonc".to_owned(),
        "// OpenNext config\n{\n  \"main\": \".open-next/worker.js\",\n  \"compatibility_date\": \"2026-02-01\",\n}\n"
            .to_owned(),
    );
    let res2 = translate_authoritative_manifest(&opennext_input).expect("opennext");
    assert_eq!(res2.tier, DistillTier::Tier2OpenNext);
    assert_eq!(res2.manifest.bundle_root, ".open-next");
    assert_eq!(res2.manifest.entry, "worker.js");
    assert_eq!(res2.manifest.assets.as_deref(), Some(".open-next/assets"));
    assert_eq!(res2.manifest.compat_date.as_deref(), Some("2026-02-01"));

    // Tier 2.3: Nitro / Nuxt (`.output/nitro.json`)
    let mut nitro_input = DistillInput::default();
    nitro_input.files.insert(
        ".output/nitro.json".to_owned(),
        r#"{"date":"2026-03-10T00:00:00Z","preset":"cloudflare-module"}"#.to_owned(),
    );
    nitro_input
        .existing_paths
        .insert(".output/server/index.mjs".to_owned());
    nitro_input
        .existing_paths
        .insert(".output/public".to_owned());
    let res3 = translate_authoritative_manifest(&nitro_input).expect("nitro");
    assert_eq!(res3.tier, DistillTier::Tier2Nitro);
    assert_eq!(res3.manifest.bundle_root, ".output/server");
    assert_eq!(res3.manifest.entry, "index.mjs");
    assert_eq!(res3.manifest.assets.as_deref(), Some(".output/public"));

    // Tier 2.4: Rust WASI Preview 2 (`cargo build --target wasm32-wasip2 --message-format=json`)
    let cargo_input = DistillInput {
        cargo_wasi_json: Some(
            r#"{"reason":"compiler-artifact","filenames":["/workspace/target/wasm32-wasip2/release/api_edge.wasm"]}"#
                .to_owned(),
        ),
        workspace_root_prefix: Some("/workspace".to_owned()),
        ..DistillInput::default()
    };
    let res4 = translate_authoritative_manifest(&cargo_input).expect("cargo wasi");
    assert_eq!(res4.tier, DistillTier::Tier2CargoWasi);
    assert_eq!(res4.manifest.runtime, OutputRuntime::Wasmtime);
    assert_eq!(res4.manifest.bundle_root, "target/wasm32-wasip2/release");
    assert_eq!(res4.manifest.entry, "api_edge.wasm");

    // Tier 2.5: Pure static site (`dist/index.html` with NO server entry)
    let mut static_input = DistillInput::default();
    static_input
        .existing_paths
        .insert("dist/index.html".to_owned());
    let res5 = translate_authoritative_manifest(&static_input).expect("static site");
    assert_eq!(res5.tier, DistillTier::Tier2StaticSite);
    assert!(res5.static_assets_only);
    assert_eq!(res5.manifest.assets.as_deref(), Some("dist"));

    // Static site WITH ambiguous server entry -> fail closed!
    static_input
        .existing_paths
        .insert("dist/worker.js".to_owned());
    assert!(matches!(
        translate_authoritative_manifest(&static_input),
        Err(DistillError::NoAuthoritativeManifest { .. })
    ));

    // Tier 3: Neither Tier 1 nor Tier 2 -> fail closed!
    let mut arbitrary_js = DistillInput::default();
    arbitrary_js
        .existing_paths
        .insert("src/index.js".to_owned());
    assert!(matches!(
        translate_authoritative_manifest(&arbitrary_js),
        Err(DistillError::NoAuthoritativeManifest { .. })
    ));

    // Path traversal / `.env` injection in Tier 1 manifest -> fail closed!
    let mut evil_tier1 = DistillInput::default();
    evil_tier1.files.insert(
        ".mabox/output/manifest.json".to_owned(),
        r#"{"version":1,"runtime":"workerd","bundle_root":"../secrets","entry":".env"}"#.to_owned(),
    );
    assert!(matches!(
        translate_authoritative_manifest(&evil_tier1),
        Err(DistillError::UnsafePath(_))
    ));
}

// ============================================================================
// 3. RFC-0004 §7 Extension Slots (Grant Attenuation, StagedEffect, Redaction)
// ============================================================================

#[test]
fn grant_enforces_intersection_zsp_and_monotonic_attenuation() {
    let mut caps = BTreeMap::new();
    caps.insert("sandbox.exec".to_owned(), CapabilityLevel::DirectWrite);
    caps.insert("repo.patch".to_owned(), CapabilityLevel::StageWrite);

    let parent = Grant {
        grant_id: "g-parent".to_owned(),
        principal: Principal::Human {
            subject: "alice".to_owned(),
            tenant: "acme".to_owned(),
        },
        ceiling: CapabilityLevel::StageWrite,
        capabilities: caps,
        issued_at_ms: 1_000,
        ttl_ms: 10_000,
    };

    // Intersection law: DirectWrite ∩ StageWrite == StageWrite
    assert_eq!(
        parent.effective_capability("sandbox.exec", 2_000),
        CapabilityLevel::StageWrite
    );
    // Zero standing privileges: expired grant yields Deny
    assert_eq!(
        parent.effective_capability("sandbox.exec", 11_000),
        CapabilityLevel::Deny
    );

    // Valid monotonic child attenuation succeeds.
    let mut child_caps = BTreeMap::new();
    child_caps.insert("repo.patch".to_owned(), CapabilityLevel::StageWrite);
    let child = parent
        .attenuate(
            "g-child".to_owned(),
            Principal::Agent {
                harness: "codex".to_owned(),
                model: "o4".to_owned(),
                version: "1".to_owned(),
                owner_subject: "alice".to_owned(),
            },
            CapabilityLevel::StageWrite,
            child_caps,
            5_000,
            2_000,
        )
        .expect("valid child attenuation");
    assert_eq!(
        child.effective_capability("repo.patch", 3_000),
        CapabilityLevel::StageWrite
    );

    // Attempted privilege escalation (DirectWrite > parent ceiling StageWrite) fails closed!
    let mut bad_caps = BTreeMap::new();
    bad_caps.insert("sandbox.exec".to_owned(), CapabilityLevel::DirectWrite);
    let esc = parent.attenuate(
        "g-escalate".to_owned(),
        Principal::Agent {
            harness: "codex".to_owned(),
            model: "o4".to_owned(),
            version: "1".to_owned(),
            owner_subject: "alice".to_owned(),
        },
        CapabilityLevel::DirectWrite,
        bad_caps,
        5_000,
        2_000,
    );
    assert!(matches!(esc, Err(DomainError::GrantEscalation(_))));
}

#[test]
fn secret_redaction_strips_plaintext_tokens_and_preserves_placeholders() {
    let raw = "auth Bearer secretTokenValue9999 ghp_abc1234567890xyz sk-livekey123456789 MABOX_SECRET_API_KEY";
    let clean = redact_secrets(raw, &[]);
    assert!(!clean.contains("secretTokenValue9999"));
    assert!(!clean.contains("ghp_abc1234567890xyz"));
    assert!(!clean.contains("sk-livekey123456789"));
    assert!(clean.contains("MABOX_SECRET_REDACTED_"));
    assert!(clean.contains("MABOX_SECRET_API_KEY"));

    let staged = StagedEffect::GitPatch {
        repo_id: "acme/shop".to_owned(),
        base_commit_sha: "aaa".to_owned(),
        head_commit_sha: "bbb".to_owned(),
        patch_cas_ref: Some("cas://patches/123".to_owned()),
        files_changed: vec!["src/lib.rs".to_owned()],
    };
    let json_val = serde_json::to_value(&staged).expect("serialize");
    assert_eq!(json_val["kind"], "git_patch");
}

// ============================================================================
// 4. Full Phase 1 E2E Loop + Live HTTP Server + SQLite File Roundtrip
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase1_e2e_main_bake_multi_harness_pr_evidence_promote_trajectory_and_sqlite_roundtrip() {
    // Verify embedded PostgreSQL DDL defines all 4 RFC-0003 tables + mirrors + RFC-0004 slots.
    for table in [
        "mabox_git.github_mirrors",
        "mabox_git.git_refs",
        "mabox_git.git_wal",
        "mabox_git.changes",
        "mabox_git.change_bindings",
        "mabox_git.trajectories",
        "mabox_git.grants",
        "mabox_git.intents",
        "mabox_git.attempts",
    ] {
        assert!(
            POSTGRES_SCHEMA_SQL.contains(table),
            "schema.sql missing {table}"
        );
    }

    let tmp_dir = std::env::temp_dir().join(format!("mabox-git-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let db_path = tmp_dir.join("forge.sqlite3");

    let store = Arc::new(SqliteForgeStore::open_file(&db_path).expect("open sqlite"));
    let cas = Arc::new(InMemoryCasStore::new());
    let mabox = Arc::new(MockMaboxClient::new(Some("claude-code")));

    let mut repo_files = BTreeMap::new();
    repo_files.insert(
        ".mabox/git.toml".to_owned(),
        r#"
version = 1

[env]
image = "node:22-bookworm"
setup = "pnpm install --frozen-lockfile"
verify = "pnpm test && pnpm typecheck"
build_allow_hosts = ["registry.npmjs.org"]

[deploy]
mode = "auto"
domain = "shop.acme.dev"

[security]
min_isolation = "micro_vm"
allow_hosts = []
hide = [".env", ".env.*", "*.pem", "*.key", ".git/hooks"]

[secrets]
DATABASE_URL = { ref = "vault://prod/db", hosts = ["db.internal"] }

[trajectory]
capture = true
compat = ["agent-trace", "entire"]
export_for_training = false
"#
        .to_owned(),
    );
    let github = Arc::new(MockGitHubClient::new("1111111111111111", repo_files));
    github
        .state
        .lock()
        .expect("lock")
        .open_prs
        .push(GitHubPullRequest {
            number: 42,
            title: "Add cart coupon validation".to_owned(),
            head_sha: "4242424242424242".to_owned(),
            base_sha: "1111111111111111".to_owned(),
            head_ref: "feat/coupons".to_owned(),
            base_ref: "main".to_owned(),
        });

    let webhook_secret = "whsec_test_secret_12345".to_owned();
    let companion = Arc::new(ForgeCompanion::new(
        Arc::clone(&store),
        mabox.clone(),
        github.clone(),
        cas.clone(),
        "preview.mabox.local",
        Some(webhook_secret.clone()),
    ));

    // Start real HTTP `mabox-git-server` on an ephemeral localhost port!
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server_task = tokio::spawn(server::serve_listener(listener, Arc::clone(&companion)));

    let http = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. Health check
    let health_bytes = http
        .get(format!("{base}/healthz"))
        .send()
        .await
        .expect("healthz")
        .bytes()
        .await
        .expect("bytes");
    let health_json: Value = serde_json::from_slice(&health_bytes).expect("json");
    assert_eq!(health_json["status"], "ok");

    // 2. Register bidirectional GitHub mirror -> triggers cold main Golden Snapshot bake.
    let reg_body = serde_json::to_vec(&RegisterMirrorRequest {
        repo: "acme/shop".to_owned(),
        sync_mode: MirrorSyncMode::Bidirectional,
        default_branch: Some("main".to_owned()),
        bake_now: true,
        local_only: false,
    })
    .expect("encode");
    let reg_resp = http
        .post(format!("{base}/v1/mirrors"))
        .header("content-type", "application/json")
        .body(reg_body)
        .send()
        .await
        .expect("register mirror");
    assert_eq!(reg_resp.status().as_u16(), 201);
    let reg_json: Value =
        serde_json::from_slice(&reg_resp.bytes().await.expect("bytes")).expect("json");
    let first_template_id = reg_json["mirror"]["current_main_template_id"]
        .as_str()
        .expect("first template id")
        .to_owned();
    assert!(reg_json["initial_bake"]["incremental_from"].is_null());

    // 3. Push webhook to `main` with BAD HMAC signature -> fail-closed 401!
    let push_payload = serde_json::to_vec(&json!({
        "ref": "refs/heads/main",
        "before": "1111111111111111",
        "after": "2222222222222222",
        "repository": { "full_name": "acme/shop" }
    }))
    .expect("encode push");
    let bad_sig_resp = http
        .post(format!("{base}/v1/webhooks/github"))
        .header("x-github-event", "push")
        .header("x-hub-signature-256", "sha256=0000")
        .body(push_payload.clone())
        .send()
        .await
        .expect("bad sig");
    assert_eq!(bad_sig_resp.status().as_u16(), 401);

    // 4. Push webhook to `main` with VALID HMAC signature ->
    //    (a) incremental Golden Snapshot bake (`base_template_id == first_template_id`)
    //    (b) automatically refreshes open PR #42 preview & posts signed PR evidence comment!
    let good_sig = compute_github_webhook_signature(&webhook_secret, &push_payload);
    verify_github_webhook_signature(&webhook_secret, &push_payload, Some(&good_sig))
        .expect("sig verifies");
    let push_resp = http
        .post(format!("{base}/v1/webhooks/github"))
        .header("x-github-event", "push")
        .header("x-hub-signature-256", good_sig)
        .body(push_payload)
        .send()
        .await
        .expect("valid push");
    assert_eq!(push_resp.status().as_u16(), 200);
    let push_json: Value =
        serde_json::from_slice(&push_resp.bytes().await.expect("bytes")).expect("json");
    assert_eq!(push_json["handled"], true);
    assert_eq!(
        push_json["bake"]["incremental_from"].as_str(),
        Some(first_template_id.as_str())
    );
    let second_template_id = push_json["bake"]["template"]["template_id"]
        .as_str()
        .expect("second template")
        .to_owned();
    assert_ne!(second_template_id, first_template_id);
    assert!(
        push_json["evidence_comment_url"]
            .as_str()
            .is_some_and(|u| u.contains("/pull/42#issuecomment-"))
    );

    // Check ADR-011: template build had `registry.npmjs.org`, runtime PR sandbox did NOT!
    {
        let st = mabox.state.lock().expect("lock");
        assert_eq!(st.template_requests.len(), 2);
        assert_eq!(
            st.template_requests[1].base_template_id.as_deref(),
            Some(first_template_id.as_str())
        );
        assert!(
            st.template_requests[1]
                .build_network_allowed_hosts
                .iter()
                .any(|h| h == "registry.npmjs.org")
        );
        assert_eq!(st.sandbox_requests.len(), 1);
        assert_eq!(
            st.sandbox_requests[0].policy.allow_hosts,
            Vec::<String>::new()
        );
        assert_eq!(st.service_requests[0].min_replicas, 0);
        assert_eq!(
            st.service_requests[0].min_isolation,
            IsolationFloor::MicroVm
        );
    }

    // Check signed PR evidence comment posted to PR #42.
    {
        let gh = github.state.lock().expect("lock");
        assert_eq!(gh.posted_comments.len(), 1);
        let (pr_num, body) = &gh.posted_comments[0];
        assert_eq!(*pr_num, 42);
        assert!(body.contains("mabox-git-evidence:v1"));
        assert!(body.contains("VERIFIED"));
        assert!(body.contains("deadbeefcafebabe"));
        assert!(body.contains("Scale-to-Zero"));
        assert!(body.contains("mabox git attach mr/42"));
        assert!(body.contains("training_opt_in=false"));
    }

    // 5. Multi-harness (>= 3 harnesses) parallel Issue run via HTTP API.
    let run_req = RunIssueRequest {
        repo_id: "acme/shop".to_owned(),
        issue_id: "issue/108".to_owned(),
        harnesses: vec![
            "codex".to_owned(),
            "claude-code".to_owned(),
            "openma".to_owned(),
        ],
        verify: true,
        prompt: Some("Fix coupon rounding".to_owned()),
        pr_number: Some(42),
        owner: Some("alice".to_owned()),
        solve_cmd: None,
        verify_cmd: None,
    };
    let run_resp = http
        .post(format!("{base}/v1/issues/issue%2F108/run"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&run_req).expect("encode"))
        .send()
        .await
        .expect("run issue");
    assert_eq!(run_resp.status().as_u16(), 200);
    let run_json: Value =
        serde_json::from_slice(&run_resp.bytes().await.expect("bytes")).expect("json");

    let change_id = run_json["change"]["change_id"]
        .as_str()
        .expect("change_id")
        .to_owned();
    let trace_id = run_json["trajectory"]["trace_id"]
        .as_str()
        .expect("trace_id")
        .to_owned();
    assert_eq!(run_json["base_template_id"], second_template_id);
    assert_eq!(run_json["trajectory"]["training_opt_in"], false);

    // Verify all 3 harnesses shared the exact same `second_template_id` (zero N x M builds!).
    let attempts = run_json["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 3);
    assert_eq!(attempts[0]["harness_ref"], "codex");
    assert_eq!(attempts[0]["status"], "selected");
    assert_eq!(attempts[1]["harness_ref"], "claude-code");
    assert_eq!(attempts[1]["status"], "failed");
    assert_eq!(attempts[2]["harness_ref"], "openma");
    assert_eq!(attempts[2]["status"], "verified");
    for att in attempts {
        assert_eq!(att["base_template_id"], second_template_id);
    }
    {
        let st = mabox.state.lock().expect("lock");
        // Still only 2 template bakes total (zero N x M template builds during multi-harness run!).
        assert_eq!(st.template_requests.len(), 2);
        // The 3 multi-harness sandboxes all received orthogonal harness refs and zero build_allow_hosts!
        let harness_sandboxes = &st.sandbox_requests[1..];
        assert_eq!(harness_sandboxes.len(), 3);
        let harnesses_seen: BTreeSet<String> = harness_sandboxes
            .iter()
            .filter_map(|s| s.harness.clone())
            .collect();
        assert_eq!(harnesses_seen.len(), 3);
        for sb in harness_sandboxes {
            assert_eq!(sb.template_id, second_template_id);
            assert_eq!(sb.policy.allow_hosts, Vec::<String>::new());
        }
    }

    // 6. Inspect sidecar trajectory: verify failed sibling branch is preserved,
    //    `training_opt_in == false`, ZERO plaintext secrets leaked, and compact note < 4 KiB!
    let traj_resp = http
        .get(format!("{base}/v1/trajectories/{trace_id}"))
        .send()
        .await
        .expect("get trajectory");
    assert_eq!(traj_resp.status().as_u16(), 200);
    let traj_bytes = traj_resp.bytes().await.expect("bytes");
    let traj_text = String::from_utf8_lossy(&traj_bytes);
    assert!(
        !traj_text.contains("ghp_superSecretToken1234567890"),
        "plaintext secret leaked into trajectory!"
    );
    assert!(traj_text.contains("MABOX_SECRET_REDACTED_"));
    assert!(traj_text.contains("MABOX_SECRET_DATABASE_URL"));

    let traj_json: Value = serde_json::from_slice(&traj_bytes).expect("json");
    assert_eq!(traj_json["record"]["training_opt_in"], false);
    assert_eq!(traj_json["trajectory"]["training_opt_in"], false);
    assert_eq!(
        traj_json["trajectory"]["tree"]
            .as_array()
            .expect("tree")
            .len(),
        3
    );
    assert!(
        traj_json["git_note"]["agent_trace"]["trace_uri"]
            .as_str()
            .is_some_and(|u| u.starts_with("cas://traces/"))
    );
    assert!(traj_json["git_note"]["entire"]["session_id"].is_string());

    // Training export must fail closed because `training_opt_in == false`.
    let decoded_traj: mabox_git::ExecutableTrajectory =
        serde_json::from_value(traj_json["trajectory"].clone()).expect("decode traj");
    assert!(matches!(
        decoded_traj.export_for_training(false, &[]),
        Err(TrajectoryError::TrainingOptOut(_))
    ));
    assert!(matches!(
        decoded_traj.export_for_training(true, &[]),
        Err(TrajectoryError::TrainingOptOut(_))
    ));

    // 7. Resolve `mabox git attach` target (ACP 3-pipe WSS handoff).
    let attach_resp = http
        .get(format!("{base}/v1/changes/{change_id}/attach"))
        .send()
        .await
        .expect("attach");
    assert_eq!(attach_resp.status().as_u16(), 200);
    let attach_json: Value =
        serde_json::from_slice(&attach_resp.bytes().await.expect("bytes")).expect("json");
    assert_eq!(attach_json["harness"], "codex");
    assert!(attach_json["stdio_ws_url"].as_str().is_some_and(|u| {
        u.starts_with("ws://127.0.0.1:8080/_mabox/agent/") && u.ends_with("/stdio")
    }));

    // 8. Record human review / ACP takeover feedback (redacting secrets, keeping opt_in=false).
    let updated_traj = companion
        .record_human_feedback(
            &change_id,
            HumanFeedback {
                review_comments: vec![
                    "Tighten edge case; do not log sk-secretkey999999".to_owned(),
                ],
                takeover_acp_diff: Some(
                    "diff --git a/coupon.ts b/coupon.ts\n+return Math.max(0, total);\n".to_owned(),
                ),
                final_merged_commit: Some("9999999999999999".to_owned()),
            },
        )
        .expect("human feedback");
    assert!(!updated_traj.training_opt_in);
    assert!(
        updated_traj
            .human_diff_cas_ref
            .as_deref()
            .is_some_and(|r| r.starts_with("cas://diffs/"))
    );
    let human_blob = cas.get_blob(&updated_traj.blob_cas_ref).expect("cas blob");
    let decoded_after =
        mabox_git::ExecutableTrajectory::decode_ndjson_zstd(&human_blob).expect("decode zstd");
    assert!(!decoded_after.human_feedback.review_comments[0].contains("sk-secretkey999999"));

    // 9. Deploy / promote via Tier-2 Wrangler redirect manifest with `--canary 10`!
    let mut deploy_distill = DistillInput::default();
    deploy_distill.files.insert(
        ".wrangler/deploy/config.json".to_owned(),
        r#"{"configPath":"../../dist/server/wrangler.json"}"#.to_owned(),
    );
    deploy_distill.files.insert(
        "dist/server/wrangler.json".to_owned(),
        r#"{"main":"./index.js","assets":{"directory":"../client"},"compatibility_date":"2026-01-01"}"#
            .to_owned(),
    );
    let deploy_payload = json!({
        "prod": true,
        "canary_pct": 10,
        "mode": "isolate",
        "distill_input": deploy_distill,
    });
    let deploy_resp = http
        .post(format!("{base}/v1/changes/{change_id}/deploy"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&deploy_payload).expect("encode"))
        .send()
        .await
        .expect("deploy");
    assert_eq!(deploy_resp.status().as_u16(), 200);
    let deploy_json: Value =
        serde_json::from_slice(&deploy_resp.bytes().await.expect("bytes")).expect("json");
    assert_eq!(deploy_json["promotion"]["mode"], "isolate");
    assert_eq!(deploy_json["promotion"]["traffic_weight_pct"], 10);
    assert_eq!(deploy_json["promotion"]["url"], "https://shop.acme.dev");
    assert_eq!(deploy_json["distill"]["tier"], "tier2_wrangler_redirect");

    // Explicit `mode = "isolate"` with NO authoritative manifest -> fail-closed 400!
    let bad_deploy = http
        .post(format!("{base}/v1/changes/{change_id}/deploy"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&json!({ "prod": true, "mode": "isolate" })).expect("encode"))
        .send()
        .await
        .expect("bad deploy");
    assert_eq!(bad_deploy.status().as_u16(), 400);

    server_task.abort();

    // 10. SQLite file roundtrip verification (reopen from disk!) + Per-Ref CAS conflict test!
    let reopened = SqliteForgeStore::open_file(&db_path).expect("reopen sqlite");
    let persisted_mirror = reopened
        .get_mirror("acme/shop")
        .expect("get_mirror")
        .expect("mirror exists");
    assert_eq!(
        persisted_mirror.current_main_template_id.as_deref(),
        Some(second_template_id.as_str())
    );
    let persisted_change = reopened
        .get_change(&change_id)
        .expect("get_change")
        .expect("change exists");
    assert_eq!(persisted_change.pr_number, Some(42));
    let persisted_binding = reopened
        .get_latest_binding(&change_id)
        .expect("get_binding")
        .expect("binding exists");
    assert_eq!(persisted_binding.base_template_id, second_template_id);
    assert!(persisted_binding.attestation_sig.is_some());
    let persisted_traj = reopened
        .get_trajectory(&trace_id)
        .expect("get_trajectory")
        .expect("trajectory exists");
    assert!(!persisted_traj.training_opt_in);
    let attempts_from_db = reopened
        .list_attempts_for_intent(persisted_change.intent_id.as_deref().expect("intent_id"))
        .expect("list_attempts");
    assert_eq!(attempts_from_db.len(), 3);
    assert!(
        attempts_from_db
            .iter()
            .any(|a| a.status == AttemptStatus::Selected)
    );

    // Per-Ref CAS mismatch fails closed!
    let cas_err = reopened
        .cas_update_git_ref(
            "acme/shop",
            "refs/heads/main",
            Some("stale_oid"),
            "3333333333333333",
            "cas://git/packs/3333",
            2_000,
        )
        .expect_err("stale CAS must fail");
    assert!(matches!(cas_err, StoreError::CasMismatch { .. }));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn workspace_dir_distill_local_cas_and_conflicted_change_fail_closed() {
    let tmp = std::env::temp_dir().join(format!("mabox-git-fs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join(".wrangler/deploy")).expect("mkdir");
    std::fs::create_dir_all(tmp.join("dist/server")).expect("mkdir");
    std::fs::create_dir_all(tmp.join("dist/client")).expect("mkdir");
    std::fs::write(
        tmp.join(".wrangler/deploy/config.json"),
        r#"{"configPath":"../../dist/server/wrangler.json"}"#,
    )
    .expect("write redirect");
    std::fs::write(
        tmp.join("dist/server/wrangler.json"),
        r#"{"main":"./index.js","assets":{"directory":"../client"},"compatibility_date":"2026-01-01"}"#,
    )
    .expect("write wrangler");

    let resolved = translate_workspace_dir(&tmp, None).expect("dir distill");
    assert_eq!(resolved.tier, DistillTier::Tier2WranglerRedirect);
    assert_eq!(resolved.manifest.bundle_root, "dist/server");
    assert_eq!(resolved.manifest.entry, "index.js");

    let cas = LocalDirCasStore::open(tmp.join("cas")).expect("open local cas");
    let uri = cas.put_blob("traces", b"hello-zstd").expect("put");
    assert!(uri.starts_with("cas://traces/"));
    assert_eq!(cas.get_blob(&uri).expect("get"), b"hello-zstd");

    // Conflicted change cannot transition to Ready/Merged (fail-closed).
    let mut conflicted = ChangeRecord {
        change_id: "chg-conflict".to_owned(),
        repo_id: "acme/shop".to_owned(),
        parent_change_id: None,
        intent_id: None,
        pr_number: Some(9),
        head_commit_sha: "aaa".to_owned(),
        base_commit_sha: "bbb".to_owned(),
        conflict_state: ConflictState::Conflicted,
        status: ChangeStatus::Verifying,
        staged_effects: Vec::new(),
        updated_at_ms: 100,
    };
    assert!(matches!(
        conflicted.transition(ChangeStatus::Ready, 200),
        Err(DomainError::ConflictedChange(_))
    ));

    let _ = std::fs::remove_dir_all(&tmp);
}
