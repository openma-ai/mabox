//! RFC-0004 Headless Agent-First Protocol integration tests (`--no-ui`, Issue #152):
//! `Space -> Intent -> Grant attenuation/enforcement -> Parallel Attempt ->
//!  Independent Cross-Verify -> Review/Feedback -> CommitGuard / NeedsDecision -> Merge & Deploy`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use mabox_git::{
    AttestationPublicKey, CapabilityLevel, CheckpointResponse, CommitStatusPayload,
    CreateSandboxRequest, CreateTemplateRequest, ExecCommandRequest, ExecCommandResponse,
    ExecutionAttestation, ForgeCompanion, GitHubApiClient, GitHubCommentReceipt, GitHubError,
    GitHubIssue, GitHubPullRequest, GitHubRepoInfo, GitObject, Grant, InMemoryCasStore,
    MaboxApiError, MaboxPublicApiClient, Principal, PromoteSandboxRequest, PromoteSandboxResponse,
    RunIssueRequest, SandboxResponse, ServerOptions, ServiceResponse, SqliteForgeStore,
    TemplateResponse, UpsertServiceRequest, build_commit_object, build_packfile_v2,
    build_tree_hierarchy_from_files, server,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct UnusedGitHubClient;

impl GitHubApiClient for UnusedGitHubClient {
    fn fetch_repo_info(
        &self,
        owner: &str,
        repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubRepoInfo, GitHubError>> {
        panic!("unexpected GitHub fetch_repo_info({owner}/{repo})");
    }

    fn fetch_repo_files(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
        _paths: &[String],
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<BTreeMap<String, String>, GitHubError>> {
        panic!("unexpected GitHub fetch_repo_files({owner}/{repo}@{git_ref})");
    }

    fn list_open_pull_requests(
        &self,
        owner: &str,
        repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<GitHubPullRequest>, GitHubError>> {
        panic!("unexpected GitHub list_open_pull_requests({owner}/{repo})");
    }

    fn fetch_issue(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubIssue, GitHubError>> {
        panic!("unexpected GitHub fetch_issue({owner}/{repo}#{issue_number})");
    }

    fn post_pr_comment(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        _body: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubCommentReceipt, GitHubError>> {
        panic!("unexpected GitHub post_pr_comment({owner}/{repo}#{pr_number})");
    }

    fn set_commit_status(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        _status: CommitStatusPayload,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<(), GitHubError>> {
        panic!("unexpected GitHub set_commit_status({owner}/{repo}@{sha})");
    }
}

#[derive(Default)]
struct ProtocolMaboxState {
    next_changed_file: String,
    sandbox_files: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
}

struct ProtocolMaboxClient {
    state: Mutex<ProtocolMaboxState>,
}

impl ProtocolMaboxClient {
    fn new(changed_file: &str) -> Self {
        Self {
            state: Mutex::new(ProtocolMaboxState {
                next_changed_file: changed_file.to_owned(),
                sandbox_files: BTreeMap::new(),
            }),
        }
    }

    fn set_changed_file(&self, path: &str) {
        path.clone_into(&mut self.state.lock().expect("lock").next_changed_file);
    }
}

impl MaboxPublicApiClient for ProtocolMaboxClient {
    fn endpoint(&self) -> &'static str {
        "http://127.0.0.1:18080"
    }

    fn create_template(
        &self,
        req: CreateTemplateRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<TemplateResponse, MaboxApiError>> {
        Box::pin(async move {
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
            let mut st = self.state.lock().expect("lock");
            let file = st.next_changed_file.clone();
            st.sandbox_files
                .entry(req.sandbox_id.clone())
                .or_default()
                .insert(
                    format!("/workspace/{file}"),
                    format!("// updated {file}\n").into_bytes(),
                );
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
            let joined = req.command.join(" ");
            if joined.contains("__MABOX_DIFF_SEP__") {
                let file = self.state.lock().expect("lock").next_changed_file.clone();
                let stdout = format!(
                    "M\t100644\t{file}\n__MABOX_DIFF_SEP__\ndiff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -1 +1 @@\n-old\n+new\n"
                );
                return Ok(ExecCommandResponse {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                    attestation: None,
                });
            }
            Ok(ExecCommandResponse {
                exit_code: 0,
                stdout: "verified ok".to_owned(),
                stderr: String::new(),
                attestation: Some(ExecutionAttestation {
                    attestation_id: format!("att-{}", req.sandbox_id),
                    key_id: "node-ed25519-live-k1".to_owned(),
                    algorithm: "ed25519".to_owned(),
                    template_digest: "sha256:aaaa".to_owned(),
                    harness_digest: Some("sha256:bbbb".to_owned()),
                    input_checkpoint: None,
                    output_checkpoint: Some(format!("cp-{}", req.sandbox_id)),
                    egress_hosts: Vec::new(),
                    exit_code: 0,
                    signature_hex: "0123456789abcdef0123456789abcdef0123456789abcdef".to_owned(),
                    issued_at_ms: 1_700_000_000_000,
                    signed_envelope: None,
                }),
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
                cas_digest: Some("cas://cp/verified".to_owned()),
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
            Ok(PromoteSandboxResponse {
                service_id: req.service_id,
                revision_id: format!("rev-{sb}"),
                mode: req.mode,
                url: format!(
                    "https://{}",
                    req.domain
                        .unwrap_or_else(|| "prod.preview.mabox.local".to_owned())
                ),
                traffic_weight_pct: req.canary_weight_pct,
                artifact_cas_digest: Some("sha256:prod".to_owned()),
                checkpoint_id: Some(format!("cp-{sb}")),
            })
        })
    }

    fn upsert_service(
        &self,
        req: UpsertServiceRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<ServiceResponse, MaboxApiError>> {
        Box::pin(async move {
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
        Box::pin(async {
            Ok(vec![AttestationPublicKey {
                key_id: "node-ed25519-live-k1".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: "11".repeat(32),
            }])
        })
    }

    fn read_dormant_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<u8>, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let p = path.to_owned();
        Box::pin(async move {
            let st = self.state.lock().expect("lock");
            st.sandbox_files
                .get(&sb)
                .and_then(|files| files.get(&p))
                .cloned()
                .ok_or_else(|| MaboxApiError::new(Some(404), format!("missing {sb}:{p}")))
        })
    }

    fn write_sandbox_file(
        &self,
        sandbox_id: &str,
        path: &str,
        content: &[u8],
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<(), MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let p = path.to_owned();
        let bytes = content.to_vec();
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock")
                .sandbox_files
                .entry(sb)
                .or_default()
                .insert(p, bytes);
            Ok(())
        })
    }
}

async fn seed_pack_repo(companion: &ForgeCompanion, owner: &str, repo: &str) -> String {
    let repo_id = format!("{owner}/{repo}");
    let cfg_blob =
        GitObject::blob(b"[env]\nimage = \"node:20-alpine\"\nverify = \"node test.js\"\n".to_vec());
    let src_blob = GitObject::blob(b"module.exports = (a, b) => a - b;\n".to_vec());
    let mut files = BTreeMap::new();
    files.insert(
        ".mabox/git.toml".to_owned(),
        ("100644".to_owned(), cfg_blob.oid()),
    );
    files.insert(
        "src/math.js".to_owned(),
        ("100644".to_owned(), src_blob.oid()),
    );
    let (root_tree, trees) = build_tree_hierarchy_from_files(&files);
    let commit = build_commit_object(
        &root_tree.oid_hex(),
        &[],
        "Agent <a@mabox.local> 1700000000 +0000",
        "Agent <a@mabox.local> 1700000000 +0000",
        "initial commit\n",
    );
    let commit_sha = commit.oid_hex();
    let mut objs = vec![cfg_blob, src_blob];
    objs.extend(trees);
    objs.push(commit);
    let pack = build_packfile_v2(&objs).expect("pack");
    let stored = companion
        .pack_store()
        .put_pack(&pack, false)
        .await
        .expect("put pack");
    let _ = companion
        .store()
        .ensure_repo(owner, repo, "main", 10)
        .expect("ensure repo");
    let _ = companion
        .store()
        .cas_update_git_ref(
            &repo_id,
            "refs/heads/main",
            None,
            &commit_sha,
            &stored.pack_cas_ref,
            10,
        )
        .expect("seed main");
    commit_sha
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn headless_no_ui_full_rfc0004_agent_first_protocol_loop() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let mabox = Arc::new(ProtocolMaboxClient::new("src/math.js"));
    let github = Arc::new(UnusedGitHubClient);
    let cas = Arc::new(InMemoryCasStore::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");

    let companion = Arc::new(
        ForgeCompanion::new(
            Arc::clone(&store),
            mabox.clone(),
            github,
            cas,
            "preview.mabox.local",
            None,
        )
        .with_public_git_base_url(&base)
        .with_require_grants(true),
    );
    let _seed_sha = seed_pack_repo(&companion, "acme", "kernel").await;

    // Strictly headless (`--no-ui`): `ui_disabled == true`.
    let srv = tokio::spawn(server::serve_listener_with_options(
        listener,
        Arc::clone(&companion),
        ServerOptions {
            ui_dir: None,
            ui_disabled: true,
        },
    ));
    let http = reqwest::Client::new();

    // 0. Verify `--no-ui` is enforced (`GET /` returns 404, `/healthz` reports `ui_enabled: false`).
    let health: Value = serde_json::from_slice(
        &http
            .get(format!("{base}/healthz"))
            .send()
            .await
            .expect("healthz")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(health["ui_enabled"], false);
    assert_eq!(
        http.get(format!("{base}/"))
            .send()
            .await
            .expect("root")
            .status()
            .as_u16(),
        404
    );

    // 1. Register standalone Space (`POST /v1/spaces`).
    let space_resp = http
        .post(format!("{base}/v1/spaces"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({ "repo": "acme/kernel", "bake_now": true })).expect("json"),
        )
        .send()
        .await
        .expect("space");
    assert_eq!(space_resp.status().as_u16(), 201);

    // 2. Grant ZSP & Monotonic Attenuation (`POST /v1/grants`, `/attenuate`).
    //    (a) Agent cannot mint a root grant directly (403 fail-closed).
    let bad_root = http
        .post(format!("{base}/v1/grants"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "principal": { "kind": "agent", "harness": "rogue", "model": "x", "version": "1", "owner_subject": "alice" },
                "ceiling": "direct_write",
                "capabilities": { "repo.main": "direct_write" },
                "ttl_ms": 60_000
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("bad root");
    assert_eq!(bad_root.status().as_u16(), 403);

    //    (b) Human issues root grant.
    let root_resp = http
        .post(format!("{base}/v1/grants"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "principal": { "kind": "human", "subject": "alice", "tenant": "default" },
                "ceiling": "direct_write",
                "capabilities": {
                    "sandbox.exec": "stage_write",
                    "repo.patch": "stage_write",
                    "repo.main": "direct_write",
                    "service.deploy": "direct_write",
                    "intent.delegate": "stage_write",
                    "decision.resolve": "direct_write",
                    "policy.admin": "direct_write"
                },
                "ttl_ms": 3_600_000
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("root grant");
    assert_eq!(root_resp.status().as_u16(), 201);
    let root_json: Value =
        serde_json::from_slice(&root_resp.bytes().await.expect("bytes")).expect("json");
    let human_grant_id = root_json["grant_id"]
        .as_str()
        .expect("human grant id")
        .to_owned();
    assert_eq!(root_json["active"], true);

    //    (c) Attenuate Human root grant -> scoped Agent grant (NO `repo.main` / `decision.resolve`).
    let agent_grant_resp = http
        .post(format!("{base}/v1/grants/{human_grant_id}/attenuate"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "principal": { "kind": "agent", "harness": "codex", "model": "o4", "version": "1", "owner_subject": "alice" },
                "ceiling": "stage_write",
                "capabilities": {
                    "sandbox.exec": "stage_write",
                    "repo.patch": "stage_write",
                    "intent.delegate": "stage_write",
                    "service.deploy": "stage_write"
                },
                "ttl_ms": 600_000
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("attenuate");
    assert_eq!(agent_grant_resp.status().as_u16(), 201);
    let agent_grant_json: Value =
        serde_json::from_slice(&agent_grant_resp.bytes().await.expect("bytes")).expect("json");
    let agent_grant_id = agent_grant_json["grant_id"]
        .as_str()
        .expect("agent grant id")
        .to_owned();

    //    (d) Escalation attempt from child grant -> 403 fail-closed!
    let esc_resp = http
        .post(format!("{base}/v1/grants/{agent_grant_id}/attenuate"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "principal": { "kind": "agent", "harness": "sub", "model": "o4", "version": "1", "owner_subject": "alice" },
                "ceiling": "direct_write",
                "capabilities": { "repo.main": "direct_write" },
                "ttl_ms": 60_000
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("escalate");
    assert_eq!(esc_resp.status().as_u16(), 403);

    //    (e) Expired grant stored in SQLite -> 403 fail-closed!
    let mut exp_caps = BTreeMap::new();
    exp_caps.insert("sandbox.exec".to_owned(), CapabilityLevel::StageWrite);
    store
        .upsert_grant(&Grant {
            grant_id: "grant-expired-1".to_owned(),
            principal: Principal::Agent {
                harness: "expired".to_owned(),
                model: "m".to_owned(),
                version: "1".to_owned(),
                owner_subject: "alice".to_owned(),
            },
            ceiling: CapabilityLevel::StageWrite,
            capabilities: exp_caps,
            issued_at_ms: 1_000,
            ttl_ms: 500,
        })
        .expect("seed expired grant");
    let exp_view: Value = serde_json::from_slice(
        &http
            .get(format!("{base}/v1/grants/grant-expired-1"))
            .send()
            .await
            .expect("get expired")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(exp_view["active"], false);
    assert_eq!(exp_view["remaining_ttl_ms"], 0);

    // 3. First-Class GitHub-Free `Intent`, Claim Lease & Sub-Intent Delegation.
    let intent_resp = http
        .post(format!("{base}/v1/intents"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "repo_id": "acme/kernel",
                "title": "Fix arithmetic bug & add migration",
                "description": "Autonomous agent task without GitHub Issue",
                "verifiers": ["node test.js"],
                "budget_max_attempts": 3
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("create intent");
    assert_eq!(intent_resp.status().as_u16(), 201);
    let intent_json: Value =
        serde_json::from_slice(&intent_resp.bytes().await.expect("bytes")).expect("json");
    let intent_id = intent_json["intent_id"]
        .as_str()
        .expect("intent_id")
        .to_owned();

    // Agent 1 claims intent; Agent 2 double-claim rejected with 409 Conflict!
    let claim1 = http
        .post(format!("{base}/v1/intents/{intent_id}/claim"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({ "claimant": "agent-codex", "lease_ttl_ms": 60_000 }))
                .expect("json"),
        )
        .send()
        .await
        .expect("claim1");
    assert_eq!(claim1.status().as_u16(), 200);

    let claim2 = http
        .post(format!("{base}/v1/intents/{intent_id}/claim"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({ "claimant": "agent-other", "lease_ttl_ms": 60_000 }))
                .expect("json"),
        )
        .send()
        .await
        .expect("claim2");
    assert_eq!(claim2.status().as_u16(), 409);

    // Sub-intent delegation with attenuated grandchild grant!
    let sub_resp = http
        .post(format!("{base}/v1/intents/{intent_id}/sub-intents"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "title": "Write unit tests",
                "child_principal": { "kind": "agent", "harness": "tester", "model": "m", "version": "1", "owner_subject": "alice" },
                "child_ceiling": "stage_write",
                "child_capabilities": { "sandbox.exec": "stage_write" },
                "child_ttl_ms": 120_000
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("sub-intent");
    assert_eq!(sub_resp.status().as_u16(), 201);

    // 4. Configure declarative `CommitGuard` (Agent rejected 403; Human succeeds 200).
    let guard_payload = json!({
        "require_verified_attestation": true,
        "require_cross_verify": true,
        "require_human_approval": false,
        "protected_paths": ["migrations/"],
        "require_prod_deploy_quorum": true
    });
    let agent_guard = http
        .put(format!("{base}/v1/repos/acme/kernel/commit-guard"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(serde_json::to_vec(&guard_payload).expect("json"))
        .send()
        .await
        .expect("agent guard");
    assert_eq!(agent_guard.status().as_u16(), 403);

    let human_guard = http
        .put(format!("{base}/v1/repos/acme/kernel/commit-guard"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(serde_json::to_vec(&guard_payload).expect("json"))
        .send()
        .await
        .expect("human guard");
    assert_eq!(human_guard.status().as_u16(), 200);

    // 5. Run parallel Attempts on low-risk `src/math.js` (missing/expired grant -> 403; valid agent grant -> 200).
    let run_req = RunIssueRequest {
        repo_id: "acme/kernel".to_owned(),
        issue_id: "low-risk-1".to_owned(),
        harnesses: vec!["codex".to_owned()],
        verify: true,
        prompt: Some("Fix math.js".to_owned()),
        pr_number: None,
        owner: Some("agent-codex".to_owned()),
        solve_cmd: Some("echo fixed".to_owned()),
        verify_cmd: None,
    };
    let no_grant_run = http
        .post(format!("{base}/v1/issues/low-risk-1/run"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&run_req).expect("json"))
        .send()
        .await
        .expect("no grant run");
    assert_eq!(no_grant_run.status().as_u16(), 403);

    let expired_run = http
        .post(format!("{base}/v1/issues/low-risk-1/run"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", "grant-expired-1")
        .body(serde_json::to_vec(&run_req).expect("json"))
        .send()
        .await
        .expect("expired run");
    assert_eq!(expired_run.status().as_u16(), 403);

    let run_resp = http
        .post(format!("{base}/v1/issues/low-risk-1/run"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(serde_json::to_vec(&run_req).expect("json"))
        .send()
        .await
        .expect("agent run");
    assert_eq!(run_resp.status().as_u16(), 200);
    let run_json: Value =
        serde_json::from_slice(&run_resp.bytes().await.expect("bytes")).expect("json");
    let low_change_id = run_json["change"]["change_id"]
        .as_str()
        .expect("change_id")
        .to_owned();

    // Agent grant cannot merge (lacks `repo.main: direct_write`) -> 403!
    let agent_merge = http
        .post(format!("{base}/v1/changes/{low_change_id}/merge"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("agent merge");
    assert_eq!(agent_merge.status().as_u16(), 403);

    // Independent cross-verification (`POST /v1/changes/{id}/verify`) verifies Ed25519 key!
    let verify_resp = http
        .post(format!("{base}/v1/changes/{low_change_id}/verify"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({ "verifier_agent": "independent-verifier-1" }))
                .expect("json"),
        )
        .send()
        .await
        .expect("verify");
    assert_eq!(verify_resp.status().as_u16(), 200);
    let verify_json: Value =
        serde_json::from_slice(&verify_resp.bytes().await.expect("bytes")).expect("json");
    assert_eq!(verify_json["passed"], true);
    assert_eq!(verify_json["attestation_key_verified"], true);

    // Record structured review & ACP takeover diff via `POST /v1/changes/{id}/review`.
    let review_resp = http
        .post(format!("{base}/v1/changes/{low_change_id}/review"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "reviewer": "peer-agent",
                "decision": "approve",
                "comment": "Verified clean fix (zero secrets ghp_secretToken1234567890)",
                "takeover_acp_diff": "+// reviewed\n"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("review");
    assert_eq!(review_resp.status().as_u16(), 200);
    let review_json: Value =
        serde_json::from_slice(&review_resp.bytes().await.expect("bytes")).expect("json");
    assert!(
        !review_json["comment"]
            .as_str()
            .unwrap_or_default()
            .contains("ghp_secretToken1234567890"),
        "review comment must redact secrets"
    );

    // Low-risk change (verified + cross-verified + non-protected path) merges cleanly!
    let low_merge = http
        .post(format!("{base}/v1/changes/{low_change_id}/merge"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("low merge");
    assert_eq!(low_merge.status().as_u16(), 200);
    let low_merge_json: Value =
        serde_json::from_slice(&low_merge.bytes().await.expect("bytes")).expect("json");
    assert_eq!(low_merge_json["status"], "merged");

    // 6. High-risk change touching `migrations/001.sql` -> blocked by `CommitGuard` (409 NeedsDecision)!
    mabox.set_changed_file("migrations/001.sql");
    let high_run = http
        .post(format!("{base}/v1/issues/high-risk-mig/run"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&RunIssueRequest {
                repo_id: "acme/kernel".to_owned(),
                issue_id: "high-risk-mig".to_owned(),
                harnesses: vec!["codex".to_owned()],
                verify: true,
                prompt: Some("Add schema migration".to_owned()),
                pr_number: None,
                owner: Some("agent-codex".to_owned()),
                solve_cmd: Some("echo migrated".to_owned()),
                verify_cmd: None,
            })
            .expect("json"),
        )
        .send()
        .await
        .expect("high run");
    assert_eq!(high_run.status().as_u16(), 200);
    let high_run_json: Value =
        serde_json::from_slice(&high_run.bytes().await.expect("bytes")).expect("json");
    let high_change_id = high_run_json["change"]["change_id"]
        .as_str()
        .expect("high_change_id")
        .to_owned();

    // Pass cross-verification first so the ONLY remaining blocker is `protected_paths`.
    let high_verify = http
        .post(format!("{base}/v1/changes/{high_change_id}/verify"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("high verify");
    assert_eq!(high_verify.status().as_u16(), 200);

    // Attempt merge -> HTTP 409 NeedsDecision (`guard_id == "protected_paths"`)!
    let blocked_merge = http
        .post(format!("{base}/v1/changes/{high_change_id}/merge"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("blocked merge");
    assert_eq!(blocked_merge.status().as_u16(), 409);
    let blocked_json: Value =
        serde_json::from_slice(&blocked_merge.bytes().await.expect("bytes")).expect("json");
    assert_eq!(blocked_json["code"], "needs_decision");
    assert_eq!(blocked_json["guard_id"], "protected_paths");
    let decision_id = blocked_json["decision_id"]
        .as_str()
        .expect("decision_id")
        .to_owned();

    // Agent CANNOT resolve its own NeedsDecision (403 fail-closed); missing grant also 403!
    let agent_resolve = http
        .post(format!("{base}/v1/decisions/{decision_id}/resolve"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(serde_json::to_vec(&json!({ "selected_option": "approve" })).expect("json"))
        .send()
        .await
        .expect("agent resolve");
    assert_eq!(agent_resolve.status().as_u16(), 403);

    let anon_resolve = http
        .post(format!("{base}/v1/decisions/{decision_id}/resolve"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&json!({ "selected_option": "approve" })).expect("json"))
        .send()
        .await
        .expect("anon resolve");
    assert_eq!(anon_resolve.status().as_u16(), 403);

    // Human resolves NeedsDecision with authorized Human grant -> 200 OK!
    let human_resolve = http
        .post(format!("{base}/v1/decisions/{decision_id}/resolve"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "selected_option": "approve",
                "note": "Reviewed SQL migration; safe to merge"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("human resolve");
    assert_eq!(human_resolve.status().as_u16(), 200);
    let resolved_json: Value =
        serde_json::from_slice(&human_resolve.bytes().await.expect("bytes")).expect("json");
    assert_eq!(resolved_json["status"], "resolved");
    assert_eq!(resolved_json["resolved_by"], "alice");

    // Retry merge -> now SUCCEEDS!
    let unblocked_merge = http
        .post(format!("{base}/v1/changes/{high_change_id}/merge"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("unblocked merge");
    assert_eq!(unblocked_merge.status().as_u16(), 200);

    // 7. Prod deploy triggers `prod_deploy_quorum` (409 NeedsDecision) -> Human resolves -> 200 OK!
    let blocked_deploy = http
        .post(format!("{base}/v1/changes/{high_change_id}/deploy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(serde_json::to_vec(&json!({ "prod": true, "mode": "service" })).expect("json"))
        .send()
        .await
        .expect("blocked deploy");
    assert_eq!(blocked_deploy.status().as_u16(), 409);
    let deploy_dec_json: Value =
        serde_json::from_slice(&blocked_deploy.bytes().await.expect("bytes")).expect("json");
    assert_eq!(deploy_dec_json["guard_id"], "prod_deploy_quorum");
    let deploy_dec_id = deploy_dec_json["decision_id"]
        .as_str()
        .expect("deploy decision id")
        .to_owned();

    let approve_deploy = http
        .post(format!("{base}/v1/decisions/{deploy_dec_id}/resolve"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(serde_json::to_vec(&json!({ "selected_option": "approve" })).expect("json"))
        .send()
        .await
        .expect("approve deploy");
    assert_eq!(approve_deploy.status().as_u16(), 200);

    let prod_deploy = http
        .post(format!("{base}/v1/changes/{high_change_id}/deploy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(serde_json::to_vec(&json!({ "prod": true, "mode": "service" })).expect("json"))
        .send()
        .await
        .expect("prod deploy");
    assert_eq!(prod_deploy.status().as_u16(), 200);

    // Verify GET /v1/changes/{id} surfaces verifications, reviews, and decisions cleanly.
    let detail: Value = serde_json::from_slice(
        &http
            .get(format!("{base}/v1/changes/{high_change_id}"))
            .send()
            .await
            .expect("detail")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(detail["verifications"].as_array().map(Vec::len), Some(1));
    assert_eq!(detail["decisions"].as_array().map(Vec::len), Some(2));

    srv.abort();
}
