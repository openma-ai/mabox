//! Authenticated tenant-scoped repo-policy & trajectory opt-in HTTP gates and
//! replayable RLVR / DPO / SFT dataset export verification (Issue #153).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use mabox_git::{
    AttestationPublicKey, CheckpointResponse, CommitStatusPayload, CreateSandboxRequest,
    CreateTemplateRequest, ExecCommandRequest, ExecCommandResponse, ExecutionAttestation,
    ForgeCompanion, GitHubApiClient, GitHubCommentReceipt, GitHubError, GitHubIssue,
    GitHubPullRequest, GitHubRepoInfo, GitObject, InMemoryCasStore, MaboxApiError,
    MaboxPublicApiClient, PromoteSandboxRequest, PromoteSandboxResponse, RunIssueRequest,
    SandboxResponse, ServerOptions, ServiceResponse, SqliteForgeStore, TemplateResponse,
    UpsertServiceRequest, build_commit_object, build_packfile_v2, build_tree_hierarchy_from_files,
    server,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct UnusedGitHub;

impl GitHubApiClient for UnusedGitHub {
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
struct MultiBranchMabox {
    files: Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
}

impl MaboxPublicApiClient for MultiBranchMabox {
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
            self.files
                .lock()
                .expect("lock")
                .entry(req.sandbox_id.clone())
                .or_default()
                .insert(
                    "/workspace/src/math.js".to_owned(),
                    b"module.exports = (a, b) => a + b;\n".to_vec(),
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
                return Ok(ExecCommandResponse {
                    exit_code: 0,
                    stdout: "M\t100644\tsrc/math.js\n__MABOX_DIFF_SEP__\ndiff --git a/src/math.js b/src/math.js\n--- a/src/math.js\n+++ b/src/math.js\n@@ -1 +1 @@\n-module.exports = (a, b) => a - b;\n+module.exports = (a, b) => a + b;\n".to_owned(),
                    stderr: String::new(),
                    attestation: None,
                });
            }
            // Simulate realistic multi-branch Best-of-N: `codex` passes, `claude-code` fails
            // verifier (and leaks a dummy GitHub token in stderr that MUST be redacted!).
            let is_failed_sibling = req.sandbox_id.contains("claude-code");
            let is_verifier = joined.contains("node test.js");
            let exit_code = i32::from(is_failed_sibling && is_verifier);
            let stdout = if exit_code == 0 {
                "all tests passed (MABOX_SECRET_API_KEY)".to_owned()
            } else {
                "assertion failed with ghp_leakedSecretToken9876543210".to_owned()
            };
            Ok(ExecCommandResponse {
                exit_code,
                stdout,
                stderr: String::new(),
                attestation: Some(ExecutionAttestation {
                    attestation_id: format!("att-{}", req.sandbox_id),
                    key_id: "node-ed25519-rl-k1".to_owned(),
                    algorithm: "ed25519".to_owned(),
                    template_digest: "sha256:tmpl1234".to_owned(),
                    harness_digest: Some("sha256:harn5678".to_owned()),
                    input_checkpoint: None,
                    output_checkpoint: Some(format!("cp-{}", req.sandbox_id)),
                    egress_hosts: Vec::new(),
                    exit_code,
                    signature_hex: "ab".repeat(64),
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
                cas_digest: Some("cas://cp/rl".to_owned()),
            })
        })
    }

    fn promote_sandbox(
        &self,
        _sandbox_id: &str,
        req: PromoteSandboxRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<PromoteSandboxResponse, MaboxApiError>> {
        Box::pin(async move {
            Ok(PromoteSandboxResponse {
                service_id: req.service_id,
                revision_id: "rev-1".to_owned(),
                mode: req.mode,
                url: "https://rl.preview.mabox.local".to_owned(),
                traffic_weight_pct: req.canary_weight_pct,
                artifact_cas_digest: None,
                checkpoint_id: None,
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
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_dormant_file(
        &self,
        sandbox_id: &str,
        path: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<u8>, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let p = path.to_owned();
        Box::pin(async move {
            self.files
                .lock()
                .expect("lock")
                .get(&sb)
                .and_then(|m| m.get(&p))
                .cloned()
                .ok_or_else(|| MaboxApiError::new(Some(404), format!("missing {sb}:{p}")))
        })
    }
}

async fn seed_pack_repo(companion: &ForgeCompanion, owner: &str, repo: &str) {
    let repo_id = format!("{owner}/{repo}");
    let cfg =
        GitObject::blob(b"[env]\nimage = \"node:20-alpine\"\nverify = \"node test.js\"\n".to_vec());
    let math = GitObject::blob(b"module.exports = (a, b) => a - b;\n".to_vec());
    let mut files = BTreeMap::new();
    files.insert(
        ".mabox/git.toml".to_owned(),
        ("100644".to_owned(), cfg.oid()),
    );
    files.insert("src/math.js".to_owned(), ("100644".to_owned(), math.oid()));
    let (root, trees) = build_tree_hierarchy_from_files(&files);
    let commit = build_commit_object(
        &root.oid_hex(),
        &[],
        "Agent <a@mabox.local> 1700000000 +0000",
        "Agent <a@mabox.local> 1700000000 +0000",
        "seed\n",
    );
    let sha = commit.oid_hex();
    let mut objs = vec![cfg, math];
    objs.extend(trees);
    objs.push(commit);
    let pack = build_packfile_v2(&objs).expect("pack");
    let stored = companion
        .pack_store()
        .put_pack(&pack, false)
        .await
        .expect("put pack");
    let _ = companion.store().ensure_repo(owner, repo, "main", 10);
    let _ = companion
        .store()
        .cas_update_git_ref(
            &repo_id,
            "refs/heads/main",
            None,
            &sha,
            &stored.pack_cas_ref,
            10,
        )
        .expect("seed main");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn authenticated_repo_policy_and_trajectory_opt_in_gate_replayable_rlvr_dpo_sft_export() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let mabox = Arc::new(MultiBranchMabox::default());
    let github = Arc::new(UnusedGitHub);
    let cas = Arc::new(InMemoryCasStore::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base = format!("http://{addr}");

    let companion = Arc::new(
        ForgeCompanion::new(
            Arc::clone(&store),
            mabox,
            github,
            cas,
            "preview.mabox.local",
            None,
        )
        .with_public_git_base_url(&base)
        .with_tenant("tenant-acme"),
    );
    seed_pack_repo(&companion, "acme", "rl-repo").await;

    let srv = tokio::spawn(server::serve_listener_with_options(
        listener,
        Arc::clone(&companion),
        ServerOptions {
            ui_dir: None,
            ui_disabled: true,
        },
    ));
    let http = reqwest::Client::new();

    // 1. Register standalone Space & bake Golden Snapshot.
    let space_resp = http
        .post(format!("{base}/v1/spaces"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({ "repo": "acme/rl-repo", "bake_now": true })).expect("json"),
        )
        .send()
        .await
        .expect("space");
    assert_eq!(space_resp.status().as_u16(), 201);

    // Default repo policy MUST be fail-closed (`export_for_training == false`).
    let default_pol: Value = serde_json::from_slice(
        &http
            .get(format!("{base}/v1/repos/acme/rl-repo/policy"))
            .send()
            .await
            .expect("get policy")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(default_pol["export_for_training"], false);
    assert_eq!(default_pol["tenant_id"], "tenant-acme");

    // Issue Human admin grants for `tenant-acme` and `tenant-evil`, plus an Agent grant.
    let issue_human = |subject: &str, tenant: &str| {
        let http = http.clone();
        let url = format!("{base}/v1/grants");
        let payload = json!({
            "principal": { "kind": "human", "subject": subject, "tenant": tenant },
            "ceiling": "direct_write",
            "capabilities": {
                "policy.admin": "direct_write",
                "sandbox.exec": "stage_write",
                "repo.patch": "stage_write"
            },
            "ttl_ms": 3_600_000
        });
        async move {
            let r = http
                .post(url)
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&payload).expect("json"))
                .send()
                .await
                .expect("issue");
            assert_eq!(r.status().as_u16(), 201);
            let v: Value = serde_json::from_slice(&r.bytes().await.expect("bytes")).expect("json");
            v["grant_id"].as_str().expect("grant_id").to_owned()
        }
    };
    let acme_human_grant = issue_human("alice", "tenant-acme").await;
    let evil_human_grant = issue_human("mallory", "tenant-evil").await;

    let agent_grant: String = {
        let r = http
            .post(format!("{base}/v1/grants/{acme_human_grant}/attenuate"))
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "principal": { "kind": "agent", "harness": "codex", "model": "m", "version": "1", "owner_subject": "alice" },
                    "ceiling": "stage_write",
                    "capabilities": { "sandbox.exec": "stage_write", "repo.patch": "stage_write" },
                    "ttl_ms": 600_000
                }))
                .expect("json"),
            )
            .send()
            .await
            .expect("attenuate");
        assert_eq!(r.status().as_u16(), 201);
        let v: Value = serde_json::from_slice(&r.bytes().await.expect("bytes")).expect("json");
        v["grant_id"].as_str().expect("grant_id").to_owned()
    };

    // 2. Run multi-branch Best-of-N (`codex` passes, `claude-code` fails sibling with secret).
    let run_resp = http
        .post(format!("{base}/v1/issues/rl-1/run"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&RunIssueRequest {
                repo_id: "acme/rl-repo".to_owned(),
                issue_id: "rl-1".to_owned(),
                harnesses: vec!["codex".to_owned(), "claude-code".to_owned()],
                verify: true,
                prompt: Some("Fix addition in src/math.js".to_owned()),
                pr_number: None,
                owner: Some("alice".to_owned()),
                solve_cmd: Some("echo solved".to_owned()),
                verify_cmd: None,
            })
            .expect("json"),
        )
        .send()
        .await
        .expect("run");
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
    assert_eq!(run_json["trajectory"]["training_opt_in"], false);

    // Record human review comment + ACP takeover diff (for DPO preference pair!).
    let rev_resp = http
        .post(format!("{base}/v1/changes/{change_id}/review"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "reviewer": "alice",
                "decision": "approve",
                "comment": "Clean fix; prefer explicit Number coercion",
                "takeover_acp_diff": "+module.exports = (a, b) => Number(a) + Number(b);\n"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("review");
    assert_eq!(rev_resp.status().as_u16(), 200);

    // 3. Export BEFORE opt-in -> fail-closed (`skipped_opt_out == 1`, `exported_trajectories == 0`).
    let pre_export: Value = serde_json::from_slice(
        &http
            .post(format!("{base}/v1/datasets/export"))
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "tenant_id": "tenant-acme",
                    "formats": ["rlvr", "dpo", "sft"],
                    "repo_id": "acme/rl-repo"
                }))
                .expect("json"),
            )
            .send()
            .await
            .expect("pre export")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(pre_export["exported_trajectories"], 0);
    assert_eq!(pre_export["skipped_opt_out"], 1);

    // 4. Verify fail-closed authorization on `PUT /v1/repos/.../policy` and `POST /v1/trajectories/.../opt-in`:
    //    (a) Missing grant -> 403
    assert_eq!(
        http.put(format!("{base}/v1/repos/acme/rl-repo/policy"))
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(
                    &json!({ "tenant_id": "tenant-acme", "export_for_training": true })
                )
                .expect("json")
            )
            .send()
            .await
            .expect("anon policy")
            .status()
            .as_u16(),
        403
    );
    //    (b) Agent grant -> 403
    assert_eq!(
        http.put(format!("{base}/v1/repos/acme/rl-repo/policy"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &agent_grant)
            .body(
                serde_json::to_vec(
                    &json!({ "tenant_id": "tenant-acme", "export_for_training": true })
                )
                .expect("json")
            )
            .send()
            .await
            .expect("agent policy")
            .status()
            .as_u16(),
        403
    );
    //    (c) Cross-tenant Human grant -> 403 on BOTH repo policy & trajectory opt-in!
    assert_eq!(
        http.put(format!("{base}/v1/repos/acme/rl-repo/policy"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &evil_human_grant)
            .body(
                serde_json::to_vec(
                    &json!({ "tenant_id": "tenant-acme", "export_for_training": true })
                )
                .expect("json")
            )
            .send()
            .await
            .expect("cross-tenant policy")
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/v1/trajectories/{trace_id}/opt-in"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &evil_human_grant)
            .body(serde_json::to_vec(&json!({ "training_opt_in": true })).expect("json"))
            .send()
            .await
            .expect("cross-tenant opt-in")
            .status()
            .as_u16(),
        403
    );

    // 5. Owning Human admin enables BOTH repo policy AND trajectory opt-in -> 200 OK!
    let set_pol = http
        .put(format!("{base}/v1/repos/acme/rl-repo/policy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &acme_human_grant)
        .body(
            serde_json::to_vec(&json!({ "tenant_id": "tenant-acme", "export_for_training": true }))
                .expect("json"),
        )
        .send()
        .await
        .expect("set policy");
    assert_eq!(set_pol.status().as_u16(), 200);

    let set_opt = http
        .post(format!("{base}/v1/trajectories/{trace_id}/opt-in"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &acme_human_grant)
        .body(serde_json::to_vec(&json!({ "training_opt_in": true })).expect("json"))
        .send()
        .await
        .expect("set opt-in");
    assert_eq!(set_opt.status().as_u16(), 200);
    let opt_json: Value =
        serde_json::from_slice(&set_opt.bytes().await.expect("bytes")).expect("json");
    assert_eq!(opt_json["training_opt_in"], true);

    // 6. Cross-tenant export request -> 403 CrossTenantViolation!
    let cross_export = http
        .post(format!("{base}/v1/datasets/export"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "tenant_id": "tenant-evil",
                "formats": ["rlvr"],
                "repo_id": "acme/rl-repo"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("cross export");
    assert_eq!(cross_export.status().as_u16(), 403);

    // 7. Export RLVR, DPO, and SFT for `tenant-acme` -> real, replayable, secret-redacted JSONL!
    let export_resp = http
        .post(format!("{base}/v1/datasets/export"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &acme_human_grant)
        .body(
            serde_json::to_vec(&json!({
                "tenant_id": "tenant-acme",
                "formats": ["rlvr", "dpo", "sft"],
                "repo_id": "acme/rl-repo"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("export");
    assert_eq!(export_resp.status().as_u16(), 200);
    let export_bytes = export_resp.bytes().await.expect("bytes");
    let export_text = String::from_utf8_lossy(&export_bytes);
    assert!(
        !export_text.contains("ghp_leakedSecretToken9876543210"),
        "raw secret leaked into exported dataset!"
    );

    let export_json: Value = serde_json::from_slice(&export_bytes).expect("json");
    assert_eq!(export_json["exported_trajectories"], 1);
    assert_eq!(export_json["skipped_opt_out"], 0);

    // RLVR: 2 sibling branches (reward 1.0 + reward 0.0), real base_template_cas, real 40-char commit, real git_diff & Ed25519 attestation!
    let rlvr_lines: Vec<Value> = export_json["datasets_jsonl"]["rlvr"]
        .as_str()
        .expect("rlvr jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse rlvr line"))
        .collect();
    assert_eq!(rlvr_lines.len(), 2);
    assert!(rlvr_lines.iter().any(|r| r["reward"] == 1.0));
    assert!(rlvr_lines.iter().any(|r| r["reward"] == 0.0));
    let win_rlvr = rlvr_lines
        .iter()
        .find(|r| r["reward"] == 1.0)
        .expect("winning rlvr");
    assert!(
        win_rlvr["env"]["base_template_cas"]
            .as_str()
            .is_some_and(|t| t.starts_with("git-acme-rl-repo-main-"))
    );
    assert_eq!(
        win_rlvr["step_commits"][0].as_str().map(str::len),
        Some(40),
        "RLVR step commit must be a real 40-char Git SHA-1"
    );
    assert_eq!(win_rlvr["attestation"]["key_id"], "node-ed25519-rl-k1");
    assert!(
        win_rlvr["tool_io"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|e| e["tool"] == "mabox.git_diff"
                && e["output_summary"]
                    .as_str()
                    .is_some_and(|s| s.contains("diff --git a/src/math.js"))))
    );

    // DPO: contains BOTH sibling-branch preference pair AND human-feedback ACP takeover pair!
    let dpo_lines: Vec<Value> = export_json["datasets_jsonl"]["dpo"]
        .as_str()
        .expect("dpo jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse dpo line"))
        .collect();
    assert!(
        dpo_lines.len() >= 2,
        "expected both sibling and human-feedback DPO pairs, got {}",
        dpo_lines.len()
    );

    // SFT: 1 verified winning trajectory only.
    let sft_lines: Vec<Value> = export_json["datasets_jsonl"]["sft"]
        .as_str()
        .expect("sft jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse sft line"))
        .collect();
    assert_eq!(sft_lines.len(), 1);

    // 8. Secret leak audit (`forbidden_literals`) blocks export fail-closed with 403!
    let leak_audit = http
        .post(format!("{base}/v1/datasets/export"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "tenant_id": "tenant-acme",
                "formats": ["rlvr"],
                "repo_id": "acme/rl-repo",
                "forbidden_literals": ["Number(a)"]
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("leak audit");
    assert_eq!(leak_audit.status().as_u16(), 200); // not in rlvr, only in dpo takeover!
    let dpo_leak_audit = http
        .post(format!("{base}/v1/datasets/export"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "tenant_id": "tenant-acme",
                "formats": ["dpo"],
                "repo_id": "acme/rl-repo",
                "forbidden_literals": ["Number(a)"]
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("dpo leak audit");
    assert_eq!(dpo_leak_audit.status().as_u16(), 403);

    srv.abort();
}
