//! Integration tests for `mabox-git-server` static UI hosting, path-traversal
//! fail-closed protection, SPA fallback, CORS headers, and Web Frontend read/action APIs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use mabox_git::{
    AttestationPublicKey, CheckpointResponse, CommitStatusPayload, CreateSandboxRequest,
    CreateTemplateRequest, DormantEntryKind, DormantFileEntry, ExecCommandRequest,
    ExecCommandResponse, ExecutionAttestation, ForgeCompanion, GitHubApiClient,
    GitHubCommentReceipt, GitHubError, GitHubIssue, GitHubPullRequest, GitHubRepoInfo,
    HumanFeedback, InMemoryCasStore, MaboxApiError, MaboxPublicApiClient, MirrorSyncMode,
    PromoteSandboxRequest, PromoteSandboxResponse, RegisterMirrorRequest, RunIssueRequest,
    SandboxResponse, ServerOptions, ServiceResponse, SqliteForgeStore, TemplateResponse,
    UpsertServiceRequest, server,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct MockMabox;

impl MaboxPublicApiClient for MockMabox {
    fn endpoint(&self) -> &'static str {
        "http://127.0.0.1:8080"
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
            let exit_code = i32::from(req.sandbox_id.contains("gemini"));
            let is_diff_probe = req
                .command
                .iter()
                .any(|arg| arg.contains("__MABOX_DIFF_SEP__"));
            let stdout = if is_diff_probe && exit_code == 0 {
                "M\t100644\tsrc/cart.rs\n__MABOX_DIFF_SEP__\ndiff --git a/src/cart.rs b/src/cart.rs\n--- a/src/cart.rs\n+++ b/src/cart.rs\n@@ -1 +1 @@\n-let total = 1.0;\n+let total_cents = 100;\n".to_owned()
            } else if exit_code == 0 {
                "all tests passed".to_owned()
            } else {
                "assertion failed".to_owned()
            };
            Ok(ExecCommandResponse {
                exit_code,
                stdout,
                stderr: String::new(),
                attestation: Some(ExecutionAttestation {
                    attestation_id: format!("att-{}", req.sandbox_id),
                    key_id: "node-ed25519-k1".to_owned(),
                    algorithm: "ed25519".to_owned(),
                    template_digest: "sha256:1111aaaa".to_owned(),
                    harness_digest: Some("sha256:2222bbbb".to_owned()),
                    input_checkpoint: None,
                    output_checkpoint: Some(format!("cp-{}", req.sandbox_id)),
                    egress_hosts: vec!["registry.npmjs.org".to_owned()],
                    exit_code,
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
                cas_digest: Some("cas://checkpoints/verified".to_owned()),
            })
        })
    }

    fn promote_sandbox(
        &self,
        _sandbox_id: &str,
        req: PromoteSandboxRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<PromoteSandboxResponse, MaboxApiError>> {
        Box::pin(async move {
            let domain = req
                .domain
                .unwrap_or_else(|| format!("{}.preview.mabox.local", req.service_id));
            Ok(PromoteSandboxResponse {
                service_id: req.service_id,
                revision_id: "rev-prod-1".to_owned(),
                mode: req.mode,
                url: format!("https://{domain}"),
                traffic_weight_pct: req.canary_weight_pct,
                artifact_cas_digest: Some("cas://bundles/worker".to_owned()),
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
                isolation_class: req.min_isolation,
                min_replicas: req.min_replicas,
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
                public_key_hex: "aa".repeat(32),
            }])
        })
    }

    fn list_dormant_upper(
        &self,
        _sandbox_id: &str,
        _root_path: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<DormantFileEntry>, MaboxApiError>> {
        Box::pin(async move {
            Ok(vec![DormantFileEntry {
                path: "src/lib.rs".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 28,
                mode: 0o100_644,
                symlink_target: None,
            }])
        })
    }

    fn read_dormant_file(
        &self,
        _sandbox_id: &str,
        _path: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<u8>, MaboxApiError>> {
        Box::pin(async move { Ok(b"pub fn hello() -> u32 { 42 }\n".to_vec()) })
    }
}

struct MockGitHub;

impl GitHubApiClient for MockGitHub {
    fn fetch_repo_info(
        &self,
        owner: &str,
        repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubRepoInfo, GitHubError>> {
        let owner = owner.to_owned();
        let repo = repo.to_owned();
        Box::pin(async move {
            Ok(GitHubRepoInfo {
                owner,
                repo,
                default_branch: "main".to_owned(),
                head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            })
        })
    }

    fn fetch_repo_files(
        &self,
        _owner: &str,
        _repo: &str,
        _git_ref: &str,
        _paths: &[String],
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<BTreeMap<String, String>, GitHubError>> {
        Box::pin(async move {
            let mut m = BTreeMap::new();
            m.insert(
                "Cargo.toml".to_owned(),
                "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n".to_owned(),
            );
            Ok(m)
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
                title: format!("Fix bug #{issue_number}"),
                body: "Reproduce and fix".to_owned(),
                author: "alice".to_owned(),
            })
        })
    }

    fn list_open_pull_requests(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<GitHubPullRequest>, GitHubError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }

    fn post_pr_comment(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        _body: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubCommentReceipt, GitHubError>> {
        let url = format!("https://github.com/{owner}/{repo}/pull/{pr_number}#issuecomment-1");
        Box::pin(async move { Ok(GitHubCommentReceipt { comment_id: 1, url }) })
    }

    fn set_commit_status(
        &self,
        _owner: &str,
        _repo: &str,
        _commit_sha: &str,
        _payload: CommitStatusPayload,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<(), GitHubError>> {
        Box::pin(async move { Ok(()) })
    }
}

fn new_companion() -> Arc<ForgeCompanion> {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let cas = Arc::new(InMemoryCasStore::new());
    Arc::new(ForgeCompanion::new(
        store,
        Arc::new(MockMabox),
        Arc::new(MockGitHub),
        cas,
        "preview.mabox.local",
        None,
    ))
}

async fn get_json(client: &reqwest::Client, url: &str) -> Value {
    let resp = client.get(url).send().await.expect("GET request");
    assert_eq!(resp.status(), 200, "GET {url} expected 200");
    let bytes = resp.bytes().await.expect("bytes");
    serde_json::from_slice(&bytes).expect("valid JSON")
}

async fn post_json(client: &reqwest::Client, url: &str, payload: &Value) -> (u16, Value) {
    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(payload).expect("encode json"))
        .send()
        .await
        .expect("POST request");
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.expect("bytes");
    let json = serde_json::from_slice(&bytes).expect("valid JSON");
    (status, json)
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mabox-git-ui-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn static_ui_hosting_traversal_protection_spa_fallback_and_cors() {
    let ui_dir = temp_dir("dist");
    let outside_dir = temp_dir("outside");
    let secret_file = outside_dir.join("secret.txt");
    fs::write(&secret_file, b"TOP_SECRET_VALUE").expect("write secret");

    fs::create_dir_all(ui_dir.join("assets")).expect("mkdir assets");
    fs::write(
        ui_dir.join("index.html"),
        b"<!doctype html><html><body>MABOX_GIT_SPA_ROOT</body></html>",
    )
    .expect("write index");
    fs::write(ui_dir.join("assets/app.js"), b"console.log('mabox-git');").expect("write js");
    fs::write(ui_dir.join("assets/app.css"), b"body{background:#08080a;}").expect("write css");

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&secret_file, ui_dir.join("escape.txt"))
            .expect("create escaping symlink");
    }

    let companion = new_companion();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let opts = ServerOptions {
        ui_dir: Some(ui_dir.clone()),
        ui_disabled: false,
    };
    let srv = tokio::spawn(server::serve_listener_with_options(
        listener, companion, opts,
    ));

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. CORS OPTIONS preflight
    let preflight = client
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/mirrors"))
        .header("Origin", "http://localhost:5174")
        .send()
        .await
        .expect("preflight");
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    assert!(
        preflight
            .headers()
            .get("access-control-allow-methods")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("POST") && v.contains("GET"))
    );

    // 2. Root index.html + /healthz ui_enabled = true
    let root_resp = client.get(format!("{base}/")).send().await.expect("root");
    assert_eq!(root_resp.status(), 200);
    assert_eq!(
        root_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/html; charset=utf-8")
    );
    assert!(
        root_resp
            .text()
            .await
            .expect("body")
            .contains("MABOX_GIT_SPA_ROOT")
    );

    let health = get_json(&client, &format!("{base}/healthz")).await;
    assert_eq!(health["ui_enabled"], true);

    // 3. Static JS & CSS assets with proper Content-Type & immutable Cache-Control
    let js_resp = client
        .get(format!("{base}/assets/app.js"))
        .send()
        .await
        .expect("js");
    assert_eq!(js_resp.status(), 200);
    assert_eq!(
        js_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/javascript; charset=utf-8")
    );
    assert_eq!(
        js_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("public, max-age=31536000, immutable")
    );

    let css_resp = client
        .get(format!("{base}/assets/app.css"))
        .send()
        .await
        .expect("css");
    assert_eq!(css_resp.status(), 200);
    assert_eq!(
        css_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/css; charset=utf-8")
    );

    // 4. SPA fallback for non-/v1, non-/git client routes
    let spa_resp = client
        .get(format!("{base}/changes/chg-42"))
        .send()
        .await
        .expect("spa");
    assert_eq!(spa_resp.status(), 200);
    assert!(
        spa_resp
            .text()
            .await
            .expect("spa body")
            .contains("MABOX_GIT_SPA_ROOT")
    );

    // 5. Missing static file with extension returns 404 (not index.html)
    let missing_js = client
        .get(format!("{base}/assets/does-not-exist.js"))
        .send()
        .await
        .expect("missing js");
    assert_eq!(missing_js.status(), 404);

    // 6. Path traversal & null-byte & backslash protection (fail closed, raw HTTP/1.1 to bypass client URL normalization)
    for raw_target in [
        "/../outside/secret.txt",
        "/%2e%2e/outside/secret.txt",
        "/index%00.html",
        "/assets%5capp.js",
    ] {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("raw tcp connect");
        let req =
            format!("GET {raw_target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.expect("write req");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read resp");
        let resp_str = String::from_utf8_lossy(&buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400 "),
            "expected 400 for {raw_target}, got: {resp_str}"
        );
        assert!(!resp_str.contains("TOP_SECRET_VALUE"));
    }

    #[cfg(unix)]
    {
        let symlink_escape = client
            .get(format!("{base}/escape.txt"))
            .send()
            .await
            .expect("symlink escape");
        assert_eq!(symlink_escape.status(), 403);
        let body = symlink_escape.text().await.expect("body");
        assert!(!body.contains("TOP_SECRET_VALUE"));
    }

    // 7. Unknown /v1/* route still returns 404 JSON (never SPA fallback)
    let unknown_api = client
        .get(format!("{base}/v1/nonexistent"))
        .send()
        .await
        .expect("unknown api");
    assert_eq!(unknown_api.status(), 404);

    srv.abort();
    let _ = fs::remove_dir_all(&ui_dir);
    let _ = fs::remove_dir_all(&outside_dir);
}

#[tokio::test]
async fn missing_ui_dir_serves_helpful_landing_and_no_ui_disables_it() {
    let companion = new_companion();
    let client = reqwest::Client::new();

    // Case A: ui_dir missing -> helpful HTML landing page while /healthz works
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr_a = listener_a.local_addr().expect("addr");
    let srv_a = tokio::spawn(server::serve_listener_with_options(
        listener_a,
        Arc::clone(&companion),
        ServerOptions {
            ui_dir: None,
            ui_disabled: false,
        },
    ));
    let landing = client
        .get(format!("http://{addr_a}/"))
        .send()
        .await
        .expect("landing");
    assert_eq!(landing.status(), 200);
    let landing_html = landing.text().await.expect("html");
    assert!(landing_html.contains("cd git-console"));
    assert!(landing_html.contains("pnpm build"));
    assert!(landing_html.contains("--ui-dir"));

    let health = client
        .get(format!("http://{addr_a}/healthz"))
        .send()
        .await
        .expect("healthz");
    assert_eq!(health.status(), 200);
    srv_a.abort();

    // Case B: --no-ui -> / returns 404 JSON
    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr_b = listener_b.local_addr().expect("addr");
    let srv_b = tokio::spawn(server::serve_listener_with_options(
        listener_b,
        companion,
        ServerOptions {
            ui_dir: None,
            ui_disabled: true,
        },
    ));
    let no_ui = client
        .get(format!("http://{addr_b}/"))
        .send()
        .await
        .expect("no ui");
    assert_eq!(no_ui.status(), 404);
    srv_b.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn all_frontend_read_and_bake_endpoints_return_expected_schemas() {
    let companion = new_companion();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(server::serve_listener(listener, Arc::clone(&companion)));

    // Register a mirror and run a multi-harness issue
    companion
        .register_mirror(RegisterMirrorRequest {
            repo: "acme/shop".to_owned(),
            sync_mode: MirrorSyncMode::Bidirectional,
            default_branch: None,
            bake_now: true,
            local_only: false,
        })
        .await
        .expect("register mirror");

    // Append an additional WAL entry via Per-Ref CAS (register_mirror with bake_now already seeded refs/heads/main)
    companion
        .store()
        .cas_update_git_ref(
            "acme/shop",
            "refs/heads/feature/demo",
            None,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "cas://empty/meta",
            1_700_000_000_000,
        )
        .expect("seed feature ref");

    let run = companion
        .run_issue_multi_harness(RunIssueRequest {
            repo_id: "acme/shop".to_owned(),
            issue_id: "issue/108".to_owned(),
            harnesses: vec!["codex".to_owned(), "gemini".to_owned()],
            verify: true,
            prompt: Some("Fix cart total rounding".to_owned()),
            pr_number: Some(42),
            owner: Some("alice".to_owned()),
            solve_cmd: None,
            verify_cmd: None,
        })
        .await
        .expect("run issue");

    companion
        .record_human_feedback(
            &run.change.change_id,
            HumanFeedback {
                review_comments: vec!["Prefer integer cents".to_owned()],
                takeover_acp_diff: Some("+let cents: i64 = 100;\n".to_owned()),
                final_merged_commit: None,
            },
        )
        .expect("feedback");

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. GET /v1/mirrors
    let mirrors = get_json(&client, &format!("{base}/v1/mirrors")).await;
    let m0 = &mirrors["mirrors"][0];
    assert_eq!(m0["repo_id"], "acme/shop");
    assert_eq!(m0["github_repo"], "github.com/acme/shop");
    assert_eq!(m0["sync_mode"], "bidirectional");
    assert!(m0["main_template_id"].as_str().is_some());
    assert_eq!(
        m0["last_main_commit"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
    assert!(m0["updated_at_unix_ms"].as_u64().is_some());

    // 2. POST /v1/mirrors/{owner}/{repo}/bake
    let (bake_status, bake_resp) = post_json(
        &client,
        &format!("{base}/v1/mirrors/acme/shop/bake"),
        &json!({ "commit_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }),
    )
    .await;
    assert_eq!(bake_status, 200);
    assert_eq!(
        bake_resp["mirror"]["last_main_commit"],
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert!(
        bake_resp["bake"]["template"]["template_id"]
            .as_str()
            .is_some()
    );
    assert!(bake_resp["bake"]["incremental_from"].as_str().is_some());

    // 3. GET /v1/changes & GET /v1/changes/{id}
    let changes = get_json(&client, &format!("{base}/v1/changes")).await;
    let c0 = &changes["changes"][0];
    assert_eq!(c0["change_id"], run.change.change_id);
    assert_eq!(c0["conflict_state"], "clean");
    assert!(c0["preview_url"].as_str().is_some());
    assert!(c0["attestation"]["signature_hex"].as_str().is_some());
    assert_eq!(c0["attempts"].as_array().map(Vec::len), Some(2));

    let detail = get_json(
        &client,
        &format!("{base}/v1/changes/{}", run.change.change_id),
    )
    .await;
    assert_eq!(detail["change"]["change_id"], run.change.change_id);
    assert_eq!(detail["change"]["conflict_state"], "clean");
    assert!(detail["bindings"].as_array().is_some_and(|b| !b.is_empty()));
    assert_eq!(
        detail["attestation"]["key_id"].as_str(),
        Some("node-ed25519-k1")
    );
    assert!(detail["preview_url"].as_str().is_some());
    assert_eq!(detail["attempts"].as_array().map(Vec::len), Some(2));
    assert!(
        detail["patch_diff"]
            .as_str()
            .is_some_and(|d| d.contains("diff --git"))
    );

    // 4. GET /v1/trajectories & GET /v1/trajectories/{id}
    let trajs = get_json(&client, &format!("{base}/v1/trajectories")).await;
    let t0 = &trajs["trajectories"][0];
    assert_eq!(t0["trace_id"], run.trajectory.trace_id);
    assert_eq!(t0["training_opt_in"], false);
    assert_eq!(t0["attempts_count"], 2);
    assert_eq!(t0["passed_count"], 1);
    assert_eq!(t0["has_human_feedback"], true);

    let tdetail = get_json(
        &client,
        &format!("{base}/v1/trajectories/{}", run.trajectory.trace_id),
    )
    .await;
    assert_eq!(
        tdetail["trajectory"]["tree"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(
        tdetail["trajectory"]["human_feedback"]["review_comments"][0],
        "Prefer integer cents"
    );
    assert!(
        tdetail["git_note"]["agent_trace"]["trace_uri"]
            .as_str()
            .is_some()
    );

    // 5. GET /v1/merge-queue (before and after driving a merge)
    let mq_before = get_json(&client, &format!("{base}/v1/merge-queue")).await;
    assert_eq!(mq_before["queues"][0]["repo_id"], "acme/shop");
    assert_eq!(
        mq_before["queues"][0]["main_head_oid"],
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );

    // Drive a speculative CoW merge so speculative_chains populates
    let (merge_status, _merge_resp) = post_json(
        &client,
        &format!("{base}/v1/changes/{}/merge", run.change.change_id),
        &json!({}),
    )
    .await;
    assert_eq!(merge_status, 200);

    let mq_after = get_json(&client, &format!("{base}/v1/merge-queue")).await;
    assert!(
        mq_after["queues"][0]["main_ref_version"]
            .as_u64()
            .is_some_and(|v| v >= 2)
    );

    // 6. GET /v1/repos/{owner}/{repo}/refs & GET /v1/repos/{owner}/{repo}/wal
    let refs = get_json(&client, &format!("{base}/v1/repos/acme/shop/refs")).await;
    let ref_names: Vec<&str> = refs["refs"]
        .as_array()
        .expect("refs array")
        .iter()
        .filter_map(|r| r["ref_name"].as_str())
        .collect();
    assert!(ref_names.contains(&"refs/heads/main"));
    assert!(ref_names.iter().any(|n| n.starts_with("refs/changes/")));
    assert!(ref_names.iter().any(|n| n.starts_with("refs/live/")));
    assert!(ref_names.contains(&"refs/notes/mabox"));

    let wal = get_json(&client, &format!("{base}/v1/repos/acme/shop/wal")).await;
    assert_eq!(wal["repo_id"], "acme/shop");
    assert!(wal["wal"].as_array().is_some_and(|w| !w.is_empty()));
    assert!(wal["pack_cache"]["max_bytes"].as_u64().is_some());

    srv.abort();
}
