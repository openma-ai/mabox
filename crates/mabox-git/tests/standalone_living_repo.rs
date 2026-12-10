//! Non-GitHub standalone Living Repo, async Baker polling, real diff/commit
//! capture, and real `PackStore` 3-way merge integration tests (Issue #151).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_git::{
    AttestationPublicKey, BakerError, CheckpointResponse, CommitStatusPayload,
    CreateSandboxRequest, CreateTemplateRequest, DormantEntryKind, DormantFileEntry,
    ExecCommandRequest, ExecCommandResponse, ExecutionAttestation, ForgeCompanion, GitHubApiClient,
    GitHubCommentReceipt, GitHubError, GitHubIssue, GitHubPullRequest, GitHubRepoInfo,
    InMemoryCasStore, MaboxApiError, MaboxPublicApiClient, MirrorSyncMode, PromoteSandboxRequest,
    PromoteSandboxResponse, RegisterMirrorRequest, RunIssueRequest, SandboxResponse,
    ServiceResponse, SqliteForgeStore, StagedEffect, TemplateResponse, UpsertServiceRequest,
    bake_main_golden_snapshot_from_sources, build_commit_object, build_packfile_v2,
    build_tree_hierarchy_from_files, server, three_way_merge_trees,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "mabox-git-standalone-{prefix}-{}-{id}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// GitHub client that fails immediately on ANY call, proving standalone Spaces
/// make zero outbound calls to `api.github.com`.
struct PanickingGitHubClient;

impl GitHubApiClient for PanickingGitHubClient {
    fn fetch_repo_info(
        &self,
        owner: &str,
        repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubRepoInfo, GitHubError>> {
        panic!("unexpected GitHub fetch_repo_info({owner}/{repo}) for standalone Space");
    }

    fn fetch_repo_files(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
        _paths: &[String],
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<BTreeMap<String, String>, GitHubError>> {
        panic!("unexpected GitHub fetch_repo_files({owner}/{repo}@{git_ref}) for standalone Space");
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
struct WorkspaceMaboxState {
    template_requests: Vec<CreateTemplateRequest>,
    template_status_sequence: Vec<String>,
    template_poll_count: usize,
    exec_commands: Vec<String>,
    /// Virtual files per `sandbox_id` (`"/workspace/..." -> bytes`).
    sandbox_files: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
    /// Registered `HarnessCatalog` commands (`harness -> acp_command`).
    harnesses: BTreeMap<String, Vec<String>>,
}

struct WorkspaceMaboxClient {
    state: Mutex<WorkspaceMaboxState>,
}

impl WorkspaceMaboxClient {
    fn new(status_sequence: Vec<&str>) -> Self {
        let mut harnesses = BTreeMap::new();
        harnesses.insert(
            "codex".to_owned(),
            vec!["codex-acp".to_owned(), "--sandbox".to_owned()],
        );
        Self {
            state: Mutex::new(WorkspaceMaboxState {
                template_status_sequence: status_sequence.into_iter().map(str::to_owned).collect(),
                harnesses,
                ..WorkspaceMaboxState::default()
            }),
        }
    }
}

impl MaboxPublicApiClient for WorkspaceMaboxClient {
    fn endpoint(&self) -> &'static str {
        "http://127.0.0.1:18080"
    }

    fn create_template(
        &self,
        req: CreateTemplateRequest,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<TemplateResponse, MaboxApiError>> {
        Box::pin(async move {
            let mut st = self.state.lock().expect("lock");
            st.template_requests.push(req.clone());
            let initial_status = st
                .template_status_sequence
                .first()
                .cloned()
                .unwrap_or_else(|| "ready".to_owned());
            Ok(TemplateResponse {
                template_id: req.template_id.clone(),
                status: initial_status,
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
            let mut st = self.state.lock().expect("lock");
            st.template_poll_count += 1;
            let idx = st
                .template_poll_count
                .min(st.template_status_sequence.len().saturating_sub(1));
            let status = st
                .template_status_sequence
                .get(idx)
                .cloned()
                .unwrap_or_else(|| "ready".to_owned());
            Ok(TemplateResponse {
                template_id: tid.clone(),
                status,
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
            st.sandbox_files.entry(req.sandbox_id.clone()).or_default();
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
            let mut st = self.state.lock().expect("lock");
            let joined = req.command.join(" ");
            st.exec_commands.push(joined.clone());

            if joined.contains("__MABOX_DIFF_SEP__") {
                let stdout = "M\t100644\tmath.js\n__MABOX_DIFF_SEP__\ndiff --git a/math.js b/math.js\n--- a/math.js\n+++ b/math.js\n@@ -1 +1 @@\n-module.exports = (a, b) => a - b;\n+module.exports = (a, b) => a + b;\n".to_owned();
                return Ok(ExecCommandResponse {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                    attestation: None,
                });
            }

            if joined.contains("codex-acp") || joined.contains("fix-math") {
                st.sandbox_files
                    .entry(req.sandbox_id.clone())
                    .or_default()
                    .insert(
                        "/workspace/math.js".to_owned(),
                        b"module.exports = (a, b) => a + b;\n".to_vec(),
                    );
            }

            // Speculative merge verifier checks that merged `math.js` was materialized!
            if req.sandbox_id.starts_with("sb-mq-") {
                let math_bytes = st
                    .sandbox_files
                    .get(&req.sandbox_id)
                    .and_then(|files| files.get("/workspace/math.js"))
                    .cloned()
                    .unwrap_or_default();
                let math_text = String::from_utf8_lossy(&math_bytes);
                let ok = math_text.contains("a + b");
                return Ok(ExecCommandResponse {
                    exit_code: i32::from(!ok),
                    stdout: if ok {
                        "merge verifier passed".to_owned()
                    } else {
                        format!("expected fixed math.js, got {math_text:?}")
                    },
                    stderr: String::new(),
                    attestation: None,
                });
            }

            Ok(ExecCommandResponse {
                exit_code: 0,
                stdout: "ok".to_owned(),
                stderr: String::new(),
                attestation: Some(ExecutionAttestation {
                    attestation_id: format!("att-{}", req.sandbox_id),
                    key_id: "node-k1".to_owned(),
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
                cas_digest: Some("cas://cp/1".to_owned()),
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
                url: "https://toy.preview.mabox.local".to_owned(),
                traffic_weight_pct: req.canary_weight_pct,
                artifact_cas_digest: Some("sha256:1234".to_owned()),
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

    fn list_dormant_upper(
        &self,
        sandbox_id: &str,
        prefix: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<DormantFileEntry>, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        let pref = prefix.trim_end_matches('/').to_owned();
        Box::pin(async move {
            let st = self.state.lock().expect("lock");
            let mut out = Vec::new();
            if let Some(files) = st.sandbox_files.get(&sb) {
                for (path, bytes) in files {
                    if let Some(rel) = path.strip_prefix(&format!("{pref}/")) {
                        out.push(DormantFileEntry {
                            path: rel.to_owned(),
                            kind: DormantEntryKind::File,
                            size_bytes: u64::try_from(bytes.len()).unwrap_or(0),
                            mode: 0o100_644,
                            symlink_target: None,
                        });
                    }
                }
            }
            Ok(out)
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
        let data = content.to_vec();
        Box::pin(async move {
            let mut st = self.state.lock().expect("lock");
            st.sandbox_files.entry(sb).or_default().insert(p, data);
            Ok(())
        })
    }

    fn resolve_harness_command(
        &self,
        harness_ref: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Option<Vec<String>>, MaboxApiError>> {
        let h = harness_ref.to_owned();
        Box::pin(async move {
            let st = self.state.lock().expect("lock");
            Ok(st.harnesses.get(&h).cloned())
        })
    }
}

fn run_git(dir: &PathBuf, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed (status={}): stdout={} stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn standalone_space_packstore_bake_real_diff_commit_and_real_git_fetch_after_merge() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let mabox = Arc::new(WorkspaceMaboxClient::new(vec![
        "pending", "building", "ready",
    ]));
    let github = Arc::new(PanickingGitHubClient);
    let cas = Arc::new(InMemoryCasStore::new());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");

    let companion = Arc::new(
        ForgeCompanion::new(
            Arc::clone(&store),
            mabox.clone(),
            github,
            cas,
            "preview.mabox.local",
            None,
        )
        .with_public_git_base_url(&base_url),
    );
    let srv = tokio::spawn(server::serve_listener(listener, Arc::clone(&companion)));
    let http = reqwest::Client::new();

    // 1. Push a real repository via native `git push` to `mabox-git-server` (zero GitHub).
    let src_dir = TempDir::new("src-repo");
    fs::create_dir_all(src_dir.0.join(".mabox")).expect("mkdir .mabox");
    fs::write(
        src_dir.0.join(".mabox/git.toml"),
        "[env]\nimage = \"node:20-alpine\"\nverify = \"node test.js\"\n",
    )
    .expect("write git.toml");
    fs::write(
        src_dir.0.join("math.js"),
        "module.exports = (a, b) => a - b;\n",
    )
    .expect("write math.js");
    fs::write(
        src_dir.0.join("test.js"),
        "const add = require('./math'); if (add(2, 3) !== 5) process.exit(1);\n",
    )
    .expect("write test.js");

    run_git(&src_dir.0, &["init", "-b", "main"]);
    run_git(&src_dir.0, &["config", "user.name", "Headless Agent"]);
    run_git(&src_dir.0, &["config", "user.email", "agent@mabox.local"]);
    run_git(&src_dir.0, &["add", "."]);
    run_git(&src_dir.0, &["commit", "-m", "initial buggy repo"]);
    let initial_sha = run_git(&src_dir.0, &["rev-parse", "HEAD"]);
    let remote_url = format!("{base_url}/git/acme/toy.git");
    run_git(&src_dir.0, &["remote", "add", "origin", &remote_url]);
    run_git(&src_dir.0, &["push", "origin", "main"]);

    // 2. Register standalone Space (`POST /v1/spaces`) with `bake_now: true`.
    //    PanickingGitHubClient proves ZERO calls to api.github.com!
    let space_resp = http
        .post(format!("{base_url}/v1/spaces"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "repo": "acme/toy",
                "bake_now": true
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("POST /v1/spaces");
    assert_eq!(space_resp.status().as_u16(), 201);
    let space_json: Value =
        serde_json::from_slice(&space_resp.bytes().await.expect("bytes")).expect("parse");
    assert_eq!(space_json["mirror"]["repo_id"], "acme/toy");
    assert_eq!(space_json["mirror"]["current_main_sha"], initial_sha);
    assert!(
        space_json["mirror"]["current_main_template_id"]
            .as_str()
            .is_some_and(|t| t.starts_with("git-acme-toy-main-"))
    );

    // Confirm Baker cloned from self-hosted Smart HTTP URL and polled pending -> building -> ready.
    {
        let st = mabox.state.lock().expect("lock");
        assert_eq!(st.template_requests.len(), 1);
        assert_eq!(st.template_poll_count, 2);
        let steps_json = serde_json::to_string(&st.template_requests[0].steps).expect("steps");
        assert!(
            steps_json.contains(&remote_url),
            "baker must clone from self-hosted Smart HTTP URL {remote_url}, got {steps_json}"
        );
        assert!(
            !steps_json.contains("github.com"),
            "standalone Space baker must not hardcode github.com: {steps_json}"
        );
        assert!(
            st.template_requests[0]
                .build_network_allowed_hosts
                .iter()
                .any(|h| h == "127.0.0.1")
        );
        assert!(
            !st.template_requests[0]
                .build_network_allowed_hosts
                .iter()
                .any(|h| h == "github.com")
        );
    }

    // 3. Run attempt via `POST /v1/issues/fix-add/run` (uses HarnessCatalog `codex-acp`
    //    and captures real diff + real PackStore commit — ZERO `mabox-harness-run` or `solution.txt`!).
    let run_resp = http
        .post(format!("{base_url}/v1/issues/fix-add/run"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&RunIssueRequest {
                repo_id: "acme/toy".to_owned(),
                issue_id: "fix-add".to_owned(),
                harnesses: vec!["codex".to_owned()],
                verify: true,
                prompt: Some("Fix subtraction bug in math.js".to_owned()),
                pr_number: None,
                owner: Some("agent-1".to_owned()),
                solve_cmd: None,
                verify_cmd: None,
            })
            .expect("json"),
        )
        .send()
        .await
        .expect("POST run");
    assert_eq!(run_resp.status().as_u16(), 200);
    let run_json: Value =
        serde_json::from_slice(&run_resp.bytes().await.expect("bytes")).expect("parse");
    let change_id = run_json["change"]["change_id"]
        .as_str()
        .expect("change_id")
        .to_owned();
    let attempt_commit = run_json["change"]["head_commit_sha"]
        .as_str()
        .expect("head_commit_sha")
        .to_owned();
    assert_eq!(
        attempt_commit.len(),
        40,
        "attempt head_commit_sha must be a real 40-char Git SHA-1 OID, got {attempt_commit}"
    );
    assert_ne!(attempt_commit, initial_sha);

    {
        let st = mabox.state.lock().expect("lock");
        assert!(
            st.exec_commands
                .iter()
                .all(|cmd| !cmd.contains("mabox-harness-run")),
            "must never invoke nonexistent mabox-harness-run stub: {:?}",
            st.exec_commands
        );
        assert!(
            st.exec_commands
                .iter()
                .any(|cmd| cmd.contains("'codex-acp' '--sandbox'")),
            "must resolve HarnessCatalog acp_command: {:?}",
            st.exec_commands
        );
    }

    // Verify change detail carries real `math.js` diff and NEVER `solution.txt`.
    let detail_resp = http
        .get(format!("{base_url}/v1/changes/{change_id}"))
        .send()
        .await
        .expect("GET change detail");
    assert_eq!(detail_resp.status().as_u16(), 200);
    let detail: Value =
        serde_json::from_slice(&detail_resp.bytes().await.expect("bytes")).expect("parse");
    let patch_diff = detail["patch_diff"].as_str().expect("real patch_diff");
    assert!(patch_diff.contains("diff --git a/math.js b/math.js"));
    assert!(!patch_diff.contains("solution.txt"));
    let effects: Vec<StagedEffect> =
        serde_json::from_value(detail["change"]["staged_effects"].clone()).expect("effects");
    match &effects[0] {
        StagedEffect::GitPatch { files_changed, .. } => {
            assert_eq!(files_changed, &vec!["math.js".to_owned()]);
        }
        other @ StagedEffect::Generic { .. } => panic!("unexpected staged effect {other:?}"),
    }

    // 4. Merge via `POST /v1/changes/{id}/merge` -> builds real 3-way merge commit & packfile
    //    in PackStore, advances `refs/heads/main` via Per-Ref CAS.
    let merge_resp = http
        .post(format!("{base_url}/v1/changes/{change_id}/merge"))
        .header("content-type", "application/json")
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("POST merge");
    assert_eq!(merge_resp.status().as_u16(), 200);
    let merge_json: Value =
        serde_json::from_slice(&merge_resp.bytes().await.expect("bytes")).expect("parse");
    assert_eq!(merge_json["status"], "merged");
    let merged_sha = merge_json["merged_commit_sha"]
        .as_str()
        .expect("merged_commit_sha")
        .to_owned();
    assert_eq!(merged_sha.len(), 40);
    assert_ne!(merged_sha, initial_sha);

    // WAL must reference a real immutable PackStore `.pack` key (never placeholder URI).
    let wal = store.list_git_wal("acme/toy").expect("wal");
    assert!(
        wal.iter()
            .all(|entry| !entry.pack_cas_ref.contains("cas://merge-queue")),
        "WAL must never contain fake cas://merge-queue placeholder: {wal:?}"
    );
    assert!(
        wal.last()
            .is_some_and(|entry| entry.pack_cas_ref.starts_with("git/packs/")
                && entry.ref_ops_json.contains(&merged_sha))
    );

    // 5. Real native `git clone` from `mabox-git-server` MUST succeed and contain the fixed `math.js`!
    let verify_dir = TempDir::new("verify-clone");
    let clone_target = verify_dir.0.join("toy");
    let clone_out = Command::new("git")
        .args(["clone", &remote_url, clone_target.to_str().expect("utf8")])
        .output()
        .expect("git clone");
    assert!(
        clone_out.status.success(),
        "native git clone after merge failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    let cloned_head = run_git(&clone_target, &["rev-parse", "HEAD"]);
    assert_eq!(cloned_head, merged_sha);
    let merged_math = fs::read_to_string(clone_target.join("math.js")).expect("read math.js");
    assert_eq!(merged_math, "module.exports = (a, b) => a + b;\n");
    let untouched_test = fs::read_to_string(clone_target.join("test.js")).expect("read test.js");
    assert!(untouched_test.contains("add(2, 3) !== 5"));

    // 6. Real native incremental `git fetch origin` from the original working repo
    //    (which already has `initial_sha`) MUST negotiate `ACK <oid>` cleanly with
    //    ZERO `warning: no common commits`!
    let fetch_out = Command::new("git")
        .current_dir(&src_dir.0)
        .args(["fetch", "origin", "main"])
        .output()
        .expect("git fetch origin main");
    let fetch_stderr = String::from_utf8_lossy(&fetch_out.stderr);
    assert!(
        fetch_out.status.success(),
        "incremental git fetch failed: {fetch_stderr}"
    );
    assert!(
        !fetch_stderr
            .to_ascii_lowercase()
            .contains("no common commits"),
        "incremental git fetch must negotiate ACK without warning, got stderr: {fetch_stderr}"
    );
    let fetched_head = run_git(&src_dir.0, &["rev-parse", "FETCH_HEAD"]);
    assert_eq!(fetched_head, merged_sha);

    srv.abort();
}

#[tokio::test]
async fn baker_fails_closed_when_async_template_build_reaches_failed() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let mabox = Arc::new(WorkspaceMaboxClient::new(vec!["pending", "failed"]));
    let github = Arc::new(PanickingGitHubClient);
    let cas = Arc::new(InMemoryCasStore::new());
    let companion = ForgeCompanion::new(
        Arc::clone(&store),
        mabox.clone(),
        github.clone(),
        cas,
        "preview.mabox.local",
        None,
    )
    .with_public_git_base_url("http://127.0.0.1:18090");

    // Seed a real PackStore commit containing `.mabox/git.toml`.
    let cfg_blob = mabox_git::GitObject::blob(b"[env]\nimage = \"node:20-alpine\"\n".to_vec());
    let mut files = BTreeMap::new();
    files.insert(
        ".mabox/git.toml".to_owned(),
        ("100644".to_owned(), cfg_blob.oid()),
    );
    let (root_tree, trees) = build_tree_hierarchy_from_files(&files);
    let commit = build_commit_object(
        &root_tree.oid_hex(),
        &[],
        "Agent <a@mabox.local> 1700000000 +0000",
        "Agent <a@mabox.local> 1700000000 +0000",
        "init\n",
    );
    let commit_sha = commit.oid_hex();
    let mut pack_objs = vec![cfg_blob];
    pack_objs.extend(trees);
    pack_objs.push(commit);
    let pack = build_packfile_v2(&pack_objs).expect("pack");
    let stored = companion
        .pack_store()
        .put_pack(&pack, false)
        .await
        .expect("put pack");
    let _ = store
        .ensure_repo("acme", "failbake", "main", 10)
        .expect("ensure repo");
    let _ = store
        .cas_update_git_ref(
            "acme/failbake",
            "refs/heads/main",
            None,
            &commit_sha,
            &stored.pack_cas_ref,
            10,
        )
        .expect("seed ref");

    let reg = companion
        .register_mirror(RegisterMirrorRequest {
            repo: "acme/failbake".to_owned(),
            sync_mode: MirrorSyncMode::PullOnly,
            default_branch: Some("main".to_owned()),
            bake_now: false,
            local_only: true,
        })
        .await
        .expect("register without bake");
    assert!(reg.mirror.current_main_template_id.is_none());

    let err = bake_main_golden_snapshot_from_sources(
        &store,
        Some(companion.pack_store()),
        mabox.as_ref(),
        github.as_ref(),
        &reg.mirror,
        &commit_sha,
        Some("http://127.0.0.1:18090"),
        20,
    )
    .await
    .expect_err("failed template build must fail closed");
    assert!(matches!(
        err,
        BakerError::TemplateBuildFailed { ref status, .. } if status == "failed"
    ));

    // Mirror must NOT persist a failed template ID!
    let persisted = store
        .get_mirror("acme/failbake")
        .expect("get mirror")
        .expect("mirror exists");
    assert!(persisted.current_main_template_id.is_none());
}

#[test]
fn three_way_tree_merge_resolves_disjoint_edits_and_fails_closed_on_conflicts() {
    let b1 = mabox_git::GitObject::blob(b"base-a".to_vec()).oid();
    let b2 = mabox_git::GitObject::blob(b"base-b".to_vec()).oid();
    let o1 = mabox_git::GitObject::blob(b"ours-a".to_vec()).oid();
    let t2 = mabox_git::GitObject::blob(b"theirs-b".to_vec()).oid();
    let t1_conflict = mabox_git::GitObject::blob(b"theirs-a".to_vec()).oid();

    let mut base = BTreeMap::new();
    base.insert("a.txt".to_owned(), ("100644".to_owned(), b1));
    base.insert("b.txt".to_owned(), ("100644".to_owned(), b2));

    let mut ours = base.clone();
    ours.insert("a.txt".to_owned(), ("100644".to_owned(), o1));

    let mut theirs_clean = base.clone();
    theirs_clean.insert("b.txt".to_owned(), ("100644".to_owned(), t2));

    let merged = three_way_merge_trees(&base, &ours, &theirs_clean).expect("disjoint merge");
    assert_eq!(merged["a.txt"].1, o1);
    assert_eq!(merged["b.txt"].1, t2);

    let mut theirs_conflict = base.clone();
    theirs_conflict.insert("a.txt".to_owned(), ("100644".to_owned(), t1_conflict));
    let conflicts =
        three_way_merge_trees(&base, &ours, &theirs_conflict).expect_err("conflict must fail");
    assert_eq!(conflicts, vec!["a.txt".to_owned()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn upload_pack_ack_negotiation_eliminates_no_common_commits_warning() {
    use mabox_git::{GitGateway, encode_pkt_line, push_flush_pkt};

    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let mabox = Arc::new(WorkspaceMaboxClient::new(vec!["ready"]));
    let github = Arc::new(PanickingGitHubClient);
    let cas = Arc::new(InMemoryCasStore::new());
    let companion = Arc::new(ForgeCompanion::new(
        Arc::clone(&store),
        mabox,
        github,
        cas,
        "preview.mabox.local",
        None,
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv_companion = Arc::clone(&companion);
    let srv = tokio::spawn(async move {
        let _ = server::serve_listener(listener, srv_companion).await;
    });
    let remote_url = format!("http://{addr}/git/acme/acktest.git");

    // Create a repo with 36 commits so native `git fetch` exercises multi-round negotiation!
    let repo_a = TempDir::new("ack-repo-a");
    run_git(&repo_a.0, &["init", "-b", "main"]);
    run_git(&repo_a.0, &["config", "user.name", "Test"]);
    run_git(&repo_a.0, &["config", "user.email", "test@mabox.local"]);
    for n in 0..36_u32 {
        fs::write(repo_a.0.join("count.txt"), format!("{n}\n")).expect("write");
        run_git(&repo_a.0, &["add", "count.txt"]);
        run_git(&repo_a.0, &["commit", "-m", &format!("c{n}")]);
    }
    let base_sha = run_git(&repo_a.0, &["rev-parse", "HEAD"]);
    run_git(&repo_a.0, &["remote", "add", "origin", &remote_url]);
    run_git(&repo_a.0, &["push", "-u", "origin", "main"]);

    // Clone into repo_b, then advance repo_a and push a new commit.
    let repo_b_parent = TempDir::new("ack-repo-b");
    let repo_b = repo_b_parent.0.join("checkout");
    let clone_out = Command::new("git")
        .args(["clone", &remote_url, repo_b.to_str().expect("utf8")])
        .output()
        .expect("clone");
    assert!(clone_out.status.success());

    fs::write(repo_a.0.join("count.txt"), "36\n").expect("write 36");
    run_git(&repo_a.0, &["add", "count.txt"]);
    run_git(&repo_a.0, &["commit", "-m", "c36"]);
    let tip_sha = run_git(&repo_a.0, &["rev-parse", "HEAD"]);
    run_git(&repo_a.0, &["push", "origin", "main"]);

    // Native incremental `git fetch` from repo_b (which has 36 commits -> triggers multi-round!).
    let fetch_out = Command::new("git")
        .current_dir(&repo_b)
        .args(["fetch", "origin"])
        .output()
        .expect("git fetch");
    let stderr = String::from_utf8_lossy(&fetch_out.stderr);
    assert!(fetch_out.status.success(), "git fetch failed: {stderr}");
    assert!(
        !stderr.to_ascii_lowercase().contains("no common commits"),
        "expected clean ACK negotiation, got stderr: {stderr}"
    );
    assert_eq!(run_git(&repo_b, &["rev-parse", "origin/main"]), tip_sha);

    // Direct wire-level assertions:
    // 1. `want <tip> multi_ack_detailed` + `have <base>` + `done` -> emits `ACK <base> common` + `ACK <base>`.
    let mut body = Vec::new();
    body.extend_from_slice(
        &encode_pkt_line(format!("want {tip_sha} multi_ack_detailed\n").as_bytes()).expect("want"),
    );
    push_flush_pkt(&mut body);
    body.extend_from_slice(
        &encode_pkt_line(format!("have {base_sha}\n").as_bytes()).expect("have"),
    );
    body.extend_from_slice(&encode_pkt_line(b"done\n").expect("done"));
    let resp =
        GitGateway::handle_upload_pack(&store, companion.pack_store(), "acme/acktest", &body, &[])
            .await
            .expect("upload-pack with known have");
    let mut expected_prefix = Vec::new();
    expected_prefix.extend_from_slice(
        &encode_pkt_line(format!("ACK {base_sha} common\n").as_bytes()).expect("ack common"),
    );
    expected_prefix.extend_from_slice(
        &encode_pkt_line(format!("ACK {base_sha}\n").as_bytes()).expect("ack final"),
    );
    assert!(
        resp.body.starts_with(&expected_prefix),
        "expected ACK common + final ACK prefix"
    );
    assert!(
        resp.body[expected_prefix.len()..].starts_with(b"PACK"),
        "expected PACK immediately following final ACK"
    );

    // 2. Disjoint unknown `have` + `done` -> falls back cleanly to `NAK\n` + pack.
    let unknown_sha = "f".repeat(40);
    let mut disjoint_body = Vec::new();
    disjoint_body
        .extend_from_slice(&encode_pkt_line(format!("want {tip_sha}\n").as_bytes()).expect("want"));
    push_flush_pkt(&mut disjoint_body);
    disjoint_body.extend_from_slice(
        &encode_pkt_line(format!("have {unknown_sha}\n").as_bytes()).expect("have"),
    );
    disjoint_body.extend_from_slice(&encode_pkt_line(b"done\n").expect("done"));
    let disjoint_resp = GitGateway::handle_upload_pack(
        &store,
        companion.pack_store(),
        "acme/acktest",
        &disjoint_body,
        &[],
    )
    .await
    .expect("upload-pack disjoint");
    assert_eq!(&disjoint_resp.body[..8], b"0008NAK\n");

    srv.abort();
}
