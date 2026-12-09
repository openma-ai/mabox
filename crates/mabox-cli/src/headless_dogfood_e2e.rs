//! Non-mock 7-stage Headless Agent-First Dogfooding E2E CI Gate (Issue #154).
//!
//! Wires a real `mabox-git-server` HTTP server (`--no-ui`, zero mocks) directly
//! over loopback HTTP to a real embedded `ControlServer` (`mabox dev` with
//! `run_sharded_worker`, `DormantFsHandler`, and real Ed25519 `AttestationSigner`),
//! exercising the entire RFC-0003 / RFC-0004 loop:
//!
//! - Stage 0: `--no-ui` verification (`GET /healthz` -> `ui_enabled == false`, `GET /` -> `404`)
//! - Stage 1: Native `git push` into `PackStore` + offline `local://rootfs` template bake
//!   (`POST /v1/spaces` -> real `POST /v1/templates` -> `GET /v1/templates/{id}` `ready` + fail-closed `400` on unknown `local://`)
//! - Stage 2: `Grant` root issuance, ZSP + monotonic attenuation (`403` on escalation),
//!   GitHub-free `Intent`, claim lease (`409` on conflict), and sub-intent delegation
//! - Stage 3: Parallel Best-of-N `Attempt` (`POST /v1/issues/{id}/run`) on real `ControlServer`
//!   with real Ed25519 attestations + real `Dormant` 0-VM-boot `refs/live/*` synthesis
//! - Stage 4: Independent cross-`Verify` (real Ed25519 key check against `GET /v1/attestations/public-keys`),
//!   secret-redacted `Review`, `GET /v1/changes/{id}/attach` + real `/_mabox/agent/{sandbox}/stdio` `426` probe,
//!   and `CommitGuard` -> `409 NeedsDecision` -> Human-only `POST /v1/decisions/{id}/resolve`
//! - Stage 5: Speculative `CoW` `Merge Queue` (`POST /v1/changes/{id}/merge`) + real native incremental
//!   `git fetch` (asserting zero `warning: no common commits` via `ACK <oid>` negotiation) +
//!   `Promote` (`service` canary split + `CommitGuard`-gated `prod` deploy + `isolate` Tier-2 `OpenNext` distill)
//! - Stage 6: `Trace` fail-closed default export (`skipped_opt_out == 1`) -> Human-only
//!   `PUT /v1/repos/{owner}/{repo}/policy` & `POST /v1/trajectories/{id}/opt-in` ->
//!   replayable RLVR / DPO / SFT JSONL export carrying real `base_template_cas` and Ed25519 attestation

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mabox_git::{
    ForgeCompanion, HttpGitHubApiClient, HttpMaboxPublicApiClient, InMemoryCasStore,
    LiveSynthesisLimits, MaboxPublicApiClient, RunIssueRequest, ServerOptions, SqliteForgeStore,
    server, synthesize_live_ref,
};
use mabox_node::RuntimeSelection;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::dev_server::{DevServerOptions, LocalStoreKind, start_dev_server};
use crate::http_client::ApiClient;

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("mabox-{prefix}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn headless_no_ui_full_seven_stage_dogfooding_e2e_against_real_control_server() {
    // =========================================================================
    // Stage 0: Start real embedded ControlServer (`mabox dev`) + real
    //          `mabox-git-server --no-ui` wired over loopback HTTP (zero mocks)
    // =========================================================================
    let dev_dir = TempDir::new("dogfood-dev");
    let mut dev_opts = DevServerOptions::local_defaults(
        "127.0.0.1:0".to_owned(),
        dev_dir.0.clone(),
        "dogfood-node".to_owned(),
        RuntimeSelection::InMemory,
        LocalStoreKind::Sqlite,
    );
    dev_opts.capacity_cpu = Some(32);
    dev_opts.capacity_memory_mib = Some(8192);
    dev_opts.max_host_memory_pct = 0;
    let running_dev = start_dev_server(dev_opts)
        .await
        .expect("start embedded ControlServer");
    let dev_endpoint = format!("http://{}", running_dev.addr);

    let raw_dev = ApiClient::new(&dev_endpoint, None).expect("raw dev client");
    let dev_health: Value = raw_dev.get_json("/healthz").await.expect("dev /healthz");
    assert_eq!(dev_health["status"], "ok");

    // Register real HarnessCatalog entries on ControlServer.
    let harness_cas = format!("cas://{}", "c".repeat(64));
    for harness_id in ["codex", "claude-code"] {
        let _: Value = raw_dev
            .post_json(
                "/v1/harnesses",
                &json!({
                    "id": harness_id,
                    "version": "1.0.0",
                    "artifacts_by_arch": {
                        "linux/amd64": harness_cas,
                        "linux/arm64": harness_cas
                    },
                    "override_paths": [format!("/usr/local/bin/{harness_id}")],
                    "acp_command": ["/bin/echo", format!("{harness_id}-solved")]
                }),
            )
            .await
            .expect("register harness");
    }

    let git_mabox =
        HttpMaboxPublicApiClient::new(&dev_endpoint, "default", None).expect("init mabox client");
    let pub_keys = git_mabox
        .get_attestation_public_keys()
        .await
        .expect("fetch real Ed25519 attestation public keys");
    assert_eq!(pub_keys.len(), 1);
    let expected_key_id = pub_keys[0].key_id.clone();

    // Fail-closed check on ControlServer: unknown `local://` base_image is rejected with HTTP 400.
    let http = reqwest::Client::new();
    let bad_local_tmpl = http
        .post(format!("{dev_endpoint}/v1/templates"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({
                "tenant": "default",
                "template_id": "tmpl-bad-local",
                "spec": { "base_image": "local://does-not-exist" }
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("bad local template request");
    assert_eq!(bad_local_tmpl.status().as_u16(), 400);

    // Start real `mabox-git-server --no-ui` wired to real `HttpMaboxPublicApiClient`.
    let git_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind git server");
    let git_addr = git_listener.local_addr().expect("git local addr");
    let git_base = format!("http://{git_addr}");

    let forge_store = Arc::new(SqliteForgeStore::open_in_memory().expect("forge sqlite"));
    let forge_cas = Arc::new(InMemoryCasStore::new());
    // Unreachable GitHub URL guarantees zero accidental outbound GitHub calls.
    let unreachable_gh =
        Arc::new(HttpGitHubApiClient::new("http://127.0.0.1:9", None).expect("gh client"));
    let companion = Arc::new(
        ForgeCompanion::new(
            Arc::clone(&forge_store),
            Arc::new(git_mabox.clone()),
            unreachable_gh,
            forge_cas,
            "preview.mabox.local",
            None,
        )
        .with_public_git_base_url(&git_base)
        .with_require_grants(true),
    );
    let git_srv = tokio::spawn(server::serve_listener_with_options(
        git_listener,
        Arc::clone(&companion),
        ServerOptions {
            ui_dir: None,
            ui_disabled: true,
        },
    ));

    // Verify `--no-ui` strictly disables the Web UI.
    let git_health: Value = serde_json::from_slice(
        &http
            .get(format!("{git_base}/healthz"))
            .send()
            .await
            .expect("git /healthz")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(git_health["ui_enabled"], false);
    assert_eq!(
        http.get(format!("{git_base}/"))
            .send()
            .await
            .expect("GET /")
            .status()
            .as_u16(),
        404
    );

    // =========================================================================
    // Stage 1: Space — Native `git push` + Offline `local://rootfs` Template Bake
    // =========================================================================
    let repo_dir = TempDir::new("dogfood-repo");
    let remote_url = format!("{git_base}/git/acme/dogfood.git");
    run_git(&repo_dir.0, &["init", "-b", "main"]);
    run_git(&repo_dir.0, &["config", "user.name", "Dogfood Agent"]);
    run_git(
        &repo_dir.0,
        &["config", "user.email", "dogfood@mabox.local"],
    );
    fs::create_dir_all(repo_dir.0.join(".mabox")).expect("mkdir .mabox");
    fs::write(
        repo_dir.0.join(".mabox/git.toml"),
        "[env]\nimage = \"local://rootfs\"\nverify = \"echo tests-passed\"\n",
    )
    .expect("write git.toml");
    fs::write(
        repo_dir.0.join("math.js"),
        "module.exports = (a, b) => a - b;\n",
    )
    .expect("write math.js");
    run_git(&repo_dir.0, &["add", "."]);
    run_git(&repo_dir.0, &["commit", "-m", "initial commit"]);
    let initial_sha = run_git(&repo_dir.0, &["rev-parse", "HEAD"]);
    run_git(&repo_dir.0, &["remote", "add", "origin", &remote_url]);
    run_git(&repo_dir.0, &["push", "-u", "origin", "main"]);

    // Verify refs & WAL persisted immutable packfile.
    let refs_json: Value = serde_json::from_slice(
        &http
            .get(format!("{git_base}/v1/repos/acme/dogfood/refs"))
            .send()
            .await
            .expect("GET refs")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert!(
        refs_json["refs"]
            .as_array()
            .expect("refs arr")
            .iter()
            .any(|r| r["ref_name"] == "refs/heads/main" && r["oid"] == initial_sha)
    );
    let wal_json: Value = serde_json::from_slice(
        &http
            .get(format!("{git_base}/v1/repos/acme/dogfood/wal"))
            .send()
            .await
            .expect("GET wal")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert!(
        !wal_json["wal"].as_array().expect("wal arr").is_empty(),
        "git push must append WAL entry"
    );

    // Register standalone Space with `bake_now: true` -> offline `local://rootfs` template bake
    // through real `POST /v1/templates` on embedded `ControlServer` until `status == ready`!
    let space_resp = http
        .post(format!("{git_base}/v1/spaces"))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&json!({ "repo": "acme/dogfood", "bake_now": true })).expect("json"),
        )
        .send()
        .await
        .expect("POST /v1/spaces");
    assert_eq!(space_resp.status().as_u16(), 201);
    let space_json: Value =
        serde_json::from_slice(&space_resp.bytes().await.expect("bytes")).expect("json");
    let baked_template_id = space_json["initial_bake"]["template"]["template_id"]
        .as_str()
        .expect("baked template_id")
        .to_owned();
    assert_eq!(space_json["initial_bake"]["template"]["status"], "ready");
    assert!(
        space_json["initial_bake"]["template"]["golden_snapshot_cas"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "offline local://rootfs bake must publish a real Golden Snapshot ref"
    );

    // Confirm on ControlServer directly that the baked template is `ready` with `local://rootfs`.
    let dev_tmpl: Value = raw_dev
        .get_json(&format!("/v1/templates/{baked_template_id}?tenant=default"))
        .await
        .expect("GET baked template from ControlServer");
    assert_eq!(dev_tmpl["status"], "ready");
    assert_eq!(dev_tmpl["spec"]["base_image"], "local://rootfs");
    assert!(dev_tmpl["golden_snapshot"].is_object());

    // =========================================================================
    // Stage 2: Intent & Grant (`Human ∩ Ceiling ∩ Caps ∩ TTL`, `Child ⊆ Parent`)
    // =========================================================================
    // Agent cannot mint a root grant (403 fail-closed).
    let rogue_root = http
        .post(format!("{git_base}/v1/grants"))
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
        .expect("rogue root");
    assert_eq!(rogue_root.status().as_u16(), 403);

    // Human issues bounded root grant.
    let human_grant_resp = http
        .post(format!("{git_base}/v1/grants"))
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
        .expect("human grant");
    assert_eq!(human_grant_resp.status().as_u16(), 201);
    let human_grant_json: Value =
        serde_json::from_slice(&human_grant_resp.bytes().await.expect("bytes")).expect("json");
    let human_grant_id = human_grant_json["grant_id"]
        .as_str()
        .expect("human grant id")
        .to_owned();

    // Attenuate into scoped Agent child grant (`StageWrite` ceiling, no `repo.main`/`decision.resolve`/`policy.admin`).
    let agent_grant_resp = http
        .post(format!("{git_base}/v1/grants/{human_grant_id}/attenuate"))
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

    // Escalation attempt fails closed (403).
    assert_eq!(
        http.post(format!("{git_base}/v1/grants/{agent_grant_id}/attenuate"))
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
            .expect("escalate")
            .status()
            .as_u16(),
        403
    );

    // GitHub-free Intent + Claim lease + 409 competing claim + Sub-Intent delegation.
    let intent_resp = http
        .post(format!("{git_base}/v1/intents"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "repo_id": "acme/dogfood",
                "title": "Fix math subtraction bug headlessly",
                "description": "End-to-end non-mock headless trial",
                "verifiers": ["echo tests-passed"],
                "budget_max_attempts": 2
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

    assert_eq!(
        http.post(format!("{git_base}/v1/intents/{intent_id}/claim"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &agent_grant_id)
            .body(
                serde_json::to_vec(&json!({ "claimant": "agent-codex", "lease_ttl_ms": 60_000 }))
                    .expect("json"),
            )
            .send()
            .await
            .expect("claim1")
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        http.post(format!("{git_base}/v1/intents/{intent_id}/claim"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &agent_grant_id)
            .body(
                serde_json::to_vec(&json!({ "claimant": "agent-rival", "lease_ttl_ms": 60_000 }))
                    .expect("json"),
            )
            .send()
            .await
            .expect("claim2")
            .status()
            .as_u16(),
        409
    );
    assert_eq!(
        http.post(format!("{git_base}/v1/intents/{intent_id}/sub-intents"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &agent_grant_id)
            .body(
                serde_json::to_vec(&json!({
                    "title": "Cross-verify patch independently",
                    "child_principal": { "kind": "agent", "harness": "verifier", "model": "o4", "version": "1", "owner_subject": "alice" },
                    "child_ceiling": "stage_write",
                    "child_capabilities": { "sandbox.exec": "stage_write" },
                    "child_ttl_ms": 120_000
                }))
                .expect("json"),
            )
            .send()
            .await
            .expect("sub-intent")
            .status()
            .as_u16(),
        201
    );

    // =========================================================================
    // Stage 3: Parallel Best-of-N Attempts on real ControlServer + Dormant 0-VM-boot refs/live/*
    // =========================================================================
    let run_req = RunIssueRequest {
        repo_id: "acme/dogfood".to_owned(),
        issue_id: "154".to_owned(),
        harnesses: vec!["codex".to_owned(), "claude-code".to_owned()],
        verify: true,
        prompt: Some("Fix math subtraction bug".to_owned()),
        pr_number: None,
        owner: Some("agent-codex".to_owned()),
        solve_cmd: None,
        verify_cmd: None,
    };
    // Missing grant rejected 403 when require_grants=true.
    assert_eq!(
        http.post(format!("{git_base}/v1/issues/154/run"))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&run_req).expect("json"))
            .send()
            .await
            .expect("unauth run")
            .status()
            .as_u16(),
        403
    );

    let run_resp = http
        .post(format!("{git_base}/v1/issues/154/run"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(serde_json::to_vec(&run_req).expect("json"))
        .send()
        .await
        .expect("parallel run");
    assert_eq!(run_resp.status().as_u16(), 200);
    let run_json: Value =
        serde_json::from_slice(&run_resp.bytes().await.expect("bytes")).expect("json");
    let attempts = run_json["attempts"].as_array().expect("attempts array");
    assert_eq!(attempts.len(), 2);
    for att in attempts {
        assert_eq!(att["attestation"]["key_id"], expected_key_id);
        assert_eq!(
            att["attestation"]["signature_hex"].as_str().map(str::len),
            Some(128)
        );
    }
    let change_id = run_json["change"]["change_id"]
        .as_str()
        .expect("change_id")
        .to_owned();
    let trace_id = run_json["trajectory"]["trace_id"]
        .as_str()
        .expect("trace_id")
        .to_owned();

    // Real 0-VM-boot Dormant sandbox + `refs/live/*` virtual synthesis on ControlServer!
    let dormant_sb = format!(
        "sb-dogfood-dormant-{}-{}",
        std::process::id(),
        unix_now_ms()
    );
    let _dormant_cleanup = TempDir(env::temp_dir().join("dormant").join(&dormant_sb));
    let dormant_create: Value = raw_dev
        .post_json(
            "/v1/command",
            &json!({
                "op": "create",
                "tenant": "default",
                "sandbox": &dormant_sb,
                "spec": {
                    "image_ref": "local://rootfs",
                    "vcpu_count": 1,
                    "memory_mib": 256,
                    "renewal_window_ms": 30_000
                },
                "policy": { "lazy_compute": true },
                "idempotency_key": "dogfood-dormant-create",
                "now_unix_ms": unix_now_ms()
            }),
        )
        .await
        .expect("create dormant sandbox via local://rootfs");
    let dormant_rev = dormant_create["sandbox"]["revision"]
        .as_u64()
        .expect("dormant rev");
    let _: Value = raw_dev
        .post_json(
            "/v1/command",
            &json!({
                "op": "assign",
                "tenant": "default",
                "sandbox": &dormant_sb,
                "node_id": "auto",
                "expected_revision": dormant_rev,
                "idempotency_key": "dogfood-dormant-assign"
            }),
        )
        .await
        .expect("assign dormant");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rec: Value = raw_dev
            .post_json(
                "/v1/command",
                &json!({ "op": "get", "tenant": "default", "sandbox": &dormant_sb }),
            )
            .await
            .expect("get dormant");
        if rec["observed"] == "Dormant" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for Dormant"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    git_mabox
        .write_sandbox_file(
            &dormant_sb,
            "/workspace/.open-next/worker.js",
            b"export default { fetch() { return new Response(\"dogfood-edge\"); } };\n",
        )
        .await
        .expect("write dormant worker.js");
    git_mabox
        .write_sandbox_file(
            &dormant_sb,
            "/workspace/.open-next/assets/app.js",
            b"console.log('dogfood');\n",
        )
        .await
        .expect("write dormant asset");
    let live_ref = synthesize_live_ref(
        &git_mabox,
        &dormant_sb,
        "dogfood-live",
        "/workspace",
        None,
        &LiveSynthesisLimits::default(),
    )
    .await
    .expect("synthesize refs/live/dogfood-live with 0 VM boot");
    assert_eq!(live_ref.ref_name, "refs/live/dogfood-live");
    assert_eq!(live_ref.file_count, 2);
    let after_live: Value = raw_dev
        .post_json(
            "/v1/command",
            &json!({ "op": "get", "tenant": "default", "sandbox": &dormant_sb }),
        )
        .await
        .expect("get dormant after live ref");
    assert_eq!(after_live["observed"], "Dormant", "must remain 0 VM boot");

    // =========================================================================
    // Stage 4: Cross-Verify + Review + ACP Attach Probe + CommitGuard / NeedsDecision
    // =========================================================================
    let verify_resp = http
        .post(format!("{git_base}/v1/changes/{change_id}/verify"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({ "verifier_agent": "independent-verifier-1" }))
                .expect("json"),
        )
        .send()
        .await
        .expect("cross-verify");
    assert_eq!(verify_resp.status().as_u16(), 200);
    let verify_json: Value =
        serde_json::from_slice(&verify_resp.bytes().await.expect("bytes")).expect("json");
    assert_eq!(verify_json["passed"], true);
    assert_eq!(verify_json["attestation_key_verified"], true);

    let review_resp = http
        .post(format!("{git_base}/v1/changes/{change_id}/review"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "reviewer": "peer-reviewer",
                "decision": "comment",
                "comment": "LGTM after independent verify (redacts ghp_secretToken1234567890)",
                "takeover_acp_diff": "+// verified by headless peer\n"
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
            .contains("ghp_secretToken1234567890")
    );

    // Inspect ACP attach target and confirm real `/_mabox/agent/{sandbox}/stdio` responds 426 (not 404).
    let attach_json: Value = serde_json::from_slice(
        &http
            .get(format!("{git_base}/v1/changes/{change_id}/attach"))
            .send()
            .await
            .expect("GET attach")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    let stdio_http_url = attach_json["stdio_ws_url"]
        .as_str()
        .expect("stdio_ws_url")
        .replace("ws://", "http://");
    assert_eq!(
        http.get(&stdio_http_url)
            .send()
            .await
            .expect("probe stdio upgrade")
            .status()
            .as_u16(),
        426
    );

    // Configure CommitGuard requiring human approval on merge and prod deploy.
    assert_eq!(
        http.put(format!("{git_base}/v1/repos/acme/dogfood/commit-guard"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &human_grant_id)
            .body(
                serde_json::to_vec(&json!({
                    "require_verified_attestation": true,
                    "require_cross_verify": true,
                    "require_human_approval": true,
                    "require_prod_deploy_quorum": true
                }))
                .expect("json"),
            )
            .send()
            .await
            .expect("put commit-guard")
            .status()
            .as_u16(),
        200
    );

    // Merge is blocked with structured HTTP 409 `needs_decision`.
    let blocked_merge = http
        .post(format!("{git_base}/v1/changes/{change_id}/merge"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("blocked merge");
    assert_eq!(blocked_merge.status().as_u16(), 409);
    let blocked_merge_json: Value =
        serde_json::from_slice(&blocked_merge.bytes().await.expect("bytes")).expect("json");
    assert_eq!(blocked_merge_json["code"], "needs_decision");
    let merge_decision_id = blocked_merge_json["decision_id"]
        .as_str()
        .expect("merge decision_id")
        .to_owned();

    // Agent cannot resolve Human NeedsDecision (403); Human resolves cleanly (200).
    assert_eq!(
        http.post(format!(
            "{git_base}/v1/decisions/{merge_decision_id}/resolve"
        ))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(serde_json::to_vec(&json!({ "selected_option": "approve" })).expect("json"))
        .send()
        .await
        .expect("agent resolve")
        .status()
        .as_u16(),
        403
    );
    assert_eq!(
        http.post(format!(
            "{git_base}/v1/decisions/{merge_decision_id}/resolve"
        ))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(serde_json::to_vec(&json!({ "selected_option": "approve" })).expect("json"))
        .send()
        .await
        .expect("human resolve")
        .status()
        .as_u16(),
        200
    );

    // =========================================================================
    // Stage 5: Speculative CoW Merge Queue + Native Incremental `git fetch` (Zero Warning!)
    //          + Promote (Service Canary + CommitGuard Prod + Dormant Isolate Distill)
    // =========================================================================
    let merge_resp = http
        .post(format!("{git_base}/v1/changes/{change_id}/merge"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("approved merge");
    assert_eq!(merge_resp.status().as_u16(), 200);
    let merge_json: Value =
        serde_json::from_slice(&merge_resp.bytes().await.expect("bytes")).expect("json");
    assert_eq!(merge_json["status"], "merged");
    let merged_sha = merge_json["merged_commit_sha"]
        .as_str()
        .expect("merged_commit_sha")
        .to_owned();
    assert_eq!(merged_sha.len(), 40);

    // Real native incremental `git fetch origin main` MUST negotiate ACK cleanly with
    // ZERO `warning: no common commits`!
    let fetch_out = Command::new("git")
        .current_dir(&repo_dir.0)
        .args(["fetch", "origin", "main"])
        .output()
        .expect("native incremental git fetch");
    let fetch_stderr = String::from_utf8_lossy(&fetch_out.stderr);
    assert!(
        fetch_out.status.success(),
        "incremental git fetch failed: {fetch_stderr}"
    );
    assert!(
        !fetch_stderr
            .to_ascii_lowercase()
            .contains("no common commits"),
        "expected ACK negotiation with zero warning, got stderr: {fetch_stderr}"
    );
    assert_eq!(
        run_git(&repo_dir.0, &["rev-parse", "FETCH_HEAD"]),
        merged_sha
    );

    // Preview Service deploy: first 100% baseline revision, then 10% canary split on real ControlServer!
    let baseline_deploy = http
        .post(format!("{git_base}/v1/changes/{change_id}/deploy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "prod": false,
                "mode": "service",
                "domain": "dogfood-canary.preview.mabox.local"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("baseline deploy");
    let baseline_status = baseline_deploy.status().as_u16();
    let baseline_body = baseline_deploy.bytes().await.expect("bytes");
    assert_eq!(
        baseline_status,
        200,
        "baseline preview deploy failed: {}",
        String::from_utf8_lossy(&baseline_body)
    );
    let canary_deploy = http
        .post(format!("{git_base}/v1/changes/{change_id}/deploy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "prod": false,
                "canary_pct": 10,
                "mode": "service",
                "domain": "dogfood-canary.preview.mabox.local"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("canary deploy");
    let canary_status = canary_deploy.status().as_u16();
    let canary_body = canary_deploy.bytes().await.expect("bytes");
    assert_eq!(
        canary_status,
        200,
        "10% canary deploy failed: {}",
        String::from_utf8_lossy(&canary_body)
    );
    let canary_json: Value = serde_json::from_slice(&canary_body).expect("json");
    assert_eq!(canary_json["promotion"]["traffic_weight_pct"], 10);

    // Prod deploy is gated by CommitGuard (`409 needs_decision`), then succeeds after Human approval!
    let prod_blocked = http
        .post(format!("{git_base}/v1/changes/{change_id}/deploy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "prod": true,
                "mode": "service",
                "domain": "dogfood-prod.preview.mabox.local"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("prod blocked");
    assert_eq!(prod_blocked.status().as_u16(), 409);
    let prod_blocked_json: Value =
        serde_json::from_slice(&prod_blocked.bytes().await.expect("bytes")).expect("json");
    let prod_decision_id = prod_blocked_json["decision_id"]
        .as_str()
        .expect("prod decision_id")
        .to_owned();
    assert_eq!(
        http.post(format!(
            "{git_base}/v1/decisions/{prod_decision_id}/resolve"
        ))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(serde_json::to_vec(&json!({ "selected_option": "approve" })).expect("json"))
        .send()
        .await
        .expect("approve prod")
        .status()
        .as_u16(),
        200
    );
    let prod_ok = http
        .post(format!("{git_base}/v1/changes/{change_id}/deploy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &human_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "prod": true,
                "mode": "service",
                "domain": "dogfood-prod.preview.mabox.local"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("prod deploy");
    assert_eq!(prod_ok.status().as_u16(), 200);

    // Tier-2 OpenNext Isolate Distill on real Dormant sandbox (`mode: "isolate"`).
    forge_store
        .upsert_mirror(&mabox_git::GitHubMirror {
            repo_id: "acme/dogfood-edge".to_owned(),
            owner: "acme".to_owned(),
            repo: "dogfood-edge".to_owned(),
            default_branch: "main".to_owned(),
            sync_mode: mabox_git::MirrorSyncMode::PullOnly,
            current_main_sha: Some(initial_sha.clone()),
            current_main_template_id: Some(baked_template_id.clone()),
            last_synced_at_ms: unix_now_ms(),
            created_at_ms: unix_now_ms(),
        })
        .expect("upsert edge mirror");
    let isolate_binding = mabox_git::ChangeBinding {
        change_id: "chg-dogfood-iso".to_owned(),
        commit_sha: merged_sha.clone(),
        base_template_id: baked_template_id.clone(),
        sandbox_id: Some(dormant_sb.clone()),
        harness_ref: Some("codex".to_owned()),
        verified_checkpoint_id: None,
        preview_service_id: None,
        preview_revision_id: None,
        preview_url: None,
        attestation_sig: None,
        attestation: None,
        updated_at_ms: unix_now_ms(),
    };
    forge_store
        .upsert_change(&mabox_git::ChangeRecord {
            change_id: "chg-dogfood-iso".to_owned(),
            repo_id: "acme/dogfood-edge".to_owned(),
            parent_change_id: None,
            intent_id: None,
            pr_number: None,
            head_commit_sha: merged_sha,
            base_commit_sha: initial_sha,
            conflict_state: mabox_git::ConflictState::Clean,
            status: mabox_git::ChangeStatus::Ready,
            staged_effects: Vec::new(),
            updated_at_ms: unix_now_ms(),
        })
        .expect("upsert iso change");
    forge_store
        .upsert_change_binding(&isolate_binding)
        .expect("upsert iso binding");
    let iso_deploy = http
        .post(format!("{git_base}/v1/changes/chg-dogfood-iso/deploy"))
        .header("content-type", "application/json")
        .header("x-mabox-grant", &agent_grant_id)
        .body(
            serde_json::to_vec(&json!({
                "prod": false,
                "mode": "isolate",
                "domain": "dogfood-edge.preview.mabox.local"
            }))
            .expect("json"),
        )
        .send()
        .await
        .expect("isolate deploy");
    assert_eq!(iso_deploy.status().as_u16(), 200);
    let iso_json: Value =
        serde_json::from_slice(&iso_deploy.bytes().await.expect("bytes")).expect("json");
    assert_eq!(iso_json["promotion"]["mode"], "isolate");
    assert_eq!(
        iso_json["promotion"]["artifact_cas_digest"]
            .as_str()
            .map(str::len),
        Some(64),
        "real ControlServer isolate distill must return 64-hex SHA-256 CAS digest"
    );

    // =========================================================================
    // Stage 6: Trace & Fail-Closed Opt-In RLVR/DPO/SFT Dataset Export
    // =========================================================================
    let export_body = json!({
        "tenant_id": "default",
        "repo_id": "acme/dogfood",
        "formats": ["rlvr", "dpo", "sft"]
    });
    let pre_opt_in: Value = serde_json::from_slice(
        &http
            .post(format!("{git_base}/v1/datasets/export"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &human_grant_id)
            .body(serde_json::to_vec(&export_body).expect("json"))
            .send()
            .await
            .expect("pre-opt-in export")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(pre_opt_in["exported_trajectories"], 0);
    assert_eq!(pre_opt_in["skipped_opt_out"], 1);

    // Agent cannot flip repo policy or trajectory opt-in (403 fail-closed).
    assert_eq!(
        http.put(format!("{git_base}/v1/repos/acme/dogfood/policy"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &agent_grant_id)
            .body(serde_json::to_vec(&json!({ "export_for_training": true })).expect("json"))
            .send()
            .await
            .expect("agent policy")
            .status()
            .as_u16(),
        403
    );
    assert_eq!(
        http.post(format!("{git_base}/v1/trajectories/{trace_id}/opt-in"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &agent_grant_id)
            .body(serde_json::to_vec(&json!({ "training_opt_in": true })).expect("json"))
            .send()
            .await
            .expect("agent opt-in")
            .status()
            .as_u16(),
        403
    );

    // Human enables repo policy + trajectory opt-in -> replayable RLVR/DPO/SFT export succeeds!
    assert_eq!(
        http.put(format!("{git_base}/v1/repos/acme/dogfood/policy"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &human_grant_id)
            .body(
                serde_json::to_vec(&json!({ "tenant_id": "default", "export_for_training": true }))
                    .expect("json"),
            )
            .send()
            .await
            .expect("human policy")
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        http.post(format!("{git_base}/v1/trajectories/{trace_id}/opt-in"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &human_grant_id)
            .body(serde_json::to_vec(&json!({ "training_opt_in": true })).expect("json"))
            .send()
            .await
            .expect("human opt-in")
            .status()
            .as_u16(),
        200
    );

    let post_opt_in: Value = serde_json::from_slice(
        &http
            .post(format!("{git_base}/v1/datasets/export"))
            .header("content-type", "application/json")
            .header("x-mabox-grant", &human_grant_id)
            .body(serde_json::to_vec(&export_body).expect("json"))
            .send()
            .await
            .expect("post-opt-in export")
            .bytes()
            .await
            .expect("bytes"),
    )
    .expect("json");
    assert_eq!(post_opt_in["exported_trajectories"], 1);
    assert_eq!(post_opt_in["skipped_opt_out"], 0);
    let rlvr_rows: Vec<Value> = post_opt_in["datasets_jsonl"]["rlvr"]
        .as_str()
        .expect("rlvr jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse rlvr line"))
        .collect();
    assert_eq!(rlvr_rows.len(), 2);
    for row in &rlvr_rows {
        assert_eq!(row["env"]["base_template_cas"], baked_template_id);
        assert_eq!(row["attestation"]["key_id"], expected_key_id);
        assert_eq!(
            row["attestation"]["signature_hex"].as_str().map(str::len),
            Some(128)
        );
    }
    let dpo_rows: Vec<Value> = post_opt_in["datasets_jsonl"]["dpo"]
        .as_str()
        .expect("dpo jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse dpo line"))
        .collect();
    assert!(
        !dpo_rows.is_empty(),
        "human/peer review takeover diff must produce a replayable DPO pair"
    );
    let sft_rows: Vec<Value> = post_opt_in["datasets_jsonl"]["sft"]
        .as_str()
        .expect("sft jsonl")
        .lines()
        .map(|l| serde_json::from_str(l).expect("parse sft line"))
        .collect();
    assert_eq!(sft_rows.len(), 2);
    assert!(
        !post_opt_in["datasets_jsonl"]["dpo"]
            .as_str()
            .unwrap_or_default()
            .contains("ghp_secretToken1234567890"),
        "exported datasets must never leak raw secrets"
    );

    // Clean teardown.
    git_srv.abort();
    running_dev.shutdown().await;
}
